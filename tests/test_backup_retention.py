"""Tests for 15-day backup retention, deleted-file detection, selective restore, and mirror."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True

from PySide6.QtWidgets import QApplication

from secure_locker import cli
from secure_locker.crypto_core import current_totp_code
from secure_locker.dpapi import VaultStateStore
from secure_locker.exceptions import AuthenticationError, TamperError
from secure_locker.fs_guard import unprotect_locked_path
from secure_locker.gui import SecureLockerWindow
from secure_locker.vault import VaultEngine


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class BackupRetentionAndDeletedFilesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.engine = VaultEngine(state_root=self.state_dir)
        self.passphrase = "backup-retention-15days-2026!"

    def tearDown(self) -> None:
        VaultStateStore(self.state_dir).unprotect_all_backups()
        for folder_name in ("mirror", "guarded_backups"):
            d = self.root / folder_name
            if d.exists():
                unprotect_locked_path(d / "vault.vlslock", folder_path=d)
                for p in d.rglob("*"):
                    if p.is_file():
                        unprotect_locked_path(p)
                    elif p.is_dir():
                        unprotect_locked_path(p / "__folder__", folder_path=p)
        self._tmp.cleanup()

    def _pair(self, target: Path, base_ts: float = 1_700_100_000.0):
        pending = self.engine.begin_pairing(
            passphrase=self.passphrase, target_path=target, label=target.name
        )
        otp = current_totp_code(pending.totp_secret_b32, timestamp=base_ts)
        res = self.engine.complete_pairing(pending, otp, now=base_ts)
        return pending, res

    def test_detect_deleted_files_and_selective_restore(self) -> None:
        folder = self.root / "media_project"
        (folder / "sub").mkdir(parents=True)
        keep_f = folder / "a.txt"
        photo_f = folder / "sub" / "photo.jpg"
        video_f = folder / "sub" / "video.mp4"
        keep_f.write_text("keep untouched", encoding="utf-8")
        photo_f.write_bytes(b"\xff\xd8\xff\xe0PHOTO-DATA-12345")
        video_f.write_bytes(b"\x00\x00\x00\x18ftypmp42VIDEO-STREAM-98765")
        photo_sha = _sha256(photo_f)
        video_sha = _sha256(video_f)

        t0 = 1_700_100_000.0
        pending, pair_res = self._pair(folder, base_ts=t0)
        vid = pair_res["vault_id"]
        lock_res = self.engine.lock(folder, passphrase=self.passphrase, now=t0)
        container = Path(lock_res["container_path"])

        # Catalog stored on disk must be DPAPI-encrypted on Windows (zero plaintext filenames)
        snaps = self.engine.list_backups(vid, now=t0)
        self.assertEqual(len(snaps), 1)
        cat_path = Path(snaps[0]["catalog_path"])
        self.assertTrue(cat_path.is_file())
        if os.name == "nt":
            raw_cat = cat_path.read_bytes()
            self.assertNotIn(b"photo.jpg", raw_cat)
            self.assertNotIn(b"video.mp4", raw_cat)

        # While locked intact, nothing should be falsely flagged as deleted
        self.assertEqual(self.engine.list_deleted_files(vid, now=t0), [])

        # Unlock cleanly at t0 + 60s -> 15-day backup snapshot remains available
        t1 = t0 + 60
        otp1 = current_totp_code(pending.totp_secret_b32, timestamp=t1)
        self.engine.unlock(container, passphrase=self.passphrase, otp_code=otp1, now=t1)
        self.assertEqual(self.engine.list_deleted_files(vid, now=t1), [])

        # User accidentally deletes two files at t0 + 10 days
        photo_f.unlink()
        video_f.unlink()
        t_day10 = t0 + 10 * 86400
        deleted = self.engine.list_deleted_files(vid, now=t_day10)
        deleted_rels = {d["rel_path"] for d in deleted}
        self.assertEqual(deleted_rels, {"sub/photo.jpg", "sub/video.mp4"})
        for item in deleted:
            self.assertEqual(item["days_remaining"], 5)
            self.assertEqual(item["reason"], "Deleted from unlocked folder")

        # Selectively restore ONLY sub/photo.jpg first
        otp2 = current_totp_code(pending.totp_secret_b32, timestamp=t_day10)
        res_one = self.engine.restore_from_backup(
            vid,
            passphrase=self.passphrase,
            otp_code=otp2,
            only_paths={"sub/photo.jpg"},
            now=t_day10,
        )
        self.assertEqual(res_one["selective_count"], 1)
        self.assertTrue(photo_f.is_file())
        self.assertEqual(_sha256(photo_f), photo_sha)
        self.assertFalse(video_f.exists())
        self.assertEqual(keep_f.read_text(encoding="utf-8"), "keep untouched")

        # Only sub/video.mp4 remains listed as deleted
        remaining_del = self.engine.list_deleted_files(vid, now=t_day10 + 30)
        self.assertEqual([d["rel_path"] for d in remaining_del], ["sub/video.mp4"])

        # Restore remaining deleted file
        t_res2 = t_day10 + 60
        otp3 = current_totp_code(pending.totp_secret_b32, timestamp=t_res2)
        self.engine.restore_from_backup(
            vid,
            passphrase=self.passphrase,
            otp_code=otp3,
            only_paths={"sub/video.mp4"},
            now=t_res2,
        )
        self.assertTrue(video_f.is_file())
        self.assertEqual(_sha256(video_f), video_sha)
        self.assertEqual(self.engine.list_deleted_files(vid, now=t_res2), [])

    def test_detect_deleted_across_snapshots_and_deleted_vault(self) -> None:
        folder = self.root / "versioned_vault"
        folder.mkdir()
        f_keep = folder / "keep.txt"
        f_drop = folder / "dropped_later.txt"
        f_keep.write_text("always here", encoding="utf-8")
        f_drop.write_text("only in snapshot 1", encoding="utf-8")
        drop_sha = _sha256(f_drop)

        t0 = 1_700_200_000.0
        pending, pair_res = self._pair(folder, base_ts=t0)
        vid = pair_res["vault_id"]

        res1 = self.engine.lock(
            folder, passphrase=self.passphrase, enable_delete_guard=False, now=t0
        )
        t1 = t0 + 60
        self.engine.unlock(
            res1["container_path"],
            passphrase=self.passphrase,
            otp_code=current_totp_code(pending.totp_secret_b32, timestamp=t1),
            now=t1,
        )

        # User deletes dropped_later.txt and re-locks as Snapshot 2
        f_drop.unlink()
        t2 = t1 + 120
        res2 = self.engine.lock(
            folder, passphrase=self.passphrase, enable_delete_guard=False, now=t2
        )

        # Cross-snapshot diff detects dropped_later.txt pointing to Snapshot 1
        del_list = self.engine.list_deleted_files(vid, now=t2 + 10)
        self.assertEqual(len(del_list), 1)
        self.assertEqual(del_list[0]["rel_path"], "dropped_later.txt")
        self.assertEqual(del_list[0]["reason"], "Removed before newer lock")
        self.assertEqual(del_list[0]["snapshot_id"], res1["snapshot_id"])

        # Restore dropped_later.txt directly from Snapshot 1 even while folder is locked!
        t3 = t2 + 60
        self.engine.restore_from_backup(
            vid,
            passphrase=self.passphrase,
            otp_code=current_totp_code(pending.totp_secret_b32, timestamp=t3),
            snapshot_id=res1["snapshot_id"],
            only_paths={"dropped_later.txt"},
            dest_dir=self.root / "recovered_out",
            now=t3,
        )
        out_f = self.root / "recovered_out" / "dropped_later.txt"
        self.assertTrue(out_f.is_file())
        self.assertEqual(_sha256(out_f), drop_sha)

        # Now delete the entire locked vault container -> detects keep.txt too
        Path(res2["container_path"]).unlink()
        del_after_wipe = self.engine.list_deleted_files(vid, now=t3 + 30)
        self.assertIn("keep.txt", {d["rel_path"] for d in del_after_wipe})

    def test_15_day_retention_and_auto_prune(self) -> None:
        folder = self.root / "ttl_test"
        folder.mkdir()
        doc = folder / "note.txt"
        doc.write_text("v1", encoding="utf-8")

        t0 = 1_700_300_000.0
        pending, pair_res = self._pair(folder, base_ts=t0)
        vid = pair_res["vault_id"]

        snap_a = self.engine.lock(
            folder, passphrase=self.passphrase, enable_delete_guard=False, keep_plaintext=True, now=t0
        )["snapshot_id"]

        t_b = t0 + 5 * 86400
        doc.write_text("v2", encoding="utf-8")
        snap_b = self.engine.lock(
            folder, passphrase=self.passphrase, enable_delete_guard=False, keep_plaintext=True, now=t_b
        )["snapshot_id"]

        # Day 14.9: both snapshots active
        t_14_9 = t0 + 14.9 * 86400
        self.assertEqual(self.engine.prune_backups(now=t_14_9), [])
        self.assertEqual(len(self.engine.list_backups(vid, now=t_14_9)), 2)

        # Day 15.1: snap_a expired & removed; snap_b (~10 days old) preserved
        t_15_1 = t0 + 15.1 * 86400
        pruned = self.engine.prune_backups(now=t_15_1)
        self.assertEqual(pruned, [snap_a])
        active_ids = [s["snapshot_id"] for s in self.engine.list_backups(vid, now=t_15_1)]
        self.assertEqual(active_ids, [snap_b])

    def test_backup_snapshots_protected_against_intentional_deletion(self) -> None:
        if os.name != "nt":
            self.skipTest("NTFS Delete-Guard requires Windows")

        folder = self.root / "guarded_backups"
        folder.mkdir()
        (folder / "secret.pdf").write_bytes(b"%PDF-1.7 test")

        t0 = 1_700_400_000.0
        pending, pair_res = self._pair(folder, base_ts=t0)
        lock_res = self.engine.lock(folder, passphrase=self.passphrase, now=t0)
        bp = Path(lock_res["backup_path"])
        snap_id = lock_res["snapshot_id"]

        # Direct deletion of backup snapshot must fail with PermissionError
        with self.assertRaises(PermissionError):
            os.remove(bp)

        # Manual purge without valid 2FA must fail and leave backup intact
        with self.assertRaises(AuthenticationError):
            self.engine.purge_backup(snap_id, passphrase=self.passphrase, otp_code="000000", now=t0 + 30)
        self.assertTrue(bp.is_file())

        # Valid Passphrase + 2FA allows explicit purge
        t_ok = t0 + 60
        otp = current_totp_code(pending.totp_secret_b32, timestamp=t_ok)
        res = self.engine.purge_backup(snap_id, passphrase=self.passphrase, otp_code=otp, now=t_ok)
        self.assertTrue(res["purged"])
        self.assertFalse(bp.exists())

    def test_secondary_mirror_fallback_and_tamper_detection(self) -> None:
        mirror_root = self.root / "mirror"
        settings = self.engine.store.load_settings()
        settings["secondary_backup_dir"] = str(mirror_root)
        self.engine.store.save_settings(settings)

        folder = self.root / "mirrored_vault"
        folder.mkdir()
        item = folder / "data.bin"
        item.write_bytes(os.urandom(2048))
        item_sha = _sha256(item)

        t0 = 1_700_500_000.0
        pending, pair_res = self._pair(folder, base_ts=t0)
        vid = pair_res["vault_id"]
        lock_res = self.engine.lock(
            folder, passphrase=self.passphrase, enable_delete_guard=False, now=t0
        )
        snaps = self.engine.list_backups(vid, now=t0)
        mirror_file = Path(snaps[0]["mirror_path"])
        self.assertTrue(mirror_file.is_file())

        # Destroy both original locked folder AND primary %LOCALAPPDATA% backup file
        shutil.rmtree(folder)
        primary_bp = Path(lock_res["backup_path"])
        unprotect_locked_path(primary_bp, folder_path=primary_bp.parent)
        primary_bp.unlink()

        # Tampering test on mirror fallback hash check before decrypting
        orig_bytes = mirror_file.read_bytes()
        unprotect_locked_path(mirror_file, folder_path=mirror_file.parent)
        mirror_file.write_bytes(orig_bytes[:-1] + bytes([orig_bytes[-1] ^ 0xFF]))
        with self.assertRaises(TamperError):
            self.engine.restore_from_backup(
                vid,
                passphrase=self.passphrase,
                otp_code=current_totp_code(pending.totp_secret_b32, timestamp=t0 + 30),
                now=t0 + 30,
            )

        # Restore genuine mirror bytes and verify seamless 100% fallback recovery
        mirror_file.write_bytes(orig_bytes)
        t_rec = t0 + 60
        res = self.engine.restore_from_backup(
            vid,
            passphrase=self.passphrase,
            otp_code=current_totp_code(pending.totp_secret_b32, timestamp=t_rec),
            now=t_rec,
        )
        self.assertTrue(res["restored_from_backup"])
        self.assertEqual(_sha256(item), item_sha)

    def test_cli_backups_deleted_and_selective_restore(self) -> None:
        folder = self.root / "cli_deleted_demo"
        folder.mkdir()
        doc = folder / "invoice.txt"
        doc.write_text("invoice-2026-paid", encoding="utf-8")

        t0 = time.time() - 120.0
        pending, pair_res = self._pair(folder, base_ts=t0)
        vid = pair_res["vault_id"]
        lock_res = self.engine.lock(
            folder, passphrase=self.passphrase, enable_delete_guard=False, now=t0
        )
        self.engine.unlock(
            lock_res["container_path"],
            passphrase=self.passphrase,
            otp_code=current_totp_code(pending.totp_secret_b32, timestamp=t0 + 30),
            now=t0 + 30,
        )
        doc.unlink()

        del_buf = io.StringIO()
        with mock.patch.object(sys, "stdout", del_buf):
            rc = cli.main(["--state-dir", str(self.state_dir), "deleted", "--vault-id", vid])
        self.assertEqual(rc, 0)
        del_rows = json.loads(del_buf.getvalue())
        self.assertEqual([r["rel_path"] for r in del_rows], ["invoice.txt"])

        live_otp = current_totp_code(pending.totp_secret_b32)
        rest_buf = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(self.passphrase + "\n")), mock.patch.object(
            sys, "stdout", rest_buf
        ):
            rc = cli.main(
                [
                    "--state-dir",
                    str(self.state_dir),
                    "restore-backup",
                    vid,
                    "--files",
                    "invoice.txt",
                    "--passphrase-stdin",
                    "--otp",
                    live_otp,
                ]
            )
        self.assertEqual(rc, 0)
        self.assertTrue(doc.is_file())
        self.assertEqual(doc.read_text(encoding="utf-8"), "invoice-2026-paid")

    def test_gui_deleted_files_tab_shows_exact_deleted_paths(self) -> None:
        folder = self.root / "gui_deleted_demo"
        folder.mkdir()
        pic = folder / "vacation.png"
        pic.write_bytes(b"\x89PNG\r\n\x1a\nDEMO")

        t0 = time.time() - 120.0
        pending, _ = self._pair(folder, base_ts=t0)
        lock_res = self.engine.lock(
            folder, passphrase=self.passphrase, enable_delete_guard=False, now=t0
        )
        self.engine.unlock(
            lock_res["container_path"],
            passphrase=self.passphrase,
            otp_code=current_totp_code(pending.totp_secret_b32, timestamp=t0 + 30),
            now=t0 + 30,
        )
        pic.unlink()

        qt_app = QApplication.instance() or QApplication([])
        win = SecureLockerWindow(state_root=self.state_dir, theme_name="light")
        try:
            win._navigate("backups")
            qt_app.processEvents()
            self.assertEqual(win._nav_badges["backups"].text(), "1")
            self.assertEqual(win.deleted_table.rowCount(), 1)
            self.assertEqual(win.deleted_table.item(0, 0).text(), "vacation.png")
            self.assertIn("Deleted", win.deleted_table.item(0, 3).text())
            self.assertIn("15d left", win.deleted_table.item(0, 4).text())
        finally:
            win.close()


if __name__ == "__main__":
    unittest.main()
