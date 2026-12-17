"""Tests for verified Recovery Key rotation, old-key revocation, attacker blocks, CLI, and GUI."""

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
from secure_locker.app_lock import AppLockManager
from secure_locker.crypto_core import current_totp_code
from secure_locker.diagnostics import run_diagnostics
from secure_locker.dpapi import VaultStateStore
from secure_locker.exceptions import AuthenticationError, DpapiError, LockoutError, RecoveryError
from secure_locker.fs_guard import has_delete_guard, unprotect_locked_path
from secure_locker.gui import SecureLockerWindow
from secure_locker.vault import VaultEngine


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class RecoveryRotationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.mirror_dir = self.root / "usb_mirror"
        self.engine = VaultEngine(state_root=self.state_dir)
        self.engine.store.save_settings({"secondary_backup_dir": str(self.mirror_dir)})
        self.passphrase = "rotation-vault-passphrase-2026!"

    def tearDown(self) -> None:
        VaultStateStore(self.state_dir).unprotect_all_backups()
        vault_dir = self.root / "secret_docs"
        if vault_dir.exists():
            unprotect_locked_path(vault_dir / "vault.vlslock", folder_path=vault_dir)
        if self.mirror_dir.exists():
            for child in self.mirror_dir.rglob("*.vlslock"):
                unprotect_locked_path(child, folder_path=child.parent)
            for child in self.mirror_dir.iterdir():
                if child.is_dir():
                    unprotect_locked_path(child / "__folder__", folder_path=child)
        self._tmp.cleanup()

    def test_rotation_revokes_old_key_preserves_backups_and_recovers_after_wipe(self) -> None:
        folder = self.root / "secret_docs"
        folder.mkdir()
        doc = folder / "patent_draft.txt"
        doc.write_text("confidential architecture v12", encoding="utf-8")
        expected_sha = _sha256_file(doc)

        base_ts = time.time() - 300.0
        pending = self.engine.begin_pairing(
            passphrase=self.passphrase, target_path=folder, label="SecretDocs"
        )
        otp1 = current_totp_code(pending.totp_secret_b32, timestamp=base_ts)
        paired = self.engine.complete_pairing(pending, otp1, now=base_ts)
        old_rec = paired["recovery_key"]
        vid = paired["vault_id"]

        lock_res = self.engine.lock(
            folder,
            passphrase=self.passphrase,
            enable_delete_guard=(os.name == "nt"),
            enable_shadow_backup=True,
            now=base_ts + 30.0,
        )
        container = Path(lock_res["container_path"])
        backup = Path(lock_res["backup_path"])
        snaps = self.engine.list_backups(vault_id=vid)
        self.assertEqual(len(snaps), 1)
        mirror = Path(snaps[0]["mirror_path"])
        self.assertTrue(container.is_file())
        self.assertTrue(backup.is_file())
        self.assertTrue(mirror.is_file())

        # Confirm old recovery key works BEFORE rotation
        rec_old_ok = self.engine.begin_recovery(container, recovery_key=old_rec, passphrase=self.passphrase)
        self.assertEqual(rec_old_ok.vault_id, vid)

        # Rotate recovery key using DPAPI + Passphrase + next non-replayed OTP step
        otp_rot = current_totp_code(pending.totp_secret_b32, timestamp=base_ts + 60.0)
        rot_res = self.engine.rotate_recovery_key(
            vault_id=vid, passphrase=self.passphrase, otp_code=otp_rot, now=base_ts + 60.0
        )
        new_rec = rot_res["recovery_key"]
        self.assertNotEqual(new_rec, old_rec)
        self.assertTrue(new_rec.startswith("SLK-REC-"))
        self.assertIn(str(container.resolve()), rot_res["updated_containers"])
        self.assertIn(str(backup.resolve()), rot_res["updated_backups"])
        self.assertIn(str(mirror.resolve()), rot_res["updated_backups"])

        if os.name == "nt":
            self.assertTrue(has_delete_guard(container))
            self.assertTrue(has_delete_guard(backup))

        # Old lost key MUST fail across primary container, shadow backup, and USB mirror!
        for artifact in (container, backup, mirror):
            with self.assertRaises(RecoveryError):
                self.engine.begin_recovery(artifact, recovery_key=old_rec, passphrase=self.passphrase)

        # Diagnostics Check #6 (backup SHA-256) and Check #11 (Delete-Guard ACL) stay pass
        rep = run_diagnostics(self.engine)
        by_key = {c["key"]: c for c in rep["checks"]}
        self.assertEqual(by_key["backup_integrity"]["status"], "pass")
        if os.name == "nt":
            self.assertEqual(by_key["delete_guard_audit"]["status"], "pass")

        # Simulate complete OS profile wipe (delete DPAPI secrets directory) and recover via NEW key
        shutil.rmtree(self.state_dir / "vaults")
        rec_new = self.engine.begin_recovery(container, recovery_key=new_rec, passphrase=self.passphrase)
        new_otp = current_totp_code(rec_new.totp_secret_b32, timestamp=base_ts + 120.0)
        self.engine.complete_recovery(rec_new, new_otp, now=base_ts + 120.0)

        unlock_otp = current_totp_code(rec_new.totp_secret_b32, timestamp=base_ts + 150.0)
        self.engine.unlock(
            container, passphrase=self.passphrase, otp_code=unlock_otp, now=base_ts + 150.0
        )
        self.assertTrue(doc.is_file())
        self.assertEqual(_sha256_file(doc), expected_sha)

    def test_attacker_impersonation_blocked_by_dpapi_replay_and_lockout(self) -> None:
        folder = self.root / "secret_docs"
        folder.mkdir()
        (folder / "note.txt").write_text("sensitive note", encoding="utf-8")

        base_ts = time.time() - 600.0
        pending = self.engine.begin_pairing(passphrase=self.passphrase, target_path=folder, label="Sec")
        paired = self.engine.complete_pairing(
            pending, current_totp_code(pending.totp_secret_b32, timestamp=base_ts), now=base_ts
        )
        vid = paired["vault_id"]
        self.engine.lock(folder, passphrase=self.passphrase, enable_delete_guard=False, now=base_ts + 30.0)

        # Replay of already-used TOTP step counts as failure #1
        replayed_otp = current_totp_code(pending.totp_secret_b32, timestamp=base_ts)
        with self.assertRaises(AuthenticationError):
            self.engine.rotate_recovery_key(
                vault_id=vid, passphrase=self.passphrase, otp_code=replayed_otp, now=base_ts + 30.0
            )

        # Wrong passphrases count as failures #2..#5 -> 5th total failure sets exponential lockout
        for idx in range(2, 6):
            step_ts = base_ts + (idx * 30.0) + 60.0
            good_otp = current_totp_code(pending.totp_secret_b32, timestamp=step_ts)
            with self.assertRaises(AuthenticationError):
                self.engine.rotate_recovery_key(
                    vault_id=vid, passphrase="wrong-passphrase-attempt", otp_code=good_otp, now=step_ts
                )
        with self.assertRaises(LockoutError) as ctx:
            self.engine.rotate_recovery_key(
                vault_id=vid,
                passphrase=self.passphrase,
                otp_code=current_totp_code(pending.totp_secret_b32, timestamp=base_ts + 250.0),
                now=base_ts + 250.0,
            )
        self.assertIn("locked", str(ctx.exception).lower())

        # Missing DPAPI state blocks rotation immediately
        shutil.rmtree(self.state_dir / "vaults")
        with self.assertRaises(DpapiError):
            self.engine.rotate_recovery_key(
                vault_id=vid, passphrase=self.passphrase, otp_code="123456", now=base_ts + 500.0
            )

    def test_cli_and_gui_rotate_recovery_key_with_app_pin(self) -> None:
        doc = self.root / "contract.pdf"
        doc.write_bytes(b"%PDF-1.7 contract bytes")
        pair_ts = time.time() - 60.0
        pending = self.engine.begin_pairing(passphrase=self.passphrase, target_path=doc, label="Contract")
        paired = self.engine.complete_pairing(
            pending, current_totp_code(pending.totp_secret_b32, timestamp=pair_ts), now=pair_ts
        )
        vid = paired["vault_id"]
        self.engine.lock(doc, passphrase=self.passphrase, enable_delete_guard=False, enable_shadow_backup=False)

        mgr = AppLockManager(self.state_dir)
        mgr.configure_pin("4321", pin_length=4)

        # CLI rejects wrong App PIN
        with mock.patch("sys.stderr", io.StringIO()):
            rc_bad = cli.main(
                [
                    "--state-dir",
                    str(self.state_dir),
                    "rotate-recovery-key",
                    "--vault-id",
                    vid,
                    "--pin",
                    "9999",
                    "--otp",
                    "000000",
                    "--passphrase-stdin",
                ]
            )
        self.assertNotEqual(rc_bad, 0)

        # CLI succeeds with valid PIN + passphrase + current OTP
        otp_now = current_totp_code(pending.totp_secret_b32)
        out_buf = io.StringIO()
        with (
            mock.patch("sys.stdin", io.StringIO(self.passphrase + "\n")),
            mock.patch("sys.stdout", out_buf),
        ):
            rc_ok = cli.main(
                [
                    "--state-dir",
                    str(self.state_dir),
                    "rotate-recovery-key",
                    "--vault-id",
                    vid,
                    "--pin",
                    "4321",
                    "--otp",
                    otp_now,
                    "--passphrase-stdin",
                ]
            )
        self.assertEqual(rc_ok, 0)
        cli_out = out_buf.getvalue()
        self.assertIn("SLK-REC-", cli_out)
        json_part = json.loads(cli_out[cli_out.index("{") :])
        self.assertEqual(json_part["vault_id"], vid)
        self.assertEqual(len(json_part["updated_containers"]), 1)

        # PySide6 GUI Card 2 controls populate cleanly
        _qt_app = QApplication.instance() or QApplication([])
        win = SecureLockerWindow(state_root=self.state_dir, theme_name="light")
        try:
            win.gate_pin_edit.setText("4321")
            win._on_unlock_app_gate()
            win._navigate("recovery")
            self.assertEqual(win.rot_vault_combo.count(), 1)
            self.assertFalse(win.btn_rot_execute.isEnabled())
            win.rot_pass_box.edit.setText(self.passphrase)
            win.rot_otp_edit.setText("123456")
            self.assertTrue(win.btn_rot_execute.isEnabled())
        finally:
            win.close()


if __name__ == "__main__":
    unittest.main()
