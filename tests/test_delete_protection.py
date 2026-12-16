"""Tests for Windows NTFS Delete-Guard ACLs and Out-of-Folder Encrypted Shadow Backup."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

from secure_locker import cli
from secure_locker.crypto_core import current_totp_code
from secure_locker.exceptions import AuthenticationError
from secure_locker.fs_guard import unprotect_locked_path
from secure_locker.vault import VaultEngine


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class DeleteProtectionAndBackupTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.engine = VaultEngine(state_root=self.state_dir)
        self.passphrase = "delete-guard-passphrase-2026!"
        self._guarded_paths: list[tuple[Path, Path | None]] = []

    def tearDown(self) -> None:
        self.engine.store.unprotect_all_backups()
        for c_path, f_path in self._guarded_paths:
            unprotect_locked_path(c_path, folder_path=f_path)
        self._tmp.cleanup()

    def _pair(self, target: Path, base_ts: float = 1_700_020_000.0):
        pending = self.engine.begin_pairing(
            passphrase=self.passphrase, target_path=target, label=target.name
        )
        otp = current_totp_code(pending.totp_secret_b32, timestamp=base_ts)
        res = self.engine.complete_pairing(pending, otp, now=base_ts)
        return pending, res

    def test_ntfs_delete_guard_blocks_deletion_until_valid_unlock(self) -> None:
        if os.name != "nt":
            self.skipTest("NTFS Delete-Guard test requires Windows")

        folder = self.root / "guarded_folder"
        folder.mkdir()
        doc = folder / "contracts.txt"
        doc.write_text("confidential contract terms", encoding="utf-8")
        expected_sha = _sha256_file(doc)

        base_ts = 1_700_020_000.0
        pending, _ = self._pair(folder, base_ts=base_ts)
        lock_res = self.engine.lock(
            folder,
            passphrase=self.passphrase,
            enable_delete_guard=True,
            enable_shadow_backup=True,
            now=base_ts,
        )
        container = Path(lock_res["container_path"])
        self._guarded_paths.append((container, folder))

        self.assertTrue(lock_res["delete_guard"])
        self.assertTrue(Path(lock_res["backup_path"]).is_file())

        # Direct deletion of vault.vlslock or the entire folder must fail
        with self.assertRaises(PermissionError):
            os.remove(container)
        with self.assertRaises(PermissionError):
            shutil.rmtree(folder)

        # PowerShell Remove-Item must also fail while locked
        ps_res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"Remove-Item -LiteralPath '{folder}' -Recurse -Force",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(ps_res.returncode, 0)
        self.assertTrue(container.is_file())

        # Failed unlock attempt must leave Delete-Guard intact
        with self.assertRaises(AuthenticationError):
            self.engine.unlock(
                container, passphrase=self.passphrase, otp_code="000000", now=base_ts + 30
            )
        with self.assertRaises(PermissionError):
            os.remove(container)

        # Valid unlock removes Delete-Guard and restores files while preserving 15-day backup snapshot
        t_ok = base_ts + 60
        otp_ok = current_totp_code(pending.totp_secret_b32, timestamp=t_ok)
        self.engine.unlock(container, passphrase=self.passphrase, otp_code=otp_ok, now=t_ok)

        self.assertTrue(doc.is_file())
        self.assertEqual(_sha256_file(doc), expected_sha)
        self.assertFalse(container.exists())
        self.assertTrue(Path(lock_res["backup_path"]).is_file())

    def test_deleted_folder_restored_from_shadow_backup(self) -> None:
        folder = self.root / "wiped_folder"
        (folder / "sub").mkdir(parents=True)
        f1 = folder / "sub" / "ledger.json"
        f1.write_text('{"balance": 42000}', encoding="utf-8")
        expected_sha = _sha256_file(f1)

        base_ts = 1_700_030_000.0
        pending, pair_res = self._pair(folder, base_ts=base_ts)
        vid = pair_res["vault_id"]
        lock_res = self.engine.lock(
            folder,
            passphrase=self.passphrase,
            enable_delete_guard=True,
            enable_shadow_backup=True,
            now=base_ts,
        )
        container = Path(lock_res["container_path"])

        # Simulate an Admin/external attacker stripping NTFS ACL and deleting the entire folder
        unprotect_locked_path(container, folder_path=folder)
        shutil.rmtree(folder)
        self.assertFalse(folder.exists())

        # Vault index reports original missing & shadow backup available
        vaults = self.engine.list_vaults()
        entry = next(v for v in vaults if v["vault_id"] == vid)
        self.assertFalse(entry["container_exists"])
        self.assertTrue(entry["backup_exists"])

        # Restore entire deleted folder from shadow backup using Passphrase + 2FA
        t_restore = base_ts + 30
        otp_restore = current_totp_code(pending.totp_secret_b32, timestamp=t_restore)
        res = self.engine.restore_from_backup(
            vid, passphrase=self.passphrase, otp_code=otp_restore, now=t_restore
        )
        self.assertTrue(res["restored_from_backup"])
        self.assertTrue(f1.is_file())
        self.assertEqual(_sha256_file(f1), expected_sha)

    def test_os_wipe_plus_deleted_folder_recovery_via_backup(self) -> None:
        folder = self.root / "double_disaster"
        folder.mkdir()
        secret = folder / "seed.txt"
        secret.write_text("recovery-seed-phrase-backup-test", encoding="utf-8")
        expected_sha = _sha256_file(secret)

        base_ts = 1_700_040_000.0
        _, pair_res = self._pair(folder, base_ts=base_ts)
        vid = pair_res["vault_id"]
        rec_key = pair_res["recovery_key"]

        lock_res = self.engine.lock(
            folder,
            passphrase=self.passphrase,
            enable_delete_guard=False,
            enable_shadow_backup=True,
            now=base_ts,
        )
        backup_path = Path(lock_res["backup_path"])

        # Delete the entire original folder AND wipe DPAPI vault secrets (keeping backups/)
        shutil.rmtree(folder)
        shutil.rmtree(self.state_dir / "vaults")

        fresh = VaultEngine(state_root=self.state_dir)
        rec_pending = fresh.begin_recovery(
            backup_path, recovery_key=rec_key, passphrase=self.passphrase
        )
        t_rec = base_ts + 30
        new_otp = current_totp_code(rec_pending.totp_secret_b32, timestamp=t_rec)
        fresh.complete_recovery(rec_pending, new_otp, now=t_rec)

        t_res = t_rec + 30
        res_otp = current_totp_code(rec_pending.totp_secret_b32, timestamp=t_res)
        fresh.restore_from_backup(vid, passphrase=self.passphrase, otp_code=res_otp, now=t_res)
        self.assertTrue(secret.is_file())
        self.assertEqual(_sha256_file(secret), expected_sha)


if __name__ == "__main__":
    unittest.main()
