"""Tests for Troubleshooter self-diagnostics, auto-fix actions, and sanitized report export."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

from secure_locker.crypto_core import current_totp_code
from secure_locker.diagnostics import (
    apply_diagnostic_fix,
    export_diagnostic_report,
    run_diagnostics,
)
from secure_locker.dpapi import VaultStateStore
from secure_locker.fs_guard import unprotect_locked_path
from secure_locker.vault import VaultEngine


class DiagnosticsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.engine = VaultEngine(state_root=self.state_dir)
        self.passphrase = "diagnostics-passphrase-strong-2026!"

    def tearDown(self) -> None:
        VaultStateStore(self.state_dir).unprotect_all_backups()
        vault_dir = self.root / "diag_folder"
        if vault_dir.exists():
            unprotect_locked_path(vault_dir / "vault.vlslock", folder_path=vault_dir)
        self._tmp.cleanup()

    def test_diagnostics_checks_repair_and_sanitized_export(self) -> None:
        folder = self.root / "diag_folder"
        folder.mkdir()
        secret_doc = folder / "secret_notes.txt"
        secret_doc.write_text("ultra-sensitive-file-content", encoding="utf-8")

        base_ts = 1_700_700_000.0
        pending = self.engine.begin_pairing(
            passphrase=self.passphrase, target_path=folder, label="DiagVault"
        )
        otp = current_totp_code(pending.totp_secret_b32, timestamp=base_ts)
        self.engine.complete_pairing(pending, otp, now=base_ts)
        lock_res = self.engine.lock(
            folder, passphrase=self.passphrase, enable_delete_guard=False
        )

        # Before syncing AppData runtime, runtime_shortcuts check warns with sync_runtime fix
        rep = run_diagnostics(self.engine)
        checks_by_key = {c["key"]: c for c in rep["checks"]}
        self.assertEqual(len(rep["checks"]), 13)
        self.assertEqual(checks_by_key["crypto_runtime"]["status"], "pass")
        self.assertEqual(checks_by_key["runtime_crashes"]["status"], "pass")
        self.assertEqual(checks_by_key["state_storage"]["status"], "pass")
        self.assertEqual(checks_by_key["backup_integrity"]["status"], "pass")
        self.assertEqual(checks_by_key["app_lock_health"]["status"], "pass")
        self.assertEqual(checks_by_key["updater_feed"]["status"], "pass")
        self.assertEqual(checks_by_key["lockout_and_catalog"]["status"], "pass")
        if os.name == "nt":
            self.assertEqual(checks_by_key["dpapi"]["status"], "pass")
            self.assertEqual(checks_by_key["ntfs_delete_guard"]["status"], "pass")
            self.assertEqual(checks_by_key["delete_guard_audit"]["status"], "pass")
        self.assertEqual(checks_by_key["runtime_shortcuts"]["fix_action"], "sync_runtime")

        # Auto-fix runtime sync clears warning
        fix_msg = apply_diagnostic_fix(self.engine, "sync_runtime")
        self.assertIn("Synced standalone runtime", fix_msg)
        rep2 = run_diagnostics(self.engine)
        c2 = {c["key"]: c for c in rep2["checks"]}
        self.assertEqual(c2["runtime_shortcuts"]["status"], "pass")

        # Export sanitized report and guarantee zero secret / filename leakage
        out_json = self.root / "diag_report.json"
        export_diagnostic_report(rep2, out_json)
        raw_txt = out_json.read_text(encoding="utf-8")
        self.assertNotIn(self.passphrase, raw_txt)
        self.assertNotIn(pending.totp_secret_b32, raw_txt)
        self.assertNotIn("secret_notes.txt", raw_txt)
        parsed = json.loads(raw_txt)
        self.assertEqual(len(parsed["checks"]), 13)

        # Missing locked container reports exact path + open_backups_tab action
        c_file = Path(lock_res["container_path"])
        c_file.unlink()
        rep_miss = run_diagnostics(self.engine)
        cm = {c["key"]: c for c in rep_miss["checks"]}
        self.assertEqual(cm["index_consistency"]["status"], "warn")
        self.assertEqual(cm["index_consistency"]["fix_action"], "open_backups_tab")
        self.assertIn("vault.vlslock", cm["index_consistency"]["detail"])

        # Stale updater .tmp file triggers clean_update_tmp warning & auto-fix
        upd_tmp = self.state_dir / "updates" / ".Setup.123.tmp"
        upd_tmp.parent.mkdir(parents=True, exist_ok=True)
        upd_tmp.write_bytes(b"partial")
        rep_tmp = run_diagnostics(self.engine)
        ct = {c["key"]: c for c in rep_tmp["checks"]}
        self.assertEqual(ct["updater_feed"]["fix_action"], "clean_update_tmp")
        apply_diagnostic_fix(self.engine, "clean_update_tmp")
        self.assertFalse(upd_tmp.exists())

        # Corrupting backup file triggers backup_integrity fail detection
        bp = Path(lock_res["backup_path"])
        unprotect_locked_path(bp, folder_path=bp.parent)
        bp.write_bytes(b"corrupted-backup")
        rep3 = run_diagnostics(self.engine)
        c3 = {c["key"]: c for c in rep3["checks"]}
        self.assertEqual(c3["backup_integrity"]["status"], "fail")


if __name__ == "__main__":
    unittest.main()
