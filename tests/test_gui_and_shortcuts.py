"""Tests for pure-Python QR generator, Windows .lnk shortcuts, CLI, and PySide6 GUI."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True

from PySide6.QtWidgets import QApplication

from secure_locker import cli
from secure_locker.crypto_core import build_otpauth_uri, current_totp_code, generate_totp_secret
from secure_locker.dpapi import VaultStateStore
from secure_locker.gui import SecureLockerWindow, _render_qr_pixmap
from secure_locker.qr_pure import generate_qr_matrix, render_qr_ascii
from secure_locker.shortcuts import create_windows_shortcut, sync_runtime_to_appdata
from secure_locker.vault import VaultEngine


class GuiAndShortcutsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"

    def tearDown(self) -> None:
        VaultStateStore(self.state_dir).unprotect_all_backups()
        self._tmp.cleanup()

    def test_pure_qr_generation_and_ascii(self) -> None:
        secret = generate_totp_secret()
        uri = build_otpauth_uri(secret, account_name="Vault (abc123)")
        mat = generate_qr_matrix(uri)
        n = len(mat)
        self.assertGreaterEqual(n, 21)
        self.assertTrue(all(len(row) == n for row in mat))
        self.assertTrue(all(mat[0][c] for c in range(7)))
        self.assertTrue(all(mat[6][c] for c in range(7)))
        self.assertTrue(mat[3][3])
        # Mandatory ISO/IEC 18004 fixed Dark Module at (4 * V + 9, 8) = (n - 8, 8)
        self.assertTrue(mat[n - 8][8])
        ascii_qr = render_qr_ascii(uri)
        self.assertIn("█", ascii_qr)

        # Decode generated QR matrix & rendered GUI pixmap across Versions 1-10 if cv2 is present.
        try:
            import cv2  # type: ignore
            import numpy as np  # type: ignore
        except ImportError:
            cv2 = None
            np = None
        if cv2 is not None and np is not None:
            _qt_app = QApplication.instance() or QApplication([])
            det = cv2.QRCodeDetector()
            samples = [
                "short",
                "otpauth://totp/SecureLocker:Test?secret=" + ("A" * 16) + "&issuer=SecureLocker",
                uri,
                build_otpauth_uri("A" * 32, "SampleVault (000000000000)"),
                "A" * 210,
            ]
            for sample in samples:
                pm = _render_qr_pixmap(sample, 208)
                qimg = pm.toImage()
                arr = (
                    np.frombuffer(qimg.constBits(), np.uint8)
                    .reshape((qimg.height(), qimg.width(), 4))[:, :, :3]
                    .copy()
                )
                decoded, _, _ = det.detectAndDecode(arr)
                self.assertEqual(decoded, sample)

    def test_windows_shortcut_and_runtime_sync(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows-only .lnk shortcut test")
        app_dir = sync_runtime_to_appdata(self.state_dir)
        self.assertTrue((app_dir / "locker_gui.pyw").is_file())
        self.assertTrue((app_dir / "locker_cli.py").is_file())
        self.assertTrue((app_dir / "secure_locker" / "vault.py").is_file())
        self.assertTrue((app_dir / "secure_locker" / "icons.py").is_file())
        self.assertTrue((app_dir / "secure_locker" / "fs_guard.py").is_file())

        lnk_path = self.root / "TestShortcut.lnk"
        created = create_windows_shortcut(
            lnk_path,
            arguments='--target "C:\\Example"',
            working_dir=self.root,
            state_root=self.state_dir,
        )
        self.assertTrue(created.is_file())
        self.assertGreater(created.stat().st_size, 100)

    def test_pyside6_gui_smoke_and_workflows(self) -> None:
        qt_app = QApplication.instance() or QApplication([])
        win = SecureLockerWindow(state_root=self.state_dir, theme_name="light")
        try:
            sample = self.root / "Lab Reports.pdf"
            sample.write_text("gui smoke pdf payload", encoding="utf-8")

            win.set_target_path(str(sample))
            self.assertEqual(win.drop_badge.text(), "Single File")
            self.assertEqual(win.btn_lock.text().strip(), "Lock File")
            self.assertFalse(win.btn_lock.isEnabled())
            self.assertTrue(win.btn_lock.isVisibleTo(win) or not win.btn_unlock.isVisible())

            win.pass_box.edit.setText("short")
            self.assertIn("Too short", win.pass_ready_lbl.text())
            self.assertFalse(win.btn_lock.isEnabled())

            win.pass_box.edit.setText("long-enough-passphrase-123")
            self.assertTrue(win.btn_lock.isEnabled())
            self.assertFalse(win.btn_verify.isEnabled())

            # Folder target adapts primary button label
            folder = self.root / "Project Documents"
            folder.mkdir()
            win.set_target_path(str(folder))
            self.assertEqual(win.drop_badge.text(), "Folder")
            self.assertEqual(win.btn_lock.text().strip(), "Lock Folder")

            # Theme toggle light -> dark -> light
            self.assertEqual(win.palette.name, "light")
            win._set_theme("dark")
            self.assertEqual(win.palette.name, "dark")
            win._set_theme("light")

            # Navigation & inline validation across Pair 2FA / Recovery / Activity / Settings
            win._navigate("pair")
            win.pair_pass1_box.edit.setText("long-enough-passphrase-123")
            win.pair_pass2_box.edit.setText("mismatch")
            self.assertFalse(win.btn_pair_gen.isEnabled())
            win.pair_pass2_box.edit.setText("long-enough-passphrase-123")
            self.assertTrue(win.btn_pair_gen.isEnabled())

            pending = win.engine.begin_pairing(
                passphrase="long-enough-passphrase-123",
                target_path=sample,
                label="Lab Reports.pdf",
            )
            qr_pm = _render_qr_pixmap(pending.otpauth_uri, 152)
            self.assertFalse(qr_pm.isNull())
            win.pair_qr_lbl.setPixmap(qr_pm)
            otp = current_totp_code(pending.totp_secret_b32)
            win.engine.complete_pairing(pending, otp)
            win._refresh_vaults(select_vault_id=pending.vault_id)

            win._navigate("vaults")
            self.assertEqual(win.vault_table.rowCount(), 1)
            self.assertEqual(win._nav_badges["vaults"].text(), "1")

            win.search_edit.setText("nonexistent-xyz")
            self.assertTrue(win.empty_frame.isVisibleTo(win.page_vaults) or win.vault_table.isHidden())
            win.search_edit.clear()
            self.assertEqual(win.vault_table.rowCount(), 1)

            win._navigate("activity")
            self.assertGreaterEqual(win.activity_table.rowCount(), 1)
            win.btn_help.click()
            self.assertIs(win.center_stack.currentWidget(), win.page_guide)
            win._navigate("recovery")
            self.assertFalse(win.btn_rec_begin.isEnabled())
            win._navigate("settings")
            self.assertTrue(win.chk_delete_guard.isChecked())
            self.assertTrue(win.chk_shadow_backup.isChecked())
            self.assertTrue(win.chk_keep_backup.isChecked())
            self.assertEqual(win.spin_retention_days.value(), 15)
            win.spin_retention_days.setValue(21)
            self.assertEqual(win.engine.store.load_settings()["backup_retention_days"], 21)

            win._navigate("backups")
            win._switch_backup_tab(0)
            win._switch_backup_tab(1)
            win._navigate("workspace")

            win.clear_target()
            self.assertTrue(win.drop_badge.isHidden())
            qt_app.processEvents()
        finally:
            win.close()

    def test_cli_lock_status_and_unlock_roundtrip(self) -> None:
        doc = self.root / "cli_doc.txt"
        doc.write_text("cli-secret-content", encoding="utf-8")
        pw = "cli-passphrase-strong-123"

        engine = VaultEngine(state_root=self.state_dir)
        pending = engine.begin_pairing(passphrase=pw, target_path=doc, label="CLIVault")
        base_ts = 1_700_010_000.0
        otp_init = current_totp_code(pending.totp_secret_b32, timestamp=base_ts)
        engine.complete_pairing(pending, otp_init, now=base_ts)

        out_buf = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(pw + "\n")), mock.patch.object(
            sys, "stdout", out_buf
        ):
            rc = cli.main(
                ["--state-dir", str(self.state_dir), "lock", str(doc), "--passphrase-stdin"]
            )
        self.assertEqual(rc, 0)
        container = self.root / "cli_doc.txt.vlslock"
        self.assertTrue(container.is_file())
        self.assertFalse(doc.exists())

        status_buf = io.StringIO()
        with mock.patch.object(sys, "stdout", status_buf):
            rc = cli.main(["--state-dir", str(self.state_dir), "status", str(container)])
        self.assertEqual(rc, 0)
        info = json.loads(status_buf.getvalue())
        self.assertEqual(info["vault_id"], pending.vault_id)
        self.assertEqual(info["target_mode"], "file")

        live_otp = current_totp_code(pending.totp_secret_b32)
        unlock_buf = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(pw + "\n")), mock.patch.object(
            sys, "stdout", unlock_buf
        ):
            rc = cli.main(
                [
                    "--state-dir",
                    str(self.state_dir),
                    "unlock",
                    str(container),
                    "--passphrase-stdin",
                    "--otp",
                    live_otp,
                ]
            )
        self.assertEqual(rc, 0)
        self.assertTrue(doc.is_file())
        self.assertEqual(doc.read_text(encoding="utf-8"), "cli-secret-content")


if __name__ == "__main__":
    unittest.main()
