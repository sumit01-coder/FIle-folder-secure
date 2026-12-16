"""Tests for IST/System live timeline, 4/6-digit App Lock PIN, checkbox SVG, toast sizing & updater UX."""

from __future__ import annotations

from datetime import timedelta, timezone
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QDialog, QPushButton

from secure_locker.app_lock import AppLockManager
from secure_locker.cli import main as cli_main
from secure_locker.constants import APP_VERSION
from secure_locker.dpapi import VaultStateStore
from secure_locker.exceptions import AuthenticationError, LockoutError, ValidationError
from secure_locker.gui import SecureLockerWindow, main as gui_main
from secure_locker.theme import LIGHT_VAULT_PALETTE, build_qss
from secure_locker.time_utils import (
    IST_TZ,
    format_full_timeline_tooltip,
    format_live_clock,
    format_timeline_timestamp,
    tz_badge_text,
)


class TimelineAppLockAndUpdaterUxTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.state_dir = self.root / "state"

    def tearDown(self) -> None:
        VaultStateStore(self.state_dir).unprotect_all_backups()
        self._tmp.cleanup()

    def test_ist_and_live_system_timeline_formatting(self) -> None:
        # 07:11:12 UTC == 12:41:12 PM IST (+05:30)
        ts = "2026-12-16T07:11:12Z"
        self.assertEqual(format_timeline_timestamp(ts, "ist"), "16 Dec, 12:41 PM IST")
        self.assertEqual(
            format_timeline_timestamp(ts, "ist", include_seconds=True),
            "16 Dec, 12:41:12 PM IST",
        )
        tip = format_full_timeline_tooltip(ts, "ist")
        self.assertIn("IST (+05:30)", tip)
        self.assertIn("UTC: 2026-12-16 07:11:12Z", tip)

        # System automatic tracks OS TZ switches dynamically
        with mock.patch("secure_locker.time_utils.get_system_local_tz", return_value=IST_TZ):
            self.assertEqual(tz_badge_text("system"), "IST (+05:30)")
            self.assertIn("IST (+05:30)", format_live_clock("system"))

        est = timezone(timedelta(hours=-5), "EST")
        with mock.patch("secure_locker.time_utils.get_system_local_tz", return_value=est):
            self.assertEqual(tz_badge_text("system"), "EST (-05:00)")
            self.assertIn("02:11 AM EST", format_timeline_timestamp(ts, "system"))

    def test_app_lock_4_and_6_digit_pin_dpapi_and_lockout(self) -> None:
        mgr = AppLockManager(self.state_dir)
        self.assertFalse(mgr.is_enabled())

        with self.assertRaises(ValidationError):
            mgr.configure_pin("123", pin_length=4)
        with self.assertRaises(ValidationError):
            mgr.configure_pin("12ab", pin_length=4)

        st4 = mgr.configure_pin("4829", pin_length=4)
        self.assertTrue(st4["enabled"])
        self.assertEqual(st4["pin_length"], 4)
        # Ensure plaintext PIN never leaks in DPAPI blob
        raw_blob = (self.state_dir / "app_lock.dpapi").read_bytes()
        self.assertNotIn(b"4829", raw_blob)

        self.assertTrue(mgr.verify_pin("4829"))

        # Switching from 4-digit to 6-digit requires verifying current 4-digit PIN
        with self.assertRaises(AuthenticationError):
            mgr.configure_pin("902107", pin_length=6, current_pin="0000")
        st6 = mgr.configure_pin("902107", pin_length=6, current_pin="4829")
        self.assertEqual(st6["pin_length"], 6)
        self.assertTrue(mgr.verify_pin("902107"))

        # Wrong PIN increments persisted failures up to 5 -> LockoutError
        for _ in range(4):
            with self.assertRaises(AuthenticationError):
                mgr.verify_pin("111111")
        with self.assertRaises(AuthenticationError):
            mgr.verify_pin("111111")
        with self.assertRaises(LockoutError):
            mgr.verify_pin("902107")

        # CLI status check
        rc = cli_main(["--state-dir", str(self.state_dir), "app-lock", "status"])
        self.assertEqual(rc, 0)

    def test_gui_starts_locked_when_pin_enabled_and_unlocks_cleanly(self) -> None:
        qt_app = QApplication.instance() or QApplication([])
        qt_app.setQuitOnLastWindowClosed(False)

        mgr = AppLockManager(self.state_dir)
        mgr.configure_pin("2580", pin_length=4, require_on_launch=True, require_on_delete=True)

        win = SecureLockerWindow(state_root=self.state_dir, theme_name="light")
        try:
            self.assertTrue(win._app_locked)
            self.assertEqual(win.top_stack.currentIndex(), 1)
            self.assertFalse(win.menuBar().isEnabled())
            for act in getattr(win, "_tray_locked_actions", ()):
                self.assertFalse(act.isEnabled())

            # Wrong PIN keeps window locked
            win.gate_pin_edit.setText("9999")
            win._on_unlock_app_gate()
            self.assertTrue(win._app_locked)
            self.assertFalse(win.gate_err_lbl.isHidden())

            # Valid 4-digit PIN unlocks full workspace
            win.gate_pin_edit.setText("2580")
            win._on_unlock_app_gate()
            self.assertFalse(win._app_locked)
            self.assertEqual(win.top_stack.currentIndex(), 0)
            self.assertTrue(win.menuBar().isEnabled())
            for act in getattr(win, "_tray_locked_actions", ()):
                self.assertTrue(act.isEnabled())

            # Timeline preference change persists
            idx_ist = win.combo_timeline_tz.findData("ist")
            win.combo_timeline_tz.setCurrentIndex(idx_ist)
            self.assertEqual(win.engine.store.load_settings()["timeline_tz"], "ist")
        finally:
            win._exit_application()

    def test_verify_pin_for_uninstall_cli_flag(self) -> None:
        # Returns 0 immediately when App Lock is disabled
        rc_off = gui_main(["--verify-pin-for-uninstall", "--state-dir", str(self.state_dir)])
        self.assertEqual(rc_off, 0)

        mgr = AppLockManager(self.state_dir)
        mgr.configure_pin("135790", pin_length=6, require_on_delete=True)
        with mock.patch("secure_locker.gui._verify_pin_modal", return_value=False):
            rc_fail = gui_main(["--verify-pin-for-uninstall", "--state-dir", str(self.state_dir)])
            self.assertEqual(rc_fail, 1)
        with mock.patch("secure_locker.gui._verify_pin_modal", return_value=True):
            rc_ok = gui_main(["--verify-pin-for-uninstall", "--state-dir", str(self.state_dir)])
            self.assertEqual(rc_ok, 0)

    def test_checkbox_svg_qss_toast_height_and_post_download_update_button(self) -> None:
        qt_app = QApplication.instance() or QApplication([])
        qt_app.setQuitOnLastWindowClosed(False)

        qss = build_qss(LIGHT_VAULT_PALETTE)
        self.assertIn("checkbox_check.svg", qss)
        self.assertIn("QProgressBar#BusyBar", qss)
        self.assertIn("min-height: 20px;", qss)

        # Pre-populate a verified downloaded update installer matching manifest
        upd_dir = self.state_dir / "updates"
        upd_dir.mkdir(parents=True, exist_ok=True)
        installer_bytes = b"MZ-FAKE-VERIFIED-SETUP"
        sha_hex = hashlib.sha256(installer_bytes).hexdigest()
        pkg_path = upd_dir / "SecureLockerSetup-v9.9.9.exe"
        pkg_path.write_bytes(installer_bytes)

        win = SecureLockerWindow(state_root=self.state_dir, theme_name="light")
        try:
            win.toast_banner.show_toast(
                "Update v9.9.9 Available",
                "New desktop release v9.9.9 (36.5 MB) is ready to download and SHA-256 verify.",
                level="update",
                action_key="updates",
                action_label="Review Update",
                palette=win.palette,
            )
            self.assertGreaterEqual(win.toast_banner.height(), 72)

            win._latest_update_info = {
                "version": "9.9.9",
                "latest_version": "9.9.9",
                "update_available": True,
                "published_utc": "2026-12-16T07:00:00Z",
                "checked_utc": "2026-12-16T07:05:00Z",
                "release_notes": "Improved UI/UX post-download installer button.",
                "download_url": "https://github.com/sumit01-coder/FIle-folder-secure/releases/download/v9.9.9/SecureLockerSetup-v9.9.9.exe",
                "sha256": sha_hex,
                "size_bytes": len(installer_bytes),
            }

            observed_buttons: dict[str, bool] = {}

            def _inspect_update_dlg() -> None:
                for w in qt_app.topLevelWidgets():
                    if isinstance(w, QDialog) and w.isVisible():
                        for btn in w.findChildren(QPushButton):
                            observed_buttons[btn.text().replace("&&", "&")] = (
                                not btn.isHidden() and btn.isEnabled()
                            )
                        w.reject()
                        return

            QTimer.singleShot(80, _inspect_update_dlg)
            win._open_updates_dialog()
            self.assertTrue(
                observed_buttons.get("Apply Update & Relaunch (In-Place)", False)
            )
            self.assertTrue(observed_buttons.get("Open Folder", False))
        finally:
            win._exit_application()

    def test_post_update_whats_new_announcement_and_clean_vault_pill(self) -> None:
        qt_app = QApplication.instance() or QApplication([])
        qt_app.setQuitOnLastWindowClosed(False)

        store = VaultStateStore(self.state_dir)
        cfg = store.load_settings()
        cfg["last_seen_app_version"] = "1.0.5"
        store.save_settings(cfg)

        win = SecureLockerWindow(state_root=self.state_dir, theme_name="light")
        try:
            win._maybe_announce_just_updated()
            self.assertEqual(
                win.engine.store.load_settings()["last_seen_app_version"], APP_VERSION
            )
            self.assertTrue(
                any("Updated to SecureLocker" in n["title"] for n in win._notifications)
            )
            # Second call is a no-op (one-time post-update summary only)
            count_before = len(win._notifications)
            win._maybe_announce_just_updated()
            self.assertEqual(len(win._notifications), count_before)

            # Target pill shows clean status without cramming into vault_combo text
            self.assertEqual(win.action_target_pill.text(), "Idle")
        finally:
            win._exit_application()


if __name__ == "__main__":
    unittest.main()
