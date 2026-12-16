"""Tests for Desktop Menu Bar, multi-resolution .ico icon, SingleInstance IPC, and Explorer shell."""

from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import threading
import time
import unittest

sys.dont_write_bytecode = True

from PySide6.QtWidgets import QApplication

from secure_locker.desktop_shell import SingleInstanceBridge
from secure_locker.dpapi import VaultStateStore
from secure_locker.gui import SecureLockerWindow
from secure_locker.icons import generate_multi_res_ico


class DesktopShellAndMenubarTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"

    def tearDown(self) -> None:
        VaultStateStore(self.state_dir).unprotect_all_backups()
        self._tmp.cleanup()

    def test_multi_res_ico_generation_valid_header(self) -> None:
        _app = QApplication.instance() or QApplication([])
        ico_path = self.root / "securelocker.ico"
        generate_multi_res_ico(ico_path, sizes=(16, 32, 64, 256))
        data = ico_path.read_bytes()
        reserved, icon_type, count = struct.unpack("<HHH", data[:6])
        self.assertEqual(reserved, 0)
        self.assertEqual(icon_type, 1)
        self.assertEqual(count, 4)

    def test_menubar_structure_actions_and_settings_persistence(self) -> None:
        qt_app = QApplication.instance() or QApplication([])
        qt_app.setQuitOnLastWindowClosed(False)
        win = SecureLockerWindow(state_root=self.state_dir, theme_name="light")
        try:
            menu_titles = [
                act.text().replace("&", "") for act in win.menuBar().actions()
            ]
            self.assertEqual(menu_titles, ["File", "Vault", "View", "Tools", "Help"])

            # Verify Help & Tools menus contain expected items
            help_texts = [
                a.text().replace("&", "")
                for a in win._menus["Help"].actions()
                if a.text()
            ]
            self.assertTrue(any("Updates" in t for t in help_texts))
            self.assertTrue(any("User Guide" in t for t in help_texts))
            self.assertTrue(any("About" in t for t in help_texts))

            tools_texts = [
                a.text().replace("&", "")
                for a in win._menus["Tools"].actions()
                if a.text()
            ]
            self.assertTrue(any("Troubleshooter" in t for t in tools_texts))
            self.assertTrue(any("Explorer" in t for t in tools_texts))

            # Toggling Minimize to Tray & Theme persists in settings.json
            win._navigate("settings")
            win.chk_minimize_tray.setChecked(True)
            win.chk_auto_updates.setChecked(True)
            win._set_theme("dark")
            saved = win.engine.store.load_settings()
            self.assertTrue(saved["minimize_to_tray"])
            self.assertTrue(saved["auto_check_updates"])
            self.assertEqual(saved["theme"], "dark")

            # Notification Center, Toast Banner & Update Ready pill
            win._push_notification(
                "Test Alert",
                "Notification center check.",
                level="warn",
                action_key="backups",
                action_label="View",
            )
            self.assertEqual(win.btn_notifications.text().strip(), "1")
            self.assertTrue(win.toast_banner.isVisibleTo(win) or not win.toast_banner.isHidden())
            win._apply_update_check_result(
                {"update_available": True, "latest_version": "1.2.0", "size_bytes": 1024},
                announce=True,
            )
            self.assertFalse(win.btn_update_pill.isHidden())
            self.assertIn("1.2.0", win.btn_update_pill.text())
            self.assertEqual(win.btn_notifications.text().strip(), "2")

            # Cleanly reset minimize_to_tray and force close window
            win.chk_minimize_tray.setChecked(False)
            qt_app.processEvents()
        finally:
            win._exit_application()

    def test_single_instance_bridge_forwards_target_path(self) -> None:
        qt_app = QApplication.instance() or QApplication([])
        srv_name = f"SecureLocker_Test_{os.getpid()}"
        received: list[str] = []
        bridge = SingleInstanceBridge(server_name=srv_name)
        self.assertTrue(bridge.start(lambda target: received.append(target)))
        try:
            sent_flags: list[bool] = []

            def _send():
                sent_flags.append(
                    SingleInstanceBridge.send_activation(
                        r"D:\Sample\secret.vlslock", server_name=srv_name, timeout_ms=500
                    )
                )

            t = threading.Thread(target=_send, daemon=True)
            t.start()
            deadline = time.time() + 2.0
            while (t.is_alive() or not received) and time.time() < deadline:
                qt_app.processEvents()
                time.sleep(0.02)
            t.join(timeout=1.0)
            self.assertEqual(sent_flags, [True])
            self.assertEqual(received, [r"D:\Sample\secret.vlslock"])
        finally:
            bridge.stop()

    def test_build_desktop_manifest_only_schema(self) -> None:
        from scripts.build_desktop import build_desktop

        dist_dir = self.root / "dist_out"
        res = build_desktop(out_dir=dist_dir, version="1.2.3", manifest_only=True)
        self.assertTrue(Path(res["ico"]).is_file())
        manifest = json.loads(Path(res["manifest"]).read_text(encoding="utf-8"))
        self.assertEqual(manifest["version"], "1.2.3")
        self.assertIn("download_url", manifest)
        self.assertEqual(len(manifest["sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
