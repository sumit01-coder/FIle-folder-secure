"""Regression & stress tests for UI responsiveness, QThread retention, dialogs, and menu guards."""

from __future__ import annotations

import gc
import http.server
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QDialog

from secure_locker.dpapi import VaultStateStore
from secure_locker.gui import SecureLockerWindow


class UiResponsivenessAndBugTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.state_dir = self.root / "state"

    def tearDown(self) -> None:
        VaultStateStore(self.state_dir).unprotect_all_backups()
        self._tmp.cleanup()

    def test_spawn_job_retains_worker_even_after_gc_and_cleans_up(self) -> None:
        qt_app = QApplication.instance() or QApplication([])
        qt_app.setQuitOnLastWindowClosed(False)
        win = SecureLockerWindow(state_root=self.state_dir, theme_name="light")
        try:
            results: list[str] = []

            def _slow_task() -> str:
                time.sleep(0.08)
                return "job-finished-ok"

            win._spawn_job(_slow_task, lambda res: results.append(res))
            # Force Python GC to verify _Worker is strongly retained in _bg_jobs
            gc.collect()
            self.assertEqual(len(win._bg_jobs), 1)

            deadline = time.time() + 2.5
            while (not results or win._bg_jobs) and time.time() < deadline:
                qt_app.processEvents()
                time.sleep(0.02)

            self.assertEqual(results, ["job-finished-ok"])
            self.assertEqual(win._bg_jobs, [])
        finally:
            win._exit_application()

    def test_troubleshooter_dialog_runs_async_and_handles_early_close(self) -> None:
        qt_app = QApplication.instance() or QApplication([])
        qt_app.setQuitOnLastWindowClosed(False)
        win = SecureLockerWindow(state_root=self.state_dir, theme_name="light")
        try:
            def _slow_diag(_engine):
                time.sleep(0.25)
                return {
                    "counts": {"pass": 8, "warn": 0, "fail": 0},
                    "checks": [
                        {
                            "key": "dpapi",
                            "title": "DPAPI",
                            "status": "pass",
                            "summary": "OK",
                            "detail": "Healthy",
                            "fix_action": "",
                        }
                    ],
                }

            def _close_modal():
                for w in qt_app.topLevelWidgets():
                    if isinstance(w, QDialog) and w.isVisible():
                        w.reject()

            with mock.patch("secure_locker.gui.run_diagnostics", side_effect=_slow_diag):
                QTimer.singleShot(60, _close_modal)
                t_start = time.time()
                win._open_troubleshooter_dialog()
                elapsed = time.time() - t_start
                self.assertLess(elapsed, 1.5)

            # Drain background job safely before teardown
            deadline = time.time() + 2.0
            while win._bg_jobs and time.time() < deadline:
                qt_app.processEvents()
                time.sleep(0.02)
        finally:
            win._exit_application()

    def test_updates_dialog_worker_retention_with_live_local_feed(self) -> None:
        qt_app = QApplication.instance() or QApplication([])
        qt_app.setQuitOnLastWindowClosed(False)
        serve_dir = self.root / "feed"
        serve_dir.mkdir()
        (serve_dir / "update-manifest.json").write_text(
            json.dumps(
                {
                    "version": "9.9.9",
                    "published_utc": "2026-12-16T00:00:00Z",
                    "release_notes": "Responsive QThread fix.",
                    "download_url": "",
                    "sha256": "",
                    "size_bytes": 1234,
                }
            ),
            encoding="utf-8",
        )

        class _H(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **kw):
                super().__init__(*a, directory=str(serve_dir), **kw)

            def log_message(self, format, *args):  # noqa: A002
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        win = SecureLockerWindow(state_root=self.state_dir, theme_name="light")
        try:
            cfg = win.engine.store.load_settings()
            cfg["update_manifest_url"] = f"http://127.0.0.1:{port}/update-manifest.json"
            win.engine.store.save_settings(cfg)

            def _click_check_then_close():
                for w in qt_app.topLevelWidgets():
                    if isinstance(w, QDialog) and w.isVisible():
                        for btn in w.findChildren(type(win.btn_lock)):
                            if "Check Now" in btn.text():
                                btn.click()
                                QTimer.singleShot(350, w.accept)
                                return

            QTimer.singleShot(50, _click_check_then_close)
            win._open_updates_dialog()
            deadline = time.time() + 2.0
            while win._bg_jobs and time.time() < deadline:
                qt_app.processEvents()
                time.sleep(0.02)
            self.assertEqual(win._latest_update_info.get("latest_version"), "9.9.9")
            self.assertFalse(win.btn_update_pill.isHidden())
        finally:
            srv.shutdown()
            srv.server_close()
            win._exit_application()

    def test_empty_verify_guard_and_all_views_smoke(self) -> None:
        qt_app = QApplication.instance() or QApplication([])
        qt_app.setQuitOnLastWindowClosed(False)
        win = SecureLockerWindow(state_root=self.state_dir, theme_name="light")
        try:
            self.assertFalse(win.act_menu_verify.isEnabled())
            win._on_verify()
            self.assertGreaterEqual(len(win._notifications), 1)
            self.assertIn("Select a Container", win._notifications[0]["title"])

            for nav in (
                "workspace",
                "vaults",
                "backups",
                "recent",
                "favorites",
                "recovery",
                "pair",
                "activity",
                "guide",
                "settings",
            ):
                win._navigate(nav)
                qt_app.processEvents()
            win._set_theme("dark")
            win._set_theme("light")
        finally:
            win._exit_application()


if __name__ == "__main__":
    unittest.main()
