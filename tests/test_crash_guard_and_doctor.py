"""Tests for local crash watchdog, secret scrubbing, startup health alerts, CLI doctor, and issue reporting."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.dont_write_bytecode = True

from PySide6.QtWidgets import QApplication

from secure_locker import cli
from secure_locker.crash_guard import (
    MAX_CRASH_REPORTS,
    build_github_issue_markdown,
    build_github_issue_url,
    clear_crash_reports,
    install_crash_handlers,
    list_crash_reports,
    record_exception,
    record_runtime_anomaly,
    sanitize_crash_text,
    uninstall_crash_handlers,
)
from secure_locker.crypto_core import generate_totp_secret
from secure_locker.diagnostics import apply_diagnostic_fix, run_diagnostics
from secure_locker.dpapi import VaultStateStore
from secure_locker.gui import SecureLockerWindow
from secure_locker.vault import VaultEngine


class CrashGuardAndDoctorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.engine = VaultEngine(state_root=self.state_dir)

    def tearDown(self) -> None:
        uninstall_crash_handlers()
        VaultStateStore(self.state_dir).unprotect_all_backups()
        self._tmp.cleanup()

    def test_secret_and_pii_redaction_and_rotation(self) -> None:
        dyn_secret = generate_totp_secret()
        dyn_uri = f"otpauth://totp/SecureLocker:MyVault?secret={dyn_secret}&issuer=SecureLocker"
        dyn_rec = "SLK-REC-" + ("ABCD-" * 4) + "WXYZ"
        dyn_tok = "ghp_" + ("x" * 28)
        home_path = str(Path.home() / "Documents" / "Confidential")

        sample = (
            f"Crash at {home_path} while loading {dyn_uri} "
            f"with passphrase=UltraSecretPassword123! pin=849210 "
            f"recovery={dyn_rec} token={dyn_tok}"
        )
        scrubbed = sanitize_crash_text(sample)
        self.assertNotIn(dyn_secret, scrubbed)
        self.assertNotIn(dyn_rec, scrubbed)
        self.assertNotIn(dyn_tok, scrubbed)
        self.assertNotIn("UltraSecretPassword123!", scrubbed)
        self.assertNotIn("849210", scrubbed)
        self.assertNotIn(str(Path.home()), scrubbed)
        self.assertIn("<USER_HOME>", scrubbed)
        self.assertIn("otpauth://<REDACTED_URI>", scrubbed)

        try:
            raise RuntimeError(sample)
        except RuntimeError as exc:
            report_path = record_exception(
                type(exc), exc, exc.__traceback__, context="unit_test", state_root=self.state_dir
            )

        self.assertIsNotNone(report_path)
        raw_saved = report_path.read_text(encoding="utf-8")
        self.assertNotIn(dyn_secret, raw_saved)
        self.assertNotIn("UltraSecretPassword123!", raw_saved)
        self.assertNotIn(dyn_tok, raw_saved)

        for idx in range(MAX_CRASH_REPORTS + 4):
            record_runtime_anomaly("SampleError", f"detail #{idx}", state_root=self.state_dir)
        reports = list_crash_reports(self.state_dir)
        self.assertEqual(len(reports), MAX_CRASH_REPORTS)

    def test_thread_hook_capture_and_clean_uninstall(self) -> None:
        info = install_crash_handlers(
            self.state_dir, enable_qt=False, enable_faulthandler=True
        )
        self.assertTrue(Path(info["crash_dir"]).is_dir())

        def _boom() -> None:
            raise ValueError("unexpected worker bug with passphrase=SecretPass999")

        th = threading.Thread(target=_boom, name="crash-test-worker")
        with mock.patch("sys.stderr", io.StringIO()):
            th.start()
            th.join()

        uninstall_crash_handlers()
        reports = list_crash_reports(self.state_dir)
        self.assertEqual(len(reports), 1)
        self.assertEqual(reports[0]["exception_type"], "ValueError")
        self.assertIn("thread:crash-test-worker", reports[0]["context"])
        self.assertNotIn("SecretPass999", reports[0]["exception_message"])

    def test_diagnostic_check_13_cli_doctor_and_github_issue_builder(self) -> None:
        record_runtime_anomaly("KeyError", "missing optional metadata field", state_root=self.state_dir)
        rep = run_diagnostics(self.engine)
        by_key = {c["key"]: c for c in rep["checks"]}
        self.assertEqual(len(rep["checks"]), 13)
        self.assertEqual(by_key["runtime_crashes"]["status"], "warn")
        self.assertEqual(by_key["runtime_crashes"]["fix_action"], "clear_crash_reports")

        url, md = build_github_issue_url(rep, state_root=self.state_dir)
        self.assertTrue(url.startswith("https://github.com/"))
        self.assertLessEqual(len(url), 1900)
        self.assertIn("Latest Sanitized Crash / Runtime Anomaly", md)
        self.assertIn("KeyError", md)
        self.assertIn("Latest Sanitized Crash / Runtime Anomaly", build_github_issue_markdown(rep, state_root=self.state_dir))

        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = cli.main(["--state-dir", str(self.state_dir), "doctor", "--json", "--fix"])
        self.assertIn(rc, (0, 1))
        parsed = json.loads(buf.getvalue())
        self.assertEqual(len(parsed["checks"]), 13)
        self.assertEqual(list_crash_reports(self.state_dir), [])
        cleared_chk = {c["key"]: c for c in parsed["checks"]}["runtime_crashes"]
        self.assertEqual(cleared_chk["status"], "pass")

        # Direct fix API check
        record_runtime_anomaly("RuntimeError", "temp spike", state_root=self.state_dir)
        msg = apply_diagnostic_fix(self.engine, "clear_crash_reports")
        self.assertIn("Cleared 1", msg)
        self.assertEqual(clear_crash_reports(self.state_dir), 0)

    def test_gui_startup_health_alert_and_troubleshooter_issue_actions(self) -> None:
        _qt_app = QApplication.instance() or QApplication([])
        record_runtime_anomaly("GuiSmokeAnomaly", "simulated ui fault", state_root=self.state_dir)
        win = SecureLockerWindow(state_root=self.state_dir, theme_name="light")
        try:
            rep = run_diagnostics(win.engine)
            win._apply_startup_health_report(rep, notify=True)
            self.assertIn(win.sys_title.text(), ("Health Attention", "Issue Detected"))
            self.assertTrue(
                any(n.get("action_key") == "troubleshooter" for n in win._notifications)
            )
            self.assertTrue(hasattr(win, "chk_auto_health"))
            self.assertTrue(win.chk_auto_health.isChecked())
        finally:
            win.close()

    def test_benign_win_com_seh_filtered_while_real_access_violation_kept(self) -> None:
        crash_dir = self.state_dir / "crash_reports"
        crash_dir.mkdir(parents=True, exist_ok=True)
        fault_log = crash_dir / "native_fault.log"

        fault_log.write_text(
            "Windows fatal exception: code 0x8001010d\n\n"
            'Current thread 0x00001234:\n  File "secure_locker\\gui.py", line 5531 in main\n',
            encoding="utf-8",
        )
        self.assertEqual(list_crash_reports(self.state_dir), [])
        self.assertFalse(fault_log.exists())

        fault_log.write_text(
            "Windows fatal exception: code 0xc0000005\n\n"
            'Current thread 0x00001234:\n  File "secure_locker\\gui.py", line 5531 in main\n',
            encoding="utf-8",
        )
        reports = list_crash_reports(self.state_dir)
        self.assertEqual(len(reports), 1)
        self.assertEqual(reports[0]["exception_type"], "NativeSegfaultOrAbort")


if __name__ == "__main__":
    unittest.main()
