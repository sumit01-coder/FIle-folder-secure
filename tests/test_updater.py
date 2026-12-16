"""Tests for TLS update manifest verification, SemVer comparisons, and SHA-256 tamper rejection."""

from __future__ import annotations

import hashlib
import http.server
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import zipfile

sys.dont_write_bytecode = True

from secure_locker.exceptions import TamperError, ValidationError
from secure_locker.updater import (
    INNO_SILENT_UPGRADE_ARGS,
    apply_verified_update,
    check_for_updates,
    download_and_verify_update,
    extract_changelog_for_version,
    is_newer_version,
    launch_verified_installer,
    stage_portable_zip_update,
)


class UpdaterTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_semver_comparison_and_url_validation(self) -> None:
        self.assertTrue(is_newer_version("1.1.0", "1.0.0"))
        self.assertTrue(is_newer_version("v2.0.0", "1.9.9"))
        self.assertFalse(is_newer_version("1.0.0", "1.0.0"))
        self.assertFalse(is_newer_version("0.9.5", "1.0.0"))

        with self.assertRaises(ValidationError):
            check_for_updates("1.0.0", manifest_url="http://example.com/manifest.json")

    def test_local_http_manifest_check_and_sha256_verification(self) -> None:
        payload_bytes = b"MZ-FAKE-VERIFIED-INSTALLER-PAYLOAD-2026"
        good_sha = hashlib.sha256(payload_bytes).hexdigest()

        serve_dir = self.root / "srv"
        serve_dir.mkdir()
        (serve_dir / "SecureLockerSetup-v1.2.0.exe").write_bytes(payload_bytes)

        class _Handler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=str(serve_dir), **kwargs)

            def log_message(self, format, *args):  # noqa: A002
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            manifest = {
                "version": "1.2.0",
                "published_utc": "2026-12-16T00:00:00Z",
                "release_notes": "Added menu bar & troubleshooter.",
                "download_url": f"http://127.0.0.1:{port}/SecureLockerSetup-v1.2.0.exe",
                "sha256": good_sha,
                "size_bytes": len(payload_bytes),
            }
            (serve_dir / "update-manifest.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )

            res = check_for_updates(
                "1.0.0", manifest_url=f"http://127.0.0.1:{port}/update-manifest.json"
            )
            self.assertTrue(res["update_available"])
            self.assertEqual(res["latest_version"], "1.2.0")
            self.assertEqual(res["sha256"], good_sha)

            dl_dir = self.root / "updates"
            saved = download_and_verify_update(res["download_url"], res["sha256"], dl_dir)
            self.assertTrue(saved.is_file())
            self.assertEqual(saved.read_bytes(), payload_bytes)

            # Tampered expected SHA-256 must raise TamperError and leave no corrupt installer
            bad_sha = ("0" if good_sha[0] != "0" else "1") + good_sha[1:]
            bad_dir = self.root / "updates_bad"
            with self.assertRaises(TamperError):
                download_and_verify_update(res["download_url"], bad_sha, bad_dir)
            self.assertFalse((bad_dir / "SecureLockerSetup-v1.2.0.exe").exists())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_portable_zip_staging_zipslip_block_and_apply(self) -> None:
        zip_path = self.root / "SecureLocker-Portable.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("SecureLocker/SecureLocker.exe", b"MZ-PORTABLE")

        res = apply_verified_update(
            zip_path, target_dir=self.root / "install_dir", launch_helper=False
        )
        self.assertEqual(res["mode"], "portable_zip")
        self.assertTrue((Path(res["staging"]) / "SecureLocker.exe").is_file())
        self.assertTrue(Path(res["helper_script"]).is_file())

        evil_zip = self.root / "evil_zipslip.zip"
        with zipfile.ZipFile(evil_zip, "w") as zf:
            zf.writestr("../escape.txt", b"evil")
        with self.assertRaises(TamperError):
            stage_portable_zip_update(evil_zip, self.root / "evil_stage")

    def test_changelog_highlights_and_silent_upgrade_mode(self) -> None:
        from scripts.build_desktop import write_checksums_and_manifest

        repo_root = Path(__file__).resolve().parent.parent
        summary, highlights = extract_changelog_for_version(repo_root / "CHANGELOG.md", "1.0.6")
        self.assertTrue(len(highlights) >= 2)
        self.assertIn("New:", summary)

        out_dir = self.root / "manifest_out"
        fake_setup = out_dir / "SecureLockerSetup-v1.0.6.exe"
        out_dir.mkdir(parents=True, exist_ok=True)
        fake_setup.write_bytes(b"MZ-SETUP-UPGRADE")
        _sums, man_path = write_checksums_and_manifest(
            dist_dir=out_dir,
            version="1.0.6",
            primary_artifact=fake_setup,
            all_artifacts=[fake_setup],
        )
        manifest = json.loads(man_path.read_text(encoding="utf-8"))
        self.assertIsInstance(manifest.get("highlights"), list)
        self.assertGreaterEqual(len(manifest["highlights"]), 2)

        res = launch_verified_installer(fake_setup, in_place_upgrade=True, launch_helper=False)
        self.assertEqual(res["mode"], "installer_silent_upgrade")
        for flag in INNO_SILENT_UPGRADE_ARGS:
            self.assertIn(flag, res["command"])

    def test_range_resume_on_partial_drop_and_redirect_downgrade_blocked(self) -> None:
        full_payload = (b"SECURELOCKER-CHUNK-A-" * 500) + (b"SECURELOCKER-CHUNK-B-" * 500)
        good_sha = hashlib.sha256(full_payload).hexdigest()
        split_at = len(full_payload) // 2
        attempts = {"count": 0}

        class _RangeResumeHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/redir-bad":
                    self.send_response(302)
                    self.send_header("Location", "http://example.com/evil.exe")
                    self.end_headers()
                    return
                attempts["count"] += 1
                rng = self.headers.get("Range")
                if attempts["count"] == 1 and not rng:
                    # Simulate mid-stream connection drop before EOF
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(full_payload)))
                    self.end_headers()
                    self.wfile.write(full_payload[:split_at])
                    self.wfile.flush()
                    self.connection.close()
                    return
                if rng and rng.startswith("bytes="):
                    start = int(rng.split("=", 1)[1].split("-", 1)[0])
                    part = full_payload[start:]
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes {start}-{len(full_payload)-1}/{len(full_payload)}")
                    self.send_header("Content-Length", str(len(part)))
                    self.end_headers()
                    self.wfile.write(part)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(full_payload)))
                self.end_headers()
                self.wfile.write(full_payload)

            def log_message(self, format, *args) -> None:  # noqa: A002
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RangeResumeHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            updates_dir = self.root / "resumed"
            events: list[tuple[int, int]] = []
            saved = download_and_verify_update(
                f"http://127.0.0.1:{port}/setup.exe",
                good_sha,
                updates_dir,
                progress_cb=lambda d, tot: events.append((d, tot)),
            )
            self.assertGreaterEqual(attempts["count"], 2)
            self.assertEqual(saved.read_bytes(), full_payload)
            self.assertEqual(events[-1], (len(full_payload), len(full_payload)))

            # HTTPS -> plaintext remote http:// redirect must be rejected
            with self.assertRaises(ValidationError):
                download_and_verify_update(
                    f"http://127.0.0.1:{port}/redir-bad",
                    good_sha,
                    self.root / "redir_blocked",
                )

            # When require_authenticode=True on Windows, unsigned binary must fail closed
            if os.name == "nt":
                from secure_locker.updater import verify_windows_authenticode

                auth_info = verify_windows_authenticode(saved)
                self.assertFalse(auth_info["signed"])
                auth_fail_dir = self.root / "auth_fail"
                with self.assertRaises(TamperError):
                    download_and_verify_update(
                        f"http://127.0.0.1:{port}/setup.exe",
                        good_sha,
                        auth_fail_dir,
                        require_authenticode=True,
                    )
                self.assertFalse((auth_fail_dir / "setup.exe").exists())
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
