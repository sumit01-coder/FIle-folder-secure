"""Tests for TLS update manifest verification, SemVer comparisons, and SHA-256 tamper rejection."""

from __future__ import annotations

import hashlib
import http.server
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest

sys.dont_write_bytecode = True

from secure_locker.exceptions import TamperError, ValidationError
from secure_locker.updater import (
    check_for_updates,
    download_and_verify_update,
    is_newer_version,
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


if __name__ == "__main__":
    unittest.main()
