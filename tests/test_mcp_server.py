"""Tests for local zero-secret stdio MCP server protocol and security boundaries."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True

from secure_locker import cli
from secure_locker.app_lock import AppLockManager
from secure_locker.crash_guard import record_runtime_anomaly
from secure_locker.crypto_core import current_totp_code
from secure_locker.dpapi import VaultStateStore
from secure_locker.fs_guard import unprotect_locked_path
from secure_locker.mcp_server import (
    ALLOWED_SAFE_FIXES,
    MCP_PROTOCOL_VERSION,
    SecureLockerMcpServer,
    build_mcp_client_config,
)
from secure_locker.vault import VaultEngine


class McpServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.engine = VaultEngine(state_root=self.state_dir)
        self.server = SecureLockerMcpServer(state_root=self.state_dir)
        self.passphrase = "mcp-test-passphrase-strong-2026!"

    def tearDown(self) -> None:
        VaultStateStore(self.state_dir).unprotect_all_backups()
        vault_dir = self.root / "mcp_folder"
        if vault_dir.exists():
            unprotect_locked_path(vault_dir / "vault.vlslock", folder_path=vault_dir)
        self._tmp.cleanup()

    def test_stdio_handshake_tools_list_and_security_allowlist(self) -> None:
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "nonexistent/method"},
        ]
        in_buf = io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\n")
        out_buf = io.StringIO()
        rc = self.server.serve_stdio(stdin=in_buf, stdout=out_buf)
        self.assertEqual(rc, 0)

        responses = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(responses), 4)  # notification sends no response
        self.assertEqual(responses[0]["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)
        self.assertEqual(responses[1]["result"], {})
        self.assertIn("error", responses[3])

        tool_names = {t["name"] for t in responses[2]["result"]["tools"]}
        self.assertEqual(len(tool_names), 9)
        # Ensure zero mutating crypto/secret tools exist (strip 'securelocker_' prefix before checking)
        suffixes = [name.removeprefix("securelocker_") for name in tool_names]
        for forbidden in ("unlock", "lock_vault", "lock_file", "lock_folder", "recover", "rotate", "purge", "disable_pin"):
            self.assertFalse(
                any(forbidden in sfx for sfx in suffixes),
                f"Forbidden mutating capability exposed in MCP tools: {forbidden}",
            )
        self.assertNotIn("lock", suffixes)

        cfg = build_mcp_client_config(self.state_dir)
        self.assertIn("mcpServers", cfg)
        self.assertEqual(cfg["mcpServers"]["securelocker"]["args"][-1], "mcp")

    def test_vault_inspection_privacy_defaults_and_secret_scrubbing(self) -> None:
        folder = self.root / "mcp_folder"
        folder.mkdir()
        secret_file = folder / "private_tax_2026.pdf"
        secret_file.write_bytes(b"%PDF-1.7 confidential tax record")

        ts = time.time() - 60.0
        pending = self.engine.begin_pairing(
            passphrase=self.passphrase, target_path=folder, label="TaxFolder"
        )
        paired = self.engine.complete_pairing(
            pending, current_totp_code(pending.totp_secret_b32, timestamp=ts), now=ts
        )
        lock_res = self.engine.lock(folder, passphrase=self.passphrase, enable_delete_guard=False, now=ts + 30.0)
        container = Path(lock_res["container_path"])

        # Remove container to test deleted-file privacy default
        container.unlink()
        AppLockManager(self.state_dir).configure_pin("4321", pin_length=4)
        record_runtime_anomaly(
            "SampleBug",
            f"error with passphrase={self.passphrase} secret={pending.totp_secret_b32}",
            state_root=self.state_dir,
        )

        # 1. list_vaults returns non-secret summary only
        r_vaults = self.server.handle_request(
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "securelocker_list_vaults", "arguments": {}}}
        )
        raw_vaults = r_vaults["result"]["content"][0]["text"]
        self.assertNotIn(self.passphrase, raw_vaults)
        self.assertNotIn(pending.totp_secret_b32, raw_vaults)
        self.assertEqual(r_vaults["result"]["structuredContent"]["count"], 1)

        # 2. list_deleted_files hides filenames by default
        r_del_hidden = self.server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "securelocker_list_deleted_files", "arguments": {}},
            }
        )
        txt_hidden = r_del_hidden["result"]["content"][0]["text"]
        self.assertTrue(r_del_hidden["result"]["structuredContent"]["paths_hidden"])
        self.assertNotIn("private_tax_2026.pdf", txt_hidden)

        # Explicit include_paths=true shows relative path
        r_del_shown = self.server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "securelocker_list_deleted_files", "arguments": {"include_paths": True}},
            }
        )
        self.assertIn("private_tax_2026.pdf", r_del_shown["result"]["content"][0]["text"])

        # 3. inspect_container rejects non-.vlslock and inspects backup .vlslock without filenames
        r_bad_ext = self.server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": "securelocker_inspect_container", "arguments": {"container_path": str(self.root / "fake.txt")}},
            }
        )
        self.assertTrue(r_bad_ext["result"]["isError"])

        r_hdr = self.server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {"name": "securelocker_inspect_container", "arguments": {"container_path": lock_res["backup_path"]}},
            }
        )
        hdr_txt = r_hdr["result"]["content"][0]["text"]
        self.assertFalse(r_hdr["result"]["isError"])
        self.assertEqual(r_hdr["result"]["structuredContent"]["format"], "VLSVLT01")
        self.assertNotIn("private_tax_2026.pdf", hdr_txt)

        # 4. crash reports & issue report scrub secrets and user home
        r_issue = self.server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 15,
                "method": "tools/call",
                "params": {"name": "securelocker_build_issue_report", "arguments": {}},
            }
        )
        issue_md = r_issue["result"]["structuredContent"]["markdown"]
        self.assertNotIn(self.passphrase, issue_md)
        self.assertNotIn(pending.totp_secret_b32, issue_md)
        self.assertIn("Diagnostics Summary", issue_md)

        # 5. app_lock_status never reveals PIN
        r_pin = self.server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 16,
                "method": "tools/call",
                "params": {"name": "securelocker_get_app_lock_status", "arguments": {}},
            }
        )
        self.assertTrue(r_pin["result"]["structuredContent"]["enabled"])
        self.assertNotIn("4321", r_pin["result"]["content"][0]["text"])

        # 6. apply_safe_fix blocks disallowed actions and runs allowlisted clear_crash_reports
        r_bad_fix = self.server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 17,
                "method": "tools/call",
                "params": {"name": "securelocker_apply_safe_fix", "arguments": {"action": "unlock_all"}},
            }
        )
        self.assertTrue(r_bad_fix["result"]["isError"])

        self.assertIn("clear_crash_reports", ALLOWED_SAFE_FIXES)
        r_ok_fix = self.server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 18,
                "method": "tools/call",
                "params": {"name": "securelocker_apply_safe_fix", "arguments": {"action": "clear_crash_reports"}},
            }
        )
        self.assertFalse(r_ok_fix["result"]["isError"])
        self.assertIn("Cleared 1", r_ok_fix["result"]["structuredContent"]["result"])

        # 7. CLI `mcp` subcommand parses cleanly
        parser = cli.build_parser()
        parsed = parser.parse_args(["--state-dir", str(self.state_dir), "mcp"])
        self.assertEqual(parsed.command, "mcp")
        self.assertEqual(parsed.state_dir, str(self.state_dir))
        self.assertTrue(bool(paired["vault_id"]))


if __name__ == "__main__":
    unittest.main()
