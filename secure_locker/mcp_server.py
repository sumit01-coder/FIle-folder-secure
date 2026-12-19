"""Zero-dependency local stdio MCP (Model Context Protocol) server for SecureLocker.

Exposes strictly non-secret, read-only diagnostics, vault/backup visibility, container header
inspection, and allowlisted maintenance fixes over line-delimited JSON-RPC 2.0 (stdio).
Never accepts or returns passphrases, TOTP codes, recovery keys, App PINs, or file contents.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any, IO

from .app_lock import AppLockManager
from .constants import APP_NAME, APP_VERSION, CONTAINER_EXT
from .crash_guard import (
    build_github_issue_markdown,
    list_crash_reports,
    sanitize_crash_text,
)
from .diagnostics import apply_diagnostic_fix, run_diagnostics
from .exceptions import VaultError
from .vault import VaultEngine

MCP_PROTOCOL_VERSION = "2024-11-05"
ALLOWED_SAFE_FIXES = frozenset(
    {"sync_runtime", "clean_update_tmp", "clear_crash_reports", "prune_backups"}
)


def _scrub(value: Any) -> Any:
    """Recursively sanitize every string in a JSON-compatible value."""
    if isinstance(value, str):
        return sanitize_crash_text(value)
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _scrub(v) for k, v in value.items()}
    return value


def _validate_container_arg(raw_path: str) -> Path:
    text = (raw_path or "").strip()
    if not text:
        raise ValueError("container_path is required.")
    if len(text) >= 2 and text[1] == ":":
        rest = text[2:]
    else:
        rest = text
    if ":" in rest:
        raise ValueError("NTFS alternate data stream colons are not permitted in container_path.")
    cand = Path(text)
    if cand.is_symlink():
        raise ValueError("Refusing to inspect symlink path.")
    resolved = cand.resolve()
    if not resolved.is_file():
        raise ValueError(f"Container file not found: {sanitize_crash_text(str(cand))}")
    if not resolved.name.lower().endswith(CONTAINER_EXT.lower()):
        raise ValueError(f"Only {CONTAINER_EXT} container files may be inspected.")
    return resolved


def build_mcp_client_config(state_dir: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Return copy-ready mcpServers JSON configuration for AI clients."""
    args = ["-B", "-m", "secure_locker.cli"]
    if state_dir:
        args.extend(["--state-dir", str(state_dir)])
    args.append("mcp")
    return {
        "mcpServers": {
            "securelocker": {
                "command": "python",
                "args": args,
            }
        }
    }


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "securelocker_list_vaults",
        "description": (
            "List paired and tracked SecureLocker vaults with non-secret status, mode, "
            "DPAPI state presence, backup expiry, and deleted-file counts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "securelocker_inspect_container",
        "description": (
            "Inspect non-secret VLSVLT01 header metadata for a .vlslock container "
            "(format, cipher, chunk count, entry count, DPAPI presence). Zero filenames exposed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "container_path": {
                    "type": "string",
                    "description": "Path to an existing .vlslock container file.",
                }
            },
            "required": ["container_path"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "securelocker_run_diagnostics",
        "description": (
            "Run SecureLocker's 13-point local health check (DPAPI, 2FA clock, backups, "
            "Delete-Guard ACLs, App Lock, updater cache, runtime crashes) with zero secrets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "securelocker_apply_safe_fix",
        "description": (
            "Run one allowlisted non-destructive maintenance fix: "
            "sync_runtime, clean_update_tmp, clear_crash_reports, or prune_backups."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": sorted(ALLOWED_SAFE_FIXES),
                    "description": "Allowlisted maintenance action to execute.",
                }
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "securelocker_list_backups",
        "description": "List active 15-day encrypted backup snapshots and expiry metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vault_id": {
                    "type": "string",
                    "description": "Optional vault_id filter.",
                }
            },
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "securelocker_list_deleted_files",
        "description": (
            "Summarize recoverable deleted files from active 15-day backups. "
            "By default returns counts and metadata only; set include_paths=true to include relative paths."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "vault_id": {
                    "type": "string",
                    "description": "Optional vault_id filter.",
                },
                "include_paths": {
                    "type": "boolean",
                    "default": False,
                    "description": "Include relative file paths (default false for privacy).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "securelocker_list_crash_reports",
        "description": "List up to 10 secret-scrubbed local runtime crash or Qt anomaly reports.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "securelocker_get_app_lock_status",
        "description": (
            "Return non-secret Application Lock PIN status "
            "(enabled, digit length, launch/delete guard flags, lockout remaining)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "securelocker_build_issue_report",
        "description": (
            "Generate a secret-scrubbed GitHub Issue Markdown summary combining "
            "the 13-point diagnostics report and the latest runtime crash/anomaly."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]


class SecureLockerMcpServer:
    """Handles MCP JSON-RPC 2.0 requests using strictly non-secret local operations."""

    def __init__(self, state_root: str | os.PathLike[str] | None = None) -> None:
        self.engine = VaultEngine(state_root=state_root)
        self.app_lock = AppLockManager(state_root)

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "securelocker_list_vaults":
            vaults = self.engine.list_vaults()
            summary = []
            for v in vaults:
                summary.append(
                    {
                        "record_id": v.get("record_id", ""),
                        "vault_id": v.get("vault_id", ""),
                        "label": v.get("label", ""),
                        "mode": v.get("mode", ""),
                        "status": v.get("status", ""),
                        "dpapi_state_present": bool(v.get("dpapi_state_present")),
                        "container_exists": bool(v.get("container_exists")),
                        "backup_exists": bool(v.get("backup_exists")),
                        "backup_count": int(v.get("backup_count", 0)),
                        "backup_days_remaining": int(v.get("backup_days_remaining", 0)),
                        "deleted_file_count": int(v.get("deleted_file_count", 0)),
                        "last_verified_utc": v.get("last_verified_utc", ""),
                    }
                )
            return {"count": len(summary), "vaults": _scrub(summary)}

        if name == "securelocker_inspect_container":
            raw_path = str(arguments.get("container_path") or "")
            c_path = _validate_container_arg(raw_path)
            return _scrub(self.engine.inspect_container(c_path))

        if name == "securelocker_run_diagnostics":
            return _scrub(run_diagnostics(self.engine))

        if name == "securelocker_apply_safe_fix":
            action = str(arguments.get("action") or "").strip()
            if action not in ALLOWED_SAFE_FIXES:
                raise ValueError(
                    f"Disallowed maintenance action '{action}'. "
                    f"Allowed actions: {', '.join(sorted(ALLOWED_SAFE_FIXES))}."
                )
            message = apply_diagnostic_fix(self.engine, action)
            return _scrub({"action": action, "result": message})

        if name == "securelocker_list_backups":
            vid = str(arguments["vault_id"]).strip() if arguments.get("vault_id") else None
            snaps = self.engine.list_backups(vault_id=vid)
            clean_snaps = [
                {
                    "snapshot_id": s.get("snapshot_id", ""),
                    "vault_id": s.get("vault_id", ""),
                    "label": s.get("label", ""),
                    "mode": s.get("mode", ""),
                    "entry_count": int(s.get("entry_count", 0)),
                    "size_bytes": int(s.get("size_bytes", 0)),
                    "sha256": s.get("sha256", ""),
                    "created_utc": s.get("created_utc", ""),
                    "expires_utc": s.get("expires_utc", ""),
                    "days_remaining": int(s.get("days_remaining", 0)),
                    "file_exists": bool(s.get("file_exists")),
                    "mirror_exists": bool(s.get("mirror_exists")),
                }
                for s in snaps
            ]
            return {"count": len(clean_snaps), "snapshots": _scrub(clean_snaps)}

        if name == "securelocker_list_deleted_files":
            vid = str(arguments["vault_id"]).strip() if arguments.get("vault_id") else None
            include_paths = bool(arguments.get("include_paths", False))
            items = self.engine.list_deleted_files(vault_id=vid, include_recovered=False)
            if not include_paths:
                by_vault: dict[str, int] = {}
                for it in items:
                    lbl = str(it.get("label") or it.get("vault_id") or "unknown")
                    by_vault[lbl] = by_vault.get(lbl, 0) + 1
                return _scrub(
                    {
                        "count": len(items),
                        "paths_hidden": True,
                        "by_vault": by_vault,
                        "note": "Pass include_paths=true to list relative file paths.",
                    }
                )
            clean_items = [
                {
                    "vault_id": it.get("vault_id", ""),
                    "label": it.get("label", ""),
                    "rel_path": it.get("rel_path", ""),
                    "size_bytes": int(it.get("size_bytes", 0)),
                    "days_remaining": int(it.get("days_remaining", 0)),
                    "reason": it.get("reason", ""),
                }
                for it in items
            ]
            return _scrub({"count": len(clean_items), "paths_hidden": False, "items": clean_items})

        if name == "securelocker_list_crash_reports":
            reports = list_crash_reports(self.engine.store.root)
            return _scrub({"count": len(reports), "reports": reports})

        if name == "securelocker_get_app_lock_status":
            return _scrub(self.app_lock.get_status())

        if name == "securelocker_build_issue_report":
            diag = run_diagnostics(self.engine)
            markdown = build_github_issue_markdown(diag, state_root=self.engine.store.root)
            return {"markdown": sanitize_crash_text(markdown), "counts": diag.get("counts", {})}

        raise KeyError(f"Unknown MCP tool: {name}")

    def handle_request(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single parsed JSON-RPC 2.0 request object."""
        req_id = message.get("id")
        method = message.get("method")
        params = message.get("params") or {}

        # Notifications do not receive responses
        if method == "notifications/initialized" or (
            isinstance(method, str) and method.startswith("notifications/") and req_id is None
        ):
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": APP_NAME.lower(), "version": APP_VERSION},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") or {}
            if not isinstance(tool_args, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Tool arguments must be a JSON object."},
                }
            try:
                data = self._call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
                        "structuredContent": data,
                        "isError": False,
                    },
                }
            except KeyError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": str(exc)},
                }
            except (ValueError, VaultError) as exc:
                err_txt = sanitize_crash_text(str(exc))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": err_txt}],
                        "isError": True,
                    },
                }
            except Exception as exc:
                err_txt = sanitize_crash_text(f"Internal error: {type(exc).__name__}: {exc}")
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": err_txt}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self, stdin: IO[str] | None = None, stdout: IO[str] | None = None) -> int:
        """Run line-delimited JSON-RPC 2.0 loop over stdio."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
                if not isinstance(msg, dict):
                    raise ValueError("JSON-RPC payload must be an object.")
            except Exception as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                out_stream.write(json.dumps(err_resp) + "\n")
                out_stream.flush()
                continue

            resp = self.handle_request(msg)
            if resp is not None:
                out_stream.write(json.dumps(resp) + "\n")
                out_stream.flush()
        return 0


def main(argv: list[str] | None = None) -> int:
    sys.dont_write_bytecode = True
    parser = argparse.ArgumentParser(
        prog="secure-locker-mcp",
        description="Local zero-secret stdio MCP server for SecureLocker.",
    )
    parser.add_argument(
        "--state-dir",
        default=None,
        help="Override SecureLocker state directory (default: %%LOCALAPPDATA%%\\SecureLocker).",
    )
    args = parser.parse_args(argv)
    server = SecureLockerMcpServer(state_root=args.state_dir)
    return server.serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
