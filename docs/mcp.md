# SecureLocker Local MCP Server (`stdio`)

SecureLocker includes a **zero-dependency, zero-secret local MCP (Model Context Protocol) server** so AI assistants (Antigravity, Claude Desktop, Cursor, VS Code Copilot) can help inspect health, backups, crash reports, and safe maintenance tasks without ever touching your secrets or files.

## Client Configuration (`mcpServers`)

Paste into your AI client's MCP config file (or click **Settings → Copy MCP Config** inside the SecureLocker desktop app):

```json
{
  "mcpServers": {
    "securelocker": {
      "command": "python",
      "args": ["-B", "-m", "secure_locker.cli", "mcp"]
    }
  }
}
```

Or invoke directly via the installed console script:

```powershell
secure-locker-mcp
```

## Available Tools (Strictly Non-Secret)

| Tool | Mode | Purpose |
| :--- | :--- | :--- |
| `securelocker_list_vaults` | Read-only | List paired/tracked vaults, lock status, DPAPI presence, and backup countdowns |
| `securelocker_inspect_container` | Read-only | Read non-secret `VLSVLT01` container header metadata (zero filenames leaked) |
| `securelocker_run_diagnostics` | Read-only | Run all 13 local health checks (DPAPI, 2FA clock, ACLs, backups, crash logs) |
| `securelocker_apply_safe_fix` | Safe write | Allowlist only: `sync_runtime`, `clean_update_tmp`, `clear_crash_reports`, `prune_backups` |
| `securelocker_list_backups` | Read-only | List active 15-day encrypted backup snapshots |
| `securelocker_list_deleted_files` | Read-only | Summarize recoverable deleted files (`include_paths=false` by default for privacy) |
| `securelocker_list_crash_reports` | Read-only | List up to 10 secret-scrubbed local runtime crash/anomaly reports |
| `securelocker_get_app_lock_status` | Read-only | Check non-secret App Lock PIN flags and lockout state |
| `securelocker_build_issue_report` | Read-only | Build sanitized GitHub Issue Markdown from diagnostics + latest scrubbed crash |

## Hard Security Boundaries

- **Zero network port:** Communicates strictly over local `stdin` / `stdout` JSON-RPC 2.0.
- **No cryptographic mutations:** `lock`, `unlock`, `recover`, `rotate-recovery-key`, `purge-snapshot`, and `disable-pin` are **never** exposed to MCP.
- **No secrets in or out:** Every response is recursively scrubbed through `sanitize_crash_text()`.
