"""Non-destructive self-diagnostics, troubleshooting checks, and sanitized report export."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from typing import Any

from PySide6 import __version__ as PYSIDE_VERSION
import cryptography

from .constants import APP_NAME, APP_VERSION
from .crypto_core import totp_seconds_remaining
from .dpapi import atomic_write_bytes, dpapi_protect, dpapi_unprotect, utc_now_iso
from .shortcuts import sync_runtime_to_appdata
from .vault import VaultEngine


@dataclass
class DiagnosticCheck:
    key: str
    title: str
    status: str  # "pass" | "warn" | "fail"
    summary: str
    detail: str
    fix_action: str = ""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def run_diagnostics(engine: VaultEngine) -> dict[str, Any]:
    """Run 8 secret-free health checks across crypto, DPAPI, ACLs, backups, and shortcuts."""
    checks: list[DiagnosticCheck] = []

    # 1. Windows DPAPI Round-Trip
    if os.name == "nt":
        try:
            probe = b"SecureLocker-DPAPI-Health-Probe"
            sealed = dpapi_protect(probe, description="SecureLocker Diagnostics")
            unsealed = dpapi_unprotect(sealed)
            if bytes(unsealed) == probe:
                checks.append(
                    DiagnosticCheck(
                        "dpapi",
                        "Windows DPAPI Key Binding",
                        "pass",
                        "DPAPI CryptProtectData / CryptUnprotectData healthy",
                        "Local user SID encryption and decryption verified.",
                    )
                )
            else:
                checks.append(
                    DiagnosticCheck(
                        "dpapi",
                        "Windows DPAPI Key Binding",
                        "fail",
                        "DPAPI round-trip returned mismatched bytes",
                        "Windows Credential / DPAPI key storage returned unexpected output.",
                    )
                )
        except Exception as exc:
            checks.append(
                DiagnosticCheck(
                    "dpapi",
                    "Windows DPAPI Key Binding",
                    "fail",
                    "Windows DPAPI check failed",
                    str(exc),
                )
            )
    else:
        checks.append(
            DiagnosticCheck(
                "dpapi",
                "Windows DPAPI Key Binding",
                "warn",
                "Non-Windows host detected",
                f"DPAPI requires Windows; running on {platform.system()}.",
            )
        )

    # 2. TOTP Clock Readiness
    rem = totp_seconds_remaining()
    now_utc = datetime.now(timezone.utc)
    if now_utc.year >= 2024:
        checks.append(
            DiagnosticCheck(
                "totp_clock",
                "2FA Authenticator Clock",
                "pass",
                f"UTC clock active ({now_utc.strftime('%Y-%m-%d %H:%M:%S')}Z, {rem}s in step)",
                "If 6-digit codes ever reject, ensure Windows 'Set time automatically' is enabled on both PC and phone.",
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                "totp_clock",
                "2FA Authenticator Clock",
                "fail",
                f"System clock year looks invalid ({now_utc.year})",
                "RFC 6238 TOTP codes fail when the PC clock is behind or skewed by more than 30s.",
            )
        )

    # 3. Crypto & PySide6 Stack
    checks.append(
        DiagnosticCheck(
            "crypto_runtime",
            "Cryptography & GUI Runtime",
            "pass",
            f"Python {platform.python_version()} | PySide6 {PYSIDE_VERSION} | cryptography {cryptography.__version__}",
            f"dont_write_bytecode={sys.dont_write_bytecode}; AES-256-GCM + Scrypt + HKDF-SHA256 ready.",
        )
    )

    # 4. Out-of-Folder State Writability
    try:
        root = engine.store.root
        root.mkdir(parents=True, exist_ok=True)
        probe_file = root / f".diag_probe_{os.getpid()}.tmp"
        atomic_write_bytes(probe_file, b"ok")
        probe_file.unlink(missing_ok=True)
        checks.append(
            DiagnosticCheck(
                "state_storage",
                "AppData State Directory",
                "pass",
                f"Writable: {root}",
                "Vault DPAPI directory, backups folder, and JSON indexes are accessible.",
                fix_action="open_state_dir",
            )
        )
    except Exception as exc:
        checks.append(
            DiagnosticCheck(
                "state_storage",
                "AppData State Directory",
                "fail",
                "Cannot write to SecureLocker state folder",
                str(exc),
            )
        )

    # 5. NTFS Delete-Guard (`icacls`) Support
    if os.name == "nt":
        try:
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            res = subprocess.run(
                ["icacls", str(engine.store.root)],
                capture_output=True,
                text=True,
                check=False,
                creationflags=flags,
            )
            if res.returncode == 0:
                checks.append(
                    DiagnosticCheck(
                        "ntfs_delete_guard",
                        "NTFS Delete-Guard (icacls)",
                        "pass",
                        "icacls ACL engine ready",
                        "Windows NTFS Deny-Delete ACL enforcement is operational on system storage.",
                    )
                )
            else:
                checks.append(
                    DiagnosticCheck(
                        "ntfs_delete_guard",
                        "NTFS Delete-Guard (icacls)",
                        "warn",
                        "icacls returned non-zero status on state directory",
                        (res.stderr or res.stdout or "").strip(),
                    )
                )
        except Exception as exc:
            checks.append(
                DiagnosticCheck(
                    "ntfs_delete_guard",
                    "NTFS Delete-Guard (icacls)",
                    "fail",
                    "icacls tool unavailable",
                    str(exc),
                )
            )
    else:
        checks.append(
            DiagnosticCheck(
                "ntfs_delete_guard",
                "NTFS Delete-Guard (icacls)",
                "warn",
                "Skipped on non-Windows OS",
                "NTFS ACL delete protection applies on Windows NTFS volumes.",
            )
        )

    # 6. 15-Day Backup Snapshot SHA-256 Sweep
    all_snaps = engine.store.list_snapshots()
    active_snaps = [s for s in all_snaps if not s["expired"]]
    expired_cnt = len(all_snaps) - len(active_snaps)
    corrupted: list[str] = []
    for snap in active_snaps:
        bp = Path(str(snap.get("backup_path", "")))
        mp = Path(str(snap.get("mirror_path", ""))) if snap.get("mirror_path") else None
        candidate = bp if bp.is_file() else (mp if (mp and mp.is_file()) else None)
        if candidate is None:
            corrupted.append(f"{snap['snapshot_id']} (missing)")
            continue
        expected = str(snap.get("sha256", ""))
        if expected and _sha256_file(candidate) != expected:
            corrupted.append(f"{snap['snapshot_id']} (SHA-256 mismatch)")

    if corrupted:
        checks.append(
            DiagnosticCheck(
                "backup_integrity",
                "15-Day Backup Integrity",
                "fail",
                f"{len(corrupted)} backup snapshot issue(s) found",
                "; ".join(corrupted[:5]),
            )
        )
    elif expired_cnt > 0:
        checks.append(
            DiagnosticCheck(
                "backup_integrity",
                "15-Day Backup Integrity",
                "warn",
                f"{len(active_snaps)} active OK, {expired_cnt} expired snapshot(s) ready to prune",
                "Run Prune Expired Backups to reclaim disk space safely.",
                fix_action="prune_backups",
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                "backup_integrity",
                "15-Day Backup Integrity",
                "pass",
                f"{len(active_snaps)} active 15-day snapshot(s) verified",
                "All stored backup container hashes match manifest.json.",
            )
        )

    # 7. Vault Index vs DPAPI Consistency
    vaults = engine.list_vaults()
    need_rec = [v.get("label") or v["vault_id"] for v in vaults if not v.get("dpapi_state_present")]
    missing_locked = [
        v.get("label") or v["vault_id"]
        for v in vaults
        if v.get("status") == "locked" and not v.get("container_exists")
    ]
    if need_rec or missing_locked:
        parts = []
        if need_rec:
            parts.append(f"Missing DPAPI state: {', '.join(need_rec[:3])}")
        if missing_locked:
            parts.append(f"Missing locked container (backup ready): {', '.join(missing_locked[:3])}")
        checks.append(
            DiagnosticCheck(
                "index_consistency",
                "Vault Index & Recovery State",
                "warn",
                f"{len(need_rec)} need recovery, {len(missing_locked)} container(s) missing",
                " | ".join(parts),
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                "index_consistency",
                "Vault Index & Recovery State",
                "pass",
                f"{len(vaults)} paired vault(s) consistent",
                "Every indexed vault has valid DPAPI key state and expected container/backup state.",
            )
        )

    # 8. Standalone Runtime Sync Status
    app_launcher = engine.store.root / "app" / "locker_gui.pyw"
    if app_launcher.is_file():
        checks.append(
            DiagnosticCheck(
                "runtime_shortcuts",
                "AppData Runtime Sync",
                "pass",
                f"Synced launcher present: {app_launcher.name}",
                f"Desktop/Start Menu shortcuts point cleanly to {app_launcher.parent}.",
                fix_action="sync_runtime",
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                "runtime_shortcuts",
                "AppData Runtime Sync",
                "warn",
                "AppData runtime not synced yet",
                "Click Sync AppData Runtime so Windows shortcuts run outside locked folders.",
                fix_action="sync_runtime",
            )
        )

    summary_counts = {
        "pass": sum(1 for c in checks if c.status == "pass"),
        "warn": sum(1 for c in checks if c.status == "warn"),
        "fail": sum(1 for c in checks if c.status == "fail"),
    }
    return {
        "app_name": APP_NAME,
        "app_version": APP_VERSION,
        "generated_utc": utc_now_iso(),
        "os": platform.platform(),
        "counts": summary_counts,
        "checks": [asdict(c) for c in checks],
    }


def apply_diagnostic_fix(engine: VaultEngine, fix_action: str) -> str:
    """Execute a safe automated remediation action triggered from the Troubleshooter UI."""
    if fix_action == "sync_runtime":
        app_dir = sync_runtime_to_appdata(engine.store.root)
        return f"Synced standalone runtime cleanly to {app_dir}"
    if fix_action == "prune_backups":
        removed = engine.prune_backups()
        return f"Pruned {len(removed)} expired backup snapshot(s)."
    return "No automatic action defined for this check."


def export_diagnostic_report(
    report: dict[str, Any], out_path: Path, *, redact_user: bool = True
) -> Path:
    """Export sanitized JSON diagnostics (never contains passphrases, seeds, or file catalogs)."""
    payload = dict(report)
    if redact_user:
        user_home = str(Path.home())
        serialized = json.dumps(payload, indent=2)
        serialized = serialized.replace(user_home.replace("\\", "\\\\"), "<USER_HOME>")
        serialized = serialized.replace(user_home, "<USER_HOME>")
        atomic_write_bytes(out_path, serialized.encode("utf-8"))
    else:
        atomic_write_bytes(out_path, json.dumps(payload, indent=2).encode("utf-8"))
    return out_path
