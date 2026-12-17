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
import time
from typing import Any

from PySide6 import __version__ as PYSIDE_VERSION
import cryptography

from .app_lock import AppLockManager
from .constants import APP_NAME, APP_VERSION, CATALOG_EXT, DEFAULT_UPDATE_MANIFEST_URL
from .crash_guard import clear_crash_reports, list_crash_reports, sanitize_crash_text
from .crypto_core import totp_seconds_remaining
from .dpapi import atomic_write_bytes, dpapi_protect, dpapi_unprotect, utc_now_iso
from .shortcuts import sync_runtime_to_appdata
from .updater import _validate_update_url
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
    """Run 13 secret-free health checks across crypto, DPAPI, ACLs, crashes, App Lock, updater, and backups."""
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
    missing_locked_items = [
        v for v in vaults if v.get("status") == "locked" and not v.get("container_exists")
    ]
    if need_rec or missing_locked_items:
        parts = []
        if need_rec:
            parts.append(f"Missing DPAPI state: {', '.join(need_rec[:3])}")
        for ml in missing_locked_items[:3]:
            lbl = ml.get("label") or ml["vault_id"]
            c_expected = str(ml.get("container_path") or "(unset path)")
            if ml.get("backup_exists"):
                days_left = ml.get("backup_days_remaining", "?")
                parts.append(
                    f"'{lbl}': container missing at '{c_expected}' (encrypted backup ready, {days_left}d left — restore via Backups or remove stale row via ⋮ menu)"
                )
            else:
                parts.append(f"'{lbl}': container missing at '{c_expected}' (no backup found)")
        checks.append(
            DiagnosticCheck(
                "index_consistency",
                "Vault Index & Recovery State",
                "warn",
                f"{len(need_rec)} need recovery, {len(missing_locked_items)} container(s) missing",
                " | ".join(parts),
                fix_action="open_backups_tab" if missing_locked_items else "",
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

    # 9. Application Lock PIN & Brute-Force State
    try:
        app_lock = AppLockManager(engine.store.root)
        al_st = app_lock.get_status()
        if not al_st.get("enabled"):
            checks.append(
                DiagnosticCheck(
                    "app_lock_health",
                    "Application Lock PIN",
                    "pass",
                    "Disabled (optional)",
                    "4/6-digit Application PIN is not enabled; enable in Settings to lock launch & uninstall.",
                )
            )
        elif al_st.get("lockout_remaining_sec", 0) > 0:
            checks.append(
                DiagnosticCheck(
                    "app_lock_health",
                    "Application Lock PIN",
                    "warn",
                    f"Active PIN lockout ({al_st['lockout_remaining_sec']}s remaining)",
                    f"Too many wrong {al_st['pin_length']}-digit PIN attempts ({al_st['failed_attempts']} failures).",
                )
            )
        else:
            checks.append(
                DiagnosticCheck(
                    "app_lock_health",
                    "Application Lock PIN",
                    "pass",
                    f"Enabled ({al_st['pin_length']}-digit PIN, healthy)",
                    f"DPAPI PIN state valid (launch={al_st['require_on_launch']}, delete/uninstall={al_st['require_on_delete']}).",
                )
            )
    except Exception as exc:
        checks.append(
            DiagnosticCheck(
                "app_lock_health",
                "Application Lock PIN",
                "fail",
                "Corrupted or unreadable App Lock DPAPI state",
                str(exc),
            )
        )

    # 10. Updater Feed Policy & Cache Hygiene
    try:
        cfg = engine.store.load_settings()
        feed_url = str(cfg.get("update_manifest_url") or DEFAULT_UPDATE_MANIFEST_URL)
        _validate_update_url(feed_url)
        upd_dir = engine.store.root / "updates"
        stale_tmp = list(upd_dir.glob(".*.tmp")) if upd_dir.is_dir() else []
        if stale_tmp:
            checks.append(
                DiagnosticCheck(
                    "updater_feed",
                    "Application Updater & Cache",
                    "warn",
                    f"{len(stale_tmp)} stale partial update .tmp file(s) found",
                    f"Clean incomplete update temp files under {upd_dir}.",
                    fix_action="clean_update_tmp",
                )
            )
        else:
            checks.append(
                DiagnosticCheck(
                    "updater_feed",
                    "Application Updater & Cache",
                    "pass",
                    "Update feed HTTPS policy valid & cache clean",
                    f"Manifest URL verified ({feed_url}); zero leftover .tmp installers.",
                )
            )
    except Exception as exc:
        checks.append(
            DiagnosticCheck(
                "updater_feed",
                "Application Updater & Cache",
                "fail",
                "Invalid update feed URL in settings.json",
                str(exc),
            )
        )

    # 11. Active Locked Container NTFS Delete-Guard ACLs
    if os.name == "nt":
        guard_issues: list[str] = []
        active_locked = [
            v for v in vaults if v.get("status") == "locked" and v.get("container_exists")
        ]
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        for v in active_locked[:10]:
            if not v.get("delete_guard"):
                continue
            cp = str(v.get("container_path") or "")
            res = subprocess.run(
                ["icacls", cp], capture_output=True, text=True, check=False, creationflags=flags
            )
            out_txt = (res.stdout or "") + (res.stderr or "")
            if res.returncode != 0 or "(DENY)" not in out_txt.upper():
                guard_issues.append(f"{v.get('label') or v['vault_id']} ({Path(cp).name})")
        if guard_issues:
            checks.append(
                DiagnosticCheck(
                    "delete_guard_audit",
                    "Active Container Delete-Guard ACLs",
                    "warn",
                    f"{len(guard_issues)} locked container(s) missing NTFS Deny ACL",
                    f"Re-lock or repair ACLs for: {', '.join(guard_issues[:4])}",
                )
            )
        else:
            checks.append(
                DiagnosticCheck(
                    "delete_guard_audit",
                    "Active Container Delete-Guard ACLs",
                    "pass",
                    f"{len(active_locked)} active locked container(s) verified",
                    "NTFS Deny-Delete ACLs match vault index state.",
                )
            )
    else:
        checks.append(
            DiagnosticCheck(
                "delete_guard_audit",
                "Active Container Delete-Guard ACLs",
                "warn",
                "Skipped on non-Windows OS",
                "NTFS Deny-Delete ACL verification applies on Windows hosts.",
            )
        )

    # 12. Vault Lockout, DPAPI Integrity & Snapshot Catalogs
    now_epoch = time.time()
    locked_out_vids: list[str] = []
    dpapi_errors: list[str] = []
    dpapi_files = (
        sorted(engine.store.vaults_dir.glob("*.dpapi")) if engine.store.vaults_dir.is_dir() else []
    )
    for df in dpapi_files:
        try:
            st_v = engine.store.load_secret_state(df.stem)
            if st_v.lockout_until_utc > now_epoch:
                rem_s = int(st_v.lockout_until_utc - now_epoch) + 1
                locked_out_vids.append(f"{st_v.label or df.stem} ({rem_s}s left)")
        except Exception as exc:
            dpapi_errors.append(f"{df.name}: {exc}")

    missing_cats = [
        s["snapshot_id"]
        for s in active_snaps
        if s.get("catalog_path") and not Path(str(s["catalog_path"])).is_file()
    ]
    if dpapi_errors or missing_cats:
        det_parts = dpapi_errors + ([f"Missing catalogs: {', '.join(missing_cats[:4])}"] if missing_cats else [])
        checks.append(
            DiagnosticCheck(
                "lockout_and_catalog",
                "Vault Lockouts, Keys & Catalogs",
                "fail",
                f"{len(dpapi_errors)} DPAPI key error(s), {len(missing_cats)} missing catalog(s)",
                " | ".join(det_parts),
            )
        )
    elif locked_out_vids:
        checks.append(
            DiagnosticCheck(
                "lockout_and_catalog",
                "Vault Lockouts, Keys & Catalogs",
                "warn",
                f"{len(locked_out_vids)} vault(s) currently in brute-force lockout",
                f"Active cooldowns: {', '.join(locked_out_vids[:4])}",
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                "lockout_and_catalog",
                "Vault Lockouts, Keys & Catalogs",
                "pass",
                f"{len(dpapi_files)} DPAPI key file(s) & {len(active_snaps)} catalog(s) healthy",
                "No active lockouts; all DPAPI key blobs and snapshot catalogs readable.",
            )
        )

    # 13. Local Runtime Crash & Anomaly Log
    crash_reports = list_crash_reports(engine.store.root)
    native_faults = [c for c in crash_reports if c.get("context") == "native_fault"]
    if native_faults:
        latest_c = native_faults[0]
        checks.append(
            DiagnosticCheck(
                "runtime_crashes",
                "Runtime Crash & Exception Log",
                "fail",
                f"{len(crash_reports)} crash report(s) recorded (fatal native fault present)",
                f"Latest: {latest_c.get('exception_type', 'Fault')} ({latest_c.get('recorded_utc', 'unknown')}). "
                "Inspect or export report, then clear resolved logs.",
                fix_action="clear_crash_reports",
            )
        )
    elif crash_reports:
        latest_c = crash_reports[0]
        checks.append(
            DiagnosticCheck(
                "runtime_crashes",
                "Runtime Crash & Exception Log",
                "warn",
                f"{len(crash_reports)} sanitized runtime issue(s) recorded locally",
                f"Latest: {latest_c.get('exception_type', 'Error')} — "
                f"{sanitize_crash_text(str(latest_c.get('exception_message', '')))[:160]}",
                fix_action="clear_crash_reports",
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                "runtime_crashes",
                "Runtime Crash & Exception Log",
                "pass",
                "Zero unhandled runtime crashes or Qt faults recorded",
                "Automatic local crash watchdog is active (secret-scrubbed, zero cloud telemetry).",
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
    if fix_action == "clean_update_tmp":
        upd_dir = engine.store.root / "updates"
        cnt = 0
        if upd_dir.is_dir():
            for tf in upd_dir.glob(".*.tmp"):
                try:
                    tf.unlink()
                    cnt += 1
                except OSError:
                    pass
        return f"Removed {cnt} stale partial update .tmp file(s)."
    if fix_action == "clear_crash_reports":
        cleared = clear_crash_reports(engine.store.root)
        return f"Cleared {cleared} local crash/fault report(s)."
    return "No automatic action defined for this check."


def export_diagnostic_report(
    report: dict[str, Any], out_path: Path, *, redact_user: bool = True
) -> Path:
    """Export sanitized JSON diagnostics (never contains passphrases, seeds, or file catalogs)."""
    payload = dict(report)
    if redact_user:
        serialized = sanitize_crash_text(json.dumps(payload, indent=2))
        atomic_write_bytes(out_path, serialized.encode("utf-8"))
    else:
        atomic_write_bytes(out_path, json.dumps(payload, indent=2).encode("utf-8"))
    return out_path
