"""Local, secret-scrubbed crash watchdog, Qt anomaly logger, and GitHub issue draft builder."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import faulthandler
import json
import os
from pathlib import Path
import platform
import re
import sys
import threading
import traceback
from typing import Any, IO
from urllib.parse import quote

from .constants import APP_NAME, APP_VERSION, GITHUB_REPO, get_state_root
from .dpapi import atomic_write_bytes, utc_now_iso

MAX_CRASH_REPORTS = 10
MAX_REPORT_BYTES = 256 * 1024
MAX_NATIVE_FAULT_BYTES = 64 * 1024

_QT_LOG_RING: deque[str] = deque(maxlen=40)
_LOCK = threading.Lock()
_FAULT_FILE: IO[str] | None = None
_PREV_SYS_HOOK: Any = None
_PREV_THREAD_HOOK: Any = None
_PREV_QT_HANDLER: Any = None
_INSTALLED_STATE_ROOT: Path | None = None

_RE_OTPAUTH = re.compile(r"otpauth://[^\s\"'<>]+", re.IGNORECASE)
_RE_REC_KEY = re.compile(r"\b(?:SLK|VLS)-REC-[A-Z0-9-]{8,}\b", re.IGNORECASE)
_RE_GH_TOKEN = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{10,}\b|\bgithub_pat_[A-Za-z0-9_]{12,}\b")
_RE_CLOUD_KEY = re.compile(r"\b(?:AIza[0-9A-Za-z\-_]{20,}|AKIA[0-9A-Z]{16})\b")
_RE_BASE32_MIXED = re.compile(r"\b(?=[A-Z2-7]{16,64}\b)(?=.*[A-Z])(?=.*[2-7])[A-Z2-7]+\b")
_RE_KV_SECRET = re.compile(
    r"(?i)\b(passphrase|password|secret|pin|otp|recovery_key|token)\b(\s*[:=]\s*)([^\s,;\"']+)"
)
_RE_WIN_USER = re.compile(r"([A-Za-z]:\\+Users\\+)([^\\/\s\"']+)", re.IGNORECASE)
_RE_POSIX_USER = re.compile(r"(/(?:Users|home)/)([^/\s\"']+)")
_RE_WIN_FATAL_CODE = re.compile(r"Windows fatal exception:\s*code\s+(0x[0-9a-fA-F]+)")
# Handled Win32/COM/RPC/debug first-chance SEH codes logged by CPython faulthandler VEH on Windows GUI apps.
_BENIGN_WIN_SEH_CODES = frozenset({"0x8001010d", "0x80010108", "0x40010006", "0x406d1388"})


def _is_benign_win_fault_log(txt: str) -> bool:
    """Return True when native_fault.log contains only handled Win32 COM/RPC/debug SEH codes."""
    codes = [m.lower() for m in _RE_WIN_FATAL_CODE.findall(txt)]
    return bool(codes) and all(c in _BENIGN_WIN_SEH_CODES for c in codes)


def get_crash_dir(state_root: str | os.PathLike[str] | None = None) -> Path:
    """Return out-of-folder directory storing local sanitized crash reports."""
    return get_state_root(state_root) / "crash_reports"


def sanitize_crash_text(text: str) -> str:
    """Scrub TOTP seeds, recovery keys, passphrases, tokens, and usernames from diagnostics."""
    if not text:
        return ""
    out = str(text)
    home = str(Path.home())
    if home and len(home) > 3:
        out = out.replace(home.replace("\\", "\\\\"), "<USER_HOME>")
        out = out.replace(home, "<USER_HOME>")
    out = _RE_WIN_USER.sub(r"\1<USER>", out)
    out = _RE_POSIX_USER.sub(r"\1<USER>", out)
    out = _RE_OTPAUTH.sub("otpauth://<REDACTED_URI>", out)
    out = _RE_REC_KEY.sub("<REDACTED_RECOVERY_KEY>", out)
    out = _RE_GH_TOKEN.sub("<REDACTED_TOKEN>", out)
    out = _RE_CLOUD_KEY.sub("<REDACTED_KEY>", out)
    out = _RE_KV_SECRET.sub(r"\1\2<REDACTED>", out)
    out = _RE_BASE32_MIXED.sub("<REDACTED_BASE32>", out)
    return out


def _prune_old_reports(crash_dir: Path) -> None:
    files = sorted(crash_dir.glob("crash-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    for stale in files[MAX_CRASH_REPORTS:]:
        try:
            stale.unlink()
        except OSError:
            pass


def _runtime_versions() -> dict[str, str]:
    info = {
        "app_name": APP_NAME,
        "app_version": APP_VERSION,
        "python": platform.python_version(),
        "os": platform.platform(),
    }
    try:
        import PySide6  # type: ignore

        info["pyside6"] = str(getattr(PySide6, "__version__", "unknown"))
    except Exception:
        info["pyside6"] = "unavailable"
    try:
        import cryptography  # type: ignore

        info["cryptography"] = str(getattr(cryptography, "__version__", "unknown"))
    except Exception:
        info["cryptography"] = "unavailable"
    return info


def get_recent_qt_anomalies() -> list[str]:
    """Return copy of recent sanitized Qt critical/fatal log messages."""
    with _LOCK:
        return list(_QT_LOG_RING)


def record_exception(
    exc_type: type[BaseException],
    exc_value: BaseException,
    exc_tb: Any,
    *,
    context: str = "unhandled",
    state_root: str | os.PathLike[str] | None = None,
) -> Path | None:
    """Format an exception safely without locals, scrub secrets, and persist JSON locally."""
    if issubclass(exc_type, KeyboardInterrupt):
        return None
    target_root = state_root or _INSTALLED_STATE_ROOT
    crash_dir = get_crash_dir(target_root)
    crash_dir.mkdir(parents=True, exist_ok=True)

    tb_lines = traceback.TracebackException(
        exc_type, exc_value, exc_tb, capture_locals=False
    ).format()
    tb_clean = sanitize_crash_text("".join(tb_lines))
    msg_clean = sanitize_crash_text(str(exc_value))
    payload = {
        **_runtime_versions(),
        "recorded_utc": utc_now_iso(),
        "context": sanitize_crash_text(context),
        "exception_type": exc_type.__name__,
        "exception_message": msg_clean,
        "traceback": tb_clean[:65536],
        "qt_messages": get_recent_qt_anomalies()[-15:],
    }
    raw = json.dumps(payload, indent=2).encode("utf-8")[:MAX_REPORT_BYTES]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    out_path = crash_dir / f"crash-{stamp}.json"
    atomic_write_bytes(out_path, raw)
    _prune_old_reports(crash_dir)
    return out_path


def record_runtime_anomaly(
    title: str,
    detail: str,
    *,
    context: str = "runtime",
    state_root: str | os.PathLike[str] | None = None,
) -> Path:
    """Record a non-fatal sanitized runtime anomaly or unexpected worker error locally."""
    target_root = state_root or _INSTALLED_STATE_ROOT
    crash_dir = get_crash_dir(target_root)
    crash_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        **_runtime_versions(),
        "recorded_utc": utc_now_iso(),
        "context": sanitize_crash_text(context),
        "exception_type": sanitize_crash_text(title),
        "exception_message": sanitize_crash_text(detail)[:4096],
        "traceback": "",
        "qt_messages": get_recent_qt_anomalies()[-15:],
    }
    raw = json.dumps(payload, indent=2).encode("utf-8")[:MAX_REPORT_BYTES]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    out_path = crash_dir / f"crash-{stamp}.json"
    atomic_write_bytes(out_path, raw)
    _prune_old_reports(crash_dir)
    return out_path


def list_crash_reports(state_root: str | os.PathLike[str] | None = None) -> list[dict[str, Any]]:
    """List saved sanitized crash reports (newest first) plus native fault presence."""
    crash_dir = get_crash_dir(state_root)
    reports: list[dict[str, Any]] = []
    if not crash_dir.is_dir():
        return reports

    for fpath in sorted(crash_dir.glob("crash-*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            data = json.loads(fpath.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data["file_name"] = fpath.name
                reports.append(data)
        except Exception:
            reports.append(
                {
                    "file_name": fpath.name,
                    "recorded_utc": "",
                    "context": "corrupt_report",
                    "exception_type": "UnreadableCrashReport",
                    "exception_message": "Saved crash JSON could not be parsed.",
                    "traceback": "",
                }
            )

    fault_log = crash_dir / "native_fault.log"
    if fault_log.is_file() and fault_log.stat().st_size > 0:
        try:
            txt = fault_log.read_text(encoding="utf-8", errors="replace")[-8192:]
        except OSError:
            txt = ""
        if txt.strip():
            if _is_benign_win_fault_log(txt):
                with _LOCK:
                    was_active = _FAULT_FILE is not None
                if not was_active:
                    try:
                        fault_log.unlink()
                    except OSError:
                        pass
            else:
                reports.append(
                    {
                        "file_name": fault_log.name,
                        "recorded_utc": datetime.fromtimestamp(
                            fault_log.stat().st_mtime, tz=timezone.utc
                        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "context": "native_fault",
                        "exception_type": "NativeSegfaultOrAbort",
                        "exception_message": "faulthandler recorded a fatal native stack trace.",
                        "traceback": sanitize_crash_text(txt),
                    }
                )
    return reports


def clear_crash_reports(state_root: str | os.PathLike[str] | None = None) -> int:
    """Delete local saved crash report JSONs and clear native fault log."""
    crash_dir = get_crash_dir(state_root)
    if not crash_dir.is_dir():
        return 0
    removed = 0
    for fpath in list(crash_dir.glob("crash-*.json")):
        try:
            fpath.unlink()
            removed += 1
        except OSError:
            pass
    fault_log = crash_dir / "native_fault.log"
    if fault_log.is_file() and fault_log.stat().st_size > 0:
        with _LOCK:
            was_active = _FAULT_FILE is not None
        if was_active:
            try:
                fault_log.write_text("", encoding="utf-8")
                removed += 1
            except OSError:
                pass
        else:
            try:
                fault_log.unlink()
                removed += 1
            except OSError:
                pass
    return removed


def install_crash_handlers(
    state_root: str | os.PathLike[str] | None = None,
    *,
    enable_qt: bool = True,
    enable_faulthandler: bool = True,
) -> dict[str, Any]:
    """Install local unhandled-exception, thread, Qt critical log, and faulthandler hooks."""
    global _FAULT_FILE, _PREV_SYS_HOOK, _PREV_THREAD_HOOK, _PREV_QT_HANDLER, _INSTALLED_STATE_ROOT

    resolved_root = get_state_root(state_root)
    crash_dir = resolved_root / "crash_reports"
    crash_dir.mkdir(parents=True, exist_ok=True)

    with _LOCK:
        _INSTALLED_STATE_ROOT = resolved_root
        if _PREV_SYS_HOOK is None:
            _PREV_SYS_HOOK = sys.excepthook

        def _sys_hook(exc_type: type[BaseException], exc_val: BaseException, exc_tb: Any) -> None:
            try:
                record_exception(
                    exc_type, exc_val, exc_tb, context="sys.excepthook", state_root=_INSTALLED_STATE_ROOT
                )
            except Exception:
                pass
            if _PREV_SYS_HOOK is not None and _PREV_SYS_HOOK is not _sys_hook:
                _PREV_SYS_HOOK(exc_type, exc_val, exc_tb)

        sys.excepthook = _sys_hook

        if hasattr(threading, "excepthook"):
            if _PREV_THREAD_HOOK is None:
                _PREV_THREAD_HOOK = threading.excepthook

            def _thread_hook(args: Any) -> None:
                try:
                    tname = getattr(getattr(args, "thread", None), "name", "worker")
                    record_exception(
                        args.exc_type,
                        args.exc_value,
                        args.exc_traceback,
                        context=f"thread:{tname}",
                        state_root=_INSTALLED_STATE_ROOT,
                    )
                except Exception:
                    pass
                if _PREV_THREAD_HOOK is not None and _PREV_THREAD_HOOK is not _thread_hook:
                    _PREV_THREAD_HOOK(args)

            threading.excepthook = _thread_hook

        fault_enabled = False
        if enable_faulthandler:
            fault_path = crash_dir / "native_fault.log"
            try:
                if fault_path.is_file() and fault_path.stat().st_size > MAX_NATIVE_FAULT_BYTES:
                    fault_path.write_text("", encoding="utf-8")
                if _FAULT_FILE is not None:
                    try:
                        faulthandler.disable()
                    except Exception:
                        pass
                    try:
                        _FAULT_FILE.close()
                    except Exception:
                        pass
                _FAULT_FILE = open(fault_path, "a", encoding="utf-8")
                faulthandler.enable(file=_FAULT_FILE, all_threads=True)
                fault_enabled = True
            except Exception:
                _FAULT_FILE = None

        qt_enabled = False
        if enable_qt:
            try:
                from PySide6.QtCore import QtMsgType, qInstallMessageHandler

                def _qt_msg_handler(mode: QtMsgType, _ctx: Any, message: str) -> None:
                    if mode in (QtMsgType.QtCriticalMsg, QtMsgType.QtFatalMsg):
                        clean = sanitize_crash_text(message)
                        with _LOCK:
                            _QT_LOG_RING.append(f"[{utc_now_iso()}] {clean}")

                _PREV_QT_HANDLER = qInstallMessageHandler(_qt_msg_handler)
                qt_enabled = True
            except Exception:
                qt_enabled = False

    return {
        "crash_dir": str(crash_dir),
        "faulthandler": fault_enabled,
        "qt_handler": qt_enabled,
    }


def uninstall_crash_handlers() -> None:
    """Restore previous hooks and close native fault log handle cleanly (primarily for tests)."""
    global _FAULT_FILE, _PREV_SYS_HOOK, _PREV_THREAD_HOOK, _PREV_QT_HANDLER, _INSTALLED_STATE_ROOT
    with _LOCK:
        if _PREV_SYS_HOOK is not None:
            sys.excepthook = _PREV_SYS_HOOK
            _PREV_SYS_HOOK = None
        if _PREV_THREAD_HOOK is not None and hasattr(threading, "excepthook"):
            threading.excepthook = _PREV_THREAD_HOOK
            _PREV_THREAD_HOOK = None
        try:
            faulthandler.disable()
        except Exception:
            pass
        if _FAULT_FILE is not None:
            try:
                _FAULT_FILE.close()
            except Exception:
                pass
            _FAULT_FILE = None
        try:
            from PySide6.QtCore import qInstallMessageHandler

            qInstallMessageHandler(_PREV_QT_HANDLER)
            _PREV_QT_HANDLER = None
        except Exception:
            pass
        _INSTALLED_STATE_ROOT = None


def build_github_issue_markdown(
    diag_report: dict[str, Any] | None = None,
    *,
    state_root: str | os.PathLike[str] | None = None,
) -> str:
    """Build a secret-free Markdown bug report body suitable for GitHub Issues."""
    vers = _runtime_versions()
    lines = [
        "### Environment",
        f"- **App:** {vers['app_name']} v{vers['app_version']}",
        f"- **OS:** {sanitize_crash_text(vers['os'])}",
        f"- **Python / PySide6 / cryptography:** {vers['python']} / {vers['pyside6']} / {vers['cryptography']}",
        "",
    ]

    if diag_report and isinstance(diag_report, dict):
        cnt = diag_report.get("counts", {})
        lines.append(
            f"### Diagnostics Summary ({cnt.get('pass', 0)} pass, "
            f"{cnt.get('warn', 0)} warn, {cnt.get('fail', 0)} fail)"
        )
        for chk in diag_report.get("checks", []):
            st = str(chk.get("status", "unknown")).upper()
            if st != "PASS":
                lines.append(
                    f"- **[{st}] {chk.get('title', '')}**: "
                    f"{sanitize_crash_text(str(chk.get('summary', '')))} "
                    f"({sanitize_crash_text(str(chk.get('detail', '')))})"
                )
        if not any(str(c.get("status", "")).upper() != "PASS" for c in diag_report.get("checks", [])):
            lines.append("- All diagnostic checks passed.")
        lines.append("")

    crashes = list_crash_reports(state_root)
    if crashes:
        latest = crashes[0]
        lines.extend(
            [
                "### Latest Sanitized Crash / Runtime Anomaly",
                f"- **When:** {latest.get('recorded_utc', 'unknown')} (`{latest.get('context', '')}`)",
                f"- **Error:** `{latest.get('exception_type', '')}: {sanitize_crash_text(str(latest.get('exception_message', '')))}`",
            ]
        )
        tb = sanitize_crash_text(str(latest.get("traceback", ""))).strip()
        if tb:
            lines.extend(["```text", tb[-1800:], "```"])
        lines.append("")

    lines.extend(
        [
            "### Steps to Reproduce",
            "1. ",
            "2. ",
            "",
            "### Expected vs Actual Behavior",
            "- ",
        ]
    )
    return sanitize_crash_text("\n".join(lines))


def build_github_issue_url(
    diag_report: dict[str, Any] | None = None,
    *,
    state_root: str | os.PathLike[str] | None = None,
    issue_title: str | None = None,
) -> tuple[str, str]:
    """Return (github_new_issue_url, full_markdown) bounded safely for OS browser launch."""
    md = build_github_issue_markdown(diag_report, state_root=state_root)
    title = issue_title or f"[Bug] {APP_NAME} v{APP_VERSION} issue report"
    base = f"https://github.com/{GITHUB_REPO}/issues/new?title={quote(title)}"
    body_param = "&body=" + quote(md[:1200])
    url = base + body_param
    if len(url) > 1900:
        url = base
    return url, md
