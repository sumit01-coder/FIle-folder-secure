"""HTTPS application update check and SHA-256 verified installer download."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
from typing import Any, Callable
import urllib.error
from urllib.parse import urlparse
import urllib.request
import zipfile

from .constants import APP_VERSION, DEFAULT_UPDATE_MANIFEST_URL, GITHUB_REPO, UPDATE_CHECK_TIMEOUT_SEC
from .dpapi import utc_now_iso
from .exceptions import TamperError, ValidationError


def extract_changelog_for_version(
    changelog_path: Path, version: str
) -> tuple[str, list[dict[str, str]]]:
    """Extract release summary and categorized highlights from CHANGELOG.md for version."""
    if not changelog_path.is_file():
        return "", []
    clean_ver = (version or "").strip().lstrip("vV")
    lines = changelog_path.read_text(encoding="utf-8").splitlines()
    in_section = False
    bullets: list[str] = []
    for raw in lines:
        stripped = raw.strip()
        if stripped.startswith("## "):
            header_ver = stripped[3:].strip().lstrip("vV").split()[0]
            if header_ver == clean_ver:
                in_section = True
                continue
            if in_section:
                break
        elif in_section and stripped.startswith("- "):
            bullets.append(stripped[2:].strip())

    highlights: list[dict[str, str]] = []
    summary_parts: list[str] = []
    for item in bullets:
        m = re.match(r"^\*\*(New|Improved|Fixed|Security):\*\*\s*(.+)$", item, re.IGNORECASE)
        if m:
            cat = m.group(1).capitalize()
            txt = m.group(2).strip()
        else:
            cat = "Update"
            txt = item
        highlights.append({"category": cat, "text": txt})
        summary_parts.append(f"• {cat}: {txt}")

    return "\n".join(summary_parts), highlights


def parse_semver(version_str: str) -> tuple[int, ...]:
    """Parse SemVer string like 'v1.2.3' into an integer tuple for safe comparison."""
    cleaned = (version_str or "").strip().lstrip("vV")
    core = re.split(r"[-+]", cleaned, maxsplit=1)[0]
    parts = [int(p) for p in core.split(".") if p.isdigit()]
    return tuple(parts) if parts else (0,)


def is_newer_version(latest: str, current: str) -> bool:
    """Return True if latest SemVer is strictly greater than current SemVer."""
    a = list(parse_semver(latest))
    b = list(parse_semver(current))
    max_len = max(len(a), len(b))
    a.extend([0] * (max_len - len(a)))
    b.extend([0] * (max_len - len(b)))
    return tuple(a) > tuple(b)


def _validate_update_url(url: str) -> str:
    parsed = urlparse((url or "").strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https" and host:
        return url.strip()
    if scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        return url.strip()
    raise ValidationError(
        f"Unsupported update URL scheme/host (requires https://): {url!r}"
    )


def _http_get_json(url: str, timeout: int, current_version: str) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": f"SecureLocker/{current_version}",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw = resp.read(2 * 1024 * 1024)
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ValidationError("Invalid JSON received from update manifest server.") from exc
    if not isinstance(data, dict):
        raise ValidationError("Unexpected non-object JSON received from update endpoint.")
    return data


def _fetch_github_api_manifest(current_version: str, timeout: int) -> dict[str, Any]:
    """Fallback to GitHub Releases API + SHA256SUMS.txt when update-manifest.json is absent."""
    api_url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
    rel = _http_get_json(api_url, timeout, current_version)
    tag = str(rel.get("tag_name", "")).strip().lstrip("vV")
    assets = rel.get("assets") or []

    sums_url = ""
    chosen_asset = None
    for ast in assets:
        name = str(ast.get("name", ""))
        if name == "SHA256SUMS.txt":
            sums_url = str(ast.get("browser_download_url", ""))
        elif name.endswith(".exe") and "Setup" in name:
            chosen_asset = ast
        elif chosen_asset is None and name.endswith(".zip"):
            chosen_asset = ast

    sha_map: dict[str, str] = {}
    if sums_url:
        ctx = ssl.create_default_context()
        req = urllib.request.Request(sums_url, headers={"User-Agent": f"SecureLocker/{current_version}"})
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            for line in resp.read(256 * 1024).decode("utf-8", errors="ignore").splitlines():
                parts = line.strip().split()
                if len(parts) >= 2 and len(parts[0]) == 64:
                    sha_map[parts[-1].strip("*")] = parts[0].lower()

    dl_url = str(chosen_asset.get("browser_download_url", "")) if chosen_asset else ""
    asset_name = str(chosen_asset.get("name", "")) if chosen_asset else ""
    size_b = int(chosen_asset.get("size", 0) or 0) if chosen_asset else 0
    return {
        "version": tag,
        "published_utc": str(rel.get("published_at", "")),
        "release_notes": str(rel.get("body", "")),
        "download_url": dl_url,
        "sha256": sha_map.get(asset_name, ""),
        "size_bytes": size_b,
        "release_url": str(rel.get("html_url", "")),
    }


def check_for_updates(
    current_version: str = APP_VERSION,
    manifest_url: str | None = None,
    timeout: int = UPDATE_CHECK_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Fetch release update-manifest.json over TLS (with GitHub API fallback) and compare."""
    url = _validate_update_url(manifest_url or DEFAULT_UPDATE_MANIFEST_URL)
    try:
        data = _http_get_json(url, timeout, current_version)
    except urllib.error.HTTPError as exc:
        if exc.code == 404 and url == DEFAULT_UPDATE_MANIFEST_URL:
            data = _fetch_github_api_manifest(current_version, timeout)
        else:
            raise

    if "version" not in data:
        raise ValidationError("Update manifest is missing required 'version' field.")

    latest = str(data.get("version", "")).strip()
    dl_url = str(data.get("download_url", "")).strip()
    if dl_url:
        _validate_update_url(dl_url)
    expected_sha = str(data.get("sha256", "")).strip().lower()
    if expected_sha and (
        len(expected_sha) != 64 or any(c not in "0123456789abcdef" for c in expected_sha)
    ):
        raise ValidationError("Update manifest contains malformed 'sha256' digest.")

    raw_hl = data.get("highlights")
    highlights: list[dict[str, str]] = []
    if isinstance(raw_hl, list):
        for entry in raw_hl:
            if isinstance(entry, dict) and entry.get("text"):
                highlights.append(
                    {
                        "category": str(entry.get("category", "Update")),
                        "text": str(entry.get("text", "")),
                    }
                )

    return {
        "checked_utc": utc_now_iso(),
        "current_version": current_version,
        "latest_version": latest,
        "update_available": is_newer_version(latest, current_version),
        "published_utc": str(data.get("published_utc", "")),
        "release_notes": str(data.get("release_notes", "")),
        "highlights": highlights,
        "download_url": dl_url,
        "sha256": expected_sha,
        "size_bytes": int(data.get("size_bytes", 0) or 0),
        "manifest_url": url,
        "release_url": str(
            data.get("release_url") or f"https://github.com/{GITHUB_REPO}/releases"
        ),
    }


def download_and_verify_update(
    download_url: str,
    expected_sha256: str,
    dest_dir: Path,
    *,
    timeout: int = 120,
    progress_cb: Callable[[int, int], None] | None = None,
) -> Path:
    """Download update binary over TLS and enforce exact SHA-256 integrity before keeping."""
    url = _validate_update_url(download_url)
    sha_expect = (expected_sha256 or "").strip().lower()
    if len(sha_expect) != 64:
        raise ValidationError("A 64-character SHA-256 digest is required to verify updates.")

    dest_dir.mkdir(parents=True, exist_ok=True)
    fname = Path(urlparse(url).path).name or "SecureLockerUpdate.exe"
    safe_name = "".join(c for c in fname if c.isalnum() or c in ("-", "_", ".")) or "SecureLockerUpdate.exe"
    target_path = dest_dir / safe_name
    tmp_path = dest_dir / f".{safe_name}.{os.getpid()}.tmp"

    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={"User-Agent": f"SecureLocker/{APP_VERSION}"})
    hasher = hashlib.sha256()
    downloaded = 0

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp, open(
            tmp_path, "wb"
        ) as out_f:
            total = int(resp.headers.get("Content-Length") or 0)
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
                out_f.write(chunk)
                downloaded += len(chunk)
                if progress_cb is not None:
                    progress_cb(downloaded, total)
            out_f.flush()
            os.fsync(out_f.fileno())

        actual_sha = hasher.hexdigest().lower()
        if actual_sha != sha_expect:
            raise TamperError(
                f"Downloaded update SHA-256 mismatch! Expected {sha_expect[:16]}..., got {actual_sha[:16]}..."
            )
        os.replace(tmp_path, target_path)
        return target_path
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


INNO_SILENT_UPGRADE_ARGS = (
    "/SP-",
    "/SILENT",
    "/SUPPRESSMSGBOXES",
    "/NORESTART",
    "/CLOSEAPPLICATIONS",
    "/RESTARTAPPLICATIONS",
)
_INNO_UNINSTALL_REG_KEY = (
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{8D6B4F3E-4A9D-4F29-B57A-91E5A27B0F10}_is1"
)


def detect_existing_installation() -> Path | None:
    """Return existing SecureLocker installation directory from HKCU or frozen executable."""
    if os.name == "nt":
        try:
            import winreg

            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INNO_UNINSTALL_REG_KEY) as k:
                loc, _ = winreg.QueryValueEx(k, "InstallLocation")
                if loc:
                    p = Path(str(loc).strip().strip('"'))
                    if p.is_dir():
                        return p
        except OSError:
            pass
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        if (exe_dir / "SecureLocker.exe").is_file():
            return exe_dir
    return None


def launch_verified_installer(
    installer_path: Path,
    *,
    in_place_upgrade: bool | None = None,
    launch_helper: bool = True,
) -> dict[str, Any]:
    """Launch a SHA-256-verified installer, defaulting to silent in-place upgrade if installed."""
    p = Path(installer_path).resolve()
    if not p.is_file():
        raise ValidationError(f"Installer file not found: {p}")
    if p.suffix.lower() not in (".exe", ".msi"):
        raise ValidationError(f"Unsupported installer extension: {p.suffix}")

    existing_dir = detect_existing_installation()
    do_silent = bool(existing_dir is not None) if in_place_upgrade is None else bool(in_place_upgrade)

    if p.suffix.lower() == ".msi":
        cmd = ["msiexec", "/i", str(p)] + (["/passive", "/norestart"] if do_silent else [])
        relaunch_exe = None
    elif do_silent:
        cmd = [str(p), *INNO_SILENT_UPGRADE_ARGS]
        cand_dir = existing_dir or (
            Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "SecureLocker"
        )
        relaunch_exe = cand_dir / "SecureLocker.exe"
    else:
        cmd = [str(p)]
        relaunch_exe = None

    if launch_helper:
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        if do_silent and os.name == "nt" and p.suffix.lower() == ".exe" and relaunch_exe is not None:
            helper_ps1 = p.parent / "apply_installer_upgrade.ps1"
            helper_ps1.write_text(
                "$pidToWait = $env:SLK_WAIT_PID\n"
                "if ($pidToWait) { try { Wait-Process -Id ([int]$pidToWait) -Timeout 15 -ErrorAction SilentlyContinue } catch {} }\n"
                "$proc = Start-Process -FilePath $env:SLK_SETUP -ArgumentList $env:SLK_UPGRADE_ARGS -Wait -PassThru\n"
                "if ($proc.ExitCode -eq 0 -and $env:SLK_RELAUNCH -and (Test-Path $env:SLK_RELAUNCH)) {\n"
                "  $running = Get-Process -Name 'SecureLocker' -ErrorAction SilentlyContinue\n"
                "  if (-not $running) { Start-Process -FilePath $env:SLK_RELAUNCH }\n"
                "}\n",
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["SLK_WAIT_PID"] = str(os.getpid())
            env["SLK_SETUP"] = str(p)
            env["SLK_UPGRADE_ARGS"] = " ".join(INNO_SILENT_UPGRADE_ARGS)
            env["SLK_RELAUNCH"] = str(relaunch_exe)
            no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0) | flags
            subprocess.Popen(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(helper_ps1)],
                env=env,
                creationflags=no_win,
            )
        else:
            subprocess.Popen(cmd, creationflags=flags)
    return {
        "mode": "installer_silent_upgrade" if do_silent else "installer",
        "command": cmd,
        "path": str(p),
        "install_dir": str(existing_dir) if existing_dir else "",
        "should_exit": True,
    }


def stage_portable_zip_update(zip_path: Path, staging_dir: Path) -> Path:
    """Safely extract a SHA-256-verified portable ZIP bundle (blocking Zip-Slip traversal)."""
    src = Path(zip_path).resolve()
    if not src.is_file():
        raise ValidationError(f"Update archive not found: {src}")
    root = staging_dir.resolve()
    root.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(src, "r") as zf:
        for member in zf.infolist():
            rel = Path(member.filename)
            if rel.is_absolute() or ".." in rel.parts:
                raise TamperError(f"Blocked unsafe zip path in update archive: {member.filename!r}")
            dest = (root / rel).resolve()
            if dest != root and not dest.is_relative_to(root):
                raise TamperError(f"Blocked Zip-Slip target in update archive: {member.filename!r}")
        zf.extractall(root)

    # Handle single top-level bundle folder like SecureLocker/SecureLocker.exe
    nested = root / "SecureLocker"
    return nested if (nested.is_dir() and (nested / "SecureLocker.exe").is_file()) else root


def apply_verified_update(
    pkg_path: Path,
    *,
    target_dir: Path | None = None,
    launch_helper: bool = True,
    in_place_upgrade: bool | None = None,
) -> dict[str, Any]:
    """Apply a SHA-256-verified update (.exe/.msi in-place upgrade or portable .zip self-update)."""
    p = Path(pkg_path).resolve()
    ext = p.suffix.lower()
    if ext in (".exe", ".msi"):
        return launch_verified_installer(
            p, in_place_upgrade=in_place_upgrade, launch_helper=launch_helper
        )

    if ext == ".zip":
        staging = p.parent / f"staged_{p.stem}"
        source_bundle = stage_portable_zip_update(p, staging)
        dest = (
            target_dir.resolve()
            if target_dir is not None
            else (
                Path(sys.executable).resolve().parent
                if getattr(sys, "frozen", False)
                else p.parent / "portable_applied"
            )
        )
        relaunch_exe = dest / "SecureLocker.exe"
        helper_ps1 = p.parent / "apply_update.ps1"
        helper_ps1.write_text(
            "$pidToWait = $env:SLK_WAIT_PID\n"
            "if ($pidToWait) { try { Wait-Process -Id ([int]$pidToWait) -Timeout 30 -ErrorAction SilentlyContinue } catch {} }\n"
            "Copy-Item -Path (Join-Path $env:SLK_SRC '*') -Destination $env:SLK_DST -Recurse -Force\n"
            "if ($env:SLK_RELAUNCH -and (Test-Path $env:SLK_RELAUNCH)) { Start-Process -FilePath $env:SLK_RELAUNCH }\n",
            encoding="utf-8",
        )
        if launch_helper and os.name == "nt":
            env = os.environ.copy()
            env["SLK_WAIT_PID"] = str(os.getpid())
            env["SLK_SRC"] = str(source_bundle)
            env["SLK_DST"] = str(dest)
            env["SLK_RELAUNCH"] = str(relaunch_exe) if relaunch_exe.is_file() else ""
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
                subprocess, "CREATE_NEW_PROCESS_GROUP", 0
            )
            subprocess.Popen(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(helper_ps1)],
                env=env,
                creationflags=flags,
            )
        return {
            "mode": "portable_zip",
            "staging": str(source_bundle),
            "target_dir": str(dest),
            "helper_script": str(helper_ps1),
            "should_exit": True,
        }

    raise ValidationError(f"Unsupported update package extension: {p.suffix}")
