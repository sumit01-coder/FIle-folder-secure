"""HTTPS application update check and SHA-256 verified installer download."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
from typing import Any, Callable
from urllib.parse import urlparse
import urllib.request

from .constants import APP_VERSION, DEFAULT_UPDATE_MANIFEST_URL, UPDATE_CHECK_TIMEOUT_SEC
from .dpapi import utc_now_iso
from .exceptions import TamperError, ValidationError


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


def check_for_updates(
    current_version: str = APP_VERSION,
    manifest_url: str | None = None,
    timeout: int = UPDATE_CHECK_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Fetch release update-manifest.json over TLS and compare with current_version."""
    url = _validate_update_url(manifest_url or DEFAULT_UPDATE_MANIFEST_URL)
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

    if not isinstance(data, dict) or "version" not in data:
        raise ValidationError("Update manifest is missing required 'version' field.")

    latest = str(data.get("version", "")).strip()
    dl_url = str(data.get("download_url", "")).strip()
    if dl_url:
        _validate_update_url(dl_url)
    expected_sha = str(data.get("sha256", "")).strip().lower()
    if expected_sha and (len(expected_sha) != 64 or any(c not in "0123456789abcdef" for c in expected_sha)):
        raise ValidationError("Update manifest contains malformed 'sha256' digest.")

    return {
        "checked_utc": utc_now_iso(),
        "current_version": current_version,
        "latest_version": latest,
        "update_available": is_newer_version(latest, current_version),
        "published_utc": str(data.get("published_utc", "")),
        "release_notes": str(data.get("release_notes", "")),
        "download_url": dl_url,
        "sha256": expected_sha,
        "size_bytes": int(data.get("size_bytes", 0) or 0),
        "manifest_url": url,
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


def launch_verified_installer(installer_path: Path) -> None:
    """Launch a SHA-256-verified Windows update installer asynchronously."""
    p = Path(installer_path).resolve()
    if not p.is_file():
        raise ValidationError(f"Installer file not found: {p}")
    if p.suffix.lower() not in (".exe", ".msi"):
        raise ValidationError(f"Unsupported installer extension: {p.suffix}")

    if p.suffix.lower() == ".msi":
        cmd = ["msiexec", "/i", str(p)]
    else:
        cmd = [str(p)]
    flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    subprocess.Popen(cmd, creationflags=flags)
