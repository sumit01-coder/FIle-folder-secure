"""Windows NTFS Delete-Guard ACLs (Deny Delete / Delete Child) for locked paths."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess
from typing import Any

_EVERYONE_SID = "*S-1-1-0"
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _run_icacls(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["icacls", *args],
        capture_output=True,
        text=True,
        check=False,
        creationflags=_CREATE_NO_WINDOW,
    )


def _set_readonly(path: Path, readonly: bool) -> None:
    if not path.exists():
        return
    try:
        os.chmod(path, stat.S_IREAD if readonly else (stat.S_IWRITE | stat.S_IREAD))
    except OSError:
        pass


def protect_locked_path(
    container_path: Path,
    folder_path: Path | None = None,
) -> dict[str, Any]:
    """Apply NTFS Deny-Delete ACL and read-only flag to container and optional folder."""
    if os.name != "nt":
        return {"applied": False, "reason": "NTFS ACLs are only supported on Windows."}

    results: list[str] = []
    if container_path.exists():
        _set_readonly(container_path, True)
        res = _run_icacls([str(container_path), "/deny", f"{_EVERYONE_SID}:(DE)"])
        if res.returncode != 0:
            _set_readonly(container_path, False)
            return {
                "applied": False,
                "reason": (res.stderr or res.stdout or "icacls deny failed").strip(),
            }
        results.append(str(container_path))

    if folder_path is not None and folder_path.is_dir():
        res_dir = _run_icacls([str(folder_path), "/deny", f"{_EVERYONE_SID}:(DE,DC)"])
        if res_dir.returncode != 0:
            # Roll back container deny if folder ACL failed (e.g. non-NTFS)
            _run_icacls([str(container_path), "/remove:d", _EVERYONE_SID])
            _set_readonly(container_path, False)
            return {
                "applied": False,
                "reason": (res_dir.stderr or res_dir.stdout or "icacls folder deny failed").strip(),
            }
        results.append(str(folder_path))

    return {"applied": bool(results), "protected_paths": results}


def unprotect_locked_path(
    container_path: Path,
    folder_path: Path | None = None,
) -> None:
    """Remove SecureLocker NTFS Deny-Delete ACEs and read-only flags after authentication."""
    if os.name != "nt":
        return

    if folder_path is not None and folder_path.exists():
        _run_icacls([str(folder_path), "/remove:d", _EVERYONE_SID])
        _set_readonly(folder_path, False)

    if container_path.exists():
        _run_icacls([str(container_path), "/remove:d", _EVERYONE_SID])
        _set_readonly(container_path, False)

    parent = folder_path or container_path.parent
    for aux_name in ("LOCKED_README.txt", "Open SecureLocker.lnk"):
        aux = parent / aux_name
        if aux.exists():
            _run_icacls([str(aux), "/remove:d", _EVERYONE_SID])
            _set_readonly(aux, False)


def has_delete_guard(path: Path) -> bool:
    """Return True if path currently carries an NTFS Deny ACE."""
    if os.name != "nt" or not path.exists():
        return False
    res = _run_icacls([str(path)])
    out_txt = (res.stdout or "") + (res.stderr or "")
    return res.returncode == 0 and "(DENY)" in out_txt.upper()
