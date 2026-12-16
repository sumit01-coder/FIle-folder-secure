"""Windows DPAPI bindings and out-of-folder encrypted vault state storage."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
from typing import Any

from .constants import BACKUPS_DIR_NAME, CONTAINER_EXT, SETTINGS_FILE_NAME, get_state_root
from .exceptions import DpapiError

CRYPTPROTECT_UI_FORBIDDEN = 0x01


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _get_win32_apis():
    if os.name != "nt":
        raise DpapiError("Windows DPAPI is only available on Windows hosts.")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL

    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    return crypt32, kernel32


def dpapi_protect(plaintext: bytes | bytearray, description: str = "SecureLocker") -> bytes:
    """Encrypt bytes with Windows DPAPI bound to the current user SID."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext must be bytes or bytearray")
    crypt32, kernel32 = _get_win32_apis()

    raw = bytes(plaintext)
    if raw:
        buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
        blob_in = _DATA_BLOB(len(raw), buf)
    else:
        buf = (ctypes.c_ubyte * 1)()
        blob_in = _DATA_BLOB(0, buf)

    blob_out = _DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        description,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise DpapiError(f"CryptProtectData failed with Win32 error {err}.")
    try:
        return bytes(ctypes.string_at(blob_out.pbData, blob_out.cbData))
    finally:
        if blob_out.pbData:
            kernel32.LocalFree(blob_out.pbData)


def dpapi_unprotect(ciphertext: bytes) -> bytearray:
    """Decrypt bytes previously protected with Windows DPAPI."""
    if not ciphertext:
        raise DpapiError("DPAPI ciphertext is empty.")
    crypt32, kernel32 = _get_win32_apis()

    buf = (ctypes.c_ubyte * len(ciphertext)).from_buffer_copy(ciphertext)
    blob_in = _DATA_BLOB(len(ciphertext), buf)
    blob_out = _DATA_BLOB()
    descr = wintypes.LPWSTR()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(blob_in),
        ctypes.byref(descr),
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise DpapiError(f"CryptUnprotectData failed with Win32 error {err}.")
    try:
        return bytearray(ctypes.string_at(blob_out.pbData, blob_out.cbData))
    finally:
        if descr:
            kernel32.LocalFree(descr)
        if blob_out.pbData:
            kernel32.LocalFree(blob_out.pbData)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically write bytes to disk using flush, fsync, and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    try:
        with open(tmp_path, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class VaultSecretState:
    """Secret per-vault state stored strictly inside DPAPI-sealed files."""

    vault_id: str
    totp_secret_b32: str
    vault_pepper_b64: str
    passphrase_hmac_b64: str
    passphrase_salt_b64: str
    recovery_wrap: dict[str, Any]
    last_matched_step: int = -1
    failed_attempts: int = 0
    lockout_until_utc: float = 0.0
    created_utc: str = ""
    label: str = ""


class VaultStateStore:
    """Manages DPAPI-protected per-vault secrets and non-secret index outside locked paths."""

    def __init__(self, state_root: str | os.PathLike[str] | None = None) -> None:
        self.root = get_state_root(state_root)
        self.vaults_dir = self.root / "vaults"
        self.backups_dir = self.root / BACKUPS_DIR_NAME
        self.index_path = self.root / "index.json"
        self.activity_path = self.root / "activity.json"
        self.settings_path = self.root / SETTINGS_FILE_NAME

    def _vault_file(self, vault_id: str) -> Path:
        safe_id = "".join(ch for ch in vault_id if ch.isalnum() or ch in ("-", "_"))
        if not safe_id or safe_id != vault_id:
            raise DpapiError(f"Invalid vault_id: {vault_id!r}")
        return self.vaults_dir / f"{safe_id}.dpapi"

    def save_secret_state(self, state: VaultSecretState) -> None:
        """Seal and atomically persist secret vault state via Windows DPAPI."""
        payload = json.dumps(asdict(state), separators=(",", ":"), sort_keys=True).encode("utf-8")
        buf = bytearray(payload)
        try:
            sealed = dpapi_protect(buf, description=f"SecureLocker:{state.vault_id}")
        finally:
            for i in range(len(buf)):
                buf[i] = 0
        atomic_write_bytes(self._vault_file(state.vault_id), sealed)

    def load_secret_state(self, vault_id: str) -> VaultSecretState:
        """Load and unseal secret vault state from Windows DPAPI."""
        path = self._vault_file(vault_id)
        if not path.is_file():
            raise DpapiError(
                f"No DPAPI auth state found for vault '{vault_id}' in {self.vaults_dir}. "
                "Use recovery mode with your Emergency Recovery Key if this OS profile was wiped."
            )
        sealed = path.read_bytes()
        unsealed = dpapi_unprotect(sealed)
        try:
            data = json.loads(unsealed.decode("utf-8"))
        except Exception as exc:
            raise DpapiError("Corrupted DPAPI vault state payload.") from exc
        finally:
            for i in range(len(unsealed)):
                unsealed[i] = 0

        return VaultSecretState(
            vault_id=data["vault_id"],
            totp_secret_b32=data["totp_secret_b32"],
            vault_pepper_b64=data["vault_pepper_b64"],
            passphrase_hmac_b64=data["passphrase_hmac_b64"],
            passphrase_salt_b64=data["passphrase_salt_b64"],
            recovery_wrap=data["recovery_wrap"],
            last_matched_step=int(data.get("last_matched_step", -1)),
            failed_attempts=int(data.get("failed_attempts", 0)),
            lockout_until_utc=float(data.get("lockout_until_utc", 0.0)),
            created_utc=str(data.get("created_utc", "")),
            label=str(data.get("label", "")),
        )

    def has_secret_state(self, vault_id: str) -> bool:
        try:
            return self._vault_file(vault_id).is_file()
        except DpapiError:
            return False

    def load_index(self) -> dict[str, dict[str, Any]]:
        """Load the non-secret vault index."""
        if not self.index_path.is_file():
            return {}
        try:
            data = json.loads(self.index_path.read_text(encoding="utf-8"))
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}

    def save_index(self, index: dict[str, dict[str, Any]]) -> None:
        """Atomically persist the non-secret vault index."""
        raw = json.dumps(index, indent=2, sort_keys=True).encode("utf-8")
        atomic_write_bytes(self.index_path, raw)

    def upsert_index_entry(
        self,
        vault_id: str,
        *,
        label: str,
        target_path: str | None = None,
        mode: str | None = None,
        container_path: str | None = None,
        status: str | None = None,
        entry_count: int | None = None,
        size_bytes: int | None = None,
        favorite: bool | None = None,
        last_verified_utc: str | None = None,
        delete_guard: bool | None = None,
        backup_path: str | None = None,
        backup_sha256: str | None = None,
    ) -> None:
        """Create or update a non-secret vault entry in index.json."""
        index = self.load_index()
        existing = index.get(vault_id, {})
        now = utc_now_iso()
        entry = {
            "vault_id": vault_id,
            "label": label or existing.get("label", vault_id),
            "target_path": target_path if target_path is not None else existing.get("target_path", ""),
            "mode": mode if mode is not None else existing.get("mode", ""),
            "container_path": (
                container_path if container_path is not None else existing.get("container_path", "")
            ),
            "status": status if status is not None else existing.get("status", "paired"),
            "entry_count": (
                entry_count if entry_count is not None else existing.get("entry_count", 0)
            ),
            "size_bytes": (
                size_bytes if size_bytes is not None else existing.get("size_bytes", 0)
            ),
            "favorite": bool(favorite if favorite is not None else existing.get("favorite", False)),
            "last_verified_utc": (
                last_verified_utc
                if last_verified_utc is not None
                else existing.get("last_verified_utc", "")
            ),
            "delete_guard": bool(
                delete_guard if delete_guard is not None else existing.get("delete_guard", False)
            ),
            "backup_path": (
                backup_path if backup_path is not None else existing.get("backup_path", "")
            ),
            "backup_sha256": (
                backup_sha256 if backup_sha256 is not None else existing.get("backup_sha256", "")
            ),
            "created_utc": existing.get("created_utc", now),
            "updated_utc": now,
        }
        index[vault_id] = entry
        self.save_index(index)

    def set_favorite(self, vault_id: str, favorite: bool) -> None:
        """Toggle favorite status for a vault in index.json."""
        index = self.load_index()
        if vault_id in index:
            index[vault_id]["favorite"] = bool(favorite)
            index[vault_id]["updated_utc"] = utc_now_iso()
            self.save_index(index)

    def load_activity(self) -> list[dict[str, str]]:
        """Load recent non-secret vault activity entries."""
        if not self.activity_path.is_file():
            return []
        try:
            data = json.loads(self.activity_path.read_text(encoding="utf-8"))
        except Exception:
            return []
        return data if isinstance(data, list) else []

    def append_activity(self, action: str, target_label: str, detail: str) -> None:
        """Append a non-secret audit log entry (capped at 100 entries)."""
        items = self.load_activity()
        items.insert(
            0,
            {
                "timestamp": utc_now_iso(),
                "action": action,
                "label": target_label,
                "detail": detail,
            },
        )
        raw = json.dumps(items[:100], indent=2).encode("utf-8")
        atomic_write_bytes(self.activity_path, raw)

    def get_backup_path(self, vault_id: str) -> Path:
        """Return the out-of-folder shadow backup container path for vault_id."""
        safe_id = "".join(ch for ch in vault_id if ch.isalnum() or ch in ("-", "_"))
        if not safe_id or safe_id != vault_id:
            raise DpapiError(f"Invalid vault_id: {vault_id!r}")
        return self.backups_dir / f"{safe_id}{CONTAINER_EXT}"

    def save_shadow_backup(self, vault_id: str, container_path: Path) -> tuple[Path, str]:
        """Atomically stream-copy encrypted container to %LOCALAPPDATA% backups dir."""
        dst = self.get_backup_path(vault_id)
        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp = dst.with_name(f".{dst.name}.{os.getpid()}.tmp")
        hasher = hashlib.sha256()
        try:
            with open(container_path, "rb") as src_f, open(tmp, "wb") as dst_f:
                while True:
                    chunk = src_f.read(1024 * 1024)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    dst_f.write(chunk)
                dst_f.flush()
                os.fsync(dst_f.fileno())
            os.replace(tmp, dst)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
        return dst, hasher.hexdigest()

    def remove_shadow_backup(self, vault_id: str) -> None:
        """Delete shadow backup container when a vault is cleanly unlocked."""
        try:
            bp = self.get_backup_path(vault_id)
        except DpapiError:
            return
        if bp.is_file():
            try:
                bp.unlink()
            except OSError:
                pass

    def load_settings(self) -> dict[str, Any]:
        """Load persistent non-secret UI/protection settings."""
        defaults = {
            "enable_delete_guard": True,
            "enable_shadow_backup": True,
            "keep_backup_after_unlock": False,
        }
        if not self.settings_path.is_file():
            return defaults
        try:
            data = json.loads(self.settings_path.read_text(encoding="utf-8"))
        except Exception:
            return defaults
        if not isinstance(data, dict):
            return defaults
        for k, v in defaults.items():
            data.setdefault(k, v)
        return data

    def save_settings(self, settings: dict[str, Any]) -> None:
        """Atomically persist UI/protection settings."""
        raw = json.dumps(settings, indent=2, sort_keys=True).encode("utf-8")
        atomic_write_bytes(self.settings_path, raw)

    def find_vault_for_path(self, path: Path) -> str | None:
        """Find a matching vault_id in index.json for a target or container path."""
        try:
            resolved = str(path.resolve()).lower()
        except OSError:
            resolved = str(path).lower()

        index = self.load_index()
        for vault_id, entry in index.items():
            for key in ("target_path", "container_path"):
                candidate = entry.get(key, "")
                if candidate and candidate.lower() == resolved:
                    return vault_id
        return None
