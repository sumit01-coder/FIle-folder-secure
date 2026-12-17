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
import time
from typing import Any

from .constants import (
    BACKUP_MANIFEST_NAME,
    BACKUPS_DIR_NAME,
    CATALOG_EXT,
    CONTAINER_EXT,
    DEFAULT_BACKUP_RETENTION_DAYS,
    DEFAULT_UPDATE_MANIFEST_URL,
    MAX_BACKUP_RETENTION_DAYS,
    MIN_BACKUP_RETENTION_DAYS,
    SETTINGS_FILE_NAME,
    get_state_root,
)
from .exceptions import DpapiError
from .fs_guard import protect_locked_path, unprotect_locked_path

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


def utc_now_iso(timestamp: float | None = None) -> str:
    """Return UTC timestamp in ISO-8601 format."""
    dt = (
        datetime.now(timezone.utc)
        if timestamp is None
        else datetime.fromtimestamp(float(timestamp), timezone.utc)
    )
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_stream_copy(src: Path, dst: Path) -> tuple[str, int]:
    """Stream-copy a file atomically using flush + fsync + os.replace; return (sha256, size_bytes)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f".{dst.name}.{os.getpid()}.tmp")
    hasher = hashlib.sha256()
    total = 0
    try:
        with open(src, "rb") as src_f, open(tmp, "wb") as dst_f:
            while True:
                chunk = src_f.read(1024 * 1024)
                if not chunk:
                    break
                hasher.update(chunk)
                dst_f.write(chunk)
                total += len(chunk)
            dst_f.flush()
            os.fsync(dst_f.fileno())
        os.replace(tmp, dst)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    return hasher.hexdigest(), total


def compute_record_id(
    target_path: str | os.PathLike[str] | None, fallback_vault_id: str
) -> str:
    """Return a deterministic index/snapshot key per file or folder target."""
    raw = str(target_path or "").strip()
    if not raw:
        return fallback_vault_id
    try:
        norm = str(Path(raw).resolve()).lower()
    except OSError:
        norm = raw.lower()
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:12]
    return f"rec_{digest}"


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
        self.backup_manifest_path = self.backups_dir / BACKUP_MANIFEST_NAME
        self.index_path = self.root / "index.json"
        self.activity_path = self.root / "activity.json"
        self.settings_path = self.root / SETTINGS_FILE_NAME

    @staticmethod
    def _validate_vault_id(vault_id: str) -> str:
        safe_id = "".join(ch for ch in vault_id if ch.isalnum() or ch in ("-", "_"))
        if not safe_id or safe_id != vault_id:
            raise DpapiError(f"Invalid vault_id: {vault_id!r}")
        return safe_id

    def _vault_file(self, vault_id: str) -> Path:
        return self.vaults_dir / f"{self._validate_vault_id(vault_id)}.dpapi"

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
        record_id: str | None = None,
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
        """Create or update a per-target non-secret vault entry in index.json."""
        index = self.load_index()
        entry_key = self._validate_vault_id(record_id or vault_id)
        existing = index.get(entry_key, {})
        now = utc_now_iso()
        entry = {
            "record_id": entry_key,
            "vault_id": vault_id,
            "label": label or existing.get("label", entry_key),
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
        index[entry_key] = entry
        # Remove empty unattached 'paired' placeholder when a concrete target record now exists
        if (
            entry_key != vault_id
            and vault_id in index
            and not index[vault_id].get("target_path")
            and not index[vault_id].get("container_path")
            and index[vault_id].get("status") == "paired"
        ):
            index.pop(vault_id, None)
        self.save_index(index)

    def set_favorite(self, record_or_vault_id: str, favorite: bool) -> None:
        """Toggle favorite status for a vault record in index.json."""
        index = self.load_index()
        changed = False
        if record_or_vault_id in index:
            index[record_or_vault_id]["favorite"] = bool(favorite)
            index[record_or_vault_id]["updated_utc"] = utc_now_iso()
            changed = True
        else:
            for rec in index.values():
                if rec.get("vault_id") == record_or_vault_id:
                    rec["favorite"] = bool(favorite)
                    rec["updated_utc"] = utc_now_iso()
                    changed = True
        if changed:
            self.save_index(index)

    def remove_index_entry(self, record_or_vault_id: str) -> dict[str, Any] | None:
        """Remove a tracked record entry from index.json without touching files on disk."""
        index = self.load_index()
        target_key: str | None = None
        if record_or_vault_id in index:
            target_key = record_or_vault_id
        else:
            for key, rec in index.items():
                if (
                    rec.get("record_id") == record_or_vault_id
                    or rec.get("vault_id") == record_or_vault_id
                ):
                    target_key = key
                    break
        if target_key is None:
            return None
        removed = index.pop(target_key)
        self.save_index(index)
        return removed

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

    def load_backup_manifest(self) -> dict[str, Any]:
        """Load the non-secret snapshot backup manifest (contains zero file names)."""
        if not self.backup_manifest_path.is_file():
            return {"snapshots": {}}
        try:
            data = json.loads(self.backup_manifest_path.read_text(encoding="utf-8"))
        except Exception:
            return {"snapshots": {}}
        if not isinstance(data, dict) or not isinstance(data.get("snapshots"), dict):
            return {"snapshots": {}}
        return data

    def save_backup_manifest(self, manifest: dict[str, Any]) -> None:
        """Atomically persist backup manifest JSON."""
        raw = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        atomic_write_bytes(self.backup_manifest_path, raw)

    def _vault_backup_dir(self, vault_id: str) -> Path:
        return self.backups_dir / self._validate_vault_id(vault_id)

    def _protect_snapshot_artifacts(
        self, vault_dir: Path, snap_path: Path, catalog_path: Path
    ) -> bool:
        """Apply NTFS Deny-Delete on backup snapshot, its DPAPI catalog, and vault backup folder."""
        res1 = protect_locked_path(snap_path, folder_path=vault_dir)
        res2 = protect_locked_path(catalog_path)
        return bool(res1.get("applied", False) or res2.get("applied", False))

    def _unprotect_snapshot_artifacts(
        self,
        snap_path: Path | None,
        catalog_path: Path | None = None,
        vault_dir: Path | None = None,
    ) -> None:
        """Clear NTFS Deny-Delete flags so authorized operations can write/prune snapshots."""
        if vault_dir is not None and vault_dir.exists():
            unprotect_locked_path(vault_dir / "__folder__", folder_path=vault_dir)
        if snap_path is not None:
            unprotect_locked_path(snap_path)
        if catalog_path is not None:
            unprotect_locked_path(catalog_path)

    def _sync_vault_dir_protection(self, vault_id: str) -> None:
        """Keep per-vault backup folder protected iff any protected snapshot remains inside it."""
        vault_dir = self._vault_backup_dir(vault_id)
        if not vault_dir.exists():
            return
        manifest = self.load_backup_manifest()
        remaining = [
            rec
            for rec in manifest.get("snapshots", {}).values()
            if rec.get("vault_id") == vault_id and rec.get("protected")
        ]
        if remaining:
            first_snap = Path(remaining[0]["backup_path"])
            protect_locked_path(first_snap, folder_path=vault_dir)

    def unprotect_all_backups(self) -> None:
        """Remove NTFS Delete-Guard from backup snapshots and directories (used in test teardown)."""
        if not self.backups_dir.exists():
            return
        for vault_dir in list(self.backups_dir.iterdir()):
            if vault_dir.is_dir():
                for child in list(vault_dir.iterdir()):
                    if child.is_file():
                        unprotect_locked_path(child)
                unprotect_locked_path(vault_dir / "__folder__", folder_path=vault_dir)
            elif vault_dir.is_file():
                unprotect_locked_path(vault_dir)

    def get_backup_path(self, vault_id: str) -> Path:
        """Return latest active snapshot path for vault_id, falling back to legacy path."""
        safe_id = self._validate_vault_id(vault_id)
        snaps = self.list_snapshots(safe_id)
        for snap in snaps:
            bp = Path(snap.get("backup_path", ""))
            if bp.is_file():
                return bp
        return self.backups_dir / f"{safe_id}{CONTAINER_EXT}"

    def save_snapshot_backup(
        self,
        vault_id: str,
        container_path: Path,
        *,
        record_id: str = "",
        file_catalog: list[dict[str, Any]] | None = None,
        label: str = "",
        target_path: str = "",
        mode: str = "folder",
        entry_count: int = 0,
        retention_days: int = DEFAULT_BACKUP_RETENTION_DAYS,
        protect: bool = True,
        secondary_dir: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Save a timestamped encrypted backup snapshot + DPAPI-sealed file catalog with TTL."""
        safe_id = self._validate_vault_id(vault_id)
        rec_id = record_id or compute_record_id(target_path, safe_id)
        ts = time.time() if now is None else float(now)
        ttl_days = max(MIN_BACKUP_RETENTION_DAYS, min(MAX_BACKUP_RETENTION_DAYS, int(retention_days)))
        expires_epoch = ts + ttl_days * 86400.0

        vault_dir = self._vault_backup_dir(safe_id)
        vault_dir.mkdir(parents=True, exist_ok=True)
        # Clear folder Deny (DC) temporarily so atomic temp write + os.replace succeeds cleanly
        unprotect_locked_path(vault_dir / "__folder__", folder_path=vault_dir)

        tmp_probe = self.backups_dir / f".probe_{safe_id}_{os.getpid()}.tmp"
        sha256_hex, size_bytes = _atomic_stream_copy(container_path, tmp_probe)

        ts_compact = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        manifest = self.load_backup_manifest()
        existing_snaps = manifest.setdefault("snapshots", {})
        base_snap_id = f"{safe_id}__{ts_compact}_{sha256_hex[:8]}"
        snap_id = base_snap_id
        suffix = 2
        while snap_id in existing_snaps:
            snap_id = f"{base_snap_id}_{suffix}"
            suffix += 1

        file_stem = snap_id.split("__", 1)[1]
        snap_path = vault_dir / f"{file_stem}{CONTAINER_EXT}"
        catalog_path = vault_dir / f"{file_stem}{CATALOG_EXT}"

        try:
            os.replace(tmp_probe, snap_path)
        finally:
            if tmp_probe.exists():
                try:
                    tmp_probe.unlink()
                except OSError:
                    pass

        catalog_payload = json.dumps(file_catalog or [], separators=(",", ":")).encode("utf-8")
        cat_buf = bytearray(catalog_payload)
        try:
            if os.name == "nt":
                sealed_catalog = dpapi_protect(cat_buf, description=f"SecureLocker Catalog {safe_id}")
            else:
                sealed_catalog = bytes(cat_buf)
            atomic_write_bytes(catalog_path, sealed_catalog)
        finally:
            for idx in range(len(cat_buf)):
                cat_buf[idx] = 0

        mirror_path_str = ""
        clean_mirror = (secondary_dir or "").strip()
        if clean_mirror:
            mirror_root = Path(clean_mirror) / safe_id
            mirror_dst = mirror_root / snap_path.name
            unprotect_locked_path(mirror_root / "__folder__", folder_path=mirror_root)
            _atomic_stream_copy(snap_path, mirror_dst)
            if protect:
                protect_locked_path(mirror_dst, folder_path=mirror_root)
            mirror_path_str = str(mirror_dst)

        guard_applied = False
        if protect:
            guard_applied = self._protect_snapshot_artifacts(vault_dir, snap_path, catalog_path)
        else:
            self._sync_vault_dir_protection(safe_id)

        record = {
            "snapshot_id": snap_id,
            "vault_id": safe_id,
            "record_id": rec_id,
            "label": label or safe_id,
            "target_path": target_path,
            "mode": mode,
            "entry_count": int(entry_count),
            "size_bytes": int(size_bytes),
            "sha256": sha256_hex,
            "created_utc": utc_now_iso(ts),
            "created_epoch": ts,
            "expires_utc": utc_now_iso(expires_epoch),
            "expires_epoch": expires_epoch,
            "retention_days": ttl_days,
            "backup_path": str(snap_path),
            "catalog_path": str(catalog_path),
            "mirror_path": mirror_path_str,
            "protected": guard_applied,
            "recovered_entries": {},
        }
        existing_snaps[snap_id] = record
        self.save_backup_manifest(manifest)
        return dict(record)

    def mark_snapshot_entries_recovered(
        self,
        *,
        snapshot_id: str | None = None,
        record_id: str | None = None,
        vault_id: str | None = None,
        rel_paths: set[str] | list[str] | None = None,
        restored_to: str = "",
        now: float | None = None,
    ) -> int:
        """Record recovered paths inside snapshot manifest so recovered items exit active Deleted queue."""
        manifest = self.load_backup_manifest()
        snaps = manifest.get("snapshots", {})
        ts = time.time() if now is None else float(now)
        rec_ts = utc_now_iso(ts)
        updated = 0
        norm_targets = {str(p).replace("\\", "/").strip("/") for p in rel_paths} if rel_paths is not None else None

        for sid, rec in snaps.items():
            if snapshot_id is not None and sid != snapshot_id:
                continue
            if record_id is not None:
                snap_rec_id = str(rec.get("record_id") or compute_record_id(rec.get("target_path", ""), str(rec.get("vault_id", ""))))
                if snap_rec_id != record_id:
                    continue
            if vault_id is not None and str(rec.get("vault_id", "")) != vault_id:
                continue

            recovered = rec.setdefault("recovered_entries", {})
            if norm_targets is not None:
                paths_to_mark = list(norm_targets)
            else:
                cat = self.load_snapshot_catalog(sid)
                paths_to_mark = [
                    str(e.get("rel_path", "")).replace("\\", "/").strip("/")
                    for e in cat
                    if not e.get("is_dir") and e.get("rel_path")
                ]
            for rel in paths_to_mark:
                if rel:
                    recovered[rel] = {
                        "recovered_utc": rec_ts,
                        "restored_to": restored_to,
                    }
                    updated += 1
        if updated:
            self.save_backup_manifest(manifest)
        return updated

    def load_snapshot_catalog(self, snapshot_id: str) -> list[dict[str, Any]]:
        """Decrypt the DPAPI-protected file catalog for snapshot_id in memory."""
        manifest = self.load_backup_manifest()
        rec = manifest.get("snapshots", {}).get(snapshot_id)
        if not rec:
            return []
        cat_path = Path(rec.get("catalog_path", ""))
        if not cat_path.is_file():
            return []
        raw = cat_path.read_bytes()
        if os.name == "nt":
            pt_buf = dpapi_unprotect(raw)
        else:
            pt_buf = bytearray(raw)
        try:
            data = json.loads(bytes(pt_buf).decode("utf-8"))
        finally:
            for idx in range(len(pt_buf)):
                pt_buf[idx] = 0
        return data if isinstance(data, list) else []

    def list_snapshots(
        self, vault_id: str | None = None, *, record_id: str | None = None, now: float | None = None
    ) -> list[dict[str, Any]]:
        """Return backup snapshots newest-first with live days_remaining & presence flags."""
        ts = time.time() if now is None else float(now)
        manifest = self.load_backup_manifest()
        items: list[dict[str, Any]] = []
        for _snap_id, rec in manifest.get("snapshots", {}).items():
            if vault_id is not None and rec.get("vault_id") != vault_id:
                continue
            snap_rec_id = str(
                rec.get("record_id")
                or compute_record_id(rec.get("target_path", ""), str(rec.get("vault_id", "")))
            )
            if record_id is not None and snap_rec_id != record_id:
                continue
            item = dict(rec)
            item.setdefault("record_id", snap_rec_id)
            exp = float(item.get("expires_epoch", 0.0))
            secs_left = max(0.0, exp - ts)
            item["days_remaining"] = int((secs_left + 86399) // 86400) if secs_left > 0 else 0
            item["expired"] = ts >= exp
            bp = item.get("backup_path", "")
            mp = item.get("mirror_path", "")
            item["file_exists"] = bool(bp and Path(bp).is_file())
            item["mirror_exists"] = bool(mp and Path(mp).is_file())
            items.append(item)
        items.sort(key=lambda r: float(r.get("created_epoch", 0.0)), reverse=True)
        return items

    def _delete_snapshot_record(self, rec: dict[str, Any]) -> None:
        """Unprotect and remove on-disk snapshot, DPAPI catalog, and optional mirror copy."""
        vault_id = str(rec.get("vault_id", ""))
        vault_dir = self._vault_backup_dir(vault_id) if vault_id else None
        bp = Path(rec["backup_path"]) if rec.get("backup_path") else None
        cp = Path(rec["catalog_path"]) if rec.get("catalog_path") else None
        self._unprotect_snapshot_artifacts(bp, cp, vault_dir)
        for path_obj in (bp, cp):
            if path_obj is not None and path_obj.is_file():
                try:
                    path_obj.unlink()
                except OSError:
                    pass
        mp_str = rec.get("mirror_path", "")
        if mp_str:
            mp = Path(mp_str)
            self._unprotect_snapshot_artifacts(mp, None, mp.parent)
            if mp.is_file():
                try:
                    mp.unlink()
                except OSError:
                    pass
            try:
                if mp.parent.is_dir() and not any(mp.parent.iterdir()):
                    mp.parent.rmdir()
            except OSError:
                pass
        if vault_dir is not None and vault_dir.is_dir():
            try:
                if not any(vault_dir.iterdir()):
                    vault_dir.rmdir()
            except OSError:
                pass

    def prune_expired_backups(self, now: float | None = None) -> list[str]:
        """Automatically unprotect and delete snapshots whose 15-day retention has expired."""
        ts = time.time() if now is None else float(now)
        manifest = self.load_backup_manifest()
        snaps = manifest.get("snapshots", {})
        expired_ids = [
            sid for sid, rec in snaps.items() if ts >= float(rec.get("expires_epoch", 0.0))
        ]
        if not expired_ids:
            return []
        affected_vaults: set[str] = set()
        for sid in expired_ids:
            rec = snaps.pop(sid)
            if rec.get("vault_id"):
                affected_vaults.add(str(rec["vault_id"]))
            self._delete_snapshot_record(rec)
        self.save_backup_manifest(manifest)
        for vid in affected_vaults:
            self._sync_vault_dir_protection(vid)
        return expired_ids

    def update_snapshot_container_metadata(
        self, snapshot_id: str, *, sha256_hex: str, size_bytes: int
    ) -> bool:
        """Update stored SHA-256 and size for a backup snapshot after header rotation."""
        manifest = self.load_backup_manifest()
        rec = manifest.get("snapshots", {}).get(snapshot_id)
        if not isinstance(rec, dict):
            return False
        rec["sha256"] = sha256_hex
        rec["size_bytes"] = int(size_bytes)
        self.save_backup_manifest(manifest)
        return True

    def purge_snapshot(self, snapshot_id: str) -> bool:
        """Delete one snapshot and its DPAPI catalog (caller must enforce 2FA first)."""
        manifest = self.load_backup_manifest()
        snaps = manifest.get("snapshots", {})
        rec = snaps.pop(snapshot_id, None)
        if rec is None:
            return False
        self._delete_snapshot_record(rec)
        self.save_backup_manifest(manifest)
        if rec.get("vault_id"):
            self._sync_vault_dir_protection(str(rec["vault_id"]))
        return True

    def save_shadow_backup(self, vault_id: str, container_path: Path) -> tuple[Path, str]:
        """Legacy helper: atomically stream-copy container to %LOCALAPPDATA% backups dir."""
        safe_id = self._validate_vault_id(vault_id)
        dst = self.backups_dir / f"{safe_id}{CONTAINER_EXT}"
        unprotect_locked_path(dst)
        sha_hex, _ = _atomic_stream_copy(container_path, dst)
        return dst, sha_hex

    def remove_shadow_backup(self, vault_id: str, *, record_id: str | None = None) -> None:
        """Delete stored backup snapshots for vault_id (or a specific record_id) when retention is off."""
        try:
            safe_id = self._validate_vault_id(vault_id)
        except DpapiError:
            return
        if record_id is None:
            legacy = self.backups_dir / f"{safe_id}{CONTAINER_EXT}"
            if legacy.is_file():
                unprotect_locked_path(legacy)
                try:
                    legacy.unlink()
                except OSError:
                    pass
        manifest = self.load_backup_manifest()
        snaps = manifest.get("snapshots", {})
        matching = []
        for sid, rec in snaps.items():
            if rec.get("vault_id") != safe_id:
                continue
            snap_rec_id = str(
                rec.get("record_id") or compute_record_id(rec.get("target_path", ""), safe_id)
            )
            if record_id is not None and snap_rec_id != record_id:
                continue
            matching.append(sid)
        for sid in matching:
            rec = snaps.pop(sid)
            self._delete_snapshot_record(rec)
        if matching:
            self.save_backup_manifest(manifest)

    def load_settings(self) -> dict[str, Any]:
        """Load persistent non-secret UI/protection settings."""
        defaults = {
            "enable_delete_guard": True,
            "enable_shadow_backup": True,
            "keep_backup_after_unlock": True,
            "backup_retention_days": DEFAULT_BACKUP_RETENTION_DAYS,
            "protect_backup_snapshots": True,
            "secondary_backup_dir": "",
            "minimize_to_tray": False,
            "auto_check_updates": False,
            "update_manifest_url": DEFAULT_UPDATE_MANIFEST_URL,
            "last_update_check_epoch": 0.0,
            "last_seen_app_version": "",
            "timeline_tz": "system",
            "theme": "light",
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

    def find_entry_for_path(self, path: Path) -> tuple[str, dict[str, Any]] | None:
        """Find matching (record_id, entry_dict) in index.json for a target or container path."""
        try:
            resolved = str(path.resolve()).lower()
        except OSError:
            resolved = str(path).lower()

        index = self.load_index()
        for entry_key, entry in index.items():
            for key in ("target_path", "container_path"):
                candidate = entry.get(key, "")
                if candidate and candidate.lower() == resolved:
                    return entry_key, entry
        return None

    def find_vault_for_path(self, path: Path) -> str | None:
        """Find matching cryptographic vault_id in index.json for a target or container path."""
        match = self.find_entry_for_path(path)
        if match is None:
            return None
        entry_key, entry = match
        return str(entry.get("vault_id") or entry_key)
