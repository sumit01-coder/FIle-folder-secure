"""High-level VaultEngine orchestrating init, lock, unlock, verify, recover, and status."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import time
from typing import Any
import uuid

from cryptography.exceptions import InvalidTag

from .archive import (
    read_container_header,
    seal_target_to_container,
    unseal_container_to_dest,
    verify_container_with_dek,
)
from .constants import (
    CONTAINER_EXT,
    DEFAULT_BACKUP_RETENTION_DAYS,
    KEY_LEN,
    SALT_LEN,
    TOTP_ISSUER,
)
from .crypto_core import (
    build_otpauth_uri,
    check_lockout,
    compute_next_lockout,
    compute_passphrase_hmac,
    derive_dek,
    derive_pass_key,
    generate_recovery_key_and_wrap,
    generate_totp_secret,
    unwrap_vault_pepper,
    validate_passphrase,
    verify_passphrase_hmac,
    verify_totp_code,
    zero_bytearray,
)
from .dpapi import VaultSecretState, VaultStateStore, utc_now_iso
from .exceptions import (
    AuthenticationError,
    DpapiError,
    TamperError,
    ValidationError,
)
from .fs_guard import protect_locked_path, unprotect_locked_path
from .shortcuts import write_locked_folder_artifacts


@dataclass
class PendingPairing:
    """In-memory pairing session before the user confirms a live 6-digit OTP."""

    vault_id: str
    label: str
    account_name: str
    totp_secret_b32: str
    otpauth_uri: str
    target_path: str
    mode: str
    vault_pepper_b64: str
    passphrase_hmac_b64: str
    passphrase_salt_b64: str
    recovery_key: str
    recovery_wrap: dict[str, Any]


@dataclass
class PendingRecovery:
    """In-memory recovery session after recovery key + passphrase are verified."""

    vault_id: str
    container_path: Path
    label: str
    totp_secret_b32: str
    otpauth_uri: str
    vault_pepper_b64: str
    passphrase_hmac_b64: str
    passphrase_salt_b64: str
    recovery_wrap: dict[str, Any]


class VaultEngine:
    """Main entry point used by both CLI and Tkinter GUI (in-process, no CLI secret args)."""

    def __init__(self, state_root: str | os.PathLike[str] | None = None) -> None:
        self.store = VaultStateStore(state_root)

    def begin_pairing(
        self,
        *,
        passphrase: str,
        target_path: str | os.PathLike[str] | None = None,
        label: str | None = None,
    ) -> PendingPairing:
        """Step 1 of 2FA pairing: generate TOTP secret, otpauth URI, and recovery wrap."""
        pass_buf = validate_passphrase(passphrase)
        resolved_target = ""
        mode = ""
        default_label = "Default Vault"

        if target_path is not None and str(target_path).strip():
            p = Path(target_path).resolve()
            if p.is_file():
                mode = "file"
            elif p.is_dir():
                mode = "folder"
            elif p.exists():
                raise ValidationError(f"Unsupported target type: {p}")
            else:
                mode = "folder"
            resolved_target = str(p)
            default_label = p.name or str(p)

        clean_label = (label or "").strip() or default_label
        vault_id = f"vlt_{uuid.uuid4().hex[:12]}"
        account_name = f"{clean_label} ({vault_id[-6:]})"

        totp_secret = generate_totp_secret()
        otpauth_uri = build_otpauth_uri(totp_secret, account_name=account_name, issuer=TOTP_ISSUER)

        vault_pepper = bytearray(os.urandom(KEY_LEN))
        pass_salt = os.urandom(SALT_LEN)
        pass_key: bytearray | None = None
        try:
            pass_key = derive_pass_key(pass_buf, pass_salt)
            pass_hmac = compute_passphrase_hmac(vault_pepper, pass_key)
            recovery_key, recovery_wrap = generate_recovery_key_and_wrap(vault_pepper, vault_id)
            pepper_b64 = base64.b64encode(bytes(vault_pepper)).decode("ascii")
        finally:
            zero_bytearray(pass_buf)
            zero_bytearray(pass_key)
            zero_bytearray(vault_pepper)

        return PendingPairing(
            vault_id=vault_id,
            label=clean_label,
            account_name=account_name,
            totp_secret_b32=totp_secret,
            otpauth_uri=otpauth_uri,
            target_path=resolved_target,
            mode=mode,
            vault_pepper_b64=pepper_b64,
            passphrase_hmac_b64=pass_hmac,
            passphrase_salt_b64=base64.b64encode(pass_salt).decode("ascii"),
            recovery_key=recovery_key,
            recovery_wrap=recovery_wrap,
        )

    def complete_pairing(
        self,
        pending: PendingPairing,
        otp_code: str,
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Step 2 of 2FA pairing: verify live 6-digit OTP and seal DPAPI state."""
        ok, matched_step = verify_totp_code(
            pending.totp_secret_b32, otp_code, last_matched_step=-1, now=now
        )
        if not ok:
            raise AuthenticationError(
                "Invalid 6-digit Google Authenticator code. Check device clock and try again."
            )

        state = VaultSecretState(
            vault_id=pending.vault_id,
            totp_secret_b32=pending.totp_secret_b32,
            vault_pepper_b64=pending.vault_pepper_b64,
            passphrase_hmac_b64=pending.passphrase_hmac_b64,
            passphrase_salt_b64=pending.passphrase_salt_b64,
            recovery_wrap=pending.recovery_wrap,
            last_matched_step=matched_step,
            failed_attempts=0,
            lockout_until_utc=0.0,
            created_utc=utc_now_iso(),
            label=pending.label,
        )
        self.store.save_secret_state(state)
        self.store.upsert_index_entry(
            pending.vault_id,
            label=pending.label,
            target_path=pending.target_path,
            mode=pending.mode,
            status="paired",
        )
        self.store.append_activity(
            "Pair 2FA", pending.label, f"Paired authenticator ({pending.vault_id})"
        )
        return {
            "vault_id": pending.vault_id,
            "label": pending.label,
            "recovery_key": pending.recovery_key,
        }

    def resolve_vault_id(self, target_or_container: Path, explicit_vault_id: str | None = None) -> str:
        """Resolve vault_id explicitly, from container header, or from index.json."""
        if explicit_vault_id:
            return explicit_vault_id
        if target_or_container.is_file() and target_or_container.name.endswith(CONTAINER_EXT):
            header, _, _ = read_container_header(target_or_container)
            return str(header["vault_id"])
        found = self.store.find_vault_for_path(target_or_container)
        if found:
            return found
        index = self.store.load_index()
        if len(index) == 1:
            return next(iter(index.keys()))
        raise ValidationError(
            "No paired vault matched this target. Pair a vault first ('init') or specify --vault-id."
        )

    def lock(
        self,
        target_path: str | os.PathLike[str],
        *,
        passphrase: str,
        vault_id: str | None = None,
        out_path: str | os.PathLike[str] | None = None,
        keep_plaintext: bool = False,
        create_folder_artifacts: bool = True,
        enable_delete_guard: bool | None = None,
        enable_shadow_backup: bool | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Lock a single file or entire folder into a verified VLSVLT01 container."""
        target = Path(target_path).resolve()
        if not target.exists():
            raise ValidationError(f"Target does not exist: {target}")
        if target.name.endswith(CONTAINER_EXT):
            raise ValidationError(f"Target is already a vault container: {target}")

        pass_buf = validate_passphrase(passphrase)
        vid = self.resolve_vault_id(target, vault_id)
        state = self.store.load_secret_state(vid)
        ts = time.time() if now is None else float(now)
        check_lockout(state.lockout_until_utc, now=ts)

        pepper_buf = bytearray(base64.b64decode(state.vault_pepper_b64.encode("ascii")))
        pass_salt = base64.b64decode(state.passphrase_salt_b64.encode("ascii"))
        pass_key_check: bytearray | None = None
        pass_key_kdf: bytearray | None = None
        dek: bytearray | None = None

        try:
            pass_key_check = derive_pass_key(pass_buf, pass_salt)
            if not verify_passphrase_hmac(pepper_buf, pass_key_check, state.passphrase_hmac_b64):
                self._record_failure(state, now=ts)
                raise AuthenticationError("Incorrect master passphrase for this vault.")

            if state.failed_attempts != 0 or state.lockout_until_utc != 0.0:
                state.failed_attempts = 0
                state.lockout_until_utc = 0.0
                self.store.save_secret_state(state)

            if out_path is not None:
                container_path = Path(out_path).resolve()
            elif target.is_file():
                container_path = target.with_name(target.name + CONTAINER_EXT)
            else:
                container_path = target / f"vault{CONTAINER_EXT}"

            kdf_salt = os.urandom(SALT_LEN)
            pass_key_kdf = derive_pass_key(pass_buf, kdf_salt)
            dek = derive_dek(pass_key_kdf, pepper_buf, kdf_salt, vid)

            header = seal_target_to_container(
                target_path=target,
                container_path=container_path,
                vault_id=vid,
                kdf_salt=kdf_salt,
                dek=dek,
                recovery_wrap=state.recovery_wrap,
                keep_plaintext=keep_plaintext,
            )
            file_catalog = header.pop("_file_catalog", [])

            if target.is_dir() and container_path.parent == target and create_folder_artifacts:
                write_locked_folder_artifacts(
                    target,
                    container_path,
                    vault_id=vid,
                    create_shortcut=True,
                    state_root=self.store.root,
                )

            self.store.prune_expired_backups(now=ts)
            settings = self.store.load_settings()
            use_backup = (
                bool(settings.get("enable_shadow_backup", True))
                if enable_shadow_backup is None
                else bool(enable_shadow_backup)
            )
            use_guard = (
                bool(settings.get("enable_delete_guard", True))
                if enable_delete_guard is None
                else bool(enable_delete_guard)
            )

            backup_path_str = ""
            backup_sha = ""
            snapshot_id = ""
            if use_backup:
                snap = self.store.save_snapshot_backup(
                    vid,
                    container_path,
                    file_catalog=file_catalog,
                    label=state.label or target.name,
                    target_path=str(target),
                    mode="file" if target.is_file() else "folder",
                    entry_count=int(header["entry_count"]),
                    retention_days=int(
                        settings.get("backup_retention_days", DEFAULT_BACKUP_RETENTION_DAYS)
                    ),
                    protect=bool(settings.get("protect_backup_snapshots", True)),
                    secondary_dir=str(settings.get("secondary_backup_dir", "")),
                    now=ts,
                )
                backup_path_str = snap["backup_path"]
                backup_sha = snap["sha256"]
                snapshot_id = snap["snapshot_id"]

            guard_applied = False
            if use_guard:
                folder_for_guard = (
                    target if (target.is_dir() and container_path.parent == target) else None
                )
                guard_res = protect_locked_path(container_path, folder_path=folder_for_guard)
                guard_applied = bool(guard_res.get("applied", False))

            container_size = container_path.stat().st_size if container_path.is_file() else 0
            self.store.upsert_index_entry(
                vid,
                label=state.label or target.name,
                target_path=str(target),
                mode="file" if target.is_file() else "folder",
                container_path=str(container_path),
                status="locked",
                entry_count=int(header["entry_count"]),
                size_bytes=container_size,
                last_verified_utc=utc_now_iso(ts),
                delete_guard=guard_applied,
                backup_path=backup_path_str,
                backup_sha256=backup_sha,
            )
            self.store.append_activity(
                "Lock",
                state.label or target.name,
                f"Sealed {header['entry_count']} entries to {container_path.name}",
            )
            return {
                "vault_id": vid,
                "snapshot_id": snapshot_id,
                "container_path": str(container_path),
                "target_mode": header["target_mode"],
                "entry_count": header["entry_count"],
                "chunk_count": header["chunk_count"],
                "manifest_sha256": header["manifest_sha256"],
                "delete_guard": guard_applied,
                "backup_path": backup_path_str,
            }
        finally:
            zero_bytearray(pass_buf)
            zero_bytearray(pepper_buf)
            zero_bytearray(pass_key_check)
            zero_bytearray(pass_key_kdf)
            zero_bytearray(dek)

    def _authenticate_container(
        self,
        container_path: Path,
        *,
        passphrase: str,
        otp_code: str,
        now: float | None = None,
    ) -> tuple[dict[str, Any], VaultSecretState, bytearray]:
        """Verify lockout, TOTP anti-replay, and derive candidate DEK."""
        pass_buf = validate_passphrase(passphrase)
        pepper_buf: bytearray | None = None
        pass_key: bytearray | None = None
        ts = time.time() if now is None else float(now)

        try:
            header, _, _ = read_container_header(container_path)
            vid = str(header["vault_id"])
            state = self.store.load_secret_state(vid)
            check_lockout(state.lockout_until_utc, now=ts)

            ok, matched_step = verify_totp_code(
                state.totp_secret_b32,
                otp_code,
                last_matched_step=state.last_matched_step,
                now=ts,
            )
            if not ok:
                self._record_failure(state, now=ts)
                raise AuthenticationError(
                    "Invalid or already-used 6-digit authenticator code."
                )

            # Record matched_step immediately so the same OTP cannot be replayed on a wrong passphrase
            state.last_matched_step = matched_step
            self.store.save_secret_state(state)

            kdf = header["kdf"]
            salt = base64.b64decode(kdf["salt_b64"].encode("ascii"))
            pepper_buf = bytearray(base64.b64decode(state.vault_pepper_b64.encode("ascii")))

            pass_key = derive_pass_key(
                pass_buf,
                salt,
                n=int(kdf["n"]),
                r=int(kdf["r"]),
                p=int(kdf["p"]),
            )
            dek = derive_dek(pass_key, pepper_buf, salt, vid)
            return header, state, dek
        finally:
            zero_bytearray(pass_buf)
            zero_bytearray(pepper_buf)
            zero_bytearray(pass_key)

    def _record_failure(self, state: VaultSecretState, *, now: float) -> None:
        new_count, lockout_until = compute_next_lockout(state.failed_attempts, now=now)
        state.failed_attempts = new_count
        state.lockout_until_utc = lockout_until
        self.store.save_secret_state(state)

    def _record_success(self, state: VaultSecretState) -> None:
        if state.failed_attempts != 0 or state.lockout_until_utc != 0.0:
            state.failed_attempts = 0
            state.lockout_until_utc = 0.0
            self.store.save_secret_state(state)

    def verify(
        self,
        container_path: str | os.PathLike[str],
        *,
        passphrase: str,
        otp_code: str,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Verify 2FA, passphrase, AES-GCM tags, EOF, and SHA-256 without extracting files."""
        c_path = Path(container_path).resolve()
        ts = time.time() if now is None else float(now)
        header, state, dek = self._authenticate_container(
            c_path, passphrase=passphrase, otp_code=otp_code, now=ts
        )
        try:
            verify_container_with_dek(c_path, dek)
            self._record_success(state)
            self.store.upsert_index_entry(
                str(header["vault_id"]),
                label=state.label or c_path.name,
                last_verified_utc=utc_now_iso(),
            )
            self.store.append_activity(
                "Verify",
                state.label or c_path.name,
                f"Verified {header['chunk_count']} chunks & SHA-256",
            )
            return {
                "vault_id": header["vault_id"],
                "target_mode": header.get("target_mode", "folder"),
                "entry_count": header["entry_count"],
                "chunk_count": header["chunk_count"],
                "manifest_sha256": header["manifest_sha256"],
            }
        except TamperError:
            self._record_failure(state, now=ts)
            raise
        except InvalidTag as exc:
            self._record_failure(state, now=ts)
            raise TamperError(str(exc)) from exc
        finally:
            zero_bytearray(dek)

    def unlock(
        self,
        container_path: str | os.PathLike[str],
        *,
        passphrase: str,
        otp_code: str,
        dest_dir: str | os.PathLike[str] | None = None,
        keep_vault: bool = False,
        only_paths: set[str] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Authenticate and atomically restore encrypted files or folder from container."""
        c_path = Path(container_path).resolve()
        ts = time.time() if now is None else float(now)
        header, state, dek = self._authenticate_container(
            c_path, passphrase=passphrase, otp_code=otp_code, now=ts
        )
        try:
            target_mode = header.get("target_mode", "folder")
            if dest_dir is not None:
                resolved_dest = Path(dest_dir).resolve()
            elif target_mode == "file":
                resolved_dest = c_path.parent
            elif c_path.name == f"vault{CONTAINER_EXT}":
                resolved_dest = c_path.parent
            else:
                resolved_dest = c_path.with_suffix("")

            folder_for_guard = (
                resolved_dest
                if (target_mode == "folder" and c_path.parent == resolved_dest)
                else None
            )
            is_shadow_restore = keep_vault and folder_for_guard is None

            _, restored_target = unseal_container_to_dest(
                container_path=c_path,
                dest_dir=resolved_dest,
                dek=dek,
                keep_vault=keep_vault,
                only_paths=only_paths,
                pre_promote_hook=(
                    None
                    if is_shadow_restore
                    else lambda: unprotect_locked_path(c_path, folder_path=folder_for_guard)
                ),
            )
            self._record_success(state)

            self.store.prune_expired_backups(now=ts)
            vid = str(header["vault_id"])
            settings = self.store.load_settings()
            keep_backup = keep_vault or bool(settings.get("keep_backup_after_unlock", True))
            if not keep_backup and not is_shadow_restore:
                self.store.remove_shadow_backup(vid)

            active_snaps = [s for s in self.store.list_snapshots(vid, now=ts) if not s["expired"]]
            latest_bp = active_snaps[0]["backup_path"] if active_snaps else ""
            latest_sha = active_snaps[0]["sha256"] if active_snaps else ""

            if not is_shadow_restore:
                restored_size = (
                    restored_target.stat().st_size if restored_target.is_file() else 0
                )
                self.store.upsert_index_entry(
                    vid,
                    label=state.label or restored_target.name,
                    target_path=str(restored_target),
                    mode=target_mode,
                    container_path="" if not keep_vault else str(c_path),
                    status="unlocked",
                    entry_count=int(header["entry_count"]),
                    size_bytes=restored_size,
                    last_verified_utc=utc_now_iso(ts),
                    delete_guard=False,
                    backup_path=latest_bp if keep_backup else "",
                    backup_sha256=latest_sha if keep_backup else "",
                )
                self.store.append_activity(
                    "Unlock",
                    state.label or restored_target.name,
                    f"Restored {header['entry_count']} entries to {restored_target.name}",
                )
            return {
                "vault_id": header["vault_id"],
                "restored_path": str(restored_target),
                "target_mode": target_mode,
                "entry_count": header["entry_count"],
                "manifest_sha256": header["manifest_sha256"],
            }
        except TamperError:
            self._record_failure(state, now=ts)
            raise
        except InvalidTag as exc:
            self._record_failure(state, now=ts)
            raise TamperError(str(exc)) from exc
        finally:
            zero_bytearray(dek)

    def begin_recovery(
        self,
        container_path: str | os.PathLike[str],
        *,
        recovery_key: str,
        passphrase: str,
        label: str | None = None,
    ) -> PendingRecovery:
        """Unwrap vault_pepper via Emergency Recovery Key, verify passphrase, and prepare new 2FA."""
        c_path = Path(container_path).resolve()
        pass_buf = validate_passphrase(passphrase)
        header, _, _ = read_container_header(c_path)
        vid = str(header["vault_id"])
        pepper_buf = unwrap_vault_pepper(recovery_key, header["recovery_wrap"], vid)

        kdf = header["kdf"]
        salt = base64.b64decode(kdf["salt_b64"].encode("ascii"))
        pass_key_kdf: bytearray | None = None
        pass_key_auth: bytearray | None = None
        dek: bytearray | None = None

        try:
            pass_key_kdf = derive_pass_key(
                pass_buf,
                salt,
                n=int(kdf["n"]),
                r=int(kdf["r"]),
                p=int(kdf["p"]),
            )
            dek = derive_dek(pass_key_kdf, pepper_buf, salt, vid)
            verify_container_with_dek(c_path, dek)

            pass_salt = os.urandom(SALT_LEN)
            pass_key_auth = derive_pass_key(pass_buf, pass_salt)
            pass_hmac = compute_passphrase_hmac(pepper_buf, pass_key_auth)
            pepper_b64 = base64.b64encode(bytes(pepper_buf)).decode("ascii")
        finally:
            zero_bytearray(pass_buf)
            zero_bytearray(pepper_buf)
            zero_bytearray(pass_key_kdf)
            zero_bytearray(pass_key_auth)
            zero_bytearray(dek)

        clean_label = (label or "").strip() or c_path.parent.name or vid
        totp_secret = generate_totp_secret()
        otpauth_uri = build_otpauth_uri(
            totp_secret, account_name=f"{clean_label} ({vid[-6:]})", issuer=TOTP_ISSUER
        )
        return PendingRecovery(
            vault_id=vid,
            container_path=c_path,
            label=clean_label,
            totp_secret_b32=totp_secret,
            otpauth_uri=otpauth_uri,
            vault_pepper_b64=pepper_b64,
            passphrase_hmac_b64=pass_hmac,
            passphrase_salt_b64=base64.b64encode(pass_salt).decode("ascii"),
            recovery_wrap=header["recovery_wrap"],
        )

    def complete_recovery(
        self,
        pending: PendingRecovery,
        otp_code: str,
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Verify live 6-digit OTP on re-paired authenticator and restore DPAPI state."""
        ok, matched_step = verify_totp_code(
            pending.totp_secret_b32, otp_code, last_matched_step=-1, now=now
        )
        if not ok:
            raise AuthenticationError(
                "Invalid 6-digit Google Authenticator code for recovery pairing."
            )

        state = VaultSecretState(
            vault_id=pending.vault_id,
            totp_secret_b32=pending.totp_secret_b32,
            vault_pepper_b64=pending.vault_pepper_b64,
            passphrase_hmac_b64=pending.passphrase_hmac_b64,
            passphrase_salt_b64=pending.passphrase_salt_b64,
            recovery_wrap=pending.recovery_wrap,
            last_matched_step=matched_step,
            failed_attempts=0,
            lockout_until_utc=0.0,
            created_utc=utc_now_iso(),
            label=pending.label,
        )
        self.store.save_secret_state(state)
        self.store.upsert_index_entry(
            pending.vault_id,
            label=pending.label,
            container_path=str(pending.container_path),
            status="locked",
            last_verified_utc=utc_now_iso(),
        )
        self.store.append_activity(
            "Recover", pending.label, f"Restored DPAPI & 2FA ({pending.vault_id})"
        )
        return {
            "vault_id": pending.vault_id,
            "label": pending.label,
            "container_path": str(pending.container_path),
        }

    def inspect_container(self, container_path: str | os.PathLike[str]) -> dict[str, Any]:
        """Return non-secret container metadata (zero filenames exposed)."""
        c_path = Path(container_path).resolve()
        header, _, _ = read_container_header(c_path)
        vid = str(header["vault_id"])
        return {
            "vault_id": vid,
            "format": header["format"],
            "created_utc": header.get("created_utc", ""),
            "target_mode": header.get("target_mode", "folder"),
            "cipher": header.get("cipher", "AES-256-GCM"),
            "chunk_count": header["chunk_count"],
            "entry_count": header["entry_count"],
            "manifest_sha256": header["manifest_sha256"],
            "dpapi_state_present": self.store.has_secret_state(vid),
        }

    @staticmethod
    def _sha256_file(path: Path) -> str:
        hasher = hashlib.sha256()
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.hexdigest()

    def list_backups(
        self, vault_id: str | None = None, *, now: float | None = None
    ) -> list[dict[str, Any]]:
        """List active 15-day encrypted backup snapshots (newest first)."""
        return [
            s
            for s in self.store.list_snapshots(vault_id=vault_id, now=now)
            if not s["expired"]
        ]

    def prune_backups(self, now: float | None = None) -> list[str]:
        """Remove backup snapshots whose 15-day retention period has expired."""
        return self.store.prune_expired_backups(now=now)

    def list_deleted_files(
        self, vault_id: str | None = None, *, now: float | None = None
    ) -> list[dict[str, Any]]:
        """Inspect DPAPI-sealed snapshot catalogs vs disk/newer snapshots to report deleted files."""
        ts = time.time() if now is None else float(now)
        active = self.list_backups(vault_id=vault_id, now=ts)
        index = self.store.load_index()
        by_vault: dict[str, list[dict[str, Any]]] = {}
        for snap in active:
            if not (snap.get("file_exists") or snap.get("mirror_exists")):
                continue
            by_vault.setdefault(str(snap["vault_id"]), []).append(snap)

        deleted_items: list[dict[str, Any]] = []
        for vid, v_snaps in by_vault.items():
            latest = v_snaps[0]
            v_idx = index.get(vid, {})
            label = str(v_idx.get("label") or latest.get("label") or vid)
            target_str = str(v_idx.get("target_path") or latest.get("target_path") or "")
            mode = str(v_idx.get("mode") or latest.get("mode") or "folder")
            container_str = str(v_idx.get("container_path") or "")
            v_status = str(v_idx.get("status") or "")

            latest_catalog = self.store.load_snapshot_catalog(latest["snapshot_id"])
            seen_rel: set[str] = set()
            t_path = Path(target_str) if target_str else None
            c_exists = bool(container_str and Path(container_str).is_file())

            def _add_deleted(entry: dict[str, Any], snap_rec: dict[str, Any], reason: str) -> None:
                rel = str(entry.get("rel_path", ""))
                if not rel or rel in seen_rel:
                    return
                seen_rel.add(rel)
                if mode == "file" and t_path is not None:
                    orig = str(t_path)
                elif t_path is not None:
                    orig = str(t_path / rel)
                else:
                    orig = rel
                deleted_items.append(
                    {
                        "vault_id": vid,
                        "label": label,
                        "mode": mode,
                        "snapshot_id": snap_rec["snapshot_id"],
                        "rel_path": rel,
                        "original_path": orig,
                        "target_path": target_str,
                        "is_dir": bool(entry.get("is_dir", False)),
                        "size_bytes": int(entry.get("size_bytes", 0)),
                        "mtime_utc": str(entry.get("mtime_utc", "")),
                        "snapshot_created_utc": str(snap_rec.get("created_utc", "")),
                        "expires_utc": str(snap_rec.get("expires_utc", "")),
                        "days_remaining": int(snap_rec.get("days_remaining", 0)),
                        "reason": reason,
                    }
                )

            # 1. Locked container deleted externally -> entire vault's contents deleted
            if v_status == "locked" and container_str and not c_exists:
                for entry in latest_catalog:
                    if not entry.get("is_dir"):
                        _add_deleted(entry, latest, "Entire vault deleted (recoverable)")
            # 2. Unlocked target (file or folder) missing completely or missing individual files
            elif v_status != "locked" and t_path is not None:
                if mode == "file":
                    if not t_path.exists():
                        for entry in latest_catalog:
                            if not entry.get("is_dir"):
                                _add_deleted(entry, latest, "Deleted original file")
                else:
                    if not t_path.exists():
                        for entry in latest_catalog:
                            if not entry.get("is_dir"):
                                _add_deleted(entry, latest, "Deleted entire folder")
                    elif t_path.is_dir():
                        for entry in latest_catalog:
                            if entry.get("is_dir"):
                                continue
                            rel = str(entry.get("rel_path", ""))
                            if rel and not (t_path / rel).exists():
                                _add_deleted(entry, latest, "Deleted from unlocked folder")

            # 3. Files present in older 15-day snapshots that were deleted before a later lock
            latest_rel = {
                str(e.get("rel_path", "")) for e in latest_catalog if not e.get("is_dir")
            }
            for older in v_snaps[1:]:
                older_cat = self.store.load_snapshot_catalog(older["snapshot_id"])
                for entry in older_cat:
                    if entry.get("is_dir"):
                        continue
                    rel = str(entry.get("rel_path", ""))
                    if not rel or rel in latest_rel or rel in seen_rel:
                        continue
                    if v_status != "locked" and t_path is not None and (t_path / rel).exists():
                        continue
                    _add_deleted(entry, older, "Removed before newer lock")

        return deleted_items

    def restore_from_backup(
        self,
        vault_id: str,
        *,
        passphrase: str,
        otp_code: str,
        snapshot_id: str | None = None,
        only_paths: set[str] | list[str] | None = None,
        dest_dir: str | os.PathLike[str] | None = None,
        keep_backup: bool | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Restore deleted files or full vault from a 15-day backup snapshot (or secondary mirror)."""
        ts = time.time() if now is None else float(now)
        self.store.prune_expired_backups(now=ts)
        snaps = self.list_backups(vault_id=vault_id, now=ts)

        selected_snap: dict[str, Any] | None = None
        if snapshot_id is not None:
            for s in snaps:
                if s["snapshot_id"] == snapshot_id:
                    selected_snap = s
                    break
            if selected_snap is None:
                raise ValidationError(f"Snapshot '{snapshot_id}' not found or has expired.")
        elif snaps:
            selected_snap = snaps[0]

        backup_path: Path | None = None
        if selected_snap is not None:
            primary_p = Path(selected_snap.get("backup_path", ""))
            mirror_p = Path(selected_snap.get("mirror_path", "")) if selected_snap.get("mirror_path") else None
            if primary_p.is_file():
                backup_path = primary_p
            elif mirror_p is not None and mirror_p.is_file():
                backup_path = mirror_p
            else:
                raise ValidationError(
                    f"Backup snapshot file is missing from both primary and mirror storage for vault '{vault_id}'."
                )
            expected_sha = str(selected_snap.get("sha256", ""))
            if expected_sha and self._sha256_file(backup_path) != expected_sha:
                raise TamperError(
                    f"Backup snapshot integrity check failed (SHA-256 mismatch): {backup_path.name}"
                )
        else:
            legacy_bp = self.store.backups_dir / f"{vault_id}{CONTAINER_EXT}"
            if not legacy_bp.is_file():
                raise ValidationError(
                    f"No encrypted shadow backup found for vault '{vault_id}'."
                )
            backup_path = legacy_bp

        index_entry = self.store.load_index().get(vault_id, {})
        header, _, _ = read_container_header(backup_path)
        target_mode = header.get("target_mode", "folder")

        if dest_dir is not None:
            resolved_dest = Path(dest_dir).resolve()
        elif selected_snap and selected_snap.get("target_path"):
            orig_target = Path(selected_snap["target_path"])
            resolved_dest = orig_target.parent if target_mode == "file" else orig_target
        elif index_entry.get("target_path"):
            orig_target = Path(index_entry["target_path"])
            resolved_dest = orig_target.parent if target_mode == "file" else orig_target
        else:
            resolved_dest = backup_path.parent / f"restored_{vault_id}"

        only_set = set(only_paths) if only_paths is not None else None
        settings = self.store.load_settings()
        should_keep = (
            bool(settings.get("keep_backup_after_unlock", True))
            if keep_backup is None
            else bool(keep_backup)
        )

        res = self.unlock(
            backup_path,
            passphrase=passphrase,
            otp_code=otp_code,
            dest_dir=resolved_dest,
            keep_vault=True,
            only_paths=only_set,
            now=ts,
        )
        if not should_keep:
            self.store.remove_shadow_backup(vault_id)
        if not (index_entry.get("status") == "locked" and only_set is not None):
            self.store.upsert_index_entry(
                vault_id,
                label=index_entry.get("label", vault_id),
                container_path=index_entry.get("container_path", "") if only_set else "",
                status=index_entry.get("status", "unlocked") if only_set else "unlocked",
                backup_path=str(backup_path) if should_keep else "",
                backup_sha256=(selected_snap.get("sha256", "") if (selected_snap and should_keep) else ""),
            )
        detail = (
            f"Restored {len(only_set)} selected path(s) to {res['restored_path']}"
            if only_set
            else f"Restored deleted vault to {res['restored_path']}"
        )
        self.store.append_activity(
            "Restore Backup",
            index_entry.get("label", vault_id),
            detail,
        )
        res["restored_from_backup"] = True
        res["snapshot_id"] = selected_snap["snapshot_id"] if selected_snap else ""
        res["selective_count"] = len(only_set) if only_set is not None else None
        return res

    def purge_backup(
        self,
        snapshot_id: str,
        *,
        passphrase: str,
        otp_code: str,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Require Passphrase + 2FA before manually deleting a protected 15-day backup snapshot."""
        ts = time.time() if now is None else float(now)
        manifest = self.store.load_backup_manifest()
        rec = manifest.get("snapshots", {}).get(snapshot_id)
        if rec is None:
            raise ValidationError(f"Snapshot '{snapshot_id}' does not exist.")
        vid = str(rec["vault_id"])
        state = self.store.load_secret_state(vid)
        check_lockout(state.lockout_until_utc, now=ts)

        pass_buf = validate_passphrase(passphrase)
        pepper_buf = bytearray(base64.b64decode(state.vault_pepper_b64.encode("ascii")))
        pass_salt = base64.b64decode(state.passphrase_salt_b64.encode("ascii"))
        pass_key_check: bytearray | None = None
        try:
            pass_key_check = derive_pass_key(pass_buf, pass_salt)
            if not verify_passphrase_hmac(pepper_buf, pass_key_check, state.passphrase_hmac_b64):
                self._record_failure(state, now=ts)
                raise AuthenticationError("Incorrect master passphrase for this vault.")

            ok, matched_step = verify_totp_code(
                state.totp_secret_b32,
                otp_code,
                last_matched_step=state.last_matched_step,
                now=ts,
            )
            if not ok:
                self._record_failure(state, now=ts)
                raise AuthenticationError("Invalid or already-used 6-digit authenticator code.")

            state.last_matched_step = matched_step
            self._record_success(state)
            self.store.purge_snapshot(snapshot_id)
            self.store.append_activity(
                "Purge Backup", str(rec.get("label", vid)), f"Manually purged snapshot {snapshot_id}"
            )
            return {"purged": True, "snapshot_id": snapshot_id, "vault_id": vid}
        finally:
            zero_bytearray(pass_buf)
            zero_bytearray(pepper_buf)
            zero_bytearray(pass_key_check)

    def list_vaults(self, *, now: float | None = None) -> list[dict[str, Any]]:
        """List all known paired vaults with backup snapshot and deleted-file counts."""
        ts = time.time() if now is None else float(now)
        index = self.store.load_index()
        deleted_all = self.list_deleted_files(now=ts)
        del_counts: dict[str, int] = {}
        for d in deleted_all:
            vid_k = str(d["vault_id"])
            del_counts[vid_k] = del_counts.get(vid_k, 0) + 1

        results: list[dict[str, Any]] = []
        for vid, entry in sorted(index.items()):
            item = dict(entry)
            item["dpapi_state_present"] = self.store.has_secret_state(vid)
            c_path = item.get("container_path", "")
            snaps = [s for s in self.list_backups(vault_id=vid, now=ts) if (s.get("file_exists") or s.get("mirror_exists"))]
            legacy_bp = self.store.backups_dir / f"{vid}{CONTAINER_EXT}"
            b_path = (
                str(snaps[0]["backup_path"])
                if snaps
                else (item.get("backup_path", "") or (str(legacy_bp) if legacy_bp.is_file() else ""))
            )
            item["container_exists"] = bool(c_path and Path(c_path).is_file())
            item["backup_exists"] = bool(snaps) or bool(b_path and Path(b_path).is_file())
            item["backup_count"] = len(snaps)
            item["deleted_file_count"] = del_counts.get(vid, 0)
            if snaps:
                item["backup_days_remaining"] = int(snaps[0].get("days_remaining", 0))
            if item["backup_exists"] and not item.get("backup_path"):
                item["backup_path"] = b_path
            results.append(item)
        return results
