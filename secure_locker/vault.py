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
    rewrap_container_recovery_wrap,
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
from .dpapi import VaultSecretState, VaultStateStore, compute_record_id, utc_now_iso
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
        rec_id = compute_record_id(pending.target_path, pending.vault_id)
        self.store.save_secret_state(state)
        self.store.upsert_index_entry(
            pending.vault_id,
            record_id=rec_id,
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
            "record_id": rec_id,
            "label": pending.label,
            "recovery_key": pending.recovery_key,
        }

    def resolve_vault_id(self, target_or_container: Path, explicit_vault_id: str | None = None) -> str:
        """Resolve cryptographic vault_id explicitly, from container header, or active identities."""
        if explicit_vault_id:
            return explicit_vault_id
        if target_or_container.is_file() and target_or_container.name.endswith(CONTAINER_EXT):
            header, _, _ = read_container_header(target_or_container)
            return str(header["vault_id"])
        found = self.store.find_vault_for_path(target_or_container)
        if found:
            return found
        index = self.store.load_index()
        unique_vids = {
            str(entry.get("vault_id") or key)
            for key, entry in index.items()
            if self.store.has_secret_state(str(entry.get("vault_id") or key))
        }
        if len(unique_vids) == 1:
            return next(iter(unique_vids))
        if self.store.vaults_dir.is_dir():
            dpapi_vids = [p.stem for p in self.store.vaults_dir.glob("*.dpapi")]
            if len(dpapi_vids) == 1:
                return dpapi_vids[0]
        raise ValidationError(
            "No paired vault identity matched this target. Pair 2FA first or select a vault identity."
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
        extra_skip_names: set[str] | None = None,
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

            rec_id = compute_record_id(str(target), vid)
            target_label = target.name or str(target)

            header = seal_target_to_container(
                target_path=target,
                container_path=container_path,
                vault_id=vid,
                kdf_salt=kdf_salt,
                dek=dek,
                recovery_wrap=state.recovery_wrap,
                keep_plaintext=keep_plaintext,
                record_id=rec_id,
                vault_label=target_label,
                extra_skip_names=extra_skip_names,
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
                    record_id=rec_id,
                    file_catalog=file_catalog,
                    label=target_label,
                    target_path=str(target),
                    mode=str(header.get("target_mode") or "folder"),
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
                record_id=rec_id,
                label=target_label,
                target_path=str(target),
                mode=str(header.get("target_mode") or "folder"),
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
                target_label,
                f"Sealed {header['entry_count']} entries to {container_path.name}",
            )
            return {
                "vault_id": vid,
                "record_id": rec_id,
                "label": target_label,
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
            match = self.store.find_entry_for_path(c_path)
            rec_id = str(header.get("record_id") or (match[0] if match else header["vault_id"]))
            v_label = str(
                header.get("vault_label")
                or (match[1].get("label") if match else "")
                or c_path.name
            )
            if match is not None or header.get("record_id"):
                self.store.upsert_index_entry(
                    str(header["vault_id"]),
                    record_id=rec_id,
                    label=v_label,
                    last_verified_utc=utc_now_iso(ts),
                )
            self.store.append_activity(
                "Verify",
                v_label,
                f"Verified {header['chunk_count']} chunks & SHA-256",
            )
            return {
                "vault_id": header["vault_id"],
                "record_id": rec_id,
                "label": v_label,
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
            rec_id = str(
                header.get("record_id") or compute_record_id(str(restored_target), vid)
            )
            match = self.store.find_entry_for_path(c_path) or self.store.find_entry_for_path(
                restored_target
            )
            existing_label = str(match[1].get("label", "")) if match else ""
            target_label = str(
                header.get("vault_label")
                or restored_target.name
                or existing_label
                or state.label
            )

            settings = self.store.load_settings()
            keep_backup = keep_vault or bool(settings.get("keep_backup_after_unlock", True))
            if not keep_backup and not is_shadow_restore:
                self.store.remove_shadow_backup(vid, record_id=rec_id)

            active_snaps = [
                s
                for s in self.store.list_snapshots(vid, record_id=rec_id, now=ts)
                if not s["expired"]
            ]
            latest_bp = active_snaps[0]["backup_path"] if active_snaps else ""
            latest_sha = active_snaps[0]["sha256"] if active_snaps else ""

            if not is_shadow_restore:
                restored_size = (
                    restored_target.stat().st_size if restored_target.is_file() else 0
                )
                self.store.upsert_index_entry(
                    vid,
                    record_id=rec_id,
                    label=target_label,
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
                    target_label,
                    f"Restored {header['entry_count']} entries to {restored_target.name}",
                )
            return {
                "vault_id": header["vault_id"],
                "record_id": rec_id,
                "label": target_label,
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
        hdr, _, _ = read_container_header(pending.container_path)
        rec_id = str(hdr.get("record_id") or "")
        rec_label = str(hdr.get("vault_label") or pending.label)
        self.store.save_secret_state(state)
        self.store.upsert_index_entry(
            pending.vault_id,
            record_id=rec_id or None,
            label=rec_label,
            container_path=str(pending.container_path),
            status="locked",
            last_verified_utc=utc_now_iso(),
        )
        self.store.append_activity(
            "Recover", rec_label, f"Restored DPAPI & 2FA ({pending.vault_id})"
        )
        return {
            "vault_id": pending.vault_id,
            "record_id": rec_id or pending.vault_id,
            "label": rec_label,
            "container_path": str(pending.container_path),
        }

    def rotate_recovery_key(
        self,
        *,
        vault_id: str | None = None,
        target_or_container: str | os.PathLike[str] | None = None,
        passphrase: str,
        otp_code: str,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Verify DPAPI + Passphrase + 2FA OTP, issue a new SLK-REC-... key, and revoke the old one."""
        pass_buf = validate_passphrase(passphrase)
        ts = time.time() if now is None else float(now)
        ref_path = Path(target_or_container).resolve() if target_or_container else Path(".")
        vid = self.resolve_vault_id(ref_path, vault_id)
        state = self.store.load_secret_state(vid)
        check_lockout(state.lockout_until_utc, now=ts)

        pepper_buf: bytearray | None = None
        pass_key_check: bytearray | None = None
        try:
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

            state.last_matched_step = matched_step
            self.store.save_secret_state(state)

            pepper_buf = bytearray(base64.b64decode(state.vault_pepper_b64.encode("ascii")))
            pass_salt = base64.b64decode(state.passphrase_salt_b64.encode("ascii"))
            pass_key_check = derive_pass_key(pass_buf, pass_salt)
            if not verify_passphrase_hmac(pepper_buf, pass_key_check, state.passphrase_hmac_b64):
                self._record_failure(state, now=ts)
                raise AuthenticationError("Incorrect master passphrase for this vault.")

            new_recovery_key, new_recovery_wrap = generate_recovery_key_and_wrap(pepper_buf, vid)

            updated_containers: list[str] = []
            updated_backups: list[str] = []
            skipped_paths: list[str] = []
            seen_files: set[Path] = set()

            # 1. Re-wrap primary containers belonging to this vault_id
            index = self.store.load_index()
            for entry_key, entry in index.items():
                if str(entry.get("vault_id") or entry_key) != vid:
                    continue
                cp_str = str(entry.get("container_path") or "")
                if not cp_str:
                    continue
                cp = Path(cp_str)
                if cp.is_file():
                    resolved_cp = cp.resolve()
                    if resolved_cp not in seen_files:
                        seen_files.add(resolved_cp)
                        rewrap_container_recovery_wrap(
                            resolved_cp,
                            passphrase_bytes=pass_buf,
                            vault_pepper=pepper_buf,
                            expected_vault_id=vid,
                            new_recovery_wrap=new_recovery_wrap,
                        )
                        updated_containers.append(str(resolved_cp))
                elif entry.get("status") == "locked":
                    skipped_paths.append(cp_str)

            if target_or_container is not None:
                cand = Path(target_or_container)
                if cand.is_file() and cand.name.endswith(CONTAINER_EXT):
                    resolved_cand = cand.resolve()
                    if resolved_cand not in seen_files:
                        seen_files.add(resolved_cand)
                        rewrap_container_recovery_wrap(
                            resolved_cand,
                            passphrase_bytes=pass_buf,
                            vault_pepper=pepper_buf,
                            expected_vault_id=vid,
                            new_recovery_wrap=new_recovery_wrap,
                        )
                        updated_containers.append(str(resolved_cand))

            # 2. Re-wrap active 15-day backup snapshots, mirror copies & update snapshot SHA-256
            backup_hashes: dict[str, str] = {}
            for snap in self.store.list_snapshots(vid, now=ts):
                if snap.get("expired"):
                    continue
                sid = str(snap["snapshot_id"])
                bp_str = str(snap.get("backup_path") or "")
                if bp_str:
                    bp = Path(bp_str)
                    if bp.is_file():
                        resolved_bp = bp.resolve()
                        res_bp = rewrap_container_recovery_wrap(
                            resolved_bp,
                            passphrase_bytes=pass_buf,
                            vault_pepper=pepper_buf,
                            expected_vault_id=vid,
                            new_recovery_wrap=new_recovery_wrap,
                        )
                        self.store.update_snapshot_container_metadata(
                            sid,
                            sha256_hex=res_bp["sha256"],
                            size_bytes=res_bp["size_bytes"],
                        )
                        backup_hashes[str(resolved_bp)] = res_bp["sha256"]
                        updated_backups.append(str(resolved_bp))
                    else:
                        skipped_paths.append(bp_str)
                mp_str = str(snap.get("mirror_path") or "")
                if mp_str:
                    mp = Path(mp_str)
                    if mp.is_file():
                        resolved_mp = mp.resolve()
                        rewrap_container_recovery_wrap(
                            resolved_mp,
                            passphrase_bytes=pass_buf,
                            vault_pepper=pepper_buf,
                            expected_vault_id=vid,
                            new_recovery_wrap=new_recovery_wrap,
                        )
                        updated_backups.append(str(resolved_mp))
                    else:
                        skipped_paths.append(mp_str)

            # Sync latest backup_sha256 references inside index.json
            if backup_hashes:
                idx_dirty = False
                for entry_key, entry in index.items():
                    if str(entry.get("vault_id") or entry_key) != vid:
                        continue
                    bp_ref = str(entry.get("backup_path") or "")
                    if bp_ref:
                        new_sha = backup_hashes.get(str(Path(bp_ref).resolve()))
                        if new_sha and entry.get("backup_sha256") != new_sha:
                            entry["backup_sha256"] = new_sha
                            idx_dirty = True
                if idx_dirty:
                    self.store.save_index(index)

            legacy_bp = self.store.backups_dir / f"{vid}{CONTAINER_EXT}"
            if legacy_bp.is_file() and legacy_bp.resolve() not in seen_files:
                rewrap_container_recovery_wrap(
                    legacy_bp.resolve(),
                    passphrase_bytes=pass_buf,
                    vault_pepper=pepper_buf,
                    expected_vault_id=vid,
                    new_recovery_wrap=new_recovery_wrap,
                )
                updated_backups.append(str(legacy_bp.resolve()))

            state.recovery_wrap = new_recovery_wrap
            state.failed_attempts = 0
            state.lockout_until_utc = 0.0
            self.store.save_secret_state(state)

            clean_label = state.label or vid
            self.store.append_activity(
                "Rotate Recovery Key",
                clean_label,
                f"Issued new recovery key; updated {len(updated_containers)} container(s) & {len(updated_backups)} backup(s)",
            )
            return {
                "vault_id": vid,
                "label": clean_label,
                "recovery_key": new_recovery_key,
                "updated_containers": updated_containers,
                "updated_backups": updated_backups,
                "skipped_paths": skipped_paths,
            }
        finally:
            zero_bytearray(pass_buf)
            zero_bytearray(pepper_buf)
            zero_bytearray(pass_key_check)

    def inspect_container(self, container_path: str | os.PathLike[str]) -> dict[str, Any]:
        """Return non-secret container metadata (zero filenames exposed)."""
        c_path = Path(container_path).resolve()
        header, _, _ = read_container_header(c_path)
        vid = str(header["vault_id"])
        rec_id = str(header.get("record_id") or "")
        return {
            "vault_id": vid,
            "record_id": rec_id,
            "vault_label": str(header.get("vault_label") or ""),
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
        self, vault_id: str | None = None, *, record_id: str | None = None, now: float | None = None
    ) -> list[dict[str, Any]]:
        """List active 15-day encrypted backup snapshots (newest first)."""
        return [
            s
            for s in self.store.list_snapshots(vault_id=vault_id, record_id=record_id, now=now)
            if not s["expired"]
        ]

    def prune_backups(self, now: float | None = None) -> list[str]:
        """Remove backup snapshots whose 15-day retention period has expired."""
        return self.store.prune_expired_backups(now=now)

    def mark_recovered(
        self,
        *,
        snapshot_id: str | None = None,
        record_id: str | None = None,
        vault_id: str | None = None,
        rel_paths: set[str] | list[str] | None = None,
        restored_to: str = "",
        now: float | None = None,
    ) -> int:
        """Explicitly mark deleted snapshot path(s) as recovered on disk."""
        return self.store.mark_snapshot_entries_recovered(
            snapshot_id=snapshot_id,
            record_id=record_id,
            vault_id=vault_id,
            rel_paths=rel_paths,
            restored_to=restored_to,
            now=now,
        )

    def list_deleted_files(
        self,
        vault_id: str | None = None,
        *,
        record_id: str | None = None,
        include_recovered: bool = False,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """Inspect per-target snapshot catalogs vs disk/newer locks and classify Deleted vs Recovered."""
        ts = time.time() if now is None else float(now)
        active = self.list_backups(vault_id=vault_id, record_id=record_id, now=ts)
        index = self.store.load_index()
        by_record: dict[str, list[dict[str, Any]]] = {}
        for snap in active:
            if not (snap.get("file_exists") or snap.get("mirror_exists")):
                continue
            vid_k = str(snap["vault_id"])
            snap_rec_id = str(
                snap.get("record_id") or compute_record_id(snap.get("target_path", ""), vid_k)
            )
            by_record.setdefault(snap_rec_id, []).append(snap)

        deleted_items: list[dict[str, Any]] = []
        for rec_key, v_snaps in by_record.items():
            latest = v_snaps[0]
            vid = str(latest["vault_id"])
            v_idx = index.get(rec_key, {})
            if not v_idx:
                legacy_idx = index.get(vid, {})
                if str(legacy_idx.get("target_path") or "") == str(latest.get("target_path") or ""):
                    v_idx = legacy_idx
            target_str = str(v_idx.get("target_path") or latest.get("target_path") or "")
            t_path = Path(target_str) if target_str else None
            mode = str(v_idx.get("mode") or latest.get("mode") or "folder")
            label = str(
                v_idx.get("label")
                or (t_path.name if t_path is not None else "")
                or latest.get("label")
                or rec_key
            )
            container_str = str(v_idx.get("container_path") or "")
            v_status = str(v_idx.get("status") or "")

            latest_catalog = self.store.load_snapshot_catalog(latest["snapshot_id"])
            seen_rel: set[str] = set()
            c_exists = bool(container_str and Path(container_str).is_file())

            def _classify_recovery(
                rel: str, snap_rec: dict[str, Any], orig_str: str
            ) -> tuple[str, str, str]:
                orig_p = Path(orig_str) if orig_str else None
                if orig_p is not None and orig_p.is_file():
                    return "recovered", "", orig_str
                rec_map = snap_rec.get("recovered_entries") or {}
                rec_info = rec_map.get(rel)
                if isinstance(rec_info, dict):
                    restored_to = str(rec_info.get("restored_to", ""))
                    if restored_to and Path(restored_to).is_file():
                        return "recovered", str(rec_info.get("recovered_utc", "")), restored_to
                return "still_deleted", "", ""

            def _add_entry(
                entry: dict[str, Any],
                snap_rec: dict[str, Any],
                reason: str,
                *,
                _seen: set[str] = seen_rel,
                _mode: str = mode,
                _t_path: Path | None = t_path,
                _vid: str = vid,
                _rec_key: str = rec_key,
                _label: str = label,
                _target_str: str = target_str,
            ) -> None:
                rel = str(entry.get("rel_path", "")).replace("\\", "/").strip("/")
                if not rel or rel in _seen:
                    return
                _seen.add(rel)
                if _mode == "file" and _t_path is not None:
                    orig = str(_t_path)
                elif _t_path is not None:
                    orig = str(_t_path / rel)
                else:
                    orig = rel

                rec_state, rec_utc, restored_to = _classify_recovery(rel, snap_rec, orig)
                if rec_state == "recovered" and not include_recovered:
                    return
                final_reason = (
                    f"Recovered ({Path(restored_to).name})"
                    if rec_state == "recovered"
                    else reason
                )
                deleted_items.append(
                    {
                        "vault_id": _vid,
                        "record_id": _rec_key,
                        "label": _label,
                        "mode": _mode,
                        "snapshot_id": snap_rec["snapshot_id"],
                        "rel_path": rel,
                        "original_path": orig,
                        "target_path": _target_str,
                        "is_dir": bool(entry.get("is_dir", False)),
                        "size_bytes": int(entry.get("size_bytes", 0)),
                        "mtime_utc": str(entry.get("mtime_utc", "")),
                        "snapshot_created_utc": str(snap_rec.get("created_utc", "")),
                        "expires_utc": str(snap_rec.get("expires_utc", "")),
                        "days_remaining": int(snap_rec.get("days_remaining", 0)),
                        "reason": final_reason,
                        "recovery_state": rec_state,
                        "recovered_utc": rec_utc,
                        "restored_to": restored_to,
                    }
                )

            # 1. Locked container deleted externally -> entire vault's contents deleted
            if v_status == "locked" and container_str and not c_exists:
                for entry in latest_catalog:
                    if not entry.get("is_dir"):
                        _add_entry(entry, latest, "Entire vault deleted (recoverable)")
            # 2. Unlocked target (file or folder) missing completely or missing individual files
            elif v_status != "locked" and t_path is not None:
                if mode == "file":
                    if not t_path.exists():
                        for entry in latest_catalog:
                            if not entry.get("is_dir"):
                                _add_entry(entry, latest, "Deleted original file")
                else:
                    if not t_path.exists():
                        for entry in latest_catalog:
                            if not entry.get("is_dir"):
                                _add_entry(entry, latest, "Deleted entire folder")
                    elif t_path.is_dir():
                        for entry in latest_catalog:
                            if entry.get("is_dir"):
                                continue
                            rel = str(entry.get("rel_path", ""))
                            if rel and (include_recovered or not (t_path / rel).exists()):
                                reason = (
                                    "Deleted from unlocked folder"
                                    if not (t_path / rel).exists()
                                    else "Present on disk"
                                )
                                _add_entry(entry, latest, reason)

            # 3. Files present in older snapshots of the SAME target/record that vanished before a newer lock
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
                    _add_entry(entry, older, "Removed before newer lock")

        return deleted_items

    def restore_from_backup(
        self,
        vault_id: str,
        *,
        passphrase: str,
        otp_code: str,
        snapshot_id: str | None = None,
        record_id: str | None = None,
        only_paths: set[str] | list[str] | None = None,
        dest_dir: str | os.PathLike[str] | None = None,
        keep_backup: bool | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Restore deleted files or full vault from a 15-day backup snapshot (or secondary mirror)."""
        ts = time.time() if now is None else float(now)
        self.store.prune_expired_backups(now=ts)
        index_all = self.store.load_index()
        resolved_rec_arg = record_id
        resolved_vid_arg = vault_id
        if vault_id in index_all and "vault_id" in index_all[vault_id]:
            resolved_vid_arg = str(index_all[vault_id]["vault_id"])
            if vault_id != resolved_vid_arg:
                resolved_rec_arg = resolved_rec_arg or vault_id

        snaps = self.list_backups(
            vault_id=resolved_vid_arg if snapshot_id is None else None,
            record_id=resolved_rec_arg if snapshot_id is None else None,
            now=ts,
        )

        selected_snap: dict[str, Any] | None = None
        if snapshot_id is not None:
            all_snaps = self.list_backups(now=ts)
            for s in all_snaps:
                if s["snapshot_id"] == snapshot_id:
                    selected_snap = s
                    break
            if selected_snap is None:
                raise ValidationError(f"Snapshot '{snapshot_id}' not found or has expired.")
        elif snaps:
            selected_snap = snaps[0]

        backup_path: Path | None = None
        if selected_snap is not None:
            resolved_vid_arg = str(selected_snap.get("vault_id") or resolved_vid_arg)
            resolved_rec_arg = str(
                selected_snap.get("record_id")
                or compute_record_id(selected_snap.get("target_path", ""), resolved_vid_arg)
            )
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
            legacy_bp = self.store.backups_dir / f"{resolved_vid_arg}{CONTAINER_EXT}"
            if not legacy_bp.is_file():
                raise ValidationError(
                    f"No encrypted shadow backup found for vault '{vault_id}'."
                )
            backup_path = legacy_bp

        rec_key = resolved_rec_arg or resolved_vid_arg
        index_entry = index_all.get(rec_key) or index_all.get(resolved_vid_arg, {})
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
            resolved_dest = backup_path.parent / f"restored_{resolved_vid_arg}"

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
        # Mark recovered paths in the snapshot ledger so recovered items exit active Deleted queue automatically
        if selected_snap is not None and should_keep:
            if only_set is not None:
                for rp in only_set:
                    dest_file = (
                        str(resolved_dest / Path(rp).name)
                        if target_mode == "file"
                        else str(resolved_dest / rp)
                    )
                    self.store.mark_snapshot_entries_recovered(
                        snapshot_id=selected_snap["snapshot_id"],
                        rel_paths={rp},
                        restored_to=dest_file,
                        now=ts,
                    )
            else:
                snap_cat = self.store.load_snapshot_catalog(selected_snap["snapshot_id"])
                for e in snap_cat:
                    if e.get("is_dir"):
                        continue
                    rp = str(e.get("rel_path", ""))
                    if not rp:
                        continue
                    dest_file = (
                        str(resolved_dest / Path(rp).name)
                        if target_mode == "file"
                        else str(resolved_dest / rp)
                    )
                    self.store.mark_snapshot_entries_recovered(
                        snapshot_id=selected_snap["snapshot_id"],
                        rel_paths={rp},
                        restored_to=dest_file,
                        now=ts,
                    )

        if not should_keep:
            self.store.remove_shadow_backup(resolved_vid_arg, record_id=rec_key)
        entry_label = str(
            index_entry.get("label")
            or (selected_snap.get("label") if selected_snap else "")
            or header.get("vault_label")
            or rec_key
        )
        if not (index_entry.get("status") == "locked" and only_set is not None):
            self.store.upsert_index_entry(
                resolved_vid_arg,
                record_id=rec_key,
                label=entry_label,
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
            entry_label,
            detail,
        )
        res["restored_from_backup"] = True
        res["record_id"] = rec_key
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
        """List all known named file/folder vault records with backup & deleted-file intelligence."""
        ts = time.time() if now is None else float(now)
        index = self.store.load_index()
        deleted_all = self.list_deleted_files(include_recovered=False, now=ts)
        del_counts: dict[str, int] = {}
        for d in deleted_all:
            rec_k = str(d.get("record_id") or d["vault_id"])
            del_counts[rec_k] = del_counts.get(rec_k, 0) + 1

        results: list[dict[str, Any]] = []
        for entry_key, entry in sorted(index.items()):
            item = dict(entry)
            rec_id = str(entry.get("record_id") or entry_key)
            vid = str(entry.get("vault_id") or entry_key)
            item["record_id"] = rec_id
            item["vault_id"] = vid
            item["dpapi_state_present"] = self.store.has_secret_state(vid)
            c_path = item.get("container_path", "")
            snaps = [
                s
                for s in self.store.list_snapshots(vid, record_id=rec_id, now=ts)
                if (s.get("file_exists") or s.get("mirror_exists"))
            ]
            legacy_bp = self.store.backups_dir / f"{vid}{CONTAINER_EXT}"
            b_path = (
                str(snaps[0]["backup_path"])
                if snaps
                else (item.get("backup_path", "") or (str(legacy_bp) if legacy_bp.is_file() else ""))
            )
            item["container_exists"] = bool(c_path and Path(c_path).is_file())
            item["backup_exists"] = bool(snaps) or bool(b_path and Path(b_path).is_file())
            item["backup_count"] = len(snaps)
            item["deleted_file_count"] = del_counts.get(rec_id, 0)
            if snaps:
                item["backup_days_remaining"] = int(snaps[0].get("days_remaining", 0))
            if item["backup_exists"] and not item.get("backup_path"):
                item["backup_path"] = b_path
            results.append(item)
        return results

    def remove_vault_entry(
        self, record_or_vault_id: str, *, force_locked: bool = False
    ) -> dict[str, Any]:
        """Remove an unlocked or unpaired file/folder entry from the Vaults index safely."""
        target = (record_or_vault_id or "").strip()
        if not target:
            raise ValidationError("No vault entry was selected to remove.")

        matched = next(
            (
                v
                for v in self.list_vaults()
                if v.get("record_id") == target or v.get("vault_id") == target
            ),
            None,
        )
        if matched is None:
            raise ValidationError(f"Vault entry '{target}' was not found.")

        label = str(matched.get("label") or matched.get("vault_id") or target)
        c_path = str(matched.get("container_path") or "")
        if matched.get("status") == "locked" and matched.get("container_exists") and not force_locked:
            raise ValidationError(
                f"'{label}' is currently Locked ({Path(c_path).name} exists on disk). "
                "Unlock it first before removing it from your Vault list."
            )

        rec_key = str(matched.get("record_id") or target)
        removed = self.store.remove_index_entry(rec_key)
        if removed is None:
            raise ValidationError(f"Vault entry '{label}' could not be removed.")

        self.store.append_activity(
            "Remove Vault",
            label,
            "Removed from tracked Vaults list (files untouched on disk)",
        )
        return removed
