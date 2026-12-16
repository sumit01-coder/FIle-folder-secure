"""High-level VaultEngine orchestrating init, lock, unlock, verify, recover, and status."""

from __future__ import annotations

import base64
from dataclasses import dataclass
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
from .constants import CONTAINER_EXT, KEY_LEN, SALT_LEN, TOTP_ISSUER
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

            if target.is_dir() and container_path.parent == target and create_folder_artifacts:
                write_locked_folder_artifacts(
                    target,
                    container_path,
                    vault_id=vid,
                    create_shortcut=True,
                    state_root=self.store.root,
                )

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
            if use_backup:
                b_path, backup_sha = self.store.save_shadow_backup(vid, container_path)
                backup_path_str = str(b_path)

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
                last_verified_utc=utc_now_iso(),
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

            _, restored_target = unseal_container_to_dest(
                container_path=c_path,
                dest_dir=resolved_dest,
                dek=dek,
                keep_vault=keep_vault,
                pre_promote_hook=lambda: unprotect_locked_path(
                    c_path, folder_path=folder_for_guard
                ),
            )
            self._record_success(state)

            settings = self.store.load_settings()
            keep_backup = keep_vault or bool(settings.get("keep_backup_after_unlock", False))
            if not keep_backup and c_path != self.store.get_backup_path(str(header["vault_id"])):
                self.store.remove_shadow_backup(str(header["vault_id"]))

            restored_size = (
                restored_target.stat().st_size if restored_target.is_file() else 0
            )
            self.store.upsert_index_entry(
                str(header["vault_id"]),
                label=state.label or restored_target.name,
                target_path=str(restored_target),
                mode=target_mode,
                container_path="" if not keep_vault else str(c_path),
                status="unlocked",
                entry_count=int(header["entry_count"]),
                size_bytes=restored_size,
                last_verified_utc=utc_now_iso(),
                delete_guard=False,
                backup_path=(
                    str(self.store.get_backup_path(str(header["vault_id"])))
                    if (keep_backup and self.store.get_backup_path(str(header["vault_id"])).is_file())
                    else ""
                ),
                backup_sha256=None if keep_backup else "",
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

    def restore_from_backup(
        self,
        vault_id: str,
        *,
        passphrase: str,
        otp_code: str,
        dest_dir: str | os.PathLike[str] | None = None,
        keep_backup: bool | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Restore a deleted locked file or folder from %LOCALAPPDATA% shadow backup."""
        backup_path = self.store.get_backup_path(vault_id)
        if not backup_path.is_file():
            raise ValidationError(
                f"No encrypted shadow backup found for vault '{vault_id}' at {backup_path}."
            )

        index_entry = self.store.load_index().get(vault_id, {})
        header, _, _ = read_container_header(backup_path)
        target_mode = header.get("target_mode", "folder")

        if dest_dir is not None:
            resolved_dest = Path(dest_dir).resolve()
        elif index_entry.get("target_path"):
            orig_target = Path(index_entry["target_path"])
            resolved_dest = orig_target.parent if target_mode == "file" else orig_target
        else:
            resolved_dest = backup_path.parent / f"restored_{vault_id}"

        settings = self.store.load_settings()
        should_keep = (
            bool(settings.get("keep_backup_after_unlock", False))
            if keep_backup is None
            else bool(keep_backup)
        )

        res = self.unlock(
            backup_path,
            passphrase=passphrase,
            otp_code=otp_code,
            dest_dir=resolved_dest,
            keep_vault=True,
            now=now,
        )
        if not should_keep:
            self.store.remove_shadow_backup(vault_id)
        self.store.upsert_index_entry(
            vault_id,
            label=index_entry.get("label", vault_id),
            container_path="",
            backup_path=str(backup_path) if should_keep else "",
            backup_sha256=None if should_keep else "",
        )
        self.store.append_activity(
            "Restore Backup",
            index_entry.get("label", vault_id),
            f"Restored deleted vault to {res['restored_path']}",
        )
        res["restored_from_backup"] = True
        return res

    def list_vaults(self) -> list[dict[str, Any]]:
        """List all known paired vaults from the non-secret index."""
        index = self.store.load_index()
        results: list[dict[str, Any]] = []
        for vid, entry in sorted(index.items()):
            item = dict(entry)
            item["dpapi_state_present"] = self.store.has_secret_state(vid)
            c_path = item.get("container_path", "")
            b_path = item.get("backup_path", "") or str(self.store.get_backup_path(vid))
            item["container_exists"] = bool(c_path and Path(c_path).is_file())
            item["backup_exists"] = bool(b_path and Path(b_path).is_file())
            if item["backup_exists"] and not item.get("backup_path"):
                item["backup_path"] = b_path
            results.append(item)
        return results
