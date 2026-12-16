"""DPAPI-sealed 4-digit or 6-digit Application Lock PIN & delete/uninstall guard."""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import time
from typing import Any

from .constants import (
    APP_LOCK_FILE_NAME,
    BASE_LOCKOUT_SECONDS,
    MAX_FAILED_ATTEMPTS,
    MAX_LOCKOUT_SECONDS,
    get_state_root,
)
from .dpapi import atomic_write_bytes, dpapi_protect, dpapi_unprotect, utc_now_iso
from .exceptions import AuthenticationError, DpapiError, LockoutError, ValidationError

VALID_PIN_LENGTHS = (4, 6)
PIN_PBKDF2_ITERATIONS = 310_000


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


@dataclass
class AppLockState:
    """DPAPI-protected application lock PIN metadata (never stores plaintext PIN)."""

    enabled: bool
    pin_length: int
    pin_salt_b64: str
    pin_hash_b64: str
    require_on_launch: bool = True
    require_on_delete: bool = True
    failed_attempts: int = 0
    lockout_until_utc: float = 0.0
    updated_utc: str = ""


class AppLockManager:
    """Manages DPAPI-protected 4/6-digit Application PIN and lockout enforcement."""

    def __init__(self, state_root: str | os.PathLike[str] | None = None) -> None:
        self.root = get_state_root(state_root)
        self.lock_path = self.root / APP_LOCK_FILE_NAME

    @staticmethod
    def validate_pin(pin: str, expected_len: int) -> str:
        """Validate that PIN matches chosen length (4 or 6) using ASCII digits only."""
        if expected_len not in VALID_PIN_LENGTHS:
            raise ValidationError("Application PIN length must be either 4 or 6 digits.")
        clean = (pin or "").strip()
        if len(clean) != expected_len or not clean.isascii() or not clean.isdigit():
            raise ValidationError(f"Application PIN must be exactly {expected_len} digits (0-9).")
        return clean

    @staticmethod
    def _derive_pin_hash(pin: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256", pin.encode("utf-8"), salt, PIN_PBKDF2_ITERATIONS, dklen=32
        )

    def _load_state(self) -> AppLockState | None:
        if not self.lock_path.is_file():
            return None
        sealed = self.lock_path.read_bytes()
        raw_buf = dpapi_unprotect(sealed)
        try:
            data = json.loads(raw_buf.decode("utf-8"))
        except Exception as exc:
            raise DpapiError("Corrupted DPAPI Application Lock state.") from exc
        finally:
            for i in range(len(raw_buf)):
                raw_buf[i] = 0
        return AppLockState(
            enabled=bool(data.get("enabled", False)),
            pin_length=int(data.get("pin_length", 4)),
            pin_salt_b64=str(data.get("pin_salt_b64", "")),
            pin_hash_b64=str(data.get("pin_hash_b64", "")),
            require_on_launch=bool(data.get("require_on_launch", True)),
            require_on_delete=bool(data.get("require_on_delete", True)),
            failed_attempts=int(data.get("failed_attempts", 0)),
            lockout_until_utc=float(data.get("lockout_until_utc", 0.0)),
            updated_utc=str(data.get("updated_utc", "")),
        )

    def _save_state(self, state: AppLockState) -> None:
        payload = json.dumps(asdict(state), separators=(",", ":"), sort_keys=True).encode("utf-8")
        buf = bytearray(payload)
        try:
            sealed = dpapi_protect(buf, description="SecureLocker:AppLock")
        finally:
            for i in range(len(buf)):
                buf[i] = 0
        atomic_write_bytes(self.lock_path, sealed)

    def is_enabled(self) -> bool:
        """Return True if Application Lock PIN is currently configured and enabled."""
        if not self.lock_path.is_file():
            return False
        st = self._load_state()
        return bool(st and st.enabled)

    def get_status(self) -> dict[str, Any]:
        """Return non-secret Application Lock status for GUI/CLI display."""
        if not self.lock_path.is_file():
            return {
                "enabled": False,
                "pin_length": 4,
                "require_on_launch": True,
                "require_on_delete": True,
                "failed_attempts": 0,
                "lockout_remaining_sec": 0,
                "updated_utc": "",
            }
        st = self._load_state()
        if st is None or not st.enabled:
            return {
                "enabled": False,
                "pin_length": st.pin_length if st else 4,
                "require_on_launch": st.require_on_launch if st else True,
                "require_on_delete": st.require_on_delete if st else True,
                "failed_attempts": 0,
                "lockout_remaining_sec": 0,
                "updated_utc": st.updated_utc if st else "",
            }
        rem = max(0, int(round(st.lockout_until_utc - time.time())))
        return {
            "enabled": True,
            "pin_length": st.pin_length,
            "require_on_launch": st.require_on_launch,
            "require_on_delete": st.require_on_delete,
            "failed_attempts": st.failed_attempts,
            "lockout_remaining_sec": rem,
            "updated_utc": st.updated_utc,
        }

    def verify_pin(self, pin: str) -> bool:
        """Verify 4/6-digit Application PIN with persisted exponential lockout protection."""
        st = self._load_state()
        if st is None or not st.enabled:
            return True

        now = time.time()
        if st.lockout_until_utc > now:
            rem = int(st.lockout_until_utc - now) + 1
            raise LockoutError(
                rem, f"Too many wrong Application PIN attempts. Retry in {rem}s."
            )

        clean = (pin or "").strip()
        if len(clean) != st.pin_length or not clean.isascii() or not clean.isdigit():
            self._record_failure(st, now)
            raise AuthenticationError(
                f"Invalid Application PIN (expected {st.pin_length} digits)."
            )

        salt = _b64d(st.pin_salt_b64)
        expected = _b64d(st.pin_hash_b64)
        candidate = self._derive_pin_hash(clean, salt)
        if not hmac.compare_digest(candidate, expected):
            self._record_failure(st, now)
            raise AuthenticationError("Incorrect Application PIN.")

        if st.failed_attempts or st.lockout_until_utc:
            st.failed_attempts = 0
            st.lockout_until_utc = 0.0
            self._save_state(st)
        return True

    def _record_failure(self, st: AppLockState, now: float) -> None:
        st.failed_attempts += 1
        if st.failed_attempts >= MAX_FAILED_ATTEMPTS:
            exponent = min(st.failed_attempts - MAX_FAILED_ATTEMPTS, 10)
            cooldown = min(MAX_LOCKOUT_SECONDS, BASE_LOCKOUT_SECONDS * (2**exponent))
            st.lockout_until_utc = now + cooldown
        self._save_state(st)

    def configure_pin(
        self,
        new_pin: str,
        *,
        pin_length: int = 4,
        current_pin: str | None = None,
        require_on_launch: bool = True,
        require_on_delete: bool = True,
    ) -> dict[str, Any]:
        """Enable or rotate the DPAPI-sealed 4/6-digit Application PIN."""
        clean_new = self.validate_pin(new_pin, pin_length)
        existing = self._load_state()
        if existing is not None and existing.enabled:
            if not current_pin:
                raise AuthenticationError("Current Application PIN is required before changing it.")
            self.verify_pin(current_pin)

        salt = os.urandom(16)
        pin_hash = self._derive_pin_hash(clean_new, salt)
        state = AppLockState(
            enabled=True,
            pin_length=pin_length,
            pin_salt_b64=_b64e(salt),
            pin_hash_b64=_b64e(pin_hash),
            require_on_launch=bool(require_on_launch),
            require_on_delete=bool(require_on_delete),
            failed_attempts=0,
            lockout_until_utc=0.0,
            updated_utc=utc_now_iso(),
        )
        self._save_state(state)
        return self.get_status()

    def update_preferences(
        self,
        *,
        current_pin: str,
        require_on_launch: bool,
        require_on_delete: bool,
    ) -> dict[str, Any]:
        """Update launch/delete enforcement flags after verifying current Application PIN."""
        self.verify_pin(current_pin)
        st = self._load_state()
        if st is None or not st.enabled:
            raise ValidationError("Application PIN is not configured.")
        st.require_on_launch = bool(require_on_launch)
        st.require_on_delete = bool(require_on_delete)
        st.updated_utc = utc_now_iso()
        self._save_state(st)
        return self.get_status()

    def disable_pin(self, current_pin: str) -> None:
        """Verify current Application PIN and remove Application Lock state."""
        existing = self._load_state()
        if existing is None or not existing.enabled:
            return
        self.verify_pin(current_pin)
        if self.lock_path.exists():
            self.lock_path.unlink()
