"""Cryptographic primitives: Scrypt, HKDF-SHA256, AES-256-GCM, TOTP, and recovery wrapping."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from typing import Any
from urllib.parse import quote

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.twofactor.totp import TOTP

from .constants import (
    BASE_LOCKOUT_SECONDS,
    HKDF_INFO_PREFIX,
    KEY_LEN,
    MAX_FAILED_ATTEMPTS,
    MAX_LOCKOUT_SECONDS,
    MIN_PASSPHRASE_LEN,
    NONCE_LEN,
    RECOVERY_HKDF_INFO_PREFIX,
    RECOVERY_KEY_PREFIX,
    SALT_LEN,
    SCRYPT_N,
    SCRYPT_P,
    SCRYPT_R,
    TOTP_DIGITS,
    TOTP_ISSUER,
    TOTP_PERIOD,
    TOTP_SECRET_BYTES,
    TOTP_SKEW_STEPS,
)
from .exceptions import AuthenticationError, LockoutError, RecoveryError, ValidationError


def zero_bytearray(buf: bytearray | None) -> None:
    """Overwrite mutable secret buffer contents with zero bytes."""
    if buf is None:
        return
    for idx in range(len(buf)):
        buf[idx] = 0


def validate_passphrase(passphrase: str) -> bytearray:
    """Validate minimum passphrase requirements and return UTF-8 bytearray."""
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_LEN:
        raise ValidationError(
            f"Master passphrase must be at least {MIN_PASSPHRASE_LEN} characters long."
        )
    return bytearray(passphrase.encode("utf-8"))


def assess_passphrase_strength(passphrase: str) -> tuple[str, int]:
    """Return a user-friendly readiness label and 0-100 score for the GUI meter."""
    if not passphrase:
        return ("Enter passphrase (min 12 chars)", 0)
    length = len(passphrase)
    if length < MIN_PASSPHRASE_LEN:
        pct = min(45, int((length / MIN_PASSPHRASE_LEN) * 45))
        return (f"Too short ({length}/{MIN_PASSPHRASE_LEN} chars)", pct)

    classes = sum(
        [
            any(c.islower() for c in passphrase),
            any(c.isupper() for c in passphrase),
            any(c.isdigit() for c in passphrase),
            any(not c.isalnum() for c in passphrase),
        ]
    )
    score = min(100, 50 + (length - MIN_PASSPHRASE_LEN) * 3 + classes * 8)
    if score >= 85:
        return (f"Strong ({length} chars)", score)
    return (f"Ready ({length} chars)", score)


def derive_pass_key(
    passphrase_bytes: bytes | bytearray,
    salt: bytes,
    *,
    n: int = SCRYPT_N,
    r: int = SCRYPT_R,
    p: int = SCRYPT_P,
) -> bytearray:
    """Stretch passphrase using memory-hard Scrypt into a 32-byte key."""
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=n, r=r, p=p)
    return bytearray(kdf.derive(bytes(passphrase_bytes)))


def compute_passphrase_hmac(vault_pepper: bytes | bytearray, pass_key: bytes | bytearray) -> str:
    """Compute keyed HMAC-SHA256 verifier stored only inside DPAPI state."""
    digest = hmac.new(bytes(vault_pepper), bytes(pass_key), hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def verify_passphrase_hmac(
    vault_pepper: bytes | bytearray, pass_key: bytes | bytearray, expected_b64: str
) -> bool:
    """Constant-time check of passphrase verifier stored in DPAPI state."""
    actual = hmac.new(bytes(vault_pepper), bytes(pass_key), hashlib.sha256).digest()
    try:
        expected = base64.b64decode(expected_b64.encode("ascii"), validate=True)
    except Exception:
        return False
    return hmac.compare_digest(actual, expected)


def derive_dek(
    pass_key: bytes | bytearray,
    vault_pepper: bytes | bytearray,
    salt: bytes,
    vault_id: str,
) -> bytearray:
    """Combine stretched passphrase key and DPAPI vault_pepper via HKDF-SHA256."""
    ikm = bytearray(bytes(pass_key) + bytes(vault_pepper))
    try:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_LEN,
            salt=salt,
            info=f"{HKDF_INFO_PREFIX}{vault_id}".encode("utf-8"),
        )
        return bytearray(hkdf.derive(bytes(ikm)))
    finally:
        zero_bytearray(ikm)


def build_chunk_aad(header_sha256: bytes, chunk_index: int, is_last: bool) -> bytes:
    """Construct domain-bound AAD chaining container header hash, index, and EOF flag."""
    return header_sha256 + struct.pack(">IB", chunk_index, 1 if is_last else 0)


def encrypt_chunk(dek: bytes | bytearray, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt a single plaintext chunk with AES-256-GCM and a fresh 96-bit nonce."""
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(bytes(dek)).encrypt(nonce, plaintext, aad)
    return nonce, ct


def decrypt_chunk(dek: bytes | bytearray, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Decrypt and authenticate a single chunk with AES-256-GCM."""
    return AESGCM(bytes(dek)).decrypt(nonce, ciphertext, aad)


def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 TOTP secret compatible with Google Authenticator."""
    raw = os.urandom(TOTP_SECRET_BYTES)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def _normalize_b32(secret_b32: str) -> bytes:
    cleaned = "".join(secret_b32.strip().split()).upper()
    pad = (-len(cleaned)) % 8
    padded = cleaned + ("=" * pad)
    return base64.b32decode(padded, casefold=True)


def build_otpauth_uri(
    secret_b32: str, account_name: str, issuer: str = TOTP_ISSUER
) -> str:
    """Build standard Google Authenticator otpauth:// provisioning URI."""
    label = f"{quote(issuer)}:{quote(account_name)}"
    return (
        f"otpauth://totp/{label}"
        f"?secret={secret_b32}&issuer={quote(issuer)}"
        f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}"
    )


def current_totp_code(secret_b32: str, timestamp: float | None = None) -> str:
    """Generate the current 6-digit TOTP code for a given timestamp."""
    now = time.time() if timestamp is None else float(timestamp)
    key = _normalize_b32(secret_b32)
    totp = TOTP(key=key, length=TOTP_DIGITS, algorithm=hashes.SHA1(), time_step=TOTP_PERIOD)
    return totp.generate(int(now)).decode("ascii")


def totp_seconds_remaining(timestamp: float | None = None) -> int:
    """Return remaining seconds in the current 30-second TOTP window (1..30)."""
    now = time.time() if timestamp is None else float(timestamp)
    elapsed = int(now) % TOTP_PERIOD
    return TOTP_PERIOD - elapsed


def verify_totp_code(
    secret_b32: str,
    code: str,
    *,
    last_matched_step: int = -1,
    now: float | None = None,
    skew: int = TOTP_SKEW_STEPS,
) -> tuple[bool, int]:
    """Verify a 6-digit TOTP code with ±skew tolerance and strict monotonic anti-replay."""
    cleaned = "".join(ch for ch in (code or "").strip() if ch.isdigit())
    if len(cleaned) != TOTP_DIGITS:
        return False, -1

    ts = int(time.time() if now is None else now)
    current_step = ts // TOTP_PERIOD
    key = _normalize_b32(secret_b32)
    totp = TOTP(key=key, length=TOTP_DIGITS, algorithm=hashes.SHA1(), time_step=TOTP_PERIOD)

    offsets = [0]
    for delta in range(1, skew + 1):
        offsets.extend([-delta, delta])

    for offset in offsets:
        step = current_step + offset
        if step < 0:
            continue
        expected = totp.generate(step * TOTP_PERIOD)
        if secrets.compare_digest(expected, cleaned.encode("ascii")):
            if step <= last_matched_step:
                return False, -1
            return True, step

    return False, -1


def check_lockout(lockout_until_utc: float, now: float | None = None) -> None:
    """Raise LockoutError if the vault is currently in exponential backoff cooldown."""
    ts = time.time() if now is None else float(now)
    if lockout_until_utc > ts:
        remaining = int(lockout_until_utc - ts + 0.999)
        raise LockoutError(remaining)


def compute_next_lockout(failed_attempts: int, now: float | None = None) -> tuple[int, float]:
    """Increment failure count and return (new_failed_attempts, lockout_until_utc)."""
    ts = time.time() if now is None else float(now)
    new_count = failed_attempts + 1
    if new_count < MAX_FAILED_ATTEMPTS:
        return new_count, 0.0
    exponent = new_count - MAX_FAILED_ATTEMPTS
    cooldown = min(MAX_LOCKOUT_SECONDS, BASE_LOCKOUT_SECONDS * (2**exponent))
    return new_count, ts + cooldown


def format_recovery_key(raw_key: bytes) -> str:
    """Encode 256-bit recovery key as grouped SLK-REC-XXXX-... string."""
    b32 = base64.b32encode(raw_key).decode("ascii").rstrip("=")
    groups = [b32[i : i + 4] for i in range(0, len(b32), 4)]
    return RECOVERY_KEY_PREFIX + "-".join(groups)


def parse_recovery_key(recovery_key: str) -> bytearray:
    """Decode an Emergency Recovery Key (SLK-REC-... or VLS-REC-...) into 32 raw bytes."""
    text = (recovery_key or "").strip().upper()
    for prefix in (RECOVERY_KEY_PREFIX, "VLS-REC-"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
            break
    cleaned = text.replace("-", "").replace(" ", "")
    if not cleaned:
        raise RecoveryError("Recovery key cannot be empty.")
    pad = (-len(cleaned)) % 8
    try:
        raw = base64.b32decode(cleaned + ("=" * pad), casefold=True)
    except Exception as exc:
        raise RecoveryError("Invalid recovery key format.") from exc
    if len(raw) != KEY_LEN:
        raise RecoveryError(f"Recovery key must decode to {KEY_LEN} bytes (got {len(raw)}).")
    return bytearray(raw)


def generate_recovery_key_and_wrap(
    vault_pepper: bytes | bytearray, vault_id: str
) -> tuple[str, dict[str, Any]]:
    """Create a one-time 256-bit Emergency Recovery Key and wrap vault_pepper for container header."""
    raw_recovery = bytearray(os.urandom(KEY_LEN))
    wrap_salt = os.urandom(SALT_LEN)
    wrap_nonce = os.urandom(NONCE_LEN)
    try:
        wrap_key = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_LEN,
            salt=wrap_salt,
            info=f"{RECOVERY_HKDF_INFO_PREFIX}{vault_id}".encode("utf-8"),
        ).derive(bytes(raw_recovery))
        wrapped = AESGCM(wrap_key).encrypt(
            wrap_nonce, bytes(vault_pepper), vault_id.encode("utf-8")
        )
        recovery_str = format_recovery_key(bytes(raw_recovery))
    finally:
        zero_bytearray(raw_recovery)

    wrap_obj = {
        "alg": "HKDF-SHA256+AES-256-GCM",
        "salt_b64": base64.b64encode(wrap_salt).decode("ascii"),
        "nonce_b64": base64.b64encode(wrap_nonce).decode("ascii"),
        "ct_b64": base64.b64encode(wrapped).decode("ascii"),
    }
    return recovery_str, wrap_obj


def unwrap_vault_pepper(
    recovery_key: str, recovery_wrap: dict[str, Any], vault_id: str
) -> bytearray:
    """Unwrap vault_pepper from container header recovery_wrap using the Emergency Recovery Key."""
    raw_recovery = parse_recovery_key(recovery_key)
    try:
        wrap_salt = base64.b64decode(recovery_wrap["salt_b64"].encode("ascii"), validate=True)
        wrap_nonce = base64.b64decode(recovery_wrap["nonce_b64"].encode("ascii"), validate=True)
        wrapped_ct = base64.b64decode(recovery_wrap["ct_b64"].encode("ascii"), validate=True)
    except Exception as exc:
        raise RecoveryError("Malformed recovery_wrap metadata in vault header.") from exc

    try:
        wrap_key = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_LEN,
            salt=wrap_salt,
            info=f"{RECOVERY_HKDF_INFO_PREFIX}{vault_id}".encode("utf-8"),
        ).derive(bytes(raw_recovery))
        pepper = AESGCM(wrap_key).decrypt(wrap_nonce, wrapped_ct, vault_id.encode("utf-8"))
        return bytearray(pepper)
    except Exception as exc:
        raise RecoveryError("Invalid Emergency Recovery Key for this vault.") from exc
    finally:
        zero_bytearray(raw_recovery)
