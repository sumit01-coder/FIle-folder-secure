"""Shared constants and cryptographic parameters for SecureLocker."""

from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "SecureLocker"
APP_VERSION = "1.0.12"
TOTP_ISSUER = "SecureLocker"
GITHUB_REPO = "sumit01-coder/FIle-folder-secure"
DEFAULT_UPDATE_MANIFEST_URL = (
    f"https://github.com/{GITHUB_REPO}/releases/latest/download/update-manifest.json"
)
UPDATE_CHECK_TIMEOUT_SEC = 10
DESKTOP_ICON_REL_PATH = "assets/securelocker.ico"

CONTAINER_MAGIC = b"VLSVLT01"
FORMAT_ID = "VLSVLT01"
CONTAINER_EXT = ".vlslock"
LOCKED_README_NAME = "LOCKED_README.txt"
LOCKER_IGNORE_NAME = ".lockerignore"
SHORTCUT_NAME = "Open SecureLocker.lnk"

MAX_HEADER_BYTES = 1024 * 1024  # 1 MiB
CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB
GZIP_COMPRESS_LEVEL = 5

SCRYPT_N = 131072  # 2^17
SCRYPT_R = 8
SCRYPT_P = 1
KEY_LEN = 32
NONCE_LEN = 12
SALT_LEN = 32

HKDF_INFO_PREFIX = "SECURE-LOCKER-v1|"
RECOVERY_HKDF_INFO_PREFIX = "SECURE-LOCKER-RECOVERY-v1|"
RECOVERY_KEY_PREFIX = "SLK-REC-"

MIN_PASSPHRASE_LEN = 12

TOTP_SECRET_BYTES = 20  # 160-bit Base32 seed
TOTP_DIGITS = 6
TOTP_PERIOD = 30
TOTP_SKEW_STEPS = 1

MAX_FAILED_ATTEMPTS = 5
BASE_LOCKOUT_SECONDS = 60
MAX_LOCKOUT_SECONDS = 24 * 3600

DEFAULT_STATE_DIR_NAME = "SecureLocker"
BACKUPS_DIR_NAME = "backups"
BACKUP_MANIFEST_NAME = "manifest.json"
CATALOG_EXT = ".catalog.dpapi"
SETTINGS_FILE_NAME = "settings.json"
APP_LOCK_FILE_NAME = "app_lock.dpapi"

DEFAULT_BACKUP_RETENTION_DAYS = 15
MIN_BACKUP_RETENTION_DAYS = 1
MAX_BACKUP_RETENTION_DAYS = 90

WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def get_state_root(override: str | os.PathLike[str] | None = None) -> Path:
    """Return the out-of-folder SecureLocker state directory."""
    if override is not None:
        return Path(override)
    env_override = os.environ.get("SECURE_LOCKER_HOME")
    if env_override:
        return Path(env_override)
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / DEFAULT_STATE_DIR_NAME
    return Path.home() / f".{DEFAULT_STATE_DIR_NAME.lower()}"
