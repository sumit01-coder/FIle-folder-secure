"""Domain exceptions for SecureLocker."""


class VaultError(Exception):
    """Base exception for all SecureLocker operations."""


class ValidationError(VaultError):
    """Raised when inputs, arguments, or passphrase rules fail validation."""


class LockoutError(VaultError):
    """Raised when too many failed authentication attempts trigger cooldown."""

    def __init__(self, remaining_seconds: int, message: str | None = None) -> None:
        self.remaining_seconds = max(1, int(remaining_seconds))
        super().__init__(
            message
            or f"Vault authentication temporarily locked. Retry in {self.remaining_seconds}s."
        )


class AuthenticationError(VaultError):
    """Raised when passphrase or TOTP authentication fails."""


class TamperError(VaultError):
    """Raised when container integrity, magic, header, tag, or hash verification fails."""


class PathSafetyError(TamperError):
    """Raised when an archive member attempts path traversal or unsafe file creation."""


class DpapiError(VaultError):
    """Raised when Windows DPAPI sealing/unsealing or state loading fails."""


class RecoveryError(VaultError):
    """Raised when emergency recovery key validation or unwrapping fails."""
