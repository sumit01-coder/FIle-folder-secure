# Contributing to SecureLocker

Thank you for helping improve **SecureLocker**! This project is open source under the [MIT License](LICENSE) so developers and security researchers can audit the cryptography, suggest improvements, and contribute new features.

## Getting Started

1. Fork the repository on GitHub and clone your fork locally:
   ```powershell
   git clone https://github.com/<your-username>/FIle-folder-secure.git
   cd FIle-folder-secure
   python -m pip install -r requirements.txt
   ```
2. Launch the desktop GUI from source:
   ```powershell
   pythonw locker_gui.pyw
   ```
3. Run the full security, DPAPI, retention, updater, and GUI test suite before and after changes:
   ```powershell
   python -B -m unittest discover -s tests -p "test_*.py" -v
   ```

## Project Layout

- `secure_locker/crypto_core.py` — `Scrypt`, `HKDF-SHA256`, `AES-256-GCM`, `TOTP`, recovery key wrapping
- `secure_locker/dpapi.py` — Windows `crypt32` DPAPI state store, index, and 15-day snapshot manifests
- `secure_locker/archive.py` — `VLSVLT01` streaming archive, `.lockerignore`, Tar-Slip & ADS guards
- `secure_locker/vault.py` — High-level lock, unlock, verify, recover, and backup restore workflows
- `secure_locker/app_lock.py` — DPAPI-sealed 4/6-digit Application PIN & lockout enforcement
- `secure_locker/updater.py` — HTTPS + `SHA-256` manifest checks, `Range` resume, and in-place upgrades
- `secure_locker/gui.py` — PySide6 + QtSvg desktop interface (`Light` / `Dark` themes)
- `tests/` — Automated unit, security, and GUI test modules

## Contribution Guidelines

- Never commit `.vlslock`, `.dpapi`, `.lnk`, `LOCKED_README.txt`, `dist/`, or `build/` artifacts (CI enforces this via `.github/workflows/vault-safety.yml`).
- Preserve fail-closed security invariants (encrypt-then-verify before deleting plaintext, no secrets in CLI arguments or plaintext headers, and DPAPI tamper rejection).
- Include or update regression tests under `tests/` when adding new features or fixing bugs.
- Open a clear Pull Request describing what changed and confirming all unit tests pass.
