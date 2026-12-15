# SecureLocker — Standalone File & Folder Locker

A Windows-native File & Folder Locker built with **Scrypt (`N=2^17`)**, **HKDF-SHA256**, **chunked AES-256-GCM (`VLSVLT01`)**, **Windows DPAPI (`CryptProtectData`)**, and **RFC 6238 TOTP 2FA** (Google Authenticator).

## Features

- **Zero-Plaintext Encrypted Container (`.vlslock`):** Compresses and encrypts individual files (`document.pdf` → `document.pdf.vlslock`) or entire folders (`vault.vlslock`), including hidden files (`.env`, `.htaccess`) and full `.git/` repository history, with zero unencrypted filenames in the container header.
- **2FA Google Authenticator Pairing & Anti-Replay:** Inline GUI Pairing Wizard (`Pair New Device (init)`) with scannable QR code + Base32 setup key + `otpauth://` URI, `±1` step clock skew tolerance, strict monotonic anti-replay (`matched_step > last_matched_step`), and persisted exponential lockout (`5` failures → `60s` doubling cooldown).
- **Windows DPAPI Out-of-Folder Key Binding:** `vault_pepper`, TOTP secret, replay state, and lockout counters are sealed via `crypt32.dll` (`CryptProtectData` / `CryptUnprotectData`) under `%LOCALAPPDATA%\SecureLocker\`.
- **100% Self-Verification Before Plaintext Removal:** Writes atomically via `.tmp` + `os.fsync` + `os.replace`, then verifies every AES-256-GCM tag, chunk index, EOF boundary, and stream SHA-256 before removing plaintext files (including Windows read-only `.git/objects/pack/*.idx` files).
- **Tar-Slip & Link Defense:** Rejects `../`, absolute/UNC/drive paths, Windows reserved device names, symlinks, hardlinks, and special device entries before writing to disk.
- **`.lockerignore` Support:** Optional gitignore-style exclusions inside locked folders.
- **Disaster Recovery (`recover`):** One-time 256-bit `SLK-REC-...` Emergency Recovery Key wraps `vault_pepper` in the container header so a lost phone or wiped Windows profile can re-pair 2FA without losing data.
- **HiDPI Desktop GUI & Shortcuts:** Tkinter `clam` UI with **Browse File...**, **Browse Folder...**, **Browse Vault...**, native Win32 drag-and-drop (`WM_DROPFILES`), real-time 30s TOTP countdown bar, passphrase readiness meter, and 1-click `.lnk` shortcuts (**Pin to Desktop**, Start Menu, and locked folder).

## Quickstart

### Install Runtime Dependency

```powershell
python -m pip install -r requirements.txt
```

### Launch Desktop GUI

```powershell
pythonw locker_gui.pyw
```

### CLI Usage

```powershell
# 1. Pair Google Authenticator & create a vault identity
python -B locker.py init --target "D:\SensitiveDocs" --label "SensitiveDocs"

# 2. Lock a folder or single file
python -B locker.py lock "D:\SensitiveDocs"
python -B locker.py lock "D:\secret.pdf"

# 3. Verify container integrity without extracting
python -B locker.py verify "D:\SensitiveDocs\vault.vlslock"

# 4. Unlock container
python -B locker.py unlock "D:\SensitiveDocs\vault.vlslock"

# 5. Recover after lost phone / wiped Windows profile
python -B locker.py recover "D:\SensitiveDocs\vault.vlslock"

# 6. Sync runtime to %LOCALAPPDATA%\SecureLocker\app and create shortcuts
python -B locker.py shortcut --desktop --start-menu
```

## `.lockerignore` Example

Place a `.lockerignore` file inside a folder to skip specific patterns when locking:

```gitignore
# Ignore build outputs and temporary logs
dist/
*.log
/local-cache/
!important.log
```

## Running Tests

```powershell
python -B -m unittest discover -s tests -p "test_*.py" -v
```
