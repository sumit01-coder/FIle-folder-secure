<div align="center">

# 🔐 SecureLocker

**Zero-Plaintext Windows File & Folder Vault powered by `Scrypt` + `HKDF-SHA256` + Chunked `AES-256-GCM` + Windows `DPAPI` + RFC 6238 `TOTP` 2FA**

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![GUI](https://img.shields.io/badge/UI-PySide6%20%2B%20QtSvg-41CD52?style=for-the-badge&logo=qt&logoColor=white)](https://doc.qt.io/qtforpython-6/)
[![Crypto](https://img.shields.io/badge/Encryption-AES--256--GCM-1668E3?style=for-the-badge&logo=letsencrypt&logoColor=white)](#cryptographic-key-schedule--wire-format)
[![2FA](https://img.shields.io/badge/2FA-RFC%206238%20TOTP-0D9488?style=for-the-badge&logo=googleauthenticator&logoColor=white)](#key-features)
[![Platform](https://img.shields.io/badge/Platform-Windows%20DPAPI-0078D4?style=for-the-badge&logo=windows&logoColor=white)](#system-architecture)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge)](LICENSE)

[GUI Showcase](#-gui-showcase) • [Architecture](#-system-architecture) • [GUI User Guide](#-step-by-step-gui-user-guide) • [CLI Usage](#-cli-usage) • [Security & Tests](#-verification--cicd-guardrails) • [License](#-license)

</div>

---

## 📖 Description

**SecureLocker** is a standalone desktop & CLI security tool for Windows that seals sensitive **individual files** (`document.pdf` → `document.pdf.vlslock`) or **entire project directories** (`vault.vlslock`, including `.env`, `.htaccess`, and full `.git/` history) into authenticated, zero-metadata `.vlslock` containers.

Unlike basic password-zippers or folder-hiding scripts, SecureLocker enforces **two independent secrets**—a memory-hard `Scrypt` passphrase and a hardware/user-bound Windows `DPAPI` `vault_pepper` stored **outside** the locked folder—alongside strict monotonic anti-replay Google Authenticator `TOTP` verification, 100% decrypt-and-hash self-verification before removing plaintext, and Tar-Slip traversal immunity.

---

## 🎨 GUI Showcase

Built with **PySide6 (`Qt 6`) + `QtSvg`** and custom HiDPI Lucide-style vector icons, frosted card surfaces, soft elevation shadows, drag-and-drop targeting, and instant **Light / Dark** theme switching (`Ctrl+T`).

<table>
  <tr>
    <td width="50%" align="center">
      <b>Vault Workspace (Airy Light Mode)</b><br><br>
      <img src="docs/assets/gui-workspace-light.png" alt="SecureLocker Light Mode Vault Workspace" width="100%"/>
    </td>
    <td width="50%" align="center">
      <b>Vault Workspace (Obsidian Dark Mode)</b><br><br>
      <img src="docs/assets/gui-workspace-dark.png" alt="SecureLocker Dark Mode Vault Workspace" width="100%"/>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <b>Interactive Quick Start Guide (First Launch)</b><br><br>
      <img src="docs/assets/gui-quick-start.png" alt="SecureLocker Quick Start Guide" width="100%"/>
    </td>
    <td width="50%" align="center">
      <b>Inline Google Authenticator Pairing & Recovery Key</b><br><br>
      <img src="docs/assets/gui-pair-2fa.png" alt="SecureLocker Pair 2FA QR Wizard" width="100%"/>
    </td>
  </tr>
</table>

---

## ✨ Key Features

| Domain | Capabilities |
| :--- | :--- |
| **Zero-Plaintext `VLSVLT01` Container** | Compresses and encrypts files, directories, `.env`/`.htaccess`, and `.git/` history into a single container. Filenames and folder trees never appear in the plaintext JSON header. |
| **Dual File + Folder Support** | Lock single files (`secret.pdf` → `secret.pdf.vlslock`) or entire folders (`vault.vlslock`) with `.lockerignore` exclusion rules (`!negation`, `dir/`, globs). |
| **RFC 6238 2FA & Anti-Replay** | 160-bit Base32 TOTP seed (`SHA1`, `6` digits, `30s` period, `±1` skew tolerance), strict monotonic anti-replay (`matched_step > last_matched_step`), and `5`-attempt exponential lockout (`60s` doubling backoff). |
| **Windows DPAPI Key Binding** | Native `ctypes` integration with `crypt32.dll` (`CryptProtectData` / `CryptUnprotectData`) and `kernel32.dll` (`LocalFree`) binds TOTP secrets, `vault_pepper`, and lockout state to the local Windows user SID under `%LOCALAPPDATA%\SecureLocker\`. |
| **Zero-Data-Loss Atomic Sealing** | Writes via `.tmp` + `flush` + `os.fsync` + `os.replace`, then performs **100% decrypt-and-hash self-verification** before deleting any plaintext (clearing Windows read-only attributes on `.git/objects/pack/*.idx`). |
| **Tar-Slip & Link Immunity** | Blocks `../`, absolute/UNC/drive paths, Windows reserved device names (`CON`, `NUL`, `COM1`..`LPT9`), symlinks, hardlinks, and device nodes before writing a single byte on unlock. |
| **Disaster Recovery (`recover`)** | One-time `256`-bit `SLK-REC-...` Emergency Recovery Key wraps `vault_pepper` inside the container header so a lost phone or wiped Windows profile can re-pair 2FA without losing files. |
| **NTFS Delete-Guard & 15-Day Backups** | Applies Windows NTFS `Deny (DE,DC)` + read-only ACLs (`icacls`) to protect both `.vlslock` targets and timestamped 15-day encrypted backup snapshots under `%LOCALAPPDATA%\SecureLocker\backups\` (plus optional secondary mirror folder). Detects **exact deleted files** via DPAPI-sealed file catalogs so users can restore selected deleted files or 100% of a vault within 15 days (`deleted`, `backups`, `restore-backup`). |
| **1-Click Windows Integration** | Syncs standalone runtime to `%LOCALAPPDATA%\SecureLocker\app\` (`sys.dont_write_bytecode = True`) and creates `.lnk` shortcuts with custom multi-res `.ico` icons, optional System Tray minimize, Single-Instance target forwarding, and opt-in `HKCU` `.vlslock` Explorer integration. |
| **Desktop Menu Bar, Updater & Troubleshooter** | Themed `File / Vault / View / Tools / Help` menu bar, HTTPS + `SHA-256`-verified application updater (`updater.py`), 8-point non-destructive system troubleshooter (`diagnostics.py`) with sanitized JSON report export, and PyInstaller + Inno Setup desktop packaging. |

---

## 🏗 System Architecture

### Component & Security Boundary Diagram

```mermaid
flowchart TB
    subgraph UserPC["Windows Workstation"]
        GUI["PySide6 + QtSvg Desktop GUI (locker_gui.pyw)"]
        CLI["CLI Entrypoint (locker.py)"]
        CORE["VaultEngine & Streaming Archive (vault.py / archive.py)"]
        WIN["Windows .lnk Shortcuts (WScript.Shell / pythonw.exe)"]
        DPAPI["Windows DPAPI (crypt32.dll / kernel32.dll)"]
        APPDATA["Out-of-Folder Protected State (%LOCALAPPDATA%\\SecureLocker)"]
        TARGET["Protected Target (.vlslock Container vs Plaintext Files)"]
    end

    PHONE["Google Authenticator (RFC 6238 TOTP)"] -->|"Live 6-digit OTP + 12+ char Passphrase"| GUI
    WIN -->|"Zero-console launch"| GUI
    GUI -->|"In-process calls (no CLI secret args)"| CORE
    CLI -->|"Interactive / stdin secrets"| CORE
    CORE <-->|"Seals & unseals TOTP, pepper, replay step, lockout"| DPAPI
    DPAPI <-->|"vaults/<vault_id>.dpapi + index.json + activity.json"| APPDATA
    CORE -->|"Scrypt + HKDF-SHA256 + 4 MiB AES-256-GCM chunks"| TARGET
```

### Cryptographic Key Schedule & Wire Format

```mermaid
flowchart LR
    PW["Master Passphrase (12+ chars)"] -->|"Scrypt (N=131072, r=8, p=1)"| PK["pass_key (32B)"]
    PEP["DPAPI vault_pepper (32B) or SLK-REC Unwrap"] --> HKDF["HKDF-SHA256 (salt=kdf_salt, info='SECURE-LOCKER-v1|vault_id')"]
    PK --> HKDF
    HKDF --> DEK["DEK (32B)"]
    TAR["tar.gz Stream (level 5) + Ephemeral RAM Staging"] -->|"AES-256-GCM (12B nonce, AAD=SHA256(header)||idx||is_last)"| VLT["vault.vlslock (VLSVLT01)"]
    DEK --> VLT
    VLT -->|"100% Tag + EOF + SHA-256 Self-Verify"| PURGE["Safe Plaintext Cleanup"]
```

#### `VLSVLT01` Container Binary Layout

| Section | Size | Contents & Cryptographic Binding |
| :--- | :--- | :--- |
| **Magic** | `8` bytes | `b"VLSVLT01"` |
| **Header Length** | `4` bytes | Big-endian `uint32` (enforced `<= 1 MiB`) |
| **JSON Header** | Variable | Non-secret metadata only: `format`, `vault_id`, `created_utc`, `target_mode`, `kdf`, `cipher`, `chunk_size` (`4 MiB`), `chunk_count`, `entry_count`, `manifest_sha256`, `recovery_wrap` |
| **Chunk `i` (`0..N-1`)** | `12 + 4 + ct_len` | `nonce (12B)` + `ct_len (uint32)` + `AES-256-GCM(DEK, nonce, chunk_i, AAD)` where `AAD = SHA256(header_bytes) \|\| pack(">IB", i, is_last)` |

---

## 🧭 Step-by-Step GUI User Guide

### 0. Install & Launch
```powershell
python -m pip install -r requirements.txt
pythonw locker_gui.pyw
```
*(Or double-click **`SecureLocker.lnk`** on your Desktop, Windows Start Menu, or project folder.)*

### Step 1 — Pair Google Authenticator (`Pair 2FA`)
1. Open **Pair 2FA** in the left sidebar (or click **Manage 2FA** / press `Ctrl+2`).
2. Enter an optional **Vault label** (e.g. `Project Documents`) and a **12+ character Passphrase** + **Confirm**.
3. Click **`1. Generate Setup Key & QR`**.
4. Scan the QR code with **Google Authenticator** (or click **Copy** next to the Base32 key).
5. Enter the live 6-digit code and click **`2. Verify & Seal DPAPI`**.
6. **Save your one-time `SLK-REC-...` Emergency Recovery Key offline.**

### Step 2 — Lock a File or Folder
1. Drag & drop any file or folder onto the dashed drop zone (or click **Choose file** / **Choose folder**).
2. Confirm the paired **Vault** on the right **Lock / Unlock / Verify** card and enter your **Passphrase**.
3. *(Optional)* Check **Keep source files** to keep the unencrypted copy alongside the container.
4. Click **Lock File** or **Lock Folder** — SecureLocker seals and verifies 100% of chunks before removing plaintext.

### Step 3 — Verify Container Integrity (Without Extracting)
1. Click **Open vault**, drop a `.vlslock` file, or click a locked item in **Vault Workspace**.
2. Enter your **Passphrase** and the live 6-digit **2FA Code** (watch the `30s` countdown ring).
3. Click **Verify** to validate every `AES-256-GCM` tag, EOF boundary, and stream SHA-256 without writing to disk.

### Step 4 — Unlock Your Files
1. Select the `.vlslock` archive, enter your **Passphrase** + live **2FA Code**, and click **Unlock Vault**.
2. Files, folders, hidden configs, and timestamps restore atomically.

### Step 5 — Recover After Lost Phone or Windows Reset (`Recovery`)
1. Open **Recovery** from the sidebar (or click **View recovery options**).
2. Browse to your `.vlslock` file, paste your **`SLK-REC-...`** key + **Passphrase**, and click **`1. Unwrap Key & Generate New 2FA QR`**.
3. Scan the new QR in Google Authenticator, confirm the new 6-digit code, and click **`2. Restore DPAPI State`**.

> **Keyboard Shortcuts:** `Ctrl+1` Workspace · `Ctrl+2` Pair 2FA · `Ctrl+,` Settings · `Ctrl+T` Light/Dark Theme

---

## 💻 CLI Usage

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

# 6. List deleted recoverable files, active 15-day snapshots, or restore selected / full vault
python -B locker.py deleted
python -B locker.py backups
python -B locker.py restore-backup <vault_id> --files "sub/photo.jpg" "notes.txt"
python -B locker.py restore-backup <vault_id>
python -B locker.py prune-backups

# 7. Sync runtime to %LOCALAPPDATA%\SecureLocker\app and create Windows shortcuts
python -B locker.py shortcut --desktop --start-menu
```

### `.lockerignore` Example
Place a `.lockerignore` file inside a folder to skip specific patterns when locking:

```gitignore
# Ignore build outputs and temporary logs
dist/
*.log
/local-cache/
!important.log
```

---

## 🧰 Tech Stack & Repository Layout

```text
file-folder-locker-project/
├── locker.py                     # Zero-bytecode CLI launcher
├── locker_gui.pyw                # Zero-console PySide6 GUI launcher
├── pyproject.toml                # Package metadata & entrypoints
├── requirements.txt              # cryptography>=46.0.0, PySide6>=6.5.0
├── LICENSE                       # MIT License
├── .github/workflows/
│   ├── vault-safety.yml          # CI tests, artifact guard & PyInstaller .exe smoke build
│   └── release-desktop.yml       # Tag-driven Release (.exe, Inno Setup, SHA256, update-manifest)
├── installer/
│   └── SecureLocker.iss          # Per-user Inno Setup Windows installer script
├── scripts/
│   └── build_desktop.py          # Automated .ico + PyInstaller + Inno Setup + manifest builder
├── docs/assets/                  # Rendered GUI showcase screenshots
├── secure_locker/
│   ├── app_lock.py               # DPAPI-sealed 4/6-digit Application PIN & lockout guard
│   ├── crypto_core.py            # Scrypt, HKDF-SHA256, AES-GCM, TOTP, recovery wrap
│   ├── dpapi.py                  # Windows DPAPI bindings, index & 15-day backup store
│   ├── fs_guard.py               # Windows NTFS Deny-Delete ACL guard (icacls)
│   ├── archive.py                # Streaming tar.gz, .lockerignore, Tar-Slip & selective restore
│   ├── vault.py                  # VaultEngine (init/lock/unlock/verify/recover/restore/purge)
│   ├── time_utils.py             # Live system-synced & IST (+05:30) timeline formatting
│   ├── gui.py                    # PySide6 + QtSvg UI, PIN Gate, Menu Bar, Tray & Updater
│   ├── desktop_shell.py          # QLocalServer single-instance IPC & HKCU Explorer integration
│   ├── updater.py                # HTTPS release manifest check & SHA-256 installer verifier
│   ├── diagnostics.py            # 8-point self-diagnostics & secret-free report export
│   ├── icons.py                  # Lucide-style SVG renderer & multi-res .ico generator
│   ├── theme.py                  # Light/Dark QSS design tokens & menu bar styling
│   ├── qr_pure.py                # Zero-dependency pure-Python QR encoder (ISO 18004)
│   ├── shortcuts.py              # Windows .lnk WScript.Shell & AppData runtime sync
│   └── cli.py                    # CLI subcommands
└── tests/
    ├── test_crypto_and_dpapi.py          # DPAPI tamper, TOTP replay, lockout, bit-flip
    ├── test_vault_operations.py          # Folder/.git/read-only, .lockerignore, Tar-Slip
    ├── test_delete_protection.py         # NTFS Delete-Guard ACL & Shadow Backup restore
    ├── test_backup_retention.py          # 15-day retention, deleted-file diff, selective restore
    ├── test_updater.py                   # Manifest SemVer & SHA-256 update tamper checks
    ├── test_diagnostics.py               # Troubleshooter checks, auto-fix & report export
    ├── test_desktop_shell_and_menubar.py # Menu Bar, .ico header, SingleInstance IPC, build
    ├── test_ui_responsiveness_and_bugs.py # Async QThread retention, dialogs & menu guards
    ├── test_timeline_applock_and_updater_ux.py # Live IST/System timeline, 4/6-digit PIN & updater UX
    ├── test_named_vaults_and_recovery_intel.py # Per-target vault names & intelligent recovery state
    ├── test_gui_and_shortcuts.py         # PySide6 UI, QR matrix, .lnk shortcuts, CLI
├── CHANGELOG.md                          # Structured per-version highlights for Update UI
```

---

## 📦 Building the Standalone Desktop Application

```powershell
python -m pip install "pyinstaller>=6.0"
python -B scripts/build_desktop.py
```

Produces `dist/SecureLocker/SecureLocker.exe` (with embedded multi-res DIB/PNG shield icon & Windows `VERSIONINFO`), portable archive `dist/SecureLocker-Portable-v1.0.9-win64.zip`, `dist/SHA256SUMS.txt`, `dist/update-manifest.json`, and (when Inno Setup `ISCC.exe` is installed) `dist/SecureLockerSetup-v1.0.9.exe`.

> **Authenticode Signing & Windows SmartScreen Note:** Releases publish exact `SHA-256` checksums in `SHA256SUMS.txt` alongside full PE `VERSIONINFO` metadata. Optional CI Authenticode signing runs automatically in [release-desktop.yml](.github/workflows/release-desktop.yml) whenever repository secrets `SIGNING_PFX_BASE64` and `SIGNING_PFX_PASSWORD` are configured with a trusted Code Signing Certificate. Unsigned community builds trigger Windows Defender SmartScreen until signed by a trusted CA — always verify `Get-FileHash SecureLockerSetup-v1.0.9.exe -Algorithm SHA256` against `SHA256SUMS.txt` before choosing **More info -> Run anyway**.

---

## ✅ Verification & CI/CD Guardrails

Run the full adversarial security, desktop shell, and UI test suite (`45` test cases):

```powershell
python -B -m unittest discover -s tests -p "test_*.py" -v
```

GitHub Actions ([vault-safety.yml](.github/workflows/vault-safety.yml) and [release-desktop.yml](.github/workflows/release-desktop.yml)) runs all `45` tests on `windows-latest`, guards against committed `*.vlslock` / `LOCKED_README.txt` / `*.lnk` / `*.dpapi` / build artifacts, builds & smoke-tests `SecureLocker.exe`, and publishes tagged `v*.*.*` desktop installers with `update-manifest.json`.

---

## 📄 License

Distributed under the **MIT License**. See [LICENSE](LICENSE) for full terms.
