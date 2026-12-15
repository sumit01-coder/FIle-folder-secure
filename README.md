# SecureLocker — Standalone File & Folder Locker

A Windows-native File & Folder Locker built with **Scrypt (`N=2^17`)**, **HKDF-SHA256**, **chunked AES-256-GCM (`VLSVLT01`)**, **Windows DPAPI (`CryptProtectData`)**, and **RFC 6238 TOTP 2FA** (Google Authenticator).

## Features

- **Zero-Plaintext Encrypted Container (`.vlslock`):** Compresses and encrypts individual files (`document.pdf` → `document.pdf.vlslock`) or entire folders (`vault.vlslock`), including hidden files (`.env`, `.htaccess`) and full `.git/` repository history, with zero unencrypted filenames in the container header.
- **2FA Google Authenticator Pairing & Anti-Replay:** Built-in **Pair 2FA** wizard with scannable QR code + Base32 setup key + `otpauth://` URI, `±1` step clock skew tolerance, strict monotonic anti-replay (`matched_step > last_matched_step`), and persisted exponential lockout (`5` failures → `60s` doubling cooldown).
- **Windows DPAPI Out-of-Folder Key Binding:** `vault_pepper`, TOTP secret, replay state, and lockout counters are sealed via `crypt32.dll` (`CryptProtectData` / `CryptUnprotectData`) under `%LOCALAPPDATA%\SecureLocker\`.
- **100% Self-Verification Before Plaintext Removal:** Writes atomically via `.tmp` + `os.fsync` + `os.replace`, then verifies every AES-256-GCM tag, chunk index, EOF boundary, and stream SHA-256 before removing plaintext files (including Windows read-only `.git/objects/pack/*.idx` files).
- **Tar-Slip & Link Defense:** Rejects `../`, absolute/UNC/drive paths, Windows reserved device names, symlinks, hardlinks, and special device entries before writing to disk.
- **`.lockerignore` Support:** Optional gitignore-style exclusions inside locked folders.
- **Disaster Recovery (`recover`):** One-time 256-bit `SLK-REC-...` Emergency Recovery Key wraps `vault_pepper` in the container header so a lost phone or wiped Windows profile can re-pair 2FA without losing data.
- **Modern PySide6 + QtSvg Desktop GUI:** Frosted Light & Dark themes (Sun/Moon toggle, `Ctrl+T`), Lucide-style SVG icons, drag-and-drop zone with **Choose file** / **Choose folder** / **Open vault**, live **Vault Workspace** table with search/filters/favorites, **Activity Log**, live 30s TOTP countdown ring, passphrase strength meter, and 1-click `.lnk` shortcuts (**Pin Desktop**, **Start Menu**, **Sync**).

---

## Step-by-Step GUI User Guide

### 0. Install & Launch the App
1. Install runtime dependencies (one-time):
   ```powershell
   python -m pip install -r requirements.txt
   ```
2. Launch the desktop GUI using any of these options:
   - Double-click **`SecureLocker.lnk`** (in this folder, on your **Desktop**, or in the **Windows Start Menu**), **or**
   - Run from a terminal without opening a console window:
     ```powershell
     pythonw locker_gui.pyw
     ```

---

### Step 1 — Pair Google Authenticator (First-Time Setup)
Before locking your first file or folder, pair an authenticator entry:
1. In the left sidebar under **Tools**, click **Pair 2FA** (or click **Manage 2FA** on the right panel, or press `Ctrl+2`).
2. Enter an optional **Vault label** (e.g., `Project Documents`).
3. Enter your **Passphrase** (minimum `12` characters; click the eye icon inside the field to verify your typing) and re-enter it in **Confirm**.
4. Once the status pill turns green (**Passphrases match**), click **`1. Generate Setup Key & QR`**.
5. Open **Google Authenticator** on your phone and scan the displayed QR code (or click **Copy** next to **Manual Base32 setup key** and enter it manually).
6. Enter the live 6-digit code from your phone into the code box and click **`2. Verify & Seal DPAPI`**.
7. **Save your one-time Emergency Recovery Key (`SLK-REC-...`) offline** (password manager or printed backup). You will need it if you lose your phone or reset Windows.

---

### Step 2 — Lock a File or Folder
1. Select the target you want to encrypt using any method:
   - **Drag and drop** a file or folder onto the dashed drop zone at the top, **or**
   - Click **Choose file** or **Choose folder** next to the drop zone.
2. On the right-hand **Lock / Unlock / Verify** card:
   - Confirm the selected **Vault** in the dropdown.
   - Type your **Passphrase** (the 4-segment readiness bar fills as you reach 12+ characters).
   - *(Optional)* Check **Keep source files** if you want to keep the unencrypted original on disk alongside the `.vlslock` container.
3. Click **Lock File** (or **Lock Folder**).
4. SecureLocker compresses, encrypts with `AES-256-GCM`, and **self-verifies every chunk and SHA-256** before removing the plaintext source:
   - Single files become `<filename>.vlslock` in the same folder.
   - Folders become `vault.vlslock` inside the folder (alongside `LOCKED_README.txt` and `Open SecureLocker.lnk` unless disabled in **Settings**).

---

### Step 3 — Verify Container Integrity (Without Extracting)
1. Click **Open vault** (or drop a `.vlslock` file onto the drop zone, or click a locked row in **Vault Workspace**).
2. On the **Lock / Unlock / Verify** card, enter your **Passphrase** and the live 6-digit **2FA Code** (watch the circular `30s` countdown ring beside the input so you don't submit right as a code expires).
3. Click **Verify**. SecureLocker checks your 2FA code, every `AES-256-GCM` tag, EOF boundary, stream SHA-256, and Tar-Slip safety without writing decrypted files to disk.

---

### Step 4 — Unlock a Vault
1. Select the `.vlslock` container via **Open vault**, drag-and-drop, or clicking its row in **Vault Workspace**.
2. Enter your **Passphrase** and the current 6-digit **2FA Code**.
3. Click **Unlock Vault**.
4. All files, subdirectories, hidden configs, and timestamps are restored atomically, and the `.vlslock` container (plus `LOCKED_README.txt` / folder `.lnk`) is removed unless **Keep source files** is checked.

---

### Step 5 — Recover After a Lost Phone or Windows Profile Wipe
If Windows DPAPI state is lost or your authenticator phone is unavailable:
1. Click **Recovery** in the left sidebar (or **View recovery options** on the bottom-right card).
2. Click **Browse** and select your `.vlslock` container.
3. Paste your saved **`SLK-REC-...`** Emergency Recovery Key and enter your **Master Passphrase**.
4. Click **`1. Unwrap Key & Generate New 2FA QR`**.
5. Scan the new QR code in Google Authenticator, enter the new live 6-digit code, and click **`2. Restore DPAPI State`**. You can now unlock normally on the **Lock / Unlock / Verify** card.

---

### Workspace Tips & Shortcuts
- **Filter & Organize:** Use the search box (`Search vaults and files...`) and dropdown (`All items`, `Locked`, `Unlocked`, `Files`, `Folders`) in **Vault Workspace**, or click **`⋮`** on any row to **Load into action panel**, **Add to Favorites**, or **Show in Explorer**.
- **Audit Trail:** Open **Activity Log** in the sidebar to review timestamped `Pair 2FA`, `Lock`, `Verify`, `Unlock`, and `Recover` events.
- **Desktop & Start Menu Shortcuts:** Click **Pin Desktop**, **Start Menu**, or **Sync** in the top header (or open **Settings**).
- **Keyboard Shortcuts:**
  - `Ctrl+1` — **Vault Workspace**
  - `Ctrl+2` — **Pair 2FA**
  - `Ctrl+,` — **Settings**
  - `Ctrl+T` — Toggle **Light / Dark** theme (also available via the Sun/Moon switch at top-right)

---

## CLI Usage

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
