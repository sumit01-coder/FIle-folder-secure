# SecureLocker Changelog

## v1.0.18
- **New:** **Automatic Startup Crash Detection & One-Click GitHub Issue Reporting** — detects any new unreported crash on launch, displays the sanitized crash reason and traceback in a **Crash Detected** dialog, and provides **Report on GitHub** (opens pre-filled GitHub Issue + copies full scrubbed Markdown), **Copy Report**, **Clear Logs**, and **Dismiss** (zero embedded tokens, zero silent telemetry).

## v1.0.17
- **Improved:** Full **no-CLI GUI workflow** inside **Tools → Protect GitHub Repo (Encrypted Mode)...** — added **Vault Identity**, masked **Master Passphrase**, **6-digit 2FA Code**, background **Lock Repo** (creates `vault.vlslock` + `LOCKED_README.txt`), **Unlock Repo**, **Commit Vault** (with optional `git rm --cached` for tracked plaintext), and safety-gated **Push to GitHub**.

## v1.0.16
- **Improved:** Added an inline timestamped status label and explicit next-step guidance inside **Tools → Protect GitHub Repo (Encrypted Mode)...** so **Audit Repo**, **Install Guardrails**, and **Copy CLI Commands** give immediate visible feedback inside the dialog instead of only updating the main window footer.

## v1.0.15
- **New:** **Encrypted Repo Mode (`git-protect`)** (`init`, `audit`, `lock`, `unlock`) so public GitHub repositories can be cloned safely without exposing plaintext source code, secrets, or assets — keeping only `.git`, `.gitignore`, `README.md`, `LICENSE`, `*.vlslock`, and `LOCKED_README.txt` visible in the working tree.
- **New:** Allowlist `.gitignore` generator (`generate_repo_gitignore`), LF-normalized executable `.git/hooks/pre-commit` & `.git/hooks/pre-push` leak-guard hooks blocking staged plaintext files, and prior-history plaintext leak auditing (`audit_git_repo`).
- **New:** Desktop GUI **Tools → Protect GitHub Repo (Encrypted Mode)...** dialog with live repo audit badges, one-click **Install Guardrails**, **Copy CLI Commands**, and guide in [docs/github-repo-protection.md](https://github.com/sumit01-coder/FIle-folder-secure/blob/main/docs/github-repo-protection.md).
- **Verified:** Added end-to-end `git init` → seal → commit → `git clone` attack simulation, unlock SHA-256 parity, `pre-commit` `git add -f` blocking, and history leak detection tests (`59 / 59` tests passing).

## v1.0.14
- **New:** Local zero-dependency **MCP (`stdio`) server** (`secure-locker-mcp` / `python -B -m secure_locker.cli mcp`) exposing 9 strictly non-secret tools for AI-assisted diagnostics, vault/backup status, header inspection, crash review, safe cleanup fixes, and GitHub Issue Markdown drafting.
- **New:** One-click **Copy MCP Config** button inside **Settings** plus documentation in [docs/mcp.md](https://github.com/sumit01-coder/FIle-folder-secure/blob/main/docs/mcp.md).
- **Security:** Hard zero-secret boundary — no `lock`, `unlock`, `recover`, `rotate-recovery-key`, `purge`, or `disable-pin` tools are exposed; every output is recursively scrubbed and deleted-file paths stay hidden by default (`include_paths=false`).

## v1.0.13
- **New:** Verified **Rotate / Re-Issue Recovery Key (`SLK-REC-...`)** inside **Recovery** and CLI `rotate-recovery-key`, gated behind **Windows DPAPI + Master Passphrase + non-replayed 6-digit 2FA OTP + App Lock PIN**.
- **Security:** Streams `.vlslock` chunks in RAM (`rewrap_container_recovery_wrap`) with fresh nonces and updated header-hash AAD across active containers, 15-day shadow backups, and secondary mirrors so any lost previous recovery key stops working permanently with zero plaintext ever written to disk.
- **Verified:** Added adversarial revocation and impersonation-blocking tests (`55 / 55` tests passing) preserving NTFS Delete-Guard ACLs and backup SHA-256 checksums.

## v1.0.12
- **Fixed:** Eliminated false-positive `Windows fatal exception: code 0x8001010d` (`RPC_E_CANTCALLOUT_ININPUTSYNCCALL`) Troubleshooter alerts by disabling CPython Windows VEH `faulthandler` inside Qt GUI startup and automatically filtering/clearing benign handled Win32 COM SEH entries while retaining real native fault reporting.
- **Verified:** Added regression coverage confirming benign COM SEH notices are dismissed automatically while genuine access violations (`0xc0000005`) continue to trigger alerts.

## v1.0.11
- **New:** Local secret-scrubbed **Crash & Exception Watchdog** (`crash_guard.py`) capturing `sys.excepthook`, worker thread errors, Qt critical logs, and fatal native traces under `%LOCALAPPDATA%\SecureLocker\crash_reports\` with zero cloud upload.
- **New:** Automatic background startup **13-point health & crash monitor** (updating the sidebar status badge cleanly) + **Copy Issue Summary** and **Report Issue on GitHub...** inside Troubleshooter + CLI `doctor [--json] [--fix]`.
- **Fixed:** Resolved `ruff` static bugs across [icons.py](https://github.com/sumit01-coder/FIle-folder-secure/blob/main/secure_locker/icons.py) (duplicate `"clock"` SVG entry), [desktop_shell.py](https://github.com/sumit01-coder/FIle-folder-secure/blob/main/secure_locker/desktop_shell.py) (`B023` multi-connection IPC closure binding), [vault.py](https://github.com/sumit01-coder/FIle-folder-secure/blob/main/secure_locker/vault.py), [dpapi.py](https://github.com/sumit01-coder/FIle-folder-secure/blob/main/secure_locker/dpapi.py), and [qr_pure.py](https://github.com/sumit01-coder/FIle-folder-secure/blob/main/secure_locker/qr_pure.py), and added CI `ruff`, `pip-audit`, and secret-leak checks.

## v1.0.10
- **Fixed:** Fixed ISO/IEC 18004 QR code format-bit ordering (MSB-first) and preserved the fixed Dark Module in `qr_pure.py` so **Pair Google Authenticator** and **Recovery** QR codes scan cleanly across every QR Version 1–10.
- **Improved:** Implemented full 4-rule ISO/IEC 18004 mask penalty scoring (preventing finder-like false patterns), pure `#000000` on `#FFFFFF` integer pixel scaling, and a 4-module ISO quiet zone inside larger `216x216` preview frames.
- **Verified:** Added automated `cv2.QRCodeDetector` + fixed Dark Module round-trip tests covering `otpauth://totp/...` provisioning URIs across all supported QR sizes.

## v1.0.9
- **New:** Expanded Troubleshooter & Health Diagnostics from 8 to 12 bug-finding checks (App Lock PIN state, updater cache `.tmp` cleanup, live container NTFS Delete-Guard audit, DPAPI lockout/catalog verification, exact missing container paths & 1-click **View Backups**).
- **Security:** Wired SignPath Foundation OSS Authenticode code signing (`--noupx`, Inno Setup `SignedUninstaller`, `verify_windows_authenticode`, and `authenticode_signed` manifest enforcement).
- **Fixed:** Live `index.json` auto-sync inside the GUI timer and idempotent stale-row removal so already-removed entries refresh cleanly without errors.

## v1.0.8
- **New:** Added **Remove from Vault List** to the row `⋮` dropdown menu and `Vault` menu bar (safely removes unlocked/unpaired entries from the Vaults list & dropdown without touching disk files, with Locked-vault protection & App PIN check).
- **Fixed:** Widened the **All Vaults** Status column (`128 px`) so `Unlocked` and `Backup Ready` badges never clip, and fixed ampersand display in `View Deleted Files & Backups`.

## v1.0.7
- **Improved:** Reduced desktop download & portable ZIP size by ~37% (`46+ MB` uncompressed Qt/QML/PDF/software-GL trim) without changing any UI features or runtime dependencies.
- **Improved:** Automatic HTTP `Range` resume, retry recovery on slow/stalled connections, and throttled progress updates in the in-app updater.
- **Security:** Hardened System Tray actions and drag-and-drop against App Lock PIN bypass, enforced HTTPS/loopback validation across update HTTP redirects, blocked Windows NTFS Alternate Data Stream (`:`) colons in container paths, and bounded single-instance IPC socket reads.

## v1.0.6
- **New:** Seamless silent in-place application updates — updating from inside SecureLocker upgrades app binaries automatically without re-running the full install wizard, keeping all vaults, 2FA keys, App PIN, settings, and 15-day backups intact.
- **New:** Structured "What's New in This Update" highlights inside the Updater card and a one-time post-update summary right after upgrading.
- **Improved:** Redesigned Right Inspector layout (`352 px`) with clean Vault dropdown names and a dedicated `Type • Status` pill so long folder/file names never clip mid-word (`verdant-coach`).

## v1.0.5
- **New:** Named per-target vault records (`record_id`) so every independent locked file and chosen folder appears under its own real name instead of collapsing into a single vault entry.
- **New:** Intelligent Deleted-vs-Recovered tracking with automatic removal from active Deleted Files on restore/recovery and status filters (`Still Deleted`, `Recovered History`, `All Items`).
- **Fixed:** Clean SpinBox chevron arrows and scrollable Settings layout.

## v1.0.4
- **New:** Live Windows/IST timeline & automatic header clock with instant timezone re-sync.
- **New:** DPAPI-sealed 4-digit or 6-digit Application Lock PIN protecting app launch, backup purges, and Windows uninstaller (`InitializeUninstall`).
- **Fixed:** SVG checkbox checkmarks, toast banner dynamic height, updater progress bar height, and GUI-thread QThread relays.

## v1.0.3
- **Fixed:** Windows 32-bit DIB multi-resolution `.ico` encoding, Taskbar `AppUserModelID`, and PyInstaller `_internal` icon paths + PE `VERSIONINFO`.
