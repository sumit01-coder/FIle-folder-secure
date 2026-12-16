# SecureLocker Changelog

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
