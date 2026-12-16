"""Windows .lnk shortcut creation (WScript.Shell) and %LOCALAPPDATA% runtime sync."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys

from .constants import APP_NAME, LOCKED_README_NAME, SHORTCUT_NAME, get_state_root


def find_pythonw_executable() -> Path:
    """Return pythonw.exe sibling of current Python executable for zero-console GUI launch."""
    exe = Path(sys.executable)
    pythonw = exe.with_name("pythonw.exe")
    if pythonw.is_file():
        return pythonw
    return exe


def sync_runtime_to_appdata(state_root: str | os.PathLike[str] | None = None) -> Path:
    """Sync the SecureLocker package and GUI/CLI launchers outside locked folders."""
    root = get_state_root(state_root)
    app_dir = root / "app"
    pkg_src = Path(__file__).resolve().parent
    pkg_dst = app_dir / "secure_locker"
    app_dir.mkdir(parents=True, exist_ok=True)

    if pkg_src.resolve() != pkg_dst.resolve():
        if pkg_dst.exists():
            shutil.rmtree(pkg_dst)
        shutil.copytree(
            pkg_src,
            pkg_dst,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )

    gui_launcher = app_dir / "locker_gui.pyw"
    gui_launcher.write_text(
        "import sys\n"
        "sys.dont_write_bytecode = True\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, str(Path(__file__).resolve().parent))\n"
        "from secure_locker.gui import main\n"
        "if __name__ == '__main__':\n"
        "    raise SystemExit(main())\n",
        encoding="utf-8",
    )

    cli_launcher = app_dir / "locker_cli.py"
    cli_launcher.write_text(
        "import sys\n"
        "sys.dont_write_bytecode = True\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, str(Path(__file__).resolve().parent))\n"
        "from secure_locker.cli import main\n"
        "if __name__ == '__main__':\n"
        "    raise SystemExit(main())\n",
        encoding="utf-8",
    )
    return app_dir


def create_windows_shortcut(
    shortcut_path: Path,
    *,
    arguments: str = "",
    working_dir: Path | None = None,
    description: str = f"Launch {APP_NAME}",
    state_root: str | os.PathLike[str] | None = None,
) -> Path:
    """Create a Windows .lnk shortcut via WScript.Shell COM using env-var arguments."""
    if os.name != "nt":
        raise RuntimeError("Windows .lnk shortcuts are only supported on Windows.")

    if getattr(sys, "frozen", False):
        exe_path = Path(sys.executable).resolve()
        app_dir = exe_path.parent
        target_exe = str(exe_path)
        full_args = arguments
        work = working_dir or app_dir
        ico_candidate = app_dir / "secure_locker" / "assets" / "securelocker.ico"
        if not ico_candidate.is_file():
            ico_candidate = app_dir / "assets" / "securelocker.ico"
        icon_loc = f"{ico_candidate},0" if ico_candidate.is_file() else f"{exe_path},0"
    else:
        app_dir = sync_runtime_to_appdata(state_root)
        gui_script = app_dir / "locker_gui.pyw"
        pythonw = find_pythonw_executable()
        target_exe = str(pythonw)
        full_args = f'"{gui_script}"' + (f" {arguments}" if arguments else "")
        work = working_dir or app_dir
        ico_candidate = app_dir / "secure_locker" / "assets" / "securelocker.ico"
        icon_loc = (
            f"{ico_candidate},0"
            if ico_candidate.is_file()
            else os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "shell32.dll") + ",47"
        )
    shortcut_path.parent.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["SLK_LNK_PATH"] = str(shortcut_path)
    env["SLK_TARGET_EXE"] = target_exe
    env["SLK_ARGS"] = full_args
    env["SLK_WORKDIR"] = str(work)
    env["SLK_DESC"] = description
    env["SLK_ICON"] = icon_loc

    ps_script = (
        "$ws = New-Object -ComObject WScript.Shell; "
        "$sc = $ws.CreateShortcut($env:SLK_LNK_PATH); "
        "$sc.TargetPath = $env:SLK_TARGET_EXE; "
        "$sc.Arguments = $env:SLK_ARGS; "
        "$sc.WorkingDirectory = $env:SLK_WORKDIR; "
        "$sc.Description = $env:SLK_DESC; "
        "$sc.IconLocation = $env:SLK_ICON; "
        "$sc.Save()"
    )
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    res = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        creationflags=flags,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Failed to create shortcut {shortcut_path}: {res.stderr.strip()}")
    return shortcut_path


def get_desktop_shortcut_path() -> Path:
    """Resolve user Desktop path (handles OneDrive folder redirection on Windows)."""
    if os.name == "nt":
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Environment]::GetFolderPath('Desktop')",
            ],
            capture_output=True,
            text=True,
            check=False,
            creationflags=flags,
        )
        if res.returncode == 0 and res.stdout.strip():
            return Path(res.stdout.strip()) / f"{APP_NAME}.lnk"
    return Path.home() / "Desktop" / f"{APP_NAME}.lnk"


def get_start_menu_shortcut_path() -> Path:
    """Resolve Windows Start Menu Programs folder shortcut path."""
    appdata = os.environ.get("APPDATA")
    if appdata:
        return (
            Path(appdata)
            / "Microsoft"
            / "Windows"
            / "Start Menu"
            / "Programs"
            / f"{APP_NAME}.lnk"
        )
    return Path.home() / f"{APP_NAME}.lnk"


def pin_to_desktop(state_root: str | os.PathLike[str] | None = None) -> Path:
    """Create SecureLocker.lnk on the user's Windows Desktop."""
    return create_windows_shortcut(
        get_desktop_shortcut_path(),
        description=f"{APP_NAME} — File & Folder Locker",
        state_root=state_root,
    )


def install_start_menu_shortcut(state_root: str | os.PathLike[str] | None = None) -> Path:
    """Create SecureLocker.lnk in the Windows Start Menu."""
    return create_windows_shortcut(
        get_start_menu_shortcut_path(),
        description=f"{APP_NAME} — File & Folder Locker",
        state_root=state_root,
    )


def write_locked_folder_artifacts(
    folder_path: Path,
    container_path: Path,
    *,
    vault_id: str,
    create_shortcut: bool = True,
    state_root: str | os.PathLike[str] | None = None,
) -> None:
    """Write LOCKED_README.txt and optional 1-click Open SecureLocker.lnk inside locked folder."""
    readme = folder_path / LOCKED_README_NAME
    readme.write_text(
        f"{APP_NAME} — Protected Folder\n"
        "========================================\n\n"
        f"Vault ID   : {vault_id}\n"
        f"Container  : {container_path.name}\n\n"
        "All original files, subdirectories, and hidden configs inside this folder\n"
        "have been compressed, encrypted (AES-256-GCM), and verified.\n\n"
        "To unlock:\n"
        f"  1. Double-click '{SHORTCUT_NAME}' (or launch {APP_NAME} from Start Menu).\n"
        "  2. Enter your Master Passphrase and live 6-digit Google Authenticator code.\n\n"
        "If this Windows user profile was wiped or you lost your phone, use the\n"
        "Recovery tab / 'recover' CLI command with your Emergency Recovery Key.\n",
        encoding="utf-8",
    )
    if create_shortcut and os.name == "nt":
        create_windows_shortcut(
            folder_path / SHORTCUT_NAME,
            arguments=f'--target "{container_path}"',
            working_dir=folder_path,
            description=f"Unlock {container_path.name} with {APP_NAME}",
            state_root=state_root,
        )
