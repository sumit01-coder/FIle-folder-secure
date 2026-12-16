"""Desktop shell services: Single-Instance IPC and per-user Windows Explorer integration."""

from __future__ import annotations

import getpass
import json
import os
from pathlib import Path
import sys
from typing import Any, Callable

from PySide6.QtNetwork import QLocalServer, QLocalSocket

from .icons import resolve_ico_path


def default_instance_server_name() -> str:
    """Return a deterministic per-user QLocalServer name for single-instance routing."""
    raw_user = getpass.getuser() or "default"
    clean = "".join(c for c in raw_user if c.isalnum() or c in ("_", "-")) or "user"
    return f"SecureLocker_IPC_{clean}"


class SingleInstanceBridge:
    """Routes duplicate launches (--target <path>) to the already-open desktop window."""

    def __init__(self, server_name: str | None = None) -> None:
        self.server_name = server_name or default_instance_server_name()
        self._server: QLocalServer | None = None

    @staticmethod
    def send_activation(
        target_path: str = "", *, server_name: str | None = None, timeout_ms: int = 350
    ) -> bool:
        """If another SecureLocker window is listening, forward target_path and return True."""
        name = server_name or default_instance_server_name()
        sock = QLocalSocket()
        sock.connectToServer(name)
        if not sock.waitForConnected(timeout_ms):
            return False
        payload = (
            json.dumps({"action": "activate", "target": target_path or ""}) + "\n"
        ).encode("utf-8")
        sock.write(payload)
        sock.flush()
        sock.waitForBytesWritten(timeout_ms)
        sock.waitForReadyRead(timeout_ms)
        sock.disconnectFromServer()
        return True

    def start(self, on_activate: Callable[[str], None]) -> bool:
        """Start listening for incoming activation messages cleanly."""
        self.stop()
        QLocalServer.removeServer(self.server_name)
        srv = QLocalServer()
        if not srv.listen(self.server_name):
            return False

        def _handle_new() -> None:
            while srv.hasPendingConnections():
                conn = srv.nextPendingConnection()
                if conn is None:
                    continue
                buf = bytearray()
                handled = False
                max_ipc_bytes = 64 * 1024

                def _try_dispatch() -> None:
                    nonlocal handled
                    if handled:
                        return
                    if conn.bytesAvailable() > 0:
                        buf.extend(bytes(conn.read(max_ipc_bytes + 1 - len(buf))))
                        if len(buf) > max_ipc_bytes:
                            handled = True
                            conn.disconnectFromServer()
                            conn.deleteLater()
                            return
                    if b"\n" not in buf and conn.state() == QLocalSocket.LocalSocketState.ConnectedState:
                        return
                    raw = bytes(buf).strip()
                    if raw:
                        handled = True
                        target = ""
                        try:
                            msg = json.loads(raw.decode("utf-8"))
                            if isinstance(msg, dict):
                                target = str(msg.get("target", ""))
                        except Exception:
                            pass
                        conn.write(b"OK\n")
                        conn.flush()
                        on_activate(target)
                    conn.disconnectFromServer()
                    conn.deleteLater()

                conn.readyRead.connect(_try_dispatch)
                conn.disconnected.connect(_try_dispatch)
                _try_dispatch()

        srv.newConnection.connect(_handle_new)
        self._server = srv
        return True

    def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            self._server.deleteLater()
            self._server = None


def resolve_launch_command_parts() -> tuple[str, str]:
    """Return (executable, command_template_for_HKCU) for frozen .exe or source pythonw.exe."""
    if getattr(sys, "frozen", False):
        exe = str(Path(sys.executable).resolve())
        return exe, f'"{exe}" --target "%1"'

    py_exe = Path(sys.executable)
    pythonw = py_exe.with_name("pythonw.exe")
    runner = str(pythonw if pythonw.is_file() else py_exe)
    gui_script = Path(__file__).resolve().parent.parent / "locker_gui.pyw"
    if not gui_script.is_file():
        gui_script = Path(__file__).resolve().parent / "gui.py"
    return runner, f'"{runner}" "{gui_script}" --target "%1"'


def _icon_location_str() -> str:
    ico = resolve_ico_path()
    if ico is not None:
        return f'"{ico}",0'
    if getattr(sys, "frozen", False):
        return f'"{Path(sys.executable).resolve()}",0'
    return r"%SystemRoot%\System32\shell32.dll,47"


_REG_SUBKEYS = (
    r"Software\Classes\.vlslock",
    r"Software\Classes\SecureLocker.Container",
    r"Software\Classes\*\shell\SecureLocker",
    r"Software\Classes\Directory\shell\SecureLocker",
)


def is_explorer_integration_enabled() -> bool:
    """Return True if per-user .vlslock association exists in HKCU."""
    if os.name != "nt":
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\.vlslock") as k:
            val, _ = winreg.QueryValueEx(k, "")
            return val == "SecureLocker.Container"
    except OSError:
        return False


def register_explorer_integration() -> dict[str, Any]:
    """Register .vlslock open + Explorer right-click 'Lock with SecureLocker' under HKCU (no UAC)."""
    if os.name != "nt":
        raise RuntimeError("Windows Explorer integration requires Windows.")
    import winreg

    _, cmd = resolve_launch_command_parts()
    icon_loc = _icon_location_str()

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\.vlslock") as k:
        winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "SecureLocker.Container")

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\SecureLocker.Container") as k:
        winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "SecureLocker Encrypted Vault")
    with winreg.CreateKey(
        winreg.HKEY_CURRENT_USER, r"Software\Classes\SecureLocker.Container\DefaultIcon"
    ) as k:
        winreg.SetValueEx(k, "", 0, winreg.REG_SZ, icon_loc)
    with winreg.CreateKey(
        winreg.HKEY_CURRENT_USER, r"Software\Classes\SecureLocker.Container\shell\open\command"
    ) as k:
        winreg.SetValueEx(k, "", 0, winreg.REG_SZ, cmd)

    for ctx_key in (r"Software\Classes\*\shell\SecureLocker", r"Software\Classes\Directory\shell\SecureLocker"):
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, ctx_key) as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "Open in SecureLocker")
            winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, icon_loc.strip('"').split(",")[0])
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, ctx_key + r"\command") as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, cmd)

    return {"enabled": True, "command": cmd, "scope": "HKEY_CURRENT_USER"}


def _delete_reg_tree(root_key, subkey: str) -> None:
    import winreg

    try:
        with winreg.OpenKey(root_key, subkey, 0, winreg.KEY_ALL_ACCESS) as key:
            while True:
                try:
                    child = winreg.EnumKey(key, 0)
                    _delete_reg_tree(root_key, f"{subkey}\\{child}")
                except OSError:
                    break
        winreg.DeleteKey(root_key, subkey)
    except OSError:
        pass


def unregister_explorer_integration() -> None:
    """Cleanly remove per-user SecureLocker keys from HKCU\\Software\\Classes."""
    if os.name != "nt":
        return
    import winreg

    for sk in _REG_SUBKEYS:
        _delete_reg_tree(winreg.HKEY_CURRENT_USER, sk)
