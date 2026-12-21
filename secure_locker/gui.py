"""Modern PySide6 + QtSvg desktop UI for SecureLocker matching the cloud-vault design."""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import html
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
from typing import Any, Callable

sys.dont_write_bytecode = True

import cryptography
from PySide6 import __version__ as PYSIDE_VERSION
from PySide6.QtCore import QObject, QRectF, QRegularExpression, Qt, QThread, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import (
    QAction,
    QCloseEvent,
    QColor,
    QDesktopServices,
    QDragEnterEvent,
    QDropEvent,
    QFont,
    QImage,
    QKeySequence,
    QPainter,
    QPen,
    QPixmap,
    QRegularExpressionValidator,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFrame,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from .app_lock import VALID_PIN_LENGTHS, AppLockManager
from .constants import (
    APP_NAME,
    APP_VERSION,
    CONTAINER_EXT,
    DEFAULT_BACKUP_RETENTION_DAYS,
    DEFAULT_UPDATE_MANIFEST_URL,
    GITHUB_REPO,
    MAX_BACKUP_RETENTION_DAYS,
    MIN_BACKUP_RETENTION_DAYS,
    MIN_PASSPHRASE_LEN,
    TOTP_PERIOD,
)
from .crash_guard import (
    build_github_issue_markdown,
    build_github_issue_url,
    clear_crash_reports,
    install_crash_handlers,
    list_crash_reports,
    record_exception,
    sanitize_crash_text,
    uninstall_crash_handlers,
)
from .crypto_core import assess_passphrase_strength, totp_seconds_remaining
from .desktop_shell import (
    SingleInstanceBridge,
    is_explorer_integration_enabled,
    register_explorer_integration,
    unregister_explorer_integration,
)
from .diagnostics import apply_diagnostic_fix, export_diagnostic_report, run_diagnostics
from .dpapi import VaultStateStore
from .exceptions import VaultError
from .icons import render_app_icon, render_svg_icon, render_svg_pixmap, resolve_asset_path
from .qr_pure import generate_qr_matrix
from .shortcuts import (
    install_start_menu_shortcut,
    pin_to_desktop,
    sync_runtime_to_appdata,
)
from .theme import FONT_MONO, PALETTES, ThemePalette, build_qss
from .time_utils import (
    format_full_timeline_tooltip,
    format_live_clock,
    format_timeline_timestamp,
    tz_badge_text,
)
from .updater import (
    apply_verified_update,
    check_for_updates,
    download_and_verify_update,
    extract_changelog_for_version,
    is_newer_version,
)
from .vault import PendingPairing, PendingRecovery, VaultEngine


def _format_bytes(size: int) -> str:
    if size <= 0:
        return "—"
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024.0 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{size} B"


def _format_modified(iso_str: str, tz_pref: str = "system") -> str:
    return format_timeline_timestamp(iso_str, tz_pref)


def _verify_pin_modal(
    parent: QWidget | None,
    app_lock: AppLockManager,
    title: str,
    subtitle: str,
) -> bool:
    """Prompt for 4/6-digit Application PIN in a clean modal dialog; return True when verified."""
    st = app_lock.get_status()
    if not st.get("enabled"):
        return True
    pin_len = int(st.get("pin_length", 4))

    dlg = QDialog(parent)
    dlg.setWindowTitle(title)
    dlg.setWindowIcon(render_app_icon("brand_shield"))
    dlg.setMinimumWidth(380)
    lay = QVBoxLayout(dlg)
    lay.setSpacing(10)

    hdr = QHBoxLayout()
    ic = QLabel()
    ic.setPixmap(render_svg_pixmap("brand_shield", 28))
    hdr.addWidget(ic)
    t_lbl = QLabel(subtitle)
    t_lbl.setWordWrap(True)
    t_lbl.setStyleSheet("font-weight: 600;")
    hdr.addWidget(t_lbl, 1)
    lay.addLayout(hdr)

    pin_edit = QLineEdit()
    pin_edit.setEchoMode(QLineEdit.EchoMode.Password)
    pin_edit.setMaxLength(pin_len)
    pin_edit.setValidator(QRegularExpressionValidator(QRegularExpression(rf"\d{{0,{pin_len}}}")))
    pin_edit.setPlaceholderText(f"Enter {pin_len}-digit PIN")
    pin_edit.setFont(QFont(FONT_MONO, 12))
    lay.addWidget(pin_edit)

    err_lbl = QLabel("")
    err_lbl.setStyleSheet("color: #DC2626; font-size: 11.5px; font-weight: 600;")
    err_lbl.setWordWrap(True)
    err_lbl.hide()
    lay.addWidget(err_lbl)

    btns = QHBoxLayout()
    btns.addStretch(1)
    b_cancel = QPushButton("Cancel")
    b_cancel.setObjectName("SecondaryBtn")
    b_ok = QPushButton("Verify PIN")
    b_ok.setObjectName("PrimaryBtn")
    btns.addWidget(b_cancel)
    btns.addWidget(b_ok)
    lay.addLayout(btns)

    def _try_verify() -> None:
        try:
            app_lock.verify_pin(pin_edit.text())
            dlg.accept()
        except Exception as exc:
            err_lbl.setText(str(exc))
            err_lbl.show()
            pin_edit.clear()
            pin_edit.setFocus()

    b_cancel.clicked.connect(dlg.reject)
    b_ok.clicked.connect(_try_verify)
    pin_edit.returnPressed.connect(_try_verify)
    pin_edit.setFocus()
    return dlg.exec() == QDialog.DialogCode.Accepted


def _render_qr_pixmap(uri: str, size: int = 208) -> QPixmap:
    """Render pure-Python QR matrix into a crisp QPixmap with ISO quiet zone."""
    mat = generate_qr_matrix(uri)
    n = len(mat)
    quiet = 4
    total = n + quiet * 2
    cell = max(2, size // total)
    dim = cell * total
    out_dim = max(size, dim)
    offset = (out_dim - dim) // 2
    img = QImage(out_dim, out_dim, QImage.Format.Format_RGB32)
    img.fill(QColor("#FFFFFF"))
    painter = QPainter(img)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#000000"))
    for r, row in enumerate(mat):
        for c, dark in enumerate(row):
            if dark:
                painter.drawRect(
                    offset + (c + quiet) * cell,
                    offset + (r + quiet) * cell,
                    cell,
                    cell,
                )
    painter.end()
    return QPixmap.fromImage(img)


class _Worker(QObject):
    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, fn: Callable[[], Any]) -> None:
        super().__init__()
        self._fn = fn

    def run(self) -> None:
        try:
            res = self._fn()
            self.finished.emit(res)
        except Exception as exc:
            if not isinstance(exc, VaultError):
                try:
                    record_exception(
                        type(exc), exc, exc.__traceback__, context="gui_worker"
                    )
                except Exception:
                    pass
            self.failed.emit(str(exc))


class _UiCallbackRelay(QObject):
    """Receives background QThread worker signals cleanly on the main GUI thread."""

    def __init__(
        self,
        on_ok: Callable[[Any], None],
        on_err: Callable[[str], None] | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._on_ok = on_ok
        self._on_err = on_err

    @Slot(object)
    def handle_ok(self, res: Any) -> None:
        self._on_ok(res)

    @Slot(str)
    def handle_err(self, msg: str) -> None:
        if self._on_err is not None:
            self._on_err(msg)


class _TotpRingWidget(QWidget):
    """Crisp anti-aliased 30-second countdown ring."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(36, 36)
        self._remaining = TOTP_PERIOD
        self._track_color = QColor("#E2E9F5")
        self._ring_color = QColor("#1668E3")
        self._warn_color = QColor("#D97706")
        self._text_color = QColor("#0F172A")

    def set_theme(self, p: ThemePalette) -> None:
        self._track_color = QColor(p.border_subtle)
        self._ring_color = QColor(p.accent_primary)
        self._warn_color = QColor("#F59E0B")
        self._text_color = QColor(p.text_primary)
        self.update()

    def set_remaining(self, seconds: int) -> None:
        if seconds != self._remaining:
            self._remaining = seconds
            self.update()

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(4, 4, 28, 28)

        painter.setPen(QPen(self._track_color, 3.0))
        painter.drawEllipse(rect)

        frac = max(0.0, min(1.0, self._remaining / float(TOTP_PERIOD)))
        color = self._warn_color if self._remaining <= 7 else self._ring_color
        painter.setPen(QPen(color, 3.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.drawArc(rect, 90 * 16, int(-360 * 16 * frac))

        painter.setPen(self._text_color)
        f = QFont(FONT_MONO, 8)
        f.setBold(True)
        painter.setFont(f)
        painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, f"{self._remaining}")
        painter.end()


class _StrengthBarWidget(QWidget):
    """Subtle 4-segment passphrase readiness indicator."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedHeight(4)
        self._active = 0
        self._color = QColor("#CBD5E1")
        self._track = QColor("#E2E9F5")

    def update_strength(self, pw: str, score: int, p: ThemePalette) -> None:
        self._track = QColor(p.border_subtle)
        if not pw:
            self._active = 0
            self._color = self._track
        elif len(pw) < MIN_PASSPHRASE_LEN:
            self._active = 1 if len(pw) < 6 else 2
            self._color = QColor("#EF4444")
        elif score < 85:
            self._active = 3
            self._color = QColor("#F59E0B")
        else:
            self._active = 4
            self._color = QColor("#22C55E")
        self.update()

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(Qt.PenStyle.NoPen)
        gap = 4.0
        w = (self.width() - gap * 3.0) / 4.0
        for i in range(4):
            painter.setBrush(self._color if i < self._active else self._track)
            painter.drawRoundedRect(QRectF(i * (w + gap), 0, w, self.height()), 2.0, 2.0)
        painter.end()


class _DropZoneFrame(QFrame):
    """Dashed drop target accepting files, folders, and .vlslock containers."""

    pathDropped = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("DropZone")
        self.setAcceptDrops(True)
        self.setProperty("dragActive", False)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self.setProperty("dragActive", True)
            self.style().unpolish(self)
            self.style().polish(self)

    def dragLeaveEvent(self, _event) -> None:
        self.setProperty("dragActive", False)
        self.style().unpolish(self)
        self.style().polish(self)

    def dropEvent(self, event: QDropEvent) -> None:
        self.setProperty("dragActive", False)
        self.style().unpolish(self)
        self.style().polish(self)
        urls = event.mimeData().urls()
        if urls:
            local = urls[0].toLocalFile()
            if local:
                self.pathDropped.emit(local)


class _PasswordBox(QFrame):
    """Input container with embedded SVG eye visibility toggle."""

    def __init__(self, placeholder: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("InputBox")
        self.setProperty("focused", False)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(2, 0, 6, 0)
        lay.setSpacing(2)

        self.edit = QLineEdit()
        self.edit.setObjectName("InnerLineEdit")
        self.edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.edit.setPlaceholderText(placeholder)
        self.edit.installEventFilter(self)

        self.eye_btn = QPushButton()
        self.eye_btn.setObjectName("IconBtn")
        self.eye_btn.setFixedSize(26, 26)
        self.eye_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.eye_btn.setToolTip("Show / hide passphrase")
        self.eye_btn.clicked.connect(self._toggle)

        lay.addWidget(self.edit, 1)
        lay.addWidget(self.eye_btn)
        self._visible = False
        self._icon_color = "#64748B"

    def eventFilter(self, obj, event) -> bool:
        if obj is self.edit:
            if event.type() == event.Type.FocusIn:
                self.setProperty("focused", True)
                self.style().unpolish(self)
                self.style().polish(self)
            elif event.type() == event.Type.FocusOut:
                self.setProperty("focused", False)
                self.style().unpolish(self)
                self.style().polish(self)
        return super().eventFilter(obj, event)

    def _toggle(self) -> None:
        self._visible = not self._visible
        self.edit.setEchoMode(
            QLineEdit.EchoMode.Normal if self._visible else QLineEdit.EchoMode.Password
        )
        self.eye_btn.setIcon(
            render_svg_icon("eye_off" if self._visible else "eye", 15, self._icon_color)
        )

    def apply_theme(self, p: ThemePalette) -> None:
        self._icon_color = p.icon_muted
        self.eye_btn.setIcon(
            render_svg_icon("eye_off" if self._visible else "eye", 15, self._icon_color)
        )


class _ProgressBridge(QObject):
    """Marshals background download progress safely onto the Qt UI thread."""

    changed = Signal(int, int)

    def __init__(self, parent: QObject | None = None, on_progress: Callable[[int, int], None] | None = None) -> None:
        super().__init__(parent)
        self._cb = on_progress
        self.changed.connect(self._deliver, Qt.ConnectionType.QueuedConnection)

    @Slot(int, int)
    def _deliver(self, done_b: int, total_b: int) -> None:
        if self._cb is not None:
            self._cb(done_b, total_b)


class _ToastBanner(QFrame):
    """Non-blocking frosted toast banner with severity icon, action button, and dismiss."""

    actionClicked = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ToastBanner")
        self.setProperty("level", "info")
        self.setFixedWidth(392)
        self._action_key = ""

        eff = QGraphicsDropShadowEffect(self)
        eff.setBlurRadius(22)
        eff.setOffset(0, 6)
        eff.setColor(QColor(15, 35, 80, 38))
        self.setGraphicsEffect(eff)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 12, 12, 12)
        lay.setSpacing(10)

        self.icon_lbl = QLabel()
        self.icon_lbl.setFixedSize(20, 20)
        lay.addWidget(self.icon_lbl, 0, Qt.AlignmentFlag.AlignTop)

        txt_col = QVBoxLayout()
        txt_col.setSpacing(4)
        self.title_lbl = QLabel("")
        self.title_lbl.setWordWrap(True)
        self.title_lbl.setStyleSheet("font-size: 12.5px; font-weight: 700;")
        self.msg_lbl = QLabel("")
        self.msg_lbl.setWordWrap(True)
        self.msg_lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.MinimumExpanding)
        self.msg_lbl.setStyleSheet("font-size: 11.5px; line-height: 1.35;")
        txt_col.addWidget(self.title_lbl)
        txt_col.addWidget(self.msg_lbl)
        lay.addLayout(txt_col, 1)

        self.act_btn = QPushButton("View")
        self.act_btn.setObjectName("SmallPillBtn")
        self.act_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.act_btn.clicked.connect(self._on_action)
        self.act_btn.hide()
        lay.addWidget(self.act_btn)

        self.close_btn = QPushButton("×")
        self.close_btn.setObjectName("IconBtn")
        self.close_btn.setFixedSize(22, 22)
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.clicked.connect(self.hide)
        lay.addWidget(self.close_btn, 0, Qt.AlignmentFlag.AlignTop)

        self._hide_timer = QTimer(self)
        self._hide_timer.setSingleShot(True)
        self._hide_timer.timeout.connect(self.hide)
        self.hide()

    def _on_action(self) -> None:
        key = self._action_key
        self.hide()
        if key:
            self.actionClicked.emit(key)

    def show_toast(
        self,
        title: str,
        message: str,
        *,
        level: str = "info",
        action_key: str = "",
        action_label: str = "",
        palette: ThemePalette | None = None,
        duration_ms: int = 4800,
    ) -> None:
        self.setProperty("level", level)
        self.style().unpolish(self)
        self.style().polish(self)
        self.title_lbl.setText(title)
        self.msg_lbl.setText(message)
        self._action_key = action_key
        if action_key and action_label:
            self.act_btn.setText(action_label)
            self.act_btn.show()
        else:
            self.act_btn.hide()

        icon_color = "#1668E3"
        icon_name = "info"
        if level == "success":
            icon_name = "shield_check_green"
            icon_color = "#16A34A"
        elif level == "warn":
            icon_name = "alert_triangle"
            icon_color = palette.amber_pill_fg if palette else "#B45309"
        elif level == "error":
            icon_name = "alert_triangle"
            icon_color = palette.red_pill_fg if palette else "#B91C1C"
        elif level == "update":
            icon_name = "download"
            icon_color = palette.accent_primary if palette else "#1668E3"
        self.icon_lbl.setPixmap(render_svg_pixmap(icon_name, 18, icon_color))

        toast_w = 408
        has_act = bool(action_key and action_label)
        txt_w = 216 if has_act else 320
        title_h = max(18, self.title_lbl.heightForWidth(txt_w))
        msg_h = max(16, self.msg_lbl.heightForWidth(txt_w))
        target_h = max(72, title_h + msg_h + 32)
        self.setFixedSize(toast_w, target_h)
        self.raise_()
        self.show()
        self._hide_timer.start(duration_ms)


class SecureLockerWindow(QMainWindow):
    """Main PySide6 window matching the airy cloud-vault UI with SVG icons and soft shadows."""

    def __init__(
        self,
        *,
        state_root: str | os.PathLike[str] | None = None,
        initial_target: str | None = None,
        theme_name: str = "light",
    ) -> None:
        super().__init__()
        self.engine = VaultEngine(state_root=state_root)
        self.app_lock = AppLockManager(self.engine.store.root)
        self.palette: ThemePalette = PALETTES.get(theme_name, PALETTES["light"])
        self._busy = False
        self._app_locked = False
        self._target_path = ""
        self._target_kind = "none"
        self._active_nav = "vaults"
        self._pending_pairing: PendingPairing | None = None
        self._pending_recovery: PendingRecovery | None = None
        self._vault_entries: list[dict[str, Any]] = []
        self._deleted_entries: list[dict[str, Any]] = []
        self._all_deleted_entries: list[dict[str, Any]] = []
        self._snapshot_entries: list[dict[str, Any]] = []
        self._notifications: list[dict[str, Any]] = []
        self._last_deleted_alert_count = 0
        self._latest_update_info: dict[str, Any] = {}
        self._vault_map: dict[str, str] = {}
        self._combo_record_map: dict[str, dict[str, Any]] = {}
        self._syncing_vault_combo = False
        self._timeline_pref: str = str(
            self.engine.store.load_settings().get("timeline_tz", "system")
        )
        self._last_tz_badge: str = tz_badge_text(self._timeline_pref)
        self._last_index_mtime_ns: int = 0
        self._latest_health_report: dict[str, Any] | None = None
        self._thread: QThread | None = None
        self._worker: _Worker | None = None
        self._bg_jobs: list[tuple[QThread, _Worker]] = []
        self._shadows: list[QGraphicsDropShadowEffect] = []
        self._force_exit = False
        self.tray_icon: QSystemTrayIcon | None = None

        self.setWindowTitle(f"{APP_NAME} v{APP_VERSION} — Quick File & Folder Vault")
        self.setWindowIcon(render_app_icon("brand_shield"))
        self.resize(1180, 760)
        self.setMinimumSize(1040, 680)
        self.setAcceptDrops(True)

        self._build_ui()
        self._build_menubar()
        self._build_tray()
        self._setup_shortcuts()
        self._apply_theme()
        self._refresh_vaults()
        self._refresh_activity()

        if initial_target:
            self.set_target_path(initial_target)

        st_lock = self.app_lock.get_status()
        if st_lock.get("enabled") and st_lock.get("require_on_launch", True):
            self._set_app_locked(True)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._on_tick)
        self._timer.start(250)

    def _add_card_shadow(self, widget: QWidget) -> None:
        eff = QGraphicsDropShadowEffect(widget)
        eff.setBlurRadius(20)
        eff.setOffset(0, 4)
        r, g, b, a = self.palette.shadow_rgba
        eff.setColor(QColor(r, g, b, a))
        widget.setGraphicsEffect(eff)
        self._shadows.append(eff)

    def _build_ui(self) -> None:
        root = QWidget()
        root.setObjectName("CentralRoot")
        self.setCentralWidget(root)

        root_lay = QVBoxLayout(root)
        root_lay.setContentsMargins(0, 0, 0, 0)
        root_lay.setSpacing(0)

        self.top_stack = QStackedWidget()
        root_lay.addWidget(self.top_stack)

        main_page = QWidget()
        outer = QVBoxLayout(main_page)
        outer.setContentsMargins(18, 14, 18, 14)
        outer.setSpacing(12)

        outer.addLayout(self._build_header())
        outer.addWidget(self._build_dropzone())

        body = QHBoxLayout()
        body.setSpacing(14)
        body.addWidget(self._build_sidebar())
        body.addWidget(self._build_center_stack(), 1)
        body.addWidget(self._build_right_inspector())
        outer.addLayout(body, 1)

        outer.addWidget(self._build_footer())

        self.lock_gate_page = self._build_app_lock_gate_page()
        self.top_stack.addWidget(main_page)
        self.top_stack.addWidget(self.lock_gate_page)
        self.top_stack.setCurrentIndex(0)

        self.toast_banner = _ToastBanner(self)
        self.toast_banner.actionClicked.connect(self._dispatch_notification_action)
        self._position_toast()

    def _build_app_lock_gate_page(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.addStretch(1)

        h = QHBoxLayout()
        h.addStretch(1)

        card = QFrame()
        card.setObjectName("SurfaceCard")
        card.setFixedWidth(440)
        self._add_card_shadow(card)
        c_lay = QVBoxLayout(card)
        c_lay.setContentsMargins(28, 28, 28, 26)
        c_lay.setSpacing(12)

        self.gate_icon = QLabel()
        self.gate_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.gate_icon.setPixmap(render_svg_pixmap("brand_shield", 52))
        c_lay.addWidget(self.gate_icon)

        t_lbl = QLabel("SecureLocker is Locked")
        t_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        t_lbl.setStyleSheet("font-size: 18px; font-weight: 800;")
        c_lay.addWidget(t_lbl)

        self.gate_sub_lbl = QLabel(
            "Enter your 4-digit Application PIN to view encrypted vaults, recovery options, or delete settings."
        )
        self.gate_sub_lbl.setWordWrap(True)
        self.gate_sub_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.gate_sub_lbl.setObjectName("MutedLabel")
        c_lay.addWidget(self.gate_sub_lbl)

        pin_row = QHBoxLayout()
        pin_row.setSpacing(6)
        self.gate_pin_edit = QLineEdit()
        self.gate_pin_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.gate_pin_edit.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.gate_pin_edit.setFont(QFont(FONT_MONO, 15))
        self.gate_pin_edit.setPlaceholderText("Enter PIN")
        self.gate_pin_edit.returnPressed.connect(self._on_unlock_app_gate)
        pin_row.addWidget(self.gate_pin_edit, 1)

        btn_gate_eye = QPushButton()
        btn_gate_eye.setObjectName("IconBtn")
        btn_gate_eye.setFixedSize(30, 30)
        btn_gate_eye.setIcon(render_svg_icon("eye", 16, "#64748B"))
        btn_gate_eye.clicked.connect(
            lambda: self.gate_pin_edit.setEchoMode(
                QLineEdit.EchoMode.Normal
                if self.gate_pin_edit.echoMode() == QLineEdit.EchoMode.Password
                else QLineEdit.EchoMode.Password
            )
        )
        pin_row.addWidget(btn_gate_eye)
        c_lay.addLayout(pin_row)

        self.gate_err_lbl = QLabel("")
        self.gate_err_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.gate_err_lbl.setWordWrap(True)
        self.gate_err_lbl.setStyleSheet("color: #DC2626; font-size: 12px; font-weight: 600;")
        self.gate_err_lbl.hide()
        c_lay.addWidget(self.gate_err_lbl)

        self.btn_gate_unlock = QPushButton("Unlock SecureLocker")
        self.btn_gate_unlock.setObjectName("PrimaryBtn")
        self.btn_gate_unlock.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_gate_unlock.clicked.connect(self._on_unlock_app_gate)
        c_lay.addWidget(self.btn_gate_unlock)

        self.gate_clock_lbl = QLabel("")
        self.gate_clock_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.gate_clock_lbl.setObjectName("MutedLabel")
        c_lay.addWidget(self.gate_clock_lbl)

        h.addWidget(card)
        h.addStretch(1)
        v.addLayout(h)
        v.addStretch(1)
        return page

    def _set_app_locked(self, locked: bool) -> None:
        self._app_locked = bool(locked)
        st = self.app_lock.get_status()
        pin_len = int(st.get("pin_length", 4))
        if locked:
            self.pass_box.edit.clear()
            self.otp_edit.clear()
            self.gate_pin_edit.clear()
            self.gate_pin_edit.setMaxLength(pin_len)
            self.gate_pin_edit.setValidator(
                QRegularExpressionValidator(QRegularExpression(rf"\d{{0,{pin_len}}}"))
            )
            self.gate_pin_edit.setPlaceholderText(f"Enter {pin_len}-digit PIN")
            self.gate_sub_lbl.setText(
                f"Enter your {pin_len}-digit Application PIN to unlock {APP_NAME}."
            )
            self.gate_err_lbl.hide()
            if hasattr(self, "toast_banner"):
                self.toast_banner.hide()
            self.top_stack.setCurrentIndex(1)
            self.gate_pin_edit.setFocus()
        else:
            self.top_stack.setCurrentIndex(0)
        if hasattr(self, "menuBar"):
            self.menuBar().setEnabled(not locked)
        for act in getattr(self, "_tray_locked_actions", ()):
            act.setEnabled(not locked)

    def _on_unlock_app_gate(self) -> None:
        try:
            self.app_lock.verify_pin(self.gate_pin_edit.text())
        except Exception as exc:
            self.gate_err_lbl.setText(str(exc))
            self.gate_err_lbl.show()
            self.gate_pin_edit.clear()
            self.gate_pin_edit.setFocus()
            return
        self.gate_pin_edit.clear()
        self.gate_err_lbl.hide()
        self._set_app_locked(False)
        self._set_footer("Application unlocked with PIN.")
        QTimer.singleShot(350, self._maybe_announce_just_updated)
        QTimer.singleShot(900, self._maybe_run_startup_health_check)

    def _position_toast(self) -> None:
        if hasattr(self, "toast_banner"):
            self.toast_banner.adjustSize()
            x = max(16, self.width() - self.toast_banner.width() - 22)
            y = max(54, self.height() - self.toast_banner.height() - 56)
            self.toast_banner.move(x, y)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._position_toast()

    def _build_header(self) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(10)

        self.brand_icon = QLabel()
        self.brand_icon.setFixedSize(36, 36)
        row.addWidget(self.brand_icon)

        titles = QVBoxLayout()
        titles.setSpacing(0)
        t_lbl = QLabel(APP_NAME)
        t_lbl.setObjectName("BrandTitle")
        s_lbl = QLabel("Your Files. Always Secure.")
        s_lbl.setObjectName("BrandSubtitle")
        titles.addWidget(t_lbl)
        titles.addWidget(s_lbl)
        row.addLayout(titles)

        row.addSpacing(12)

        self.crypto_pill = QLabel("  AES-256-GCM • DPAPI • 2FA")
        self.crypto_pill.setObjectName("CryptoPill")
        self.crypto_pill_wrap = QFrame()
        self.crypto_pill_wrap.setObjectName("StatusFooterCard")
        cp_lay = QHBoxLayout(self.crypto_pill_wrap)
        cp_lay.setContentsMargins(10, 5, 12, 5)
        cp_lay.setSpacing(6)
        self.crypto_pill_icon = QLabel()
        cp_txt = QLabel("AES-256-GCM • DPAPI • 2FA")
        cp_txt.setStyleSheet("font-size: 11px; font-weight: 600;")
        cp_lay.addWidget(self.crypto_pill_icon)
        cp_lay.addWidget(cp_txt)
        row.addWidget(self.crypto_pill_wrap)

        self.clock_wrap = QFrame()
        self.clock_wrap.setObjectName("StatusFooterCard")
        ck_lay = QHBoxLayout(self.clock_wrap)
        ck_lay.setContentsMargins(10, 5, 12, 5)
        ck_lay.setSpacing(6)
        self.clock_icon = QLabel()
        self.clock_lbl = QLabel(format_live_clock(self._timeline_pref))
        self.clock_lbl.setStyleSheet("font-size: 11px; font-weight: 600;")
        self.clock_lbl.setToolTip("Automatic live timeline synced to system clock & timezone")
        ck_lay.addWidget(self.clock_icon)
        ck_lay.addWidget(self.clock_lbl)
        row.addWidget(self.clock_wrap)

        row.addStretch(1)

        self.btn_update_pill = QPushButton(" Update Ready")
        self.btn_update_pill.setObjectName("UpdatePillBtn")
        self.btn_update_pill.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_update_pill.clicked.connect(self._open_updates_dialog)
        self.btn_update_pill.hide()
        row.addWidget(self.btn_update_pill)

        self.btn_lock_app = QPushButton("Lock App")
        self.btn_lock_app.setObjectName("HeaderPillBtn")
        self.btn_lock_app.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_lock_app.setToolTip("Lock SecureLocker window behind 4/6-digit Application PIN")
        self.btn_lock_app.clicked.connect(self._on_lock_app_clicked)
        row.addWidget(self.btn_lock_app)

        self.btn_pin_desktop = QPushButton("Pin Desktop")
        self.btn_pin_desktop.setObjectName("HeaderPillBtn")
        self.btn_pin_desktop.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_pin_desktop.clicked.connect(self._on_pin_desktop)

        self.btn_start_menu = QPushButton("Start Menu")
        self.btn_start_menu.setObjectName("HeaderPillBtn")
        self.btn_start_menu.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_start_menu.clicked.connect(self._on_add_start_menu)

        self.btn_sync = QPushButton("Sync")
        self.btn_sync.setObjectName("HeaderPillBtn")
        self.btn_sync.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_sync.clicked.connect(self._on_sync_app)

        self.btn_notifications = QPushButton(" 0")
        self.btn_notifications.setObjectName("HeaderPillBtn")
        self.btn_notifications.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_notifications.setToolTip("Open Notification Center (Ctrl+N)")
        self.btn_notifications.clicked.connect(self._open_notifications_dialog)

        row.addWidget(self.btn_pin_desktop)
        row.addWidget(self.btn_start_menu)
        row.addWidget(self.btn_sync)
        row.addWidget(self.btn_notifications)

        # Sun / Moon segmented theme toggle
        theme_track = QFrame()
        theme_track.setObjectName("ThemeTrack")
        t_lay = QHBoxLayout(theme_track)
        t_lay.setContentsMargins(3, 3, 3, 3)
        t_lay.setSpacing(2)

        self.btn_light_theme = QPushButton()
        self.btn_light_theme.setObjectName("ThemeIconBtn")
        self.btn_light_theme.setFixedSize(26, 24)
        self.btn_light_theme.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_light_theme.setToolTip("Light theme")
        self.btn_light_theme.clicked.connect(lambda: self._set_theme("light"))

        self.btn_dark_theme = QPushButton()
        self.btn_dark_theme.setObjectName("ThemeIconBtn")
        self.btn_dark_theme.setFixedSize(26, 24)
        self.btn_dark_theme.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_dark_theme.setToolTip("Dark theme")
        self.btn_dark_theme.clicked.connect(lambda: self._set_theme("dark"))

        t_lay.addWidget(self.btn_light_theme)
        t_lay.addWidget(self.btn_dark_theme)
        row.addWidget(theme_track)
        return row

    def _build_dropzone(self) -> QWidget:
        wrap = QHBoxLayout()
        wrap.setContentsMargins(0, 0, 0, 0)
        wrap.setSpacing(8)

        self.drop_zone = _DropZoneFrame()
        self.drop_zone.pathDropped.connect(self.set_target_path)
        dz_lay = QHBoxLayout(self.drop_zone)
        dz_lay.setContentsMargins(14, 10, 12, 10)
        dz_lay.setSpacing(10)

        self.drop_icon = QLabel()
        self.drop_label = QLabel("Drop files or folders here, or choose a target")
        self.drop_label.setStyleSheet("font-size: 12.5px; font-weight: 500;")
        self.drop_badge = QLabel("No target")
        self.drop_badge.setObjectName("NeutralBadge")
        self.drop_badge.hide()
        self.btn_clear_target = QPushButton("Clear")
        self.btn_clear_target.setObjectName("SmallPillBtn")
        self.btn_clear_target.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_clear_target.clicked.connect(self.clear_target)
        self.btn_clear_target.hide()

        dz_lay.addWidget(self.drop_icon)
        dz_lay.addWidget(self.drop_label, 1)
        dz_lay.addWidget(self.drop_badge)
        dz_lay.addWidget(self.btn_clear_target)

        self.btn_choose_file = QPushButton(" Choose file")
        self.btn_choose_file.setObjectName("HeaderPillBtn")
        self.btn_choose_file.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_choose_file.clicked.connect(self._browse_file)

        self.btn_choose_folder = QPushButton(" Choose folder")
        self.btn_choose_folder.setObjectName("HeaderPillBtn")
        self.btn_choose_folder.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_choose_folder.clicked.connect(self._browse_folder)

        self.btn_open_vault = QPushButton(" Open vault")
        self.btn_open_vault.setObjectName("HeaderPillBtn")
        self.btn_open_vault.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_open_vault.clicked.connect(self._browse_vault)

        container = QWidget()
        c_lay = QHBoxLayout(container)
        c_lay.setContentsMargins(0, 0, 0, 0)
        c_lay.setSpacing(8)
        c_lay.addWidget(self.drop_zone, 1)
        c_lay.addWidget(self.btn_choose_file)
        c_lay.addWidget(self.btn_choose_folder)
        c_lay.addWidget(self.btn_open_vault)
        return container

    def _build_sidebar(self) -> QWidget:
        side = QWidget()
        side.setFixedWidth(188)
        lay = QVBoxLayout(side)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(4)

        self._nav_buttons: dict[str, QPushButton] = {}
        self._nav_badges: dict[str, QLabel] = {}

        def _add_nav(key: str, label: str, with_badge: bool = False) -> None:
            btn = QPushButton(f"  {label}")
            btn.setObjectName("NavItemBtn")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda: self._navigate(key))
            if with_badge:
                b_lay = QHBoxLayout(btn)
                b_lay.setContentsMargins(8, 0, 8, 0)
                b_lay.addStretch(1)
                badge = QLabel("0")
                badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
                badge.setFixedSize(22, 18)
                b_lay.addWidget(badge)
                self._nav_badges[key] = badge
            self._nav_buttons[key] = btn
            lay.addWidget(btn)

        _add_nav("workspace", "Workspace")
        _add_nav("vaults", "Vaults", with_badge=True)
        _add_nav("backups", "Deleted (15d)", with_badge=True)
        _add_nav("recent", "Recent", with_badge=True)
        _add_nav("favorites", "Favorites", with_badge=True)
        _add_nav("recovery", "Recovery")

        lay.addSpacing(8)
        tools_lbl = QLabel("Tools")
        tools_lbl.setObjectName("SidebarGroupLabel")
        lay.addWidget(tools_lbl)

        _add_nav("pair", "Pair 2FA")
        _add_nav("activity", "Activity Log")
        _add_nav("guide", "User Guide")
        _add_nav("settings", "Settings")

        lay.addStretch(1)

        # Bottom "All Systems Secure" status card
        self.sys_card = QFrame()
        self.sys_card.setObjectName("SurfaceCard")
        self._add_card_shadow(self.sys_card)
        sc_lay = QHBoxLayout(self.sys_card)
        sc_lay.setContentsMargins(12, 10, 12, 10)
        sc_lay.setSpacing(8)
        self.sys_icon = QLabel()
        sc_txt = QVBoxLayout()
        sc_txt.setSpacing(1)
        self.sys_title = QLabel("All Systems Secure")
        self.sys_title.setStyleSheet("font-size: 11.5px; font-weight: 700;")
        self.sys_sub = QLabel("● Ready to use")
        self.sys_sub.setStyleSheet("font-size: 10.5px; color: #16A34A; font-weight: 600;")
        sc_txt.addWidget(self.sys_title)
        sc_txt.addWidget(self.sys_sub)
        sc_lay.addWidget(self.sys_icon)
        sc_lay.addLayout(sc_txt, 1)
        lay.addWidget(self.sys_card)

        return side

    def _build_center_stack(self) -> QFrame:
        self.center_card = QFrame()
        self.center_card.setObjectName("SurfaceCard")
        self._add_card_shadow(self.center_card)

        c_lay = QVBoxLayout(self.center_card)
        c_lay.setContentsMargins(0, 0, 0, 0)
        self.center_stack = QStackedWidget()
        c_lay.addWidget(self.center_stack)

        self.page_vaults = self._build_vault_table_page()
        self.page_backups = self._build_backups_page()
        self.page_pair = self._build_pair_page()
        self.page_recover = self._build_recover_page()
        self.page_activity = self._build_activity_page()
        self.page_guide = self._build_guide_page()
        self.page_settings = self._build_settings_page()

        for page in (
            self.page_vaults,
            self.page_backups,
            self.page_pair,
            self.page_recover,
            self.page_activity,
            self.page_guide,
            self.page_settings,
        ):
            self.center_stack.addWidget(page)

        return self.center_card

    def _build_vault_table_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(12)

        # Header
        hdr = QHBoxLayout()
        hdr.setSpacing(10)
        self.ws_icon = QLabel()
        hdr.addWidget(self.ws_icon)

        t_col = QVBoxLayout()
        t_col.setSpacing(1)
        self.ws_title = QLabel("Vault Workspace")
        self.ws_title.setObjectName("SectionHeading")
        self.ws_sub = QLabel("Manage encrypted files and folders")
        self.ws_sub.setObjectName("MutedLabel")
        t_col.addWidget(self.ws_title)
        t_col.addWidget(self.ws_sub)
        hdr.addLayout(t_col)
        hdr.addStretch(1)

        self.ws_count_lbl = QLabel("0 items")
        self.ws_count_lbl.setObjectName("MutedLabel")
        hdr.addWidget(self.ws_count_lbl)

        self.btn_add_vault = QPushButton(" Add to vault")
        self.btn_add_vault.setObjectName("PrimaryBtn")
        self.btn_add_vault.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_add_vault.clicked.connect(self._on_add_to_vault_clicked)
        hdr.addWidget(self.btn_add_vault)
        lay.addLayout(hdr)

        # Search + Filter row
        filt = QHBoxLayout()
        filt.setSpacing(8)

        search_box = QFrame()
        search_box.setObjectName("InputBox")
        sb_lay = QHBoxLayout(search_box)
        sb_lay.setContentsMargins(10, 0, 6, 0)
        sb_lay.setSpacing(4)
        self.search_icon = QLabel()
        self.search_edit = QLineEdit()
        self.search_edit.setObjectName("InnerLineEdit")
        self.search_edit.setPlaceholderText("Search vaults and files...")
        self.search_edit.textChanged.connect(lambda _t: self._populate_table())
        sb_lay.addWidget(self.search_icon)
        sb_lay.addWidget(self.search_edit, 1)
        filt.addWidget(search_box, 1)

        self.filter_combo = QComboBox()
        self.filter_combo.addItems(
            ["All items", "Locked", "Unlocked", "Files", "Folders", "Deleted / Recoverable"]
        )
        self.filter_combo.setMinimumWidth(145)
        self.filter_combo.currentTextChanged.connect(lambda _t: self._populate_table())
        filt.addWidget(self.filter_combo)
        lay.addLayout(filt)

        # Vault Table
        self.vault_table = QTableWidget(0, 6)
        self.vault_table.setHorizontalHeaderLabels(
            ["Name", "Type", "Size", "Modified", "Status", ""]
        )
        self.vault_table.verticalHeader().setVisible(False)
        self.vault_table.setShowGrid(False)
        self.vault_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.vault_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.vault_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.vault_table.setFocusPolicy(Qt.FocusPolicy.NoFocus)

        hh = self.vault_table.horizontalHeader()
        hh.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.vault_table.setColumnWidth(4, 128)
        hh.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        self.vault_table.setColumnWidth(5, 34)
        self.vault_table.itemClicked.connect(self._on_table_row_clicked)
        lay.addWidget(self.vault_table, 1)

        # Interactive Quick-Start Step-by-Step Guide (shown when 0 vaults in view)
        self.empty_frame = QFrame()
        self.empty_frame.setObjectName("DropZone")
        ef_lay = QVBoxLayout(self.empty_frame)
        ef_lay.setContentsMargins(18, 14, 18, 14)
        ef_lay.setSpacing(7)

        ef_hdr = QHBoxLayout()
        ef_hdr.setSpacing(10)
        self.empty_icon = QLabel()
        ef_t_col = QVBoxLayout()
        ef_t_col.setSpacing(1)
        ef_title = QLabel("Quick Start Guide — How to Use SecureLocker")
        ef_title.setStyleSheet("font-size: 14px; font-weight: 700;")
        ef_sub = QLabel(
            "Follow these 4 steps to encrypt any file or folder with Passphrase + Google Authenticator."
        )
        ef_sub.setObjectName("MutedLabel")
        ef_t_col.addWidget(ef_title)
        ef_t_col.addWidget(ef_sub)
        ef_hdr.addWidget(self.empty_icon)
        ef_hdr.addLayout(ef_t_col, 1)
        ef_lay.addLayout(ef_hdr)

        quick_steps = [
            (
                "1",
                "Pair Google Authenticator",
                "Click Pair 2FA, set a 12+ character passphrase, scan the QR code on your phone, and save your one-time SLK-REC-... Recovery Key offline.",
            ),
            (
                "2",
                "Drop or Choose Target",
                "Drag any file or folder onto the drop zone above (or click Choose file / Choose folder).",
            ),
            (
                "3",
                "Lock & Self-Verify",
                "Enter your passphrase on the right panel and click Lock File / Lock Folder. AES-256-GCM + SHA-256 verify before plaintext is removed.",
            ),
            (
                "4",
                "Unlock or Verify Anytime",
                "Click Open vault (or select a locked row), enter your passphrase + live 6-digit 2FA code, and click Unlock Vault or Verify.",
            ),
        ]
        for num, step_title, step_desc in quick_steps:
            step_card = QFrame()
            step_card.setObjectName("SurfaceCard")
            sc_l = QHBoxLayout(step_card)
            sc_l.setContentsMargins(12, 6, 12, 6)
            sc_l.setSpacing(10)
            num_pill = QLabel(num)
            num_pill.setFixedSize(22, 22)
            num_pill.setAlignment(Qt.AlignmentFlag.AlignCenter)
            num_pill.setStyleSheet(
                "background-color: #1668E3; color: #FFFFFF; border-radius: 11px; "
                "font-size: 11px; font-weight: 700;"
            )
            txt_l = QVBoxLayout()
            txt_l.setSpacing(1)
            st_lbl = QLabel(step_title)
            st_lbl.setStyleSheet("font-size: 12px; font-weight: 700;")
            sd_lbl = QLabel(step_desc)
            sd_lbl.setObjectName("MutedLabel")
            sd_lbl.setWordWrap(True)
            txt_l.addWidget(st_lbl)
            txt_l.addWidget(sd_lbl)
            sc_l.addWidget(num_pill, 0, Qt.AlignmentFlag.AlignTop)
            sc_l.addLayout(txt_l, 1)
            ef_lay.addWidget(step_card)

        ef_btns = QHBoxLayout()
        ef_btns.setSpacing(8)
        btn_ef_pair = QPushButton("Pair Authenticator")
        btn_ef_pair.setObjectName("PrimaryBtn")
        btn_ef_pair.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_ef_pair.clicked.connect(lambda: self._navigate("pair"))
        btn_ef_pick = QPushButton("Choose file")
        btn_ef_pick.setObjectName("SecondaryBtn")
        btn_ef_pick.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_ef_pick.clicked.connect(self._browse_file)
        btn_ef_guide = QPushButton("Full User Guide")
        btn_ef_guide.setObjectName("SmallPillBtn")
        btn_ef_guide.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_ef_guide.clicked.connect(lambda: self._navigate("guide"))
        ef_btns.addWidget(btn_ef_pair)
        ef_btns.addWidget(btn_ef_pick)
        ef_btns.addWidget(btn_ef_guide)
        ef_btns.addStretch(1)
        ef_lay.addLayout(ef_btns)
        lay.addWidget(self.empty_frame, 1)
        self.empty_frame.hide()

        return page

    def _build_backups_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(10)

        hdr = QHBoxLayout()
        t_col = QVBoxLayout()
        t_col.setSpacing(1)
        t = QLabel("Deleted Files & 15-Day Encrypted Backups")
        t.setObjectName("SectionHeading")
        sub = QLabel(
            "See exact files deleted on disk or between locks, and restore 100% with Passphrase + 2FA."
        )
        sub.setObjectName("MutedLabel")
        t_col.addWidget(t)
        t_col.addWidget(sub)
        hdr.addLayout(t_col, 1)

        self.btn_refresh_backups = QPushButton("Scan Deleted")
        self.btn_refresh_backups.setObjectName("SmallPillBtn")
        self.btn_refresh_backups.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_refresh_backups.clicked.connect(self._refresh_vaults)
        hdr.addWidget(self.btn_refresh_backups)

        self.btn_restore_selected = QPushButton("Restore Selected")
        self.btn_restore_selected.setObjectName("PrimaryBtn")
        self.btn_restore_selected.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_restore_selected.clicked.connect(self._on_restore_selected_deleted)
        hdr.addWidget(self.btn_restore_selected)
        lay.addLayout(hdr)

        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.btn_tab_deleted = QPushButton("Deleted Files (0)")
        self.btn_tab_deleted.setObjectName("PrimaryBtn")
        self.btn_tab_deleted.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_tab_deleted.clicked.connect(lambda: self._switch_backup_tab(0))

        self.btn_tab_snapshots = QPushButton("15-Day Snapshots (0)")
        self.btn_tab_snapshots.setObjectName("SecondaryBtn")
        self.btn_tab_snapshots.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_tab_snapshots.clicked.connect(lambda: self._switch_backup_tab(1))

        self.backup_search_edit = QLineEdit()
        self.backup_search_edit.setPlaceholderText("Filter deleted files or vault name...")
        self.backup_search_edit.textChanged.connect(lambda _t: self._populate_backups_views())

        self.deleted_status_filter = QComboBox()
        self.deleted_status_filter.addItem("Still Deleted (Active)", "still_deleted")
        self.deleted_status_filter.addItem("Recovered History", "recovered")
        self.deleted_status_filter.addItem("All Items", "all")
        self.deleted_status_filter.currentIndexChanged.connect(lambda _i: self._populate_backups_views())

        bar.addWidget(self.btn_tab_deleted)
        bar.addWidget(self.btn_tab_snapshots)
        bar.addWidget(self.backup_search_edit, 1)
        bar.addWidget(self.deleted_status_filter)
        lay.addLayout(bar)

        self.backup_stack = QStackedWidget()

        # Tab 0: Deleted Files Table
        self.deleted_table = QTableWidget(0, 6)
        self.deleted_table.setHorizontalHeaderLabels(
            ["File / Folder Path", "Vault", "Size", "Recovery Status", "TTL", "Action"]
        )
        self.deleted_table.verticalHeader().setVisible(False)
        self.deleted_table.setShowGrid(False)
        self.deleted_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.deleted_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        dhh = self.deleted_table.horizontalHeader()
        dhh.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        dhh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        dhh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        dhh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        dhh.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        dhh.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        self.deleted_table.setColumnWidth(5, 84)
        self.backup_stack.addWidget(self.deleted_table)

        # Tab 1: 15-Day Snapshots Table
        self.snapshots_table = QTableWidget(0, 6)
        self.snapshots_table.setHorizontalHeaderLabels(
            ["Vault", "Snapshot UTC", "Size", "Mirror", "15d Left", "Actions"]
        )
        self.snapshots_table.verticalHeader().setVisible(False)
        self.snapshots_table.setShowGrid(False)
        self.snapshots_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.snapshots_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        shh = self.snapshots_table.horizontalHeader()
        shh.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        shh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        shh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        shh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        shh.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        shh.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        self.snapshots_table.setColumnWidth(5, 148)
        self.backup_stack.addWidget(self.snapshots_table)

        lay.addWidget(self.backup_stack, 1)
        return page

    def _build_pair_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(12)

        title = QLabel("Pair Google Authenticator")
        title.setObjectName("SectionHeading")
        sub = QLabel("Bind a 160-bit TOTP seed to Windows DPAPI and generate a one-time recovery key.")
        sub.setObjectName("MutedLabel")
        lay.addWidget(title)
        lay.addWidget(sub)

        form = QVBoxLayout()
        form.setSpacing(8)

        r0 = QHBoxLayout()
        l0 = QLabel("Vault label")
        l0.setFixedWidth(120)
        self.pair_label_edit = QLineEdit()
        self.pair_label_edit.setPlaceholderText("e.g., My Primary 2FA Identity")
        r0.addWidget(l0)
        r0.addWidget(self.pair_label_edit, 1)
        form.addLayout(r0)

        r1 = QHBoxLayout()
        l1 = QLabel("Passphrase")
        l1.setFixedWidth(120)
        self.pair_pass1_box = _PasswordBox(f"Minimum {MIN_PASSPHRASE_LEN} characters")
        self.pair_pass1_box.edit.textChanged.connect(self._update_pair_validation)
        r1.addWidget(l1)
        r1.addWidget(self.pair_pass1_box, 1)
        form.addLayout(r1)

        r2 = QHBoxLayout()
        l2 = QLabel("Confirm")
        l2.setFixedWidth(120)
        self.pair_pass2_box = _PasswordBox("Re-enter master passphrase")
        self.pair_pass2_box.edit.textChanged.connect(self._update_pair_validation)
        r2.addWidget(l2)
        r2.addWidget(self.pair_pass2_box, 1)
        form.addLayout(r2)
        lay.addLayout(form)

        self.pair_val_lbl = QLabel(
            f"Enter and confirm a passphrase ({MIN_PASSPHRASE_LEN}+ characters)."
        )
        self.pair_val_lbl.setObjectName("NeutralBadge")
        lay.addWidget(self.pair_val_lbl)

        self.btn_pair_gen = QPushButton("1. Generate Setup Key && QR")
        self.btn_pair_gen.setObjectName("PrimaryBtn")
        self.btn_pair_gen.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_pair_gen.setEnabled(False)
        self.btn_pair_gen.clicked.connect(self._on_pair_generate)
        lay.addWidget(self.btn_pair_gen, 0, Qt.AlignmentFlag.AlignLeft)

        qr_row = QHBoxLayout()
        qr_row.setSpacing(16)
        self.pair_qr_lbl = QLabel("QR preview")
        self.pair_qr_lbl.setFixedSize(216, 216)
        self.pair_qr_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.pair_qr_lbl.setStyleSheet(
            "background: #FFFFFF; border: 1px solid #CBD5E1; border-radius: 10px; color: #64748B;"
        )
        qr_row.addWidget(self.pair_qr_lbl)

        qr_right = QVBoxLayout()
        qr_right.setSpacing(8)
        qr_right.addWidget(QLabel("Manual Base32 setup key"))
        b_row = QHBoxLayout()
        self.pair_b32_edit = QLineEdit()
        self.pair_b32_edit.setReadOnly(True)
        self.pair_b32_edit.setFont(QFont(FONT_MONO, 9))
        btn_copy_b32 = QPushButton("Copy")
        btn_copy_b32.setObjectName("SmallPillBtn")
        btn_copy_b32.clicked.connect(
            lambda: self._copy_text(self.pair_b32_edit.text(), "Setup key")
        )
        b_row.addWidget(self.pair_b32_edit, 1)
        b_row.addWidget(btn_copy_b32)
        qr_right.addLayout(b_row)

        o_row = QHBoxLayout()
        self.pair_otp_edit = QLineEdit()
        self.pair_otp_edit.setPlaceholderText("6-digit code")
        self.pair_otp_edit.setMaxLength(6)
        self.pair_otp_edit.setFixedWidth(120)
        self.pair_otp_edit.returnPressed.connect(self._on_pair_complete)
        self.btn_pair_complete = QPushButton("2. Verify && Seal DPAPI")
        self.btn_pair_complete.setObjectName("PrimaryBtn")
        self.btn_pair_complete.setEnabled(False)
        self.btn_pair_complete.clicked.connect(self._on_pair_complete)
        o_row.addWidget(self.pair_otp_edit)
        o_row.addWidget(self.btn_pair_complete)
        o_row.addStretch(1)
        qr_right.addLayout(o_row)

        qr_right.addWidget(QLabel("One-time Emergency Recovery Key (save offline)"))
        rec_row = QHBoxLayout()
        self.pair_rec_edit = QLineEdit()
        self.pair_rec_edit.setReadOnly(True)
        self.pair_rec_edit.setFont(QFont(FONT_MONO, 9))
        btn_copy_rec = QPushButton("Copy")
        btn_copy_rec.setObjectName("SmallPillBtn")
        btn_copy_rec.clicked.connect(
            lambda: self._copy_text(self.pair_rec_edit.text(), "Recovery key")
        )
        rec_row.addWidget(self.pair_rec_edit, 1)
        rec_row.addWidget(btn_copy_rec)
        qr_right.addLayout(rec_row)

        qr_row.addLayout(qr_right, 1)
        lay.addLayout(qr_row)
        lay.addStretch(1)
        return page

    def _build_recover_page(self) -> QWidget:
        outer = QWidget()
        outer_lay = QVBoxLayout(outer)
        outer_lay.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setStyleSheet("QScrollArea { background: transparent; }")

        page = QWidget()
        page.setStyleSheet("background: transparent;")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(14)

        title = QLabel("Disaster Recovery & Key Rotation")
        title.setObjectName("SectionHeading")
        sub = QLabel(
            "Recover DPAPI state with your SLK-REC-... key, or issue a new recovery key if you lost the written copy."
        )
        sub.setObjectName("MutedLabel")
        sub.setWordWrap(True)
        lay.addWidget(title)
        lay.addWidget(sub)

        # Card 1: Emergency Recovery (Phone / PC Wiped)
        rec_card = QFrame()
        rec_card.setObjectName("SurfaceCard")
        self._add_card_shadow(rec_card)
        rlay = QVBoxLayout(rec_card)
        rlay.setContentsMargins(16, 14, 16, 14)
        rlay.setSpacing(10)

        rec_h = QLabel("1. Emergency Recovery (Broken Phone or Wiped PC)")
        rec_h.setStyleSheet("font-weight: 700; font-size: 13px;")
        rlay.addWidget(rec_h)

        r1 = QHBoxLayout()
        l1 = QLabel("Container")
        l1.setFixedWidth(120)
        self.rec_container_edit = QLineEdit()
        self.rec_container_edit.setPlaceholderText("Path to .vlslock container")
        self.rec_container_edit.textChanged.connect(self._update_recovery_validation)
        btn_rec_browse = QPushButton("Browse")
        btn_rec_browse.setObjectName("SecondaryBtn")
        btn_rec_browse.clicked.connect(self._browse_recovery_vault)
        btn_rec_backup = QPushButton("Use Shadow Backup")
        btn_rec_backup.setObjectName("SmallPillBtn")
        btn_rec_backup.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_rec_backup.clicked.connect(self._use_shadow_backup_for_recovery)
        r1.addWidget(l1)
        r1.addWidget(self.rec_container_edit, 1)
        r1.addWidget(btn_rec_browse)
        r1.addWidget(btn_rec_backup)
        rlay.addLayout(r1)

        r2 = QHBoxLayout()
        l2 = QLabel("Recovery key")
        l2.setFixedWidth(120)
        self.rec_key_edit = QLineEdit()
        self.rec_key_edit.setFont(QFont(FONT_MONO, 9))
        self.rec_key_edit.setPlaceholderText("SLK-REC-XXXX-XXXX-...")
        self.rec_key_edit.textChanged.connect(self._update_recovery_validation)
        r2.addWidget(l2)
        r2.addWidget(self.rec_key_edit, 1)
        rlay.addLayout(r2)

        r3 = QHBoxLayout()
        l3 = QLabel("Passphrase")
        l3.setFixedWidth(120)
        self.rec_pass_box = _PasswordBox("Master passphrase")
        self.rec_pass_box.edit.textChanged.connect(self._update_recovery_validation)
        r3.addWidget(l3)
        r3.addWidget(self.rec_pass_box, 1)
        rlay.addLayout(r3)

        self.rec_val_lbl = QLabel("Select a .vlslock container, recovery key, and passphrase.")
        self.rec_val_lbl.setObjectName("NeutralBadge")
        rlay.addWidget(self.rec_val_lbl)

        self.btn_rec_begin = QPushButton("1. Unwrap Key && Generate New 2FA QR")
        self.btn_rec_begin.setObjectName("PrimaryBtn")
        self.btn_rec_begin.setEnabled(False)
        self.btn_rec_begin.clicked.connect(self._on_recover_begin)
        rlay.addWidget(self.btn_rec_begin, 0, Qt.AlignmentFlag.AlignLeft)

        qr_row = QHBoxLayout()
        qr_row.setSpacing(16)
        self.rec_qr_lbl = QLabel("New QR")
        self.rec_qr_lbl.setFixedSize(216, 216)
        self.rec_qr_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.rec_qr_lbl.setStyleSheet(
            "background: #FFFFFF; border: 1px solid #CBD5E1; border-radius: 10px; color: #64748B;"
        )
        qr_row.addWidget(self.rec_qr_lbl)

        qr_right = QVBoxLayout()
        qr_right.setSpacing(8)
        qr_right.addWidget(QLabel("New Base32 setup key"))
        b_row = QHBoxLayout()
        self.rec_b32_edit = QLineEdit()
        self.rec_b32_edit.setReadOnly(True)
        self.rec_b32_edit.setFont(QFont(FONT_MONO, 9))
        btn_copy = QPushButton("Copy")
        btn_copy.setObjectName("SmallPillBtn")
        btn_copy.clicked.connect(
            lambda: self._copy_text(self.rec_b32_edit.text(), "New setup key")
        )
        b_row.addWidget(self.rec_b32_edit, 1)
        b_row.addWidget(btn_copy)
        qr_right.addLayout(b_row)

        o_row = QHBoxLayout()
        self.rec_otp_edit = QLineEdit()
        self.rec_otp_edit.setPlaceholderText("6-digit code")
        self.rec_otp_edit.setMaxLength(6)
        self.rec_otp_edit.setFixedWidth(120)
        self.rec_otp_edit.returnPressed.connect(self._on_recover_complete)
        self.btn_rec_complete = QPushButton("2. Restore DPAPI State")
        self.btn_rec_complete.setObjectName("PrimaryBtn")
        self.btn_rec_complete.setEnabled(False)
        self.btn_rec_complete.clicked.connect(self._on_recover_complete)
        o_row.addWidget(self.rec_otp_edit)
        o_row.addWidget(self.btn_rec_complete)
        o_row.addStretch(1)
        qr_right.addLayout(o_row)

        qr_row.addLayout(qr_right, 1)
        rlay.addLayout(qr_row)
        lay.addWidget(rec_card)

        # Card 2: Verified Rotate / Re-Issue Recovery Key
        rot_card = QFrame()
        rot_card.setObjectName("SurfaceCard")
        self._add_card_shadow(rot_card)
        klay = QVBoxLayout(rot_card)
        klay.setContentsMargins(16, 14, 16, 14)
        klay.setSpacing(10)

        rot_h = QLabel("2. Lost Recovery Key? Rotate New Key (Requires This PC + Passphrase + 2FA)")
        rot_h.setStyleSheet("font-weight: 700; font-size: 13px;")
        rot_sub = QLabel(
            "Verify your Windows DPAPI identity, Master Passphrase, and live 6-digit 2FA code to issue a fresh SLK-REC-... key and permanently revoke the old key across active containers and backups."
        )
        rot_sub.setObjectName("MutedLabel")
        rot_sub.setWordWrap(True)
        klay.addWidget(rot_h)
        klay.addWidget(rot_sub)

        kv = QHBoxLayout()
        lkv = QLabel("Paired vault")
        lkv.setFixedWidth(120)
        self.rot_vault_combo = QComboBox()
        self.rot_vault_combo.currentIndexChanged.connect(lambda _i: self._update_rotate_validation())
        kv.addWidget(lkv)
        kv.addWidget(self.rot_vault_combo, 1)
        klay.addLayout(kv)

        kp = QHBoxLayout()
        lkp = QLabel("Passphrase")
        lkp.setFixedWidth(120)
        self.rot_pass_box = _PasswordBox("Current master passphrase")
        self.rot_pass_box.edit.textChanged.connect(self._update_rotate_validation)
        kp.addWidget(lkp)
        kp.addWidget(self.rot_pass_box, 1)
        klay.addLayout(kp)

        ko = QHBoxLayout()
        lko = QLabel("2FA Code")
        lko.setFixedWidth(120)
        self.rot_otp_edit = QLineEdit()
        self.rot_otp_edit.setPlaceholderText("6-digit OTP")
        self.rot_otp_edit.setMaxLength(6)
        self.rot_otp_edit.setValidator(QRegularExpressionValidator(QRegularExpression(r"\d{0,6}")))
        self.rot_otp_edit.setFixedWidth(140)
        self.rot_otp_edit.textChanged.connect(self._update_rotate_validation)
        self.rot_otp_edit.returnPressed.connect(self._on_rotate_recovery_key)
        self.rot_val_lbl = QLabel("Select a DPAPI-paired vault, enter passphrase, and enter 6-digit 2FA OTP.")
        self.rot_val_lbl.setObjectName("NeutralBadge")
        ko.addWidget(lko)
        ko.addWidget(self.rot_otp_edit)
        ko.addWidget(self.rot_val_lbl, 1)
        klay.addLayout(ko)

        self.btn_rot_execute = QPushButton("Generate New Recovery Key && Revoke Old Key")
        self.btn_rot_execute.setObjectName("PrimaryBtn")
        self.btn_rot_execute.setEnabled(False)
        self.btn_rot_execute.clicked.connect(self._on_rotate_recovery_key)
        klay.addWidget(self.btn_rot_execute, 0, Qt.AlignmentFlag.AlignLeft)

        kr = QHBoxLayout()
        lkr = QLabel("New recovery key")
        lkr.setFixedWidth(120)
        self.rot_new_key_edit = QLineEdit()
        self.rot_new_key_edit.setReadOnly(True)
        self.rot_new_key_edit.setFont(QFont(FONT_MONO, 9))
        self.rot_new_key_edit.setPlaceholderText("Shown once after rotation — save offline")
        btn_rot_copy = QPushButton("Copy")
        btn_rot_copy.setObjectName("SmallPillBtn")
        btn_rot_copy.clicked.connect(
            lambda: self._copy_text(self.rot_new_key_edit.text(), "New recovery key")
        )
        kr.addWidget(lkr)
        kr.addWidget(self.rot_new_key_edit, 1)
        kr.addWidget(btn_rot_copy)
        klay.addLayout(kr)

        lay.addWidget(rot_card)
        lay.addStretch(1)
        scroll.setWidget(page)
        outer_lay.addWidget(scroll, 1)
        return outer

    def _build_activity_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(10)

        hdr = QHBoxLayout()
        t = QLabel("Activity Log")
        t.setObjectName("SectionHeading")
        hdr.addWidget(t)
        hdr.addStretch(1)
        btn_ref = QPushButton("Refresh")
        btn_ref.setObjectName("SmallPillBtn")
        btn_ref.clicked.connect(self._refresh_activity)
        hdr.addWidget(btn_ref)
        lay.addLayout(hdr)

        self.activity_table = QTableWidget(0, 4)
        self.activity_table.setHorizontalHeaderLabels(["Timestamp (UTC)", "Action", "Vault", "Details"])
        self.activity_table.verticalHeader().setVisible(False)
        self.activity_table.setShowGrid(False)
        self.activity_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        hh = self.activity_table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        lay.addWidget(self.activity_table, 1)
        return page

    def _build_guide_page(self) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(20, 16, 20, 16)
        outer.setSpacing(10)

        hdr = QHBoxLayout()
        t_col = QVBoxLayout()
        t_col.setSpacing(1)
        title = QLabel("Step-by-Step User Guide")
        title.setObjectName("SectionHeading")
        sub = QLabel("Complete walkthrough for pairing 2FA, locking, verifying, unlocking, and recovery.")
        sub.setObjectName("MutedLabel")
        t_col.addWidget(title)
        t_col.addWidget(sub)
        hdr.addLayout(t_col, 1)
        btn_back = QPushButton("Back to Workspace")
        btn_back.setObjectName("SmallPillBtn")
        btn_back.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_back.clicked.connect(lambda: self._navigate("vaults"))
        hdr.addWidget(btn_back)
        outer.addLayout(hdr)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setStyleSheet("QScrollArea { background: transparent; }")

        content = QWidget()
        content.setStyleSheet("background: transparent;")
        c_lay = QVBoxLayout(content)
        c_lay.setContentsMargins(0, 2, 6, 4)
        c_lay.setSpacing(8)

        guide_sections = [
            (
                "Step 1",
                "Pair Google Authenticator (One-Time Setup)",
                "Open Pair 2FA (Ctrl+2), enter an optional Vault label and a 12+ character passphrase, "
                "click Generate Setup Key & QR, scan the QR with Google Authenticator, enter the 6-digit code, "
                "and save your SLK-REC-... Emergency Recovery Key offline.",
                "Open Pair 2FA",
                lambda: self._navigate("pair"),
            ),
            (
                "Step 2",
                "Lock a File or Folder",
                "Drag any file or folder onto the dashed drop zone (or click Choose file / Choose folder). "
                "Pick your paired Vault on the right, type your passphrase, and click Lock File / Lock Folder. "
                "Single files seal to <name>.vlslock; folders seal to vault.vlslock after 100% SHA-256 self-verification.",
                "Choose File",
                self._browse_file,
            ),
            (
                "Step 3",
                "Verify Integrity (Without Extracting)",
                "Click Open vault (or select a locked row in Vault Workspace), enter your passphrase and live "
                "6-digit 2FA code (check the 30s ring timer), then click Verify to check every AES-256-GCM tag and SHA-256.",
                "Open Vault",
                self._browse_vault,
            ),
            (
                "Step 4",
                "Unlock Your Files",
                "Load the .vlslock container, enter your passphrase and current 6-digit 2FA code, and click Unlock Vault. "
                "Original files, hidden configs, and timestamps restore atomically (check Keep source files to keep the .vlslock).",
                "Go to Workspace",
                lambda: self._navigate("vaults"),
            ),
            (
                "Step 5",
                "Emergency Recovery (Lost Phone or Windows Reset)",
                "If DPAPI state is missing or your phone is lost, open Recovery, browse to your .vlslock file, "
                "paste your SLK-REC-... key + passphrase, unwrap a new 2FA QR code, and confirm the new 6-digit OTP.",
                "Open Recovery",
                lambda: self._navigate("recovery"),
            ),
        ]

        for badge_txt, head_txt, desc_txt, btn_txt, handler in guide_sections:
            card = QFrame()
            card.setObjectName("DropZone")
            cl = QVBoxLayout(card)
            cl.setContentsMargins(14, 10, 14, 10)
            cl.setSpacing(6)

            top = QHBoxLayout()
            pill = QLabel(badge_txt)
            pill.setStyleSheet(
                "background-color: #1668E3; color: #FFFFFF; border-radius: 8px; "
                "padding: 2px 8px; font-size: 10.5px; font-weight: 700;"
            )
            h_lbl = QLabel(head_txt)
            h_lbl.setStyleSheet("font-size: 12.5px; font-weight: 700;")
            act_btn = QPushButton(btn_txt)
            act_btn.setObjectName("SmallPillBtn")
            act_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            act_btn.clicked.connect(handler)
            top.addWidget(pill)
            top.addWidget(h_lbl, 1)
            top.addWidget(act_btn)

            d_lbl = QLabel(desc_txt)
            d_lbl.setObjectName("MutedLabel")
            d_lbl.setWordWrap(True)

            cl.addLayout(top)
            cl.addWidget(d_lbl)
            c_lay.addWidget(card)

        tips = QLabel(
            "Tips: Create a .lockerignore file inside folders to skip patterns (e.g. dist/, *.log). "
            "Shortcuts: Ctrl+1 Workspace | Ctrl+2 Pair 2FA | Ctrl+T Light/Dark Theme | Ctrl+, Settings."
        )
        tips.setObjectName("MutedLabel")
        tips.setWordWrap(True)
        c_lay.addWidget(tips)
        c_lay.addStretch(1)

        scroll.setWidget(content)
        outer.addWidget(scroll, 1)
        return page

    def _build_settings_page(self) -> QWidget:
        outer = QWidget()
        outer_lay = QVBoxLayout(outer)
        outer_lay.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setStyleSheet("QScrollArea { background: transparent; }")

        page = QWidget()
        page.setStyleSheet("background: transparent;")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 18, 20, 22)
        lay.setSpacing(12)

        t = QLabel("Settings & Shortcuts")
        t.setObjectName("SectionHeading")
        lay.addWidget(t)

        state_lbl = QLabel(f"DPAPI & Index Location: {self.engine.store.root}")
        state_lbl.setObjectName("MutedLabel")
        state_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        lay.addWidget(state_lbl)

        settings = self.engine.store.load_settings()

        self.chk_readme = QCheckBox(
            "Write LOCKED_README.txt and 1-click folder shortcut when locking directories"
        )
        self.chk_readme.setChecked(True)
        lay.addWidget(self.chk_readme)

        self.chk_delete_guard = QCheckBox(
            "Enable Windows NTFS Delete-Guard (block folder & .vlslock deletion until unlocked)"
        )
        self.chk_delete_guard.setChecked(bool(settings.get("enable_delete_guard", True)))
        lay.addWidget(self.chk_delete_guard)

        self.chk_shadow_backup = QCheckBox(
            "Save encrypted 15-day backup snapshots in %LOCALAPPDATA%\\SecureLocker\\backups"
        )
        self.chk_shadow_backup.setChecked(bool(settings.get("enable_shadow_backup", True)))
        lay.addWidget(self.chk_shadow_backup)

        self.chk_keep_backup = QCheckBox(
            "Keep encrypted backups & deleted-file index after unlock (for 15-day recovery)"
        )
        self.chk_keep_backup.setChecked(bool(settings.get("keep_backup_after_unlock", True)))
        lay.addWidget(self.chk_keep_backup)

        self.chk_protect_backups = QCheckBox(
            "Protect 15-day backup snapshots with NTFS Delete-Guard (2FA required to purge early)"
        )
        self.chk_protect_backups.setChecked(bool(settings.get("protect_backup_snapshots", True)))
        lay.addWidget(self.chk_protect_backups)

        tz_row = QHBoxLayout()
        tz_lbl = QLabel("Timeline & clock:")
        tz_lbl.setFixedWidth(180)
        self.combo_timeline_tz = QComboBox()
        self.combo_timeline_tz.addItem(
            f"System Automatic — Auto-Sync ({tz_badge_text('system')})", "system"
        )
        self.combo_timeline_tz.addItem("India Standard Time — IST (+05:30)", "ist")
        self.combo_timeline_tz.addItem("Coordinated Universal Time — UTC (+00:00)", "utc")
        idx_tz = self.combo_timeline_tz.findData(self._timeline_pref)
        self.combo_timeline_tz.setCurrentIndex(max(0, idx_tz))
        tz_row.addWidget(tz_lbl)
        tz_row.addWidget(self.combo_timeline_tz, 1)
        lay.addLayout(tz_row)

        ret_row = QHBoxLayout()
        ret_lbl = QLabel("Backup retention window:")
        ret_lbl.setFixedWidth(180)
        self.spin_retention_days = QSpinBox()
        self.spin_retention_days.setRange(MIN_BACKUP_RETENTION_DAYS, MAX_BACKUP_RETENTION_DAYS)
        self.spin_retention_days.setSuffix(" days")
        self.spin_retention_days.setValue(
            int(settings.get("backup_retention_days", DEFAULT_BACKUP_RETENTION_DAYS))
        )
        ret_row.addWidget(ret_lbl)
        ret_row.addWidget(self.spin_retention_days)
        ret_row.addStretch(1)
        lay.addLayout(ret_row)

        mir_row = QHBoxLayout()
        mir_lbl = QLabel("Secondary mirror folder:")
        mir_lbl.setFixedWidth(180)
        self.mirror_dir_edit = QLineEdit(str(settings.get("secondary_backup_dir", "")))
        self.mirror_dir_edit.setReadOnly(True)
        self.mirror_dir_edit.setPlaceholderText("Optional second drive / USB folder mirror")
        btn_mir_pick = QPushButton("Choose Folder")
        btn_mir_pick.setObjectName("SecondaryBtn")
        btn_mir_pick.clicked.connect(self._choose_mirror_dir)
        btn_mir_clr = QPushButton("Clear")
        btn_mir_clr.setObjectName("SmallPillBtn")
        btn_mir_clr.clicked.connect(self._clear_mirror_dir)
        mir_row.addWidget(mir_lbl)
        mir_row.addWidget(self.mirror_dir_edit, 1)
        mir_row.addWidget(btn_mir_pick)
        mir_row.addWidget(btn_mir_clr)
        lay.addLayout(mir_row)

        # Application Lock PIN Card (4-digit or 6-digit preference)
        pin_card = QFrame()
        pin_card.setObjectName("SurfaceCard")
        pl = QVBoxLayout(pin_card)
        pl.setContentsMargins(14, 12, 14, 12)
        pl.setSpacing(8)

        pl_hdr = QHBoxLayout()
        pl_title = QLabel("Application Lock & Uninstall / Delete PIN")
        pl_title.setObjectName("CardTitle")
        self.app_lock_badge = QLabel("Not Configured")
        self.app_lock_badge.setObjectName("NeutralBadge")
        pl_hdr.addWidget(pl_title)
        pl_hdr.addStretch(1)
        pl_hdr.addWidget(self.app_lock_badge)
        pl.addLayout(pl_hdr)

        pl_row = QHBoxLayout()
        pl_row.addWidget(QLabel("Preferred PIN length:"))
        self.combo_pin_len = QComboBox()
        for digits in VALID_PIN_LENGTHS:
            self.combo_pin_len.addItem(f"{digits}-digit numeric PIN", digits)
        pl_row.addWidget(self.combo_pin_len)
        pl_row.addStretch(1)
        pl.addLayout(pl_row)

        self.chk_pin_launch = QCheckBox(
            "Require Application PIN whenever opening SecureLocker"
        )
        self.chk_pin_delete = QCheckBox(
            "Require Application PIN to uninstall SecureLocker, purge backups, or disable Delete-Guard"
        )
        pl.addWidget(self.chk_pin_launch)
        pl.addWidget(self.chk_pin_delete)

        pin_btns = QHBoxLayout()
        self.btn_set_pin = QPushButton("Set / Change PIN...")
        self.btn_set_pin.setObjectName("PrimaryBtn")
        self.btn_set_pin.clicked.connect(self._on_configure_app_pin)
        self.btn_disable_pin = QPushButton("Disable PIN...")
        self.btn_disable_pin.setObjectName("SecondaryBtn")
        self.btn_disable_pin.clicked.connect(self._on_disable_app_pin)
        btn_lock_now = QPushButton("Lock App Now")
        btn_lock_now.setObjectName("SecondaryBtn")
        btn_lock_now.clicked.connect(self._on_lock_app_clicked)
        pin_btns.addWidget(self.btn_set_pin)
        pin_btns.addWidget(self.btn_disable_pin)
        pin_btns.addWidget(btn_lock_now)
        pin_btns.addStretch(1)
        pl.addLayout(pin_btns)
        lay.addWidget(pin_card)

        self.chk_minimize_tray = QCheckBox(
            "Minimize to Windows System Tray when closing window"
        )
        self.chk_minimize_tray.setChecked(bool(settings.get("minimize_to_tray", False)))
        lay.addWidget(self.chk_minimize_tray)

        self.chk_auto_updates = QCheckBox(
            "Automatically check for signed updates on startup (once per 24 hours)"
        )
        self.chk_auto_updates.setChecked(bool(settings.get("auto_check_updates", False)))
        lay.addWidget(self.chk_auto_updates)

        self.chk_auto_health = QCheckBox(
            "Automatically run local 13-point health & crash check on startup (zero cloud upload)"
        )
        self.chk_auto_health.setChecked(bool(settings.get("auto_health_check", True)))
        lay.addWidget(self.chk_auto_health)

        self._refresh_app_lock_ui()

        # Connect persistence signals after all widgets exist
        self.chk_delete_guard.toggled.connect(self._on_toggle_delete_guard)
        self.chk_shadow_backup.toggled.connect(self._save_protection_settings)
        self.chk_keep_backup.toggled.connect(self._save_protection_settings)
        self.chk_protect_backups.toggled.connect(self._on_toggle_protect_backups)
        self.combo_timeline_tz.currentIndexChanged.connect(self._on_timeline_pref_changed)
        self.spin_retention_days.valueChanged.connect(lambda _v: self._save_protection_settings())
        self.chk_minimize_tray.toggled.connect(self._save_protection_settings)
        self.chk_auto_updates.toggled.connect(self._save_protection_settings)
        self.chk_auto_health.toggled.connect(self._save_protection_settings)
        self.chk_pin_launch.toggled.connect(self._on_pin_flags_changed)
        self.chk_pin_delete.toggled.connect(self._on_pin_flags_changed)

        row = QHBoxLayout()
        b1 = QPushButton("Pin Desktop Shortcut")
        b1.setObjectName("SecondaryBtn")
        b1.clicked.connect(self._on_pin_desktop)
        b2 = QPushButton("Add Start Menu Shortcut")
        b2.setObjectName("SecondaryBtn")
        b2.clicked.connect(self._on_add_start_menu)
        b3 = QPushButton("Sync Runtime to AppData")
        b3.setObjectName("SecondaryBtn")
        b3.clicked.connect(self._on_sync_app)
        b4 = QPushButton("Run Troubleshooter")
        b4.setObjectName("SecondaryBtn")
        b4.clicked.connect(self._open_troubleshooter_dialog)
        b5 = QPushButton("Copy MCP Config")
        b5.setObjectName("SecondaryBtn")
        b5.setToolTip("Copy local zero-secret stdio MCP server JSON for Antigravity, Claude Desktop, or Cursor")
        b5.clicked.connect(self._on_copy_mcp_config)
        row.addWidget(b1)
        row.addWidget(b2)
        row.addWidget(b3)
        row.addWidget(b4)
        row.addWidget(b5)
        row.addStretch(1)
        lay.addLayout(row)
        lay.addStretch(1)
        scroll.setWidget(page)
        outer_lay.addWidget(scroll, 1)
        return outer

    def _build_right_inspector(self) -> QWidget:
        col = QWidget()
        col.setFixedWidth(352)
        lay = QVBoxLayout(col)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)

        # Card 1: Security & Access
        self.sec_card = QFrame()
        self.sec_card.setObjectName("SurfaceCard")
        self._add_card_shadow(self.sec_card)
        s_lay = QHBoxLayout(self.sec_card)
        s_lay.setContentsMargins(14, 12, 14, 12)
        s_lay.setSpacing(10)
        self.sec_icon = QLabel()
        s_col = QVBoxLayout()
        s_col.setSpacing(4)
        sec_title = QLabel("Security & Access")
        sec_title.setObjectName("CardTitle")
        badge_row = QHBoxLayout()
        badge_row.setSpacing(8)
        self.sec_pill = QLabel("Vault Protected")
        self.sec_pill.setObjectName("GreenBadge")
        self.sec_verified_lbl = QLabel("Last verified: Just now")
        self.sec_verified_lbl.setObjectName("MutedLabel")
        badge_row.addWidget(self.sec_pill)
        badge_row.addWidget(self.sec_verified_lbl, 1)
        s_col.addWidget(sec_title)
        s_col.addLayout(badge_row)
        s_lay.addWidget(self.sec_icon)
        s_lay.addLayout(s_col, 1)
        lay.addWidget(self.sec_card)

        # Card 2: Lock / Unlock / Verify
        self.action_card = QFrame()
        self.action_card.setObjectName("SurfaceCard")
        self._add_card_shadow(self.action_card)
        a_lay = QVBoxLayout(self.action_card)
        a_lay.setContentsMargins(14, 12, 14, 14)
        a_lay.setSpacing(9)

        a_hdr = QHBoxLayout()
        a_hdr.setSpacing(6)
        self.action_lock_icon = QLabel()
        a_title = QLabel("Lock / Unlock / Verify")
        a_title.setObjectName("CardTitle")
        self.action_target_pill = QLabel("Idle")
        self.action_target_pill.setObjectName("NeutralBadge")
        self.btn_help = QPushButton()
        self.btn_help.setObjectName("IconBtn")
        self.btn_help.setFixedSize(22, 22)
        self.btn_help.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_help.setToolTip("Open Step-by-Step User Guide")
        self.btn_help.clicked.connect(lambda: self._navigate("guide"))
        a_hdr.addWidget(self.action_lock_icon)
        a_hdr.addWidget(a_title)
        a_hdr.addStretch(1)
        a_hdr.addWidget(self.action_target_pill)
        a_hdr.addWidget(self.btn_help)
        a_lay.addLayout(a_hdr)

        r_v = QHBoxLayout()
        lbl_v = QLabel("Vault")
        lbl_v.setFixedWidth(70)
        self.vault_combo = QComboBox()
        self.vault_combo.setPlaceholderText("Pair 2FA first or pick target...")
        self.vault_combo.activated.connect(self._on_vault_combo_activated)
        r_v.addWidget(lbl_v)
        r_v.addWidget(self.vault_combo, 1)
        a_lay.addLayout(r_v)

        r_p = QHBoxLayout()
        lbl_p = QLabel("Passphrase")
        lbl_p.setFixedWidth(70)
        self.pass_box = _PasswordBox("Minimum 12 characters")
        self.pass_box.edit.textChanged.connect(self._update_action_controls)
        self.pass_box.edit.returnPressed.connect(self._on_enter_in_action)
        r_p.addWidget(lbl_p)
        r_p.addWidget(self.pass_box, 1)
        a_lay.addLayout(r_p)

        r_m = QHBoxLayout()
        spacer_m = QLabel("")
        spacer_m.setFixedWidth(70)
        self.strength_bar = _StrengthBarWidget()
        self.pass_ready_lbl = QLabel("Min 12 chars")
        self.pass_ready_lbl.setObjectName("MutedLabel")
        r_m.addWidget(spacer_m)
        r_m.addWidget(self.strength_bar, 1)
        r_m.addWidget(self.pass_ready_lbl)
        a_lay.addLayout(r_m)

        r_o = QHBoxLayout()
        lbl_o = QLabel("2FA Code")
        lbl_o.setFixedWidth(70)
        self.otp_edit = QLineEdit()
        self.otp_edit.setPlaceholderText("Enter 6-digit code")
        self.otp_edit.setMaxLength(6)
        self.otp_edit.setFont(QFont(FONT_MONO, 10))
        self.otp_edit.textChanged.connect(self._update_action_controls)
        self.otp_edit.returnPressed.connect(self._on_enter_in_action)
        self.totp_ring = _TotpRingWidget()
        r_o.addWidget(lbl_o)
        r_o.addWidget(self.otp_edit, 1)
        r_o.addWidget(self.totp_ring)
        a_lay.addLayout(r_o)

        self.chk_keep_source = QCheckBox("Keep source files")
        a_lay.addWidget(self.chk_keep_source)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.btn_lock = QPushButton(" Lock Target")
        self.btn_lock.setObjectName("PrimaryBtn")
        self.btn_lock.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_lock.clicked.connect(self._on_lock)

        self.btn_unlock = QPushButton(" Unlock Vault")
        self.btn_unlock.setObjectName("PrimaryBtn")
        self.btn_unlock.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_unlock.clicked.connect(self._on_unlock)

        self.btn_verify = QPushButton(" Verify")
        self.btn_verify.setObjectName("SecondaryBtn")
        self.btn_verify.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_verify.clicked.connect(self._on_verify)

        btn_row.addWidget(self.btn_lock, 1)
        btn_row.addWidget(self.btn_unlock, 1)
        btn_row.addWidget(self.btn_verify)
        a_lay.addLayout(btn_row)

        self.busy_bar = QProgressBar()
        self.busy_bar.setObjectName("BusyBar")
        self.busy_bar.setRange(0, 0)
        self.busy_bar.hide()
        a_lay.addWidget(self.busy_bar)

        lay.addWidget(self.action_card)

        # Card 3: Two-factor authentication
        self.tfa_card = QFrame()
        self.tfa_card.setObjectName("SurfaceCard")
        self._add_card_shadow(self.tfa_card)
        t_lay = QVBoxLayout(self.tfa_card)
        t_lay.setContentsMargins(14, 11, 14, 11)
        t_lay.setSpacing(6)
        t_hdr = QHBoxLayout()
        self.tfa_icon = QLabel()
        t_title = QLabel("Two-factor authentication")
        t_title.setObjectName("CardTitle")
        t_hdr.addWidget(self.tfa_icon)
        t_hdr.addWidget(t_title, 1)
        t_lay.addLayout(t_hdr)

        t_bot = QHBoxLayout()
        self.tfa_check_icon = QLabel()
        self.tfa_status_lbl = QLabel("Authenticator paired")
        self.tfa_status_lbl.setStyleSheet("font-size: 11.5px; font-weight: 500;")
        btn_manage_2fa = QPushButton("Manage 2FA")
        btn_manage_2fa.setObjectName("SmallPillBtn")
        btn_manage_2fa.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_manage_2fa.clicked.connect(lambda: self._navigate("pair"))
        t_bot.addWidget(self.tfa_check_icon)
        t_bot.addWidget(self.tfa_status_lbl, 1)
        t_bot.addWidget(btn_manage_2fa)
        t_lay.addLayout(t_bot)
        lay.addWidget(self.tfa_card)

        # Card 4: Recovery
        self.rec_card = QFrame()
        self.rec_card.setObjectName("SurfaceCard")
        self._add_card_shadow(self.rec_card)
        rc_lay = QVBoxLayout(self.rec_card)
        rc_lay.setContentsMargins(14, 11, 14, 11)
        rc_lay.setSpacing(6)
        rc_hdr = QHBoxLayout()
        self.rec_icon = QLabel()
        rc_title = QLabel("Recovery")
        rc_title.setObjectName("CardTitle")
        rc_hdr.addWidget(self.rec_icon)
        rc_hdr.addWidget(rc_title, 1)
        rc_lay.addLayout(rc_hdr)

        rc_bot = QHBoxLayout()
        rc_sub = QLabel("Recovery key stored offline")
        rc_sub.setObjectName("MutedLabel")
        btn_view_rec = QPushButton("View recovery options")
        btn_view_rec.setObjectName("SmallPillBtn")
        btn_view_rec.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_view_rec.clicked.connect(lambda: self._navigate("recovery"))
        rc_bot.addWidget(rc_sub, 1)
        rc_bot.addWidget(btn_view_rec)
        rc_lay.addLayout(rc_bot)
        lay.addWidget(self.rec_card)

        lay.addStretch(1)
        return col

    def _build_footer(self) -> QFrame:
        self.footer_card = QFrame()
        self.footer_card.setObjectName("StatusFooterCard")
        f_lay = QHBoxLayout(self.footer_card)
        f_lay.setContentsMargins(14, 7, 14, 7)

        self.footer_status = QLabel("●  Ready • All local files remain encrypted")
        self.footer_status.setStyleSheet("font-size: 11.5px; font-weight: 500;")
        hints = QLabel("Ctrl+1 Workspace   |   Ctrl+2 2FA   |   Ctrl+, Settings")
        hints.setObjectName("MutedLabel")

        f_lay.addWidget(self.footer_status, 1)
        f_lay.addWidget(hints)
        return self.footer_card

    def _build_menubar(self) -> None:
        mb = self.menuBar()
        mb.setNativeMenuBar(False)
        mb.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        mb.clear()

        # File Menu
        m_file = mb.addMenu("&File")
        act_lock_file = QAction("Lock File...", self)
        act_lock_file.setShortcut(QKeySequence("Ctrl+O"))
        act_lock_file.triggered.connect(self._browse_file)
        m_file.addAction(act_lock_file)

        act_lock_folder = QAction("Lock Folder...", self)
        act_lock_folder.setShortcut(QKeySequence("Ctrl+Shift+O"))
        act_lock_folder.triggered.connect(self._browse_folder)
        m_file.addAction(act_lock_folder)

        act_open_vault = QAction("Open Container (.vlslock)...", self)
        act_open_vault.setShortcut(QKeySequence("Ctrl+U"))
        act_open_vault.triggered.connect(self._browse_vault)
        m_file.addAction(act_open_vault)

        act_restore_15d = QAction("Restore from 15-Day Backup...", self)
        act_restore_15d.triggered.connect(lambda: self._navigate("backups"))
        m_file.addAction(act_restore_15d)

        m_file.addSeparator()

        act_sync = QAction("Sync AppData Runtime", self)
        act_sync.triggered.connect(self._on_sync_app)
        m_file.addAction(act_sync)

        act_export_diag = QAction("Export Diagnostic Report...", self)
        act_export_diag.triggered.connect(self._export_diagnostics_action)
        m_file.addAction(act_export_diag)

        m_file.addSeparator()

        act_lock_app = QAction("Lock Application (PIN)", self)
        act_lock_app.setShortcut(QKeySequence("Ctrl+Alt+L"))
        act_lock_app.triggered.connect(self._on_lock_app_clicked)
        m_file.addAction(act_lock_app)

        act_exit = QAction("Exit", self)
        act_exit.setShortcut(QKeySequence("Alt+F4"))
        act_exit.triggered.connect(self._exit_application)
        m_file.addAction(act_exit)

        # Vault Menu
        m_vault = mb.addMenu("&Vault")
        act_pair = QAction("Pair New 2FA Identity...", self)
        act_pair.setShortcut(QKeySequence("Ctrl+2"))
        act_pair.triggered.connect(lambda: self._navigate("pair"))
        m_vault.addAction(act_pair)

        self.act_menu_verify = QAction("Verify Selected Container Integrity", self)
        self.act_menu_verify.setEnabled(False)
        self.act_menu_verify.triggered.connect(self._on_verify)
        m_vault.addAction(self.act_menu_verify)

        act_recover = QAction("Recover Vault (SLK-REC-...)...", self)
        act_recover.triggered.connect(lambda: self._navigate("recovery"))
        m_vault.addAction(act_recover)

        m_vault.addSeparator()

        act_deleted = QAction("Deleted Files & Backups (15d)", self)
        act_deleted.setShortcut(QKeySequence("Ctrl+D"))
        act_deleted.triggered.connect(lambda: self._navigate("backups"))
        m_vault.addAction(act_deleted)

        act_prune = QAction("Prune Expired Backups (>15d)", self)
        act_prune.triggered.connect(self._prune_expired_action)
        m_vault.addAction(act_prune)

        act_open_state = QAction("Open %LOCALAPPDATA% Vault State Folder", self)
        act_open_state.triggered.connect(self._open_state_folder)
        m_vault.addAction(act_open_state)

        act_remove_sel = QAction("Remove Selected from Vault List...", self)
        act_remove_sel.triggered.connect(self._remove_selected_vault_entry)
        m_vault.addAction(act_remove_sel)

        # View Menu
        m_view = mb.addMenu("&View")
        act_ws = QAction("Vault Workspace", self)
        act_ws.setShortcut(QKeySequence("Ctrl+1"))
        act_ws.triggered.connect(lambda: self._navigate("workspace"))
        m_view.addAction(act_ws)

        act_all = QAction("All Vaults", self)
        act_all.triggered.connect(lambda: self._navigate("vaults"))
        m_view.addAction(act_all)

        act_act = QAction("Activity Log", self)
        act_act.triggered.connect(lambda: self._navigate("activity"))
        m_view.addAction(act_act)

        act_notif = QAction("Notification Center...", self)
        act_notif.setShortcut(QKeySequence("Ctrl+N"))
        act_notif.triggered.connect(self._open_notifications_dialog)
        m_view.addAction(act_notif)

        act_set = QAction("Settings", self)
        act_set.setShortcut(QKeySequence("Ctrl+,"))
        act_set.triggered.connect(lambda: self._navigate("settings"))
        m_view.addAction(act_set)

        m_view.addSeparator()

        act_theme = QAction("Toggle Light / Dark Theme", self)
        act_theme.setShortcut(QKeySequence("Ctrl+T"))
        act_theme.triggered.connect(
            lambda: self._set_theme("dark" if self.palette.name == "light" else "light")
        )
        m_view.addAction(act_theme)

        self.act_minimize_tray = QAction("Minimize to System Tray on Close", self)
        self.act_minimize_tray.setCheckable(True)
        self.act_minimize_tray.setChecked(self.chk_minimize_tray.isChecked())
        self.act_minimize_tray.toggled.connect(self.chk_minimize_tray.setChecked)
        m_view.addAction(self.act_minimize_tray)

        act_reset_win = QAction("Reset Window Size", self)
        act_reset_win.triggered.connect(lambda: self.resize(1160, 720))
        m_view.addAction(act_reset_win)

        # Tools Menu
        m_tools = mb.addMenu("&Tools")
        act_diag = QAction("Run Troubleshooter & Diagnostics...", self)
        act_diag.setShortcut(QKeySequence("Ctrl+Shift+D"))
        act_diag.triggered.connect(self._open_troubleshooter_dialog)
        m_tools.addAction(act_diag)

        act_audit = QAction("Audit Backup Integrity (SHA-256)", self)
        act_audit.triggered.connect(self._audit_backups_action)
        m_tools.addAction(act_audit)

        act_gp = QAction("Protect GitHub Repo (Encrypted Mode)...", self)
        act_gp.triggered.connect(self._open_git_protect_dialog)
        m_tools.addAction(act_gp)

        m_tools.addSeparator()

        act_pin = QAction("Pin Desktop Shortcut", self)
        act_pin.triggered.connect(self._on_pin_desktop)
        m_tools.addAction(act_pin)

        act_sm = QAction("Add Start Menu Shortcut", self)
        act_sm.triggered.connect(self._on_add_start_menu)
        m_tools.addAction(act_sm)

        act_exp = QAction("Explorer Integration (.vlslock & Context Menu)...", self)
        act_exp.triggered.connect(self._open_explorer_dialog)
        m_tools.addAction(act_exp)

        # Help Menu
        m_help = mb.addMenu("&Help")
        act_guide = QAction("Step-by-Step User Guide", self)
        act_guide.setShortcut(QKeySequence("F1"))
        act_guide.triggered.connect(lambda: self._navigate("guide"))
        m_help.addAction(act_guide)

        act_keys = QAction("Keyboard Shortcuts Reference...", self)
        act_keys.triggered.connect(self._open_shortcuts_dialog)
        m_help.addAction(act_keys)

        m_help.addSeparator()

        act_upd = QAction("Check for Application Updates...", self)
        act_upd.triggered.connect(self._open_updates_dialog)
        m_help.addAction(act_upd)

        act_notes = QAction("Release Notes / What's New...", self)
        act_notes.triggered.connect(self._open_release_notes_dialog)
        m_help.addAction(act_notes)

        m_help.addSeparator()

        act_about = QAction(f"About {APP_NAME}...", self)
        act_about.triggered.connect(self._open_about_dialog)
        m_help.addAction(act_about)

        self._menus = {
            "File": m_file,
            "Vault": m_vault,
            "View": m_view,
            "Tools": m_tools,
            "Help": m_help,
        }

    def _build_tray(self) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        tray = QSystemTrayIcon(render_app_icon("brand_shield"), self)
        tray.setToolTip(f"{APP_NAME} v{APP_VERSION} — Ready")

        t_menu = QMenu()
        a_open = t_menu.addAction("Open SecureLocker")
        a_open.triggered.connect(self._restore_from_tray)
        a_del = t_menu.addAction("Deleted Files & Backups (15d)")
        a_del.triggered.connect(lambda: (self._restore_from_tray(), self._navigate("backups")))
        self.tray_act_notif = t_menu.addAction("Notifications (0)")
        self.tray_act_notif.triggered.connect(
            lambda: (self._restore_from_tray(), self._open_notifications_dialog())
        )
        t_menu.addSeparator()
        a_upd = t_menu.addAction("Check for Updates...")
        a_upd.triggered.connect(lambda: (self._restore_from_tray(), self._open_updates_dialog()))
        a_diag = t_menu.addAction("Run Troubleshooter...")
        a_diag.triggered.connect(
            lambda: (self._restore_from_tray(), self._open_troubleshooter_dialog())
        )
        t_menu.addSeparator()
        a_quit = t_menu.addAction("Exit SecureLocker")
        a_quit.triggered.connect(self._exit_application)

        self._tray_locked_actions = [a_del, self.tray_act_notif, a_upd, a_diag]
        for act in self._tray_locked_actions:
            act.setEnabled(not self._app_locked)

        tray.setContextMenu(t_menu)
        tray.activated.connect(
            lambda reason: self._restore_from_tray()
            if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick)
            else None
        )
        tray.show()
        self.tray_icon = tray

    def _restore_from_tray(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _exit_application(self) -> None:
        self._force_exit = True
        if self.tray_icon is not None:
            self.tray_icon.hide()
        self.close()

    def closeEvent(self, event: QCloseEvent) -> None:
        if (
            not self._force_exit
            and self.tray_icon is not None
            and self.chk_minimize_tray.isChecked()
        ):
            event.ignore()
            self.hide()
            self.tray_icon.showMessage(
                APP_NAME,
                "Running in System Tray to monitor 15-day backup retention.",
                QSystemTrayIcon.MessageIcon.Information,
                2500,
            )
            return
        if hasattr(self, "_timer") and self._timer.isActive():
            self._timer.stop()
        if self._thread is not None and self._thread.isRunning():
            self._thread.quit()
            self._thread.wait(1500)
        for th, _wk in list(self._bg_jobs):
            if th.isRunning():
                th.quit()
                th.wait(1500)
        if self.tray_icon is not None:
            self.tray_icon.hide()
        super().closeEvent(event)

    def _setup_shortcuts(self) -> None:
        # Shortcuts are bound directly on Menu Bar QActions to avoid ambiguous duplicates.
        pass

    # ---- Drag & Drop on Window ----

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent) -> None:
        if self._app_locked:
            return
        urls = event.mimeData().urls()
        if urls:
            local = urls[0].toLocalFile()
            if local:
                self.set_target_path(local)

    # ---- Theme & Icons ----

    def _set_theme(self, name: str) -> None:
        self.palette = PALETTES[name]
        self._apply_theme()
        cfg = self.engine.store.load_settings()
        if cfg.get("theme") != name:
            cfg["theme"] = name
            self.engine.store.save_settings(cfg)

    def _apply_theme(self) -> None:
        p = self.palette
        hints = QApplication.styleHints()
        if hasattr(hints, "setColorScheme"):
            hints.setColorScheme(
                Qt.ColorScheme.Light if p.name == "light" else Qt.ColorScheme.Dark
            )
        self.setStyleSheet(build_qss(p))

        for eff in self._shadows:
            r, g, b, a = p.shadow_rgba
            eff.setColor(QColor(r, g, b, a))

        self.brand_icon.setPixmap(render_svg_pixmap("brand_shield", 36))
        self.crypto_pill_icon.setPixmap(render_svg_pixmap("shield_check_green", 16))
        self.clock_icon.setPixmap(render_svg_pixmap("clock", 14, p.accent_primary))
        if hasattr(self, "gate_icon"):
            self.gate_icon.setPixmap(render_svg_pixmap("brand_shield", 52))
        self.btn_lock_app.setIcon(render_svg_icon("lock", 13, p.text_primary))
        self.btn_pin_desktop.setIcon(render_svg_icon("pin", 14, p.accent_primary))
        self.btn_start_menu.setIcon(render_svg_icon("workspace", 14, p.text_primary))
        self.btn_sync.setIcon(render_svg_icon("refresh", 14, p.text_primary))
        self.btn_update_pill.setIcon(render_svg_icon("download", 14, p.green_pill_fg))
        self._update_notification_ui()

        self.btn_light_theme.setProperty("active", p.name == "light")
        self.btn_dark_theme.setProperty("active", p.name == "dark")
        for b in (self.btn_light_theme, self.btn_dark_theme):
            b.style().unpolish(b)
            b.style().polish(b)
        self.btn_light_theme.setIcon(
            render_svg_icon("sun", 14, "#F59E0B" if p.name == "light" else p.icon_muted)
        )
        self.btn_dark_theme.setIcon(
            render_svg_icon("moon", 14, "#60A5FA" if p.name == "dark" else p.icon_muted)
        )

        self.drop_icon.setPixmap(render_svg_pixmap("folder_blue", 20))
        self.btn_choose_file.setIcon(render_svg_icon("file", 15, p.icon_muted))
        self.btn_choose_folder.setIcon(render_svg_icon("folder_plus", 15, p.icon_muted))
        self.btn_open_vault.setIcon(render_svg_icon("folder_lock", 15, p.icon_muted))

        self.ws_icon.setPixmap(render_svg_pixmap("folder_blue", 24))
        self.empty_icon.setPixmap(render_svg_pixmap("folder_blue", 36))
        self.search_icon.setPixmap(render_svg_pixmap("search", 15, p.icon_muted))
        self.btn_add_vault.setIcon(render_svg_icon("plus", 14, "#FFFFFF"))

        self.sec_icon.setPixmap(render_svg_pixmap("shield_check_soft", 28))
        self.action_lock_icon.setPixmap(render_svg_pixmap("lock", 16, p.accent_primary))
        self.btn_help.setIcon(render_svg_icon("help", 15, p.icon_muted))
        self.tfa_icon.setPixmap(render_svg_pixmap("shield_check", 16, p.accent_primary))
        self.tfa_check_icon.setPixmap(render_svg_pixmap("shield_check_green", 15))
        self.rec_icon.setPixmap(render_svg_pixmap("history", 16, p.icon_muted))
        self.sys_icon.setPixmap(render_svg_pixmap("shield_check_green", 24))

        self.btn_lock.setIcon(render_svg_icon("lock", 14, "#FFFFFF"))
        self.btn_unlock.setIcon(render_svg_icon("unlock", 14, "#FFFFFF"))
        self.btn_verify.setIcon(render_svg_icon("check", 14, p.text_primary))

        self.pass_box.apply_theme(p)
        self.pair_pass1_box.apply_theme(p)
        self.pair_pass2_box.apply_theme(p)
        self.rec_pass_box.apply_theme(p)
        self.totp_ring.set_theme(p)
        self._update_nav_icons()
        self._update_action_controls()
        if hasattr(self, "vault_table") and self._vault_entries:
            self._populate_table()

    def _update_nav_icons(self) -> None:
        p = self.palette
        icon_map = {
            "workspace": "workspace",
            "vaults": "lock",
            "backups": "history",
            "recent": "clock",
            "favorites": "star",
            "recovery": "shield",
            "pair": "shield_check",
            "activity": "activity",
            "guide": "book_open",
            "settings": "settings",
        }
        for key, btn in self._nav_buttons.items():
            active = key == self._active_nav
            btn.setProperty("active", active)
            btn.style().unpolish(btn)
            btn.style().polish(btn)
            btn.setIcon(
                render_svg_icon(icon_map[key], 16, "#FFFFFF" if active else p.icon_muted)
            )
            if key in self._nav_badges:
                badge = self._nav_badges[key]
                if active:
                    badge.setStyleSheet(
                        "background: rgba(255,255,255,0.22); color: #FFFFFF; "
                        "border-radius: 9px; font-size: 11px; font-weight: 700;"
                    )
                else:
                    badge.setStyleSheet(
                        f"background: {p.bg_card_alt}; color: {p.text_muted}; "
                        "border-radius: 9px; font-size: 11px; font-weight: 700;"
                    )

    # ---- Navigation ----

    def _navigate(self, key: str) -> None:
        if self._app_locked:
            return
        self._active_nav = key
        self._update_nav_icons()
        if key in ("workspace", "vaults", "recent", "favorites"):
            self.center_stack.setCurrentWidget(self.page_vaults)
            titles = {
                "workspace": ("Vault Workspace", "Manage encrypted files and folders"),
                "vaults": ("All Vaults", "Encrypted containers and paired paths"),
                "recent": ("Recent Activity", "Most recently locked or unlocked vaults"),
                "favorites": ("Favorite Vaults", "Quick-access starred vaults"),
            }
            t, s = titles[key]
            self.ws_title.setText(t)
            self.ws_sub.setText(s)
            self._populate_table()
        elif key == "backups":
            self._populate_backups_views()
            self.center_stack.setCurrentWidget(self.page_backups)
        elif key == "recovery":
            self.center_stack.setCurrentWidget(self.page_recover)
            self._update_recovery_validation()
        elif key == "pair":
            self.center_stack.setCurrentWidget(self.page_pair)
            self._update_pair_validation()
        elif key == "activity":
            self._refresh_activity()
            self.center_stack.setCurrentWidget(self.page_activity)
        elif key == "guide":
            self.center_stack.setCurrentWidget(self.page_guide)
        elif key == "settings":
            self.center_stack.setCurrentWidget(self.page_settings)

    # ---- Vault Data & Table ----

    def _get_index_mtime_ns(self) -> int:
        try:
            p = self.engine.store.index_path
            return p.stat().st_mtime_ns if p.is_file() else 0
        except OSError:
            return 0

    def _refresh_vaults(self, select_vault_id: str | None = None) -> None:
        self._last_index_mtime_ns = self._get_index_mtime_ns()
        self._vault_entries = self.engine.list_vaults()
        self._snapshot_entries = self.engine.list_backups()
        self._deleted_entries = self.engine.list_deleted_files(include_recovered=False)
        self._all_deleted_entries = self.engine.list_deleted_files(include_recovered=True)
        self._vault_map.clear()
        self._combo_record_map.clear()

        self._syncing_vault_combo = True
        try:
            current_text = self.vault_combo.currentText()
            self.vault_combo.clear()
            target_idx = -1
            needs_rec = 0

            for idx, item in enumerate(self._vault_entries):
                vid = item["vault_id"]
                rec_id = str(item.get("record_id") or vid)
                label = item.get("label") or vid
                mode = item.get("mode") or ""
                status = item.get("status") or "paired"
                dpapi_ok = bool(item.get("dpapi_state_present"))
                if not dpapi_ok:
                    needs_rec += 1
                disp = label
                if disp in self._vault_map:
                    disp = f"{label} ({rec_id[-6:]})"
                self._vault_map[disp] = vid
                self._combo_record_map[disp] = item
                self.vault_combo.addItem(disp)
                mode_tag = "File" if mode == "file" else ("Folder" if mode == "folder" else "2FA Key")
                state_tag = status.capitalize() if dpapi_ok else "Needs Recovery"
                tip_path = item.get("container_path") or item.get("target_path") or rec_id
                self.vault_combo.setItemData(
                    idx, f"{label}  •  {mode_tag} ({state_tag})\n{tip_path}", Qt.ItemDataRole.ToolTipRole
                )
                if select_vault_id and (rec_id == select_vault_id or vid == select_vault_id):
                    target_idx = idx

            if target_idx >= 0:
                self.vault_combo.setCurrentIndex(target_idx)
            elif current_text in self._vault_map:
                self.vault_combo.setCurrentText(current_text)
            elif self.vault_combo.count() > 0:
                self.vault_combo.setCurrentIndex(0)
        finally:
            self._syncing_vault_combo = False

        if self._target_path and Path(self._target_path).exists():
            self._sync_combo_for_active_target(Path(self._target_path))
        self._populate_rotate_vaults()
        self._update_action_target_pill()

        total = len(self._vault_entries)
        favs = sum(1 for v in self._vault_entries if v.get("favorite"))
        del_count = len(self._deleted_entries)
        self._nav_badges["vaults"].setText(str(total))
        self._nav_badges["backups"].setText(str(del_count))
        self._nav_badges["recent"].setText(str(min(total, 10)))
        self._nav_badges["favorites"].setText(str(favs))

        if total == 0:
            self.tfa_status_lbl.setText("No authenticator paired")
            self.sec_pill.setText("Not Paired")
            self.sec_pill.setObjectName("NeutralBadge")
            self.sys_title.setText("Setup Needed")
            self.sys_sub.setText("● Pair 2FA to begin")
            self.sys_sub.setStyleSheet("font-size: 10.5px; color: #D97706; font-weight: 600;")
        elif needs_rec > 0:
            self.tfa_status_lbl.setText(f"{needs_rec} vault(s) need recovery")
            self.sec_pill.setText("Needs Recovery")
            self.sec_pill.setObjectName("AmberBadge")
            self.sys_title.setText("Recovery Available")
            self.sys_sub.setText("● Restore DPAPI key")
            self.sys_sub.setStyleSheet("font-size: 10.5px; color: #D97706; font-weight: 600;")
        else:
            self.tfa_status_lbl.setText("Authenticator paired")
            self.sec_pill.setText("Vault Protected")
            self.sec_pill.setObjectName("GreenBadge")
            self.sys_title.setText("All Systems Secure")
            self.sys_sub.setText("● Ready to use")
            self.sys_sub.setStyleSheet("font-size: 10.5px; color: #16A34A; font-weight: 600;")
        self.sec_pill.style().unpolish(self.sec_pill)
        self.sec_pill.style().polish(self.sec_pill)

        latest_ver = max(
            (v.get("last_verified_utc", "") for v in self._vault_entries), default=""
        )
        self.sec_verified_lbl.setText(
            f"Verified: {_format_modified(latest_ver, self._timeline_pref)}"
            if latest_ver
            else "Local DPAPI sealed"
        )
        if self.tray_icon is not None:
            tip = (
                f"{APP_NAME} v{APP_VERSION} — {del_count} deleted file(s) recoverable"
                if del_count > 0
                else f"{APP_NAME} v{APP_VERSION} — Ready ({total} vault(s))"
            )
            self.tray_icon.setToolTip(tip)

        if del_count > 0 and del_count != self._last_deleted_alert_count:
            self._last_deleted_alert_count = del_count
            self._push_notification(
                "Deleted Files Recoverable",
                f"{del_count} deleted file(s) detected and protected inside 15-day encrypted backups.",
                level="warn",
                action_key="backups",
                action_label="View Deleted",
                dedupe_key="deleted_files_alert",
                show_toast=not self.isHidden(),
                tray_popup=self.isHidden(),
            )
        elif del_count == 0:
            self._last_deleted_alert_count = 0

        expiring = [s for s in self._snapshot_entries if int(s.get("days_remaining", 99)) <= 3]
        if expiring:
            min_d = min(int(s.get("days_remaining", 0)) for s in expiring)
            self._push_notification(
                "15-Day Backup Expiring Soon",
                f"{len(expiring)} backup snapshot(s) will auto-prune in {min_d} day(s).",
                level="warn",
                action_key="backups",
                action_label="Open Backups",
                dedupe_key="backup_expiring_soon",
                show_toast=False,
            )

        self._populate_table()
        self._populate_backups_views()

    def _populate_table(self) -> None:
        p = self.palette
        query = self.search_edit.text().strip().lower()
        filt = self.filter_combo.currentText()

        rows = list(self._vault_entries)
        if self._active_nav == "favorites":
            rows = [r for r in rows if r.get("favorite")]
        elif self._active_nav == "recent":
            rows.sort(key=lambda r: r.get("updated_utc", ""), reverse=True)
            rows = rows[:10]

        filtered: list[dict[str, Any]] = []
        for item in rows:
            label = (item.get("label") or item["vault_id"]).lower()
            path = (item.get("container_path") or item.get("target_path") or "").lower()
            if query and query not in label and query not in path:
                continue
            status = item.get("status", "paired")
            mode = item.get("mode", "")
            del_cnt = int(item.get("deleted_file_count", 0))
            if filt == "Locked" and status != "locked":
                continue
            if filt == "Unlocked" and status != "unlocked":
                continue
            if filt == "Files" and mode != "file":
                continue
            if filt == "Folders" and mode != "folder":
                continue
            if filt == "Deleted / Recoverable" and del_cnt == 0 and not (
                status == "locked" and not item.get("container_exists") and item.get("backup_exists")
            ):
                continue
            filtered.append(item)

        self.ws_count_lbl.setText(f"{len(filtered)} item{'s' if len(filtered) != 1 else ''}")

        if not filtered:
            self.vault_table.hide()
            self.empty_frame.show()
            return

        self.empty_frame.hide()
        self.vault_table.show()
        self.vault_table.clearContents()
        self.vault_table.setRowCount(0)
        self.vault_table.setRowCount(len(filtered))

        for r_idx, item in enumerate(filtered):
            self.vault_table.setRowHeight(r_idx, 44)
            vid = item["vault_id"]
            label = item.get("label") or vid
            mode = item.get("mode") or "vault"
            status = item.get("status") or "paired"
            dpapi_ok = bool(item.get("dpapi_state_present"))
            size_b = int(item.get("size_bytes") or 0)
            entry_cnt = int(item.get("entry_count") or 0)
            raw_upd = str(item.get("updated_utc", ""))
            modified = _format_modified(raw_upd, self._timeline_pref)

            # Column 0: Icon + Name
            name_cell = QWidget()
            nc_lay = QHBoxLayout(name_cell)
            nc_lay.setContentsMargins(6, 2, 6, 2)
            nc_lay.setSpacing(8)
            icon_lbl = QLabel()
            if mode == "folder":
                icon_lbl.setPixmap(render_svg_pixmap("folder_yellow", 20))
            elif label.lower().endswith(".pdf"):
                icon_lbl.setPixmap(render_svg_pixmap("file_pdf", 20))
            elif status == "locked":
                icon_lbl.setPixmap(render_svg_pixmap("file_vault", 20))
            else:
                icon_lbl.setPixmap(render_svg_pixmap("file_doc", 20))
            txt_lbl = QLabel(label)
            txt_lbl.setStyleSheet(
                f"font-weight: 600; color: {p.accent_primary if mode == 'folder' else p.text_primary};"
            )
            nc_lay.addWidget(icon_lbl)
            nc_lay.addWidget(txt_lbl, 1)
            if item.get("favorite"):
                star_lbl = QLabel()
                star_lbl.setPixmap(render_svg_pixmap("star_filled", 13))
                nc_lay.addWidget(star_lbl)
            self.vault_table.setCellWidget(r_idx, 0, name_cell)

            # Store record_id in hidden item on col 1
            rec_id = str(item.get("record_id") or vid)
            type_str = "Folder" if mode == "folder" else ("File" if mode == "file" else "Vault")
            type_item = QTableWidgetItem(type_str)
            type_item.setData(Qt.ItemDataRole.UserRole, rec_id)
            self.vault_table.setItem(r_idx, 1, type_item)

            size_str = f"{entry_cnt} items" if (mode == "folder" and entry_cnt) else _format_bytes(size_b)
            self.vault_table.setItem(r_idx, 2, QTableWidgetItem(size_str))
            mod_item = QTableWidgetItem(modified)
            mod_item.setToolTip(format_full_timeline_tooltip(raw_upd, self._timeline_pref))
            self.vault_table.setItem(r_idx, 3, mod_item)

            # Column 4: Status Badge Pill
            pill_wrap = QWidget()
            pw_lay = QHBoxLayout(pill_wrap)
            pw_lay.setContentsMargins(4, 4, 4, 4)
            pw_lay.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
            badge = QFrame()
            badge.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            b_lay = QHBoxLayout(badge)
            b_lay.setContentsMargins(9, 3, 10, 3)
            b_lay.setSpacing(5)
            b_icon = QLabel()
            container_ok = bool(item.get("container_exists"))
            backup_ok = bool(item.get("backup_exists"))
            del_cnt = int(item.get("deleted_file_count", 0))
            if not dpapi_ok:
                badge.setStyleSheet(
                    f"background-color: {p.amber_pill_bg}; border-radius: 10px;"
                )
                b_txt = QLabel("Recover")
                b_txt.setStyleSheet(f"color: {p.amber_pill_fg}; font-size: 11px; font-weight: 600;")
                b_icon.setPixmap(render_svg_pixmap("shield", 12, p.amber_pill_fg))
            elif del_cnt > 0:
                badge.setStyleSheet(
                    f"background-color: {p.amber_pill_bg}; border-radius: 10px;"
                )
                b_txt = QLabel(f"Deleted ({del_cnt})")
                b_txt.setStyleSheet(f"color: {p.amber_pill_fg}; font-size: 11px; font-weight: 600;")
                b_icon.setPixmap(render_svg_pixmap("history", 12, p.amber_pill_fg))
            elif status == "locked" and not container_ok and backup_ok:
                badge.setStyleSheet(
                    f"background-color: {p.amber_pill_bg}; border-radius: 10px;"
                )
                b_txt = QLabel("Backup Ready")
                b_txt.setStyleSheet(f"color: {p.amber_pill_fg}; font-size: 11px; font-weight: 600;")
                b_icon.setPixmap(render_svg_pixmap("shield", 12, p.amber_pill_fg))
            elif status == "locked":
                badge.setStyleSheet(
                    f"background-color: {p.green_pill_bg}; border-radius: 10px;"
                )
                b_txt = QLabel("Locked")
                b_txt.setStyleSheet(f"color: {p.green_pill_fg}; font-size: 11px; font-weight: 600;")
                b_icon.setPixmap(render_svg_pixmap("shield_check_green", 13))
            else:
                badge.setStyleSheet(
                    f"background-color: {p.bg_card_alt}; border: 1px solid {p.border_subtle}; border-radius: 10px;"
                )
                b_txt = QLabel(status.capitalize())
                b_txt.setStyleSheet(f"color: {p.text_secondary}; font-size: 11px; font-weight: 600;")
                b_icon.setPixmap(render_svg_pixmap("unlock", 12, p.icon_muted))
            b_txt.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            b_lay.addWidget(b_icon)
            b_lay.addWidget(b_txt)
            pw_lay.addWidget(badge)
            self.vault_table.setCellWidget(r_idx, 4, pill_wrap)

            # Column 5: Action menu button
            more_btn = QPushButton()
            more_btn.setObjectName("IconBtn")
            more_btn.setFixedSize(26, 26)
            more_btn.setIcon(render_svg_icon("more", 15, p.icon_muted))
            more_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            more_btn.clicked.connect(lambda _chk=False, v=item, btn=more_btn: self._show_row_menu(v, btn))
            self.vault_table.setCellWidget(r_idx, 5, more_btn)

    def _on_table_row_clicked(self, item: QTableWidgetItem) -> None:
        row = item.row()
        type_item = self.vault_table.item(row, 1)
        if not type_item:
            return
        rec_or_vid = type_item.data(Qt.ItemDataRole.UserRole)
        entry = next(
            (
                v
                for v in self._vault_entries
                if v.get("record_id") == rec_or_vid or v["vault_id"] == rec_or_vid
            ),
            None,
        )
        if not entry:
            return
        self._select_vault_in_combo(str(entry.get("record_id") or entry["vault_id"]))
        candidate = entry.get("container_path") or entry.get("target_path") or ""
        if candidate and Path(candidate).exists():
            self.set_target_path(candidate)
        elif entry.get("backup_exists") and entry.get("backup_path"):
            self.set_target_path(entry["backup_path"])
            self._set_footer(
                f"Original path missing — loaded shadow backup for {entry.get('label', rec_or_vid)}.",
                tone="busy",
            )

    def _show_row_menu(self, entry: dict[str, Any], anchor: QPushButton) -> None:
        vid = entry["vault_id"]
        rec_id = str(entry.get("record_id") or vid)
        menu = QMenu(self)
        act_load = menu.addAction("Load into action panel")
        act_deleted = None
        if int(entry.get("deleted_file_count", 0)) > 0 or entry.get("backup_exists"):
            act_deleted = menu.addAction(
                f"View Deleted Files && Backups ({int(entry.get('deleted_file_count', 0))})"
            )
        act_restore = None
        if entry.get("backup_exists") and entry.get("backup_path"):
            act_restore = menu.addAction("Restore from Shadow Backup")
        fav_label = "Remove from Favorites" if entry.get("favorite") else "Add to Favorites"
        act_fav = menu.addAction(fav_label)
        act_open = menu.addAction("Show in Explorer")
        menu.addSeparator()
        act_remove = menu.addAction("Remove from Vault List")

        chosen = menu.exec(anchor.mapToGlobal(anchor.rect().bottomLeft()))
        if chosen == act_load:
            self._select_vault_in_combo(rec_id)
            cand = entry.get("container_path") or entry.get("target_path") or ""
            if cand and Path(cand).exists():
                self.set_target_path(cand)
            elif entry.get("backup_exists") and entry.get("backup_path"):
                self.set_target_path(entry["backup_path"])
        elif act_deleted is not None and chosen == act_deleted:
            self.backup_search_edit.setText(entry.get("label") or rec_id)
            self._switch_backup_tab(0)
            self._navigate("backups")
        elif act_restore is not None and chosen == act_restore:
            self._select_vault_in_combo(rec_id)
            self.set_target_path(entry["backup_path"])
            self.pass_box.edit.setFocus()
            self._set_footer(
                "Shadow backup loaded — enter passphrase + 6-digit 2FA and click Unlock Vault."
            )
        elif chosen == act_fav:
            self.engine.store.set_favorite(rec_id, not bool(entry.get("favorite")))
            self._refresh_vaults(select_vault_id=rec_id)
        elif chosen == act_open:
            cand = (
                entry.get("container_path")
                or entry.get("target_path")
                or entry.get("backup_path")
                or ""
            )
            if cand and Path(cand).exists() and os.name == "nt":
                subprocess.Popen(["explorer", "/select,", str(Path(cand).resolve())])
        elif chosen == act_remove:
            self._remove_vault_entry(entry)

    def _remove_selected_vault_entry(self) -> None:
        if self._app_locked:
            return
        cur_txt = self.vault_combo.currentText()
        entry = self._combo_record_map.get(cur_txt)
        if entry is None:
            QMessageBox.information(
                self, APP_NAME, "Select a tracked file or folder from All Vaults first."
            )
            return
        self._remove_vault_entry(entry)

    def _remove_vault_entry(self, entry: dict[str, Any]) -> None:
        if self._app_locked:
            return
        rec_id = str(entry.get("record_id") or entry.get("vault_id") or "")
        label = str(entry.get("label") or rec_id)
        latest = next(
            (v for v in self.engine.list_vaults() if v.get("record_id") == rec_id),
            None,
        )
        if latest is None:
            self._refresh_vaults()
            self._refresh_activity()
            self._update_action_controls()
            self._set_footer(f"'{label}' was already removed — vault list refreshed.")
            return
        entry = latest
        rec_id = str(entry.get("record_id") or entry.get("vault_id") or "")
        label = str(entry.get("label") or rec_id)

        if entry.get("status") == "locked" and entry.get("container_exists"):
            QMessageBox.warning(
                self,
                APP_NAME,
                f"'{label}' is currently Locked ({Path(str(entry.get('container_path', ''))).name} is encrypted on disk).\n\n"
                "Please unlock it first before removing it from the Vault list so you don't lose access to your encrypted files.",
            )
            return

        reply = QMessageBox.question(
            self,
            f"{APP_NAME} — Remove from Vault List",
            f"Remove '{label}' from SecureLocker's Vaults list?\n\n"
            "• Your original files or folder on disk will NOT be deleted.\n"
            "• Encrypted 15-day shadow backups (if any) stay preserved until retention expires.",
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        if not self._verify_delete_pin_if_required(
            f"removing '{label}' from the Vaults list"
        ):
            return

        try:
            self.engine.remove_vault_entry(rec_id)
        except Exception as exc:
            self._refresh_vaults()
            self._refresh_activity()
            self._update_action_controls()
            if "was not found" in str(exc).lower():
                self._set_footer(f"'{label}' was already removed — vault list refreshed.")
            else:
                QMessageBox.warning(self, APP_NAME, str(exc))
            return

        cur_norm = (self._target_path or "").strip().lower()
        entry_paths = {
            str(entry.get(k) or "").strip().lower()
            for k in ("target_path", "container_path", "backup_path")
            if entry.get(k)
        }
        if cur_norm and cur_norm in entry_paths:
            self._clear_target()
        self._refresh_vaults()
        self._refresh_activity()
        self._update_action_controls()
        self._set_footer(f"Removed '{label}' from Vault list (files untouched on disk).")

    def _select_vault_in_combo(self, rec_or_vid: str) -> None:
        self._syncing_vault_combo = True
        try:
            for disp, entry in self._combo_record_map.items():
                if entry.get("record_id") == rec_or_vid or entry.get("vault_id") == rec_or_vid:
                    self.vault_combo.setCurrentText(disp)
                    return
            for disp, mapped_vid in self._vault_map.items():
                if mapped_vid == rec_or_vid:
                    self.vault_combo.setCurrentText(disp)
                    return
        finally:
            self._syncing_vault_combo = False

    def _on_vault_combo_activated(self, _index: int) -> None:
        if self._syncing_vault_combo:
            return
        disp = self.vault_combo.currentText()
        entry = self._combo_record_map.get(disp)
        if not entry:
            return
        cand = entry.get("container_path") or entry.get("target_path") or entry.get("backup_path") or ""
        if cand and Path(cand).exists():
            self.set_target_path(cand)
            self._set_footer(f"Selected vault '{entry.get('label', '')}' for lock/unlock/verify.")

    def _sync_combo_for_active_target(self, p: Path) -> None:
        """Select matching record in Vault dropdown, or display target's own name cleanly for new locks."""
        match = self.engine.store.find_entry_for_path(p)
        if match is not None:
            rec_key, entry = match
            if any(v.get("record_id") == rec_key for v in self._vault_entries):
                self._select_vault_in_combo(rec_key)
                return
            self._select_vault_in_combo(str(entry.get("vault_id") or rec_key))
            return

        if p.name.endswith(CONTAINER_EXT):
            return

        # Brand-new file or folder not locked before -> update Vault name cleanly to target's name
        base_vid = self._selected_vault_id()
        if not base_vid and self._vault_entries:
            base_vid = str(self._vault_entries[0]["vault_id"])
        if not base_vid:
            return

        mode_lbl = "File" if p.is_file() else "Folder"
        transient_disp = p.name or str(p)
        if transient_disp in self._combo_record_map:
            transient_disp = f"{transient_disp} (New)"
        self._syncing_vault_combo = True
        try:
            for i in range(self.vault_combo.count() - 1, -1, -1):
                if self.vault_combo.itemData(i, Qt.ItemDataRole.UserRole) == "__new_lock__":
                    old_txt = self.vault_combo.itemText(i)
                    self.vault_combo.removeItem(i)
                    self._vault_map.pop(old_txt, None)
            self._vault_map[transient_disp] = base_vid
            self.vault_combo.insertItem(0, transient_disp)
            self.vault_combo.setItemData(0, "__new_lock__", Qt.ItemDataRole.UserRole)
            self.vault_combo.setItemData(
                0, f"{p.name} ({mode_lbl} • New Lock)\n{p}", Qt.ItemDataRole.ToolTipRole
            )
            self.vault_combo.setCurrentIndex(0)
        finally:
            self._syncing_vault_combo = False

    def _update_action_target_pill(self) -> None:
        if not hasattr(self, "action_target_pill"):
            return
        disp = self.vault_combo.currentText()
        entry = self._combo_record_map.get(disp)
        is_transient = (
            self.vault_combo.currentData(Qt.ItemDataRole.UserRole) == "__new_lock__"
        )
        if self._target_kind == "vault":
            lbl_txt = "Locked (.vlslock)"
            obj = "GreenBadge"
        elif is_transient and self._target_kind in ("file", "folder"):
            lbl_txt = f"{'File' if self._target_kind == 'file' else 'Folder'} • New"
            obj = "NeutralBadge"
        elif entry is not None:
            mode = entry.get("mode", "")
            status = str(entry.get("status", "paired"))
            dpapi_ok = bool(entry.get("dpapi_state_present"))
            m_txt = "File" if mode == "file" else ("Folder" if mode == "folder" else "Key")
            if not dpapi_ok:
                lbl_txt = f"{m_txt} • Recover"
                obj = "AmberBadge"
            elif status == "locked":
                lbl_txt = f"{m_txt} • Locked"
                obj = "GreenBadge"
            else:
                lbl_txt = f"{m_txt} • {status.capitalize()}"
                obj = "NeutralBadge"
        elif self._target_kind in ("file", "folder"):
            lbl_txt = "File" if self._target_kind == "file" else "Folder"
            obj = "NeutralBadge"
        else:
            lbl_txt = "Idle"
            obj = "NeutralBadge"

        self.action_target_pill.setText(lbl_txt)
        self.action_target_pill.setObjectName(obj)
        self.action_target_pill.style().unpolish(self.action_target_pill)
        self.action_target_pill.style().polish(self.action_target_pill)

    def _refresh_activity(self) -> None:
        items = self.engine.store.load_activity()
        self.activity_table.setRowCount(len(items))
        for idx, row in enumerate(items):
            self.activity_table.setRowHeight(idx, 32)
            raw_ts = str(row.get("timestamp", ""))
            ts_item = QTableWidgetItem(
                format_timeline_timestamp(raw_ts, self._timeline_pref, include_seconds=True)
            )
            ts_item.setToolTip(format_full_timeline_tooltip(raw_ts, self._timeline_pref))
            self.activity_table.setItem(idx, 0, ts_item)
            self.activity_table.setItem(idx, 1, QTableWidgetItem(row.get("action", "")))
            self.activity_table.setItem(idx, 2, QTableWidgetItem(row.get("label", "")))
            self.activity_table.setItem(idx, 3, QTableWidgetItem(row.get("detail", "")))

    # ---- Target & Controls ----

    def set_target_path(self, path_str: str) -> None:
        self._target_path = path_str.strip()
        if not self._target_path:
            self.clear_target()
            return

        p = Path(self._target_path)
        self.drop_label.setText(self._target_path)
        self.drop_badge.show()
        self.btn_clear_target.show()

        if p.is_file() and p.name.endswith(CONTAINER_EXT):
            self._target_kind = "vault"
            self.drop_badge.setText("Locked Vault (.vlslock)")
            self.drop_badge.setObjectName("GreenBadge")
            self.rec_container_edit.setText(str(p))
            try:
                info = self.engine.inspect_container(p)
                self._select_vault_in_combo(
                    info.get("record_id") or info["vault_id"]
                )
            except Exception:
                pass
        elif p.is_file():
            self._target_kind = "file"
            self.drop_badge.setText("Single File")
            self.drop_badge.setObjectName("NeutralBadge")
            self._sync_combo_for_active_target(p)
        elif p.is_dir():
            self._target_kind = "folder"
            self.drop_badge.setText("Folder")
            self.drop_badge.setObjectName("NeutralBadge")
            self._sync_combo_for_active_target(p)
            if not self.pair_label_edit.text().strip():
                self.pair_label_edit.setText(p.name or str(p))
        else:
            self._target_kind = "none"
            self.drop_badge.setText("Not Found")
            self.drop_badge.setObjectName("AmberBadge")

        self.drop_badge.style().unpolish(self.drop_badge)
        self.drop_badge.style().polish(self.drop_badge)
        self._update_action_target_pill()
        self._update_action_controls()

    def clear_target(self) -> None:
        self._target_path = ""
        self._target_kind = "none"
        self.drop_label.setText("Drop files or folders here, or choose a target")
        self.drop_badge.hide()
        self.btn_clear_target.hide()
        self._update_action_target_pill()
        self._update_action_controls()

    def _update_action_controls(self) -> None:
        pw = self.pass_box.edit.text()
        label, score = assess_passphrase_strength(pw)
        self.pass_ready_lbl.setText(f"Min {MIN_PASSPHRASE_LEN} chars" if not pw else label)
        self.strength_bar.update_strength(pw, score, self.palette)

        p = Path(self._target_path) if self._target_path else None
        is_container = bool(p and p.is_file() and p.name.endswith(CONTAINER_EXT))
        is_plain = bool(p and p.exists() and not is_container)
        pw_ok = len(pw) >= MIN_PASSPHRASE_LEN
        otp_digits = "".join(c for c in self.otp_edit.text() if c.isdigit())
        otp_ok = len(otp_digits) == 6

        if is_container:
            self.btn_lock.hide()
            self.btn_unlock.show()
        else:
            self.btn_unlock.hide()
            self.btn_lock.show()
            if self._target_kind == "file":
                self.btn_lock.setText(" Lock File")
            elif self._target_kind == "folder":
                self.btn_lock.setText(" Lock Folder")
            else:
                self.btn_lock.setText(" Lock Target")

        self.btn_lock.setEnabled(not self._busy and is_plain and pw_ok)
        self.btn_unlock.setEnabled(not self._busy and is_container and pw_ok and otp_ok)
        can_verify = not self._busy and is_container and pw_ok and otp_ok
        self.btn_verify.setEnabled(can_verify)
        if hasattr(self, "act_menu_verify"):
            self.act_menu_verify.setEnabled(can_verify)

    def _update_pair_validation(self) -> None:
        p1 = self.pair_pass1_box.edit.text()
        p2 = self.pair_pass2_box.edit.text()
        if not p1 and not p2:
            self.pair_val_lbl.setText(
                f"Enter and confirm a passphrase ({MIN_PASSPHRASE_LEN}+ characters)."
            )
            self.pair_val_lbl.setObjectName("NeutralBadge")
            self.btn_pair_gen.setEnabled(False)
        elif len(p1) < MIN_PASSPHRASE_LEN:
            self.pair_val_lbl.setText(
                f"Add {MIN_PASSPHRASE_LEN - len(p1)} more character(s) to reach 12."
            )
            self.pair_val_lbl.setObjectName("AmberBadge")
            self.btn_pair_gen.setEnabled(False)
        elif p1 != p2:
            self.pair_val_lbl.setText("Passphrases do not match yet.")
            self.pair_val_lbl.setObjectName("AmberBadge")
            self.btn_pair_gen.setEnabled(False)
        else:
            self.pair_val_lbl.setText(f"Passphrases match ({len(p1)} chars) — ready to generate QR.")
            self.pair_val_lbl.setObjectName("GreenBadge")
            self.btn_pair_gen.setEnabled(True)
        self.pair_val_lbl.style().unpolish(self.pair_val_lbl)
        self.pair_val_lbl.style().polish(self.pair_val_lbl)

    def _update_recovery_validation(self) -> None:
        c = self.rec_container_edit.text().strip()
        k = self.rec_key_edit.text().strip()
        pw = self.rec_pass_box.edit.text()
        if not c:
            self.rec_val_lbl.setText("Select a .vlslock container, recovery key, and passphrase.")
            self.rec_val_lbl.setObjectName("NeutralBadge")
            self.btn_rec_begin.setEnabled(False)
        elif not k:
            self.rec_val_lbl.setText("Paste your one-time SLK-REC-... Emergency Recovery Key.")
            self.rec_val_lbl.setObjectName("NeutralBadge")
            self.btn_rec_begin.setEnabled(False)
        elif len(pw) < MIN_PASSPHRASE_LEN:
            self.rec_val_lbl.setText(f"Enter master passphrase ({MIN_PASSPHRASE_LEN}+ characters).")
            self.rec_val_lbl.setObjectName("AmberBadge")
            self.btn_rec_begin.setEnabled(False)
        else:
            self.rec_val_lbl.setText("Recovery inputs complete — click Unwrap Key.")
            self.rec_val_lbl.setObjectName("GreenBadge")
            self.btn_rec_begin.setEnabled(True)
        self.rec_val_lbl.style().unpolish(self.rec_val_lbl)
        self.rec_val_lbl.style().polish(self.rec_val_lbl)

    def _populate_rotate_vaults(self) -> None:
        if not hasattr(self, "rot_vault_combo"):
            return
        cur_vid = self.rot_vault_combo.currentData(Qt.ItemDataRole.UserRole)
        self.rot_vault_combo.blockSignals(True)
        try:
            self.rot_vault_combo.clear()
            seen_vids: set[str] = set()
            for item in self._vault_entries:
                vid = str(item.get("vault_id") or "")
                if not vid or vid in seen_vids or not item.get("dpapi_state_present"):
                    continue
                seen_vids.add(vid)
                lbl = str(item.get("label") or vid)
                self.rot_vault_combo.addItem(f"{lbl} ({vid})", vid)
            if cur_vid:
                idx = self.rot_vault_combo.findData(cur_vid, Qt.ItemDataRole.UserRole)
                if idx >= 0:
                    self.rot_vault_combo.setCurrentIndex(idx)
        finally:
            self.rot_vault_combo.blockSignals(False)
        self._update_rotate_validation()

    def _update_rotate_validation(self) -> None:
        if not hasattr(self, "rot_vault_combo"):
            return
        vid = self.rot_vault_combo.currentData(Qt.ItemDataRole.UserRole)
        pw = self.rot_pass_box.edit.text()
        otp = self.rot_otp_edit.text().strip()
        if not vid:
            self.rot_val_lbl.setText("No DPAPI-paired vault available on this Windows profile.")
            self.rot_val_lbl.setObjectName("NeutralBadge")
            self.btn_rot_execute.setEnabled(False)
        elif len(pw) < MIN_PASSPHRASE_LEN:
            self.rot_val_lbl.setText(f"Enter passphrase ({MIN_PASSPHRASE_LEN}+ characters).")
            self.rot_val_lbl.setObjectName("AmberBadge")
            self.btn_rot_execute.setEnabled(False)
        elif len(otp) != 6 or not otp.isdigit():
            self.rot_val_lbl.setText("Enter live 6-digit 2FA OTP to verify ownership.")
            self.rot_val_lbl.setObjectName("AmberBadge")
            self.btn_rot_execute.setEnabled(False)
        else:
            self.rot_val_lbl.setText("Verified inputs ready — click Generate New Recovery Key.")
            self.rot_val_lbl.setObjectName("GreenBadge")
            self.btn_rot_execute.setEnabled(True)
        self.rot_val_lbl.style().unpolish(self.rot_val_lbl)
        self.rot_val_lbl.style().polish(self.rot_val_lbl)

    def _on_tick(self) -> None:
        self.totp_ring.set_remaining(totp_seconds_remaining())
        now_txt = format_live_clock(self._timeline_pref)
        if hasattr(self, "clock_lbl") and self.clock_lbl.text() != now_txt:
            self.clock_lbl.setText(now_txt)
        if hasattr(self, "gate_clock_lbl") and self.gate_clock_lbl.text() != now_txt:
            self.gate_clock_lbl.setText(now_txt)
        cur_badge = tz_badge_text(self._timeline_pref)
        if cur_badge != self._last_tz_badge:
            self._last_tz_badge = cur_badge
            if hasattr(self, "combo_timeline_tz"):
                self.combo_timeline_tz.setItemText(
                    0, f"System Automatic — Auto-Sync ({tz_badge_text('system')})"
                )
            self._refresh_vaults()
            self._refresh_activity()
            self._set_footer(f"System timeline updated automatically to {cur_badge}.")
        cur_idx_mtime = self._get_index_mtime_ns()
        if cur_idx_mtime != getattr(self, "_last_index_mtime_ns", cur_idx_mtime) and not self._busy:
            self._refresh_vaults()
            self._refresh_activity()
            self._update_action_controls()

    def _on_enter_in_action(self) -> None:
        if self.btn_unlock.isVisible() and self.btn_unlock.isEnabled():
            self._on_unlock()
        elif self.btn_lock.isVisible() and self.btn_lock.isEnabled():
            self._on_lock()

    def _browse_file(self) -> None:
        chosen, _ = QFileDialog.getOpenFileName(self, "Select File to Lock")
        if chosen:
            self.set_target_path(chosen)

    def _browse_folder(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "Select Folder to Lock")
        if chosen:
            self.set_target_path(chosen)

    def _browse_vault(self) -> None:
        chosen, _ = QFileDialog.getOpenFileName(
            self,
            "Open Encrypted Vault",
            "",
            f"SecureLocker Vault (*{CONTAINER_EXT});;All Files (*.*)",
        )
        if chosen:
            self.set_target_path(chosen)

    def _browse_recovery_vault(self) -> None:
        chosen, _ = QFileDialog.getOpenFileName(
            self,
            "Select Vault Container to Recover",
            "",
            f"SecureLocker Vault (*{CONTAINER_EXT});;All Files (*.*)",
        )
        if chosen:
            self.rec_container_edit.setText(chosen)

    def _on_add_to_vault_clicked(self) -> None:
        if self._target_path and Path(self._target_path).exists():
            self.pass_box.edit.setFocus()
            self._set_footer("Enter your master passphrase on the right to seal the selected target.")
        else:
            self._browse_file()

    def _copy_text(self, value: str, label: str) -> None:
        if not value:
            return
        QApplication.clipboard().setText(value)
        self._set_footer(f"Copied {label} to clipboard.")

    def _set_footer(self, text: str, tone: str = "ok") -> None:
        self.footer_status.setText(f"●  {text}")
        self.footer_status.setStyleSheet(
            f"font-size: 11.5px; font-weight: 500; color: {self.palette.text_secondary};"
        )
        if tone == "error":
            self.footer_status.setStyleSheet("font-size: 11.5px; font-weight: 600; color: #DC2626;")

    # ---- Background Thread Execution ----

    def _spawn_job(
        self,
        fn: Callable[[], Any],
        on_ok: Callable[[Any], None],
        on_err: Callable[[str], None] | None = None,
    ) -> tuple[QThread, _Worker]:
        """Run a callable on a retained QThread + _Worker and marshal callbacks onto the GUI thread."""
        th = QThread(self)
        wk = _Worker(fn)
        job = (th, wk)
        self._bg_jobs.append(job)
        wk.moveToThread(th)
        th.started.connect(wk.run)

        def _ok(res: Any) -> None:
            th.quit()
            on_ok(res)

        def _fail(msg: str) -> None:
            th.quit()
            if on_err is not None:
                on_err(msg)

        relay = _UiCallbackRelay(_ok, _fail, parent=self)

        def _cleanup_job() -> None:
            if job in self._bg_jobs:
                self._bg_jobs.remove(job)
            wk.deleteLater()
            relay.deleteLater()
            th.deleteLater()

        wk.finished.connect(relay.handle_ok, Qt.ConnectionType.QueuedConnection)
        wk.failed.connect(relay.handle_err, Qt.ConnectionType.QueuedConnection)
        th.finished.connect(_cleanup_job)
        th.start()
        return job

    def _run_bg(self, fn: Callable[[], Any], on_ok: Callable[[Any], None], busy_msg: str) -> None:
        if self._busy:
            return
        self._busy = True
        self.busy_bar.show()
        self._update_action_controls()
        self._set_footer(busy_msg, tone="busy")

        self._thread = QThread(self)
        self._worker = _Worker(fn)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)

        def _cleanup() -> None:
            self._busy = False
            self.busy_bar.hide()
            self._update_action_controls()
            if self._thread:
                self._thread.quit()
                self._thread.wait()

        def _ok(res: Any) -> None:
            _cleanup()
            on_ok(res)

        def _err(msg: str) -> None:
            _cleanup()
            self._set_footer(msg, tone="error")
            QMessageBox.critical(self, APP_NAME, msg)

        self._bg_relay = _UiCallbackRelay(_ok, _err, parent=self)
        self._worker.finished.connect(self._bg_relay.handle_ok, Qt.ConnectionType.QueuedConnection)
        self._worker.failed.connect(self._bg_relay.handle_err, Qt.ConnectionType.QueuedConnection)
        self._thread.start()

    # ---- Vault Actions ----

    def _selected_vault_id(self) -> str | None:
        return self._vault_map.get(self.vault_combo.currentText())

    def _switch_backup_tab(self, index: int) -> None:
        self.backup_stack.setCurrentIndex(index)
        self.btn_tab_deleted.setObjectName("PrimaryBtn" if index == 0 else "SecondaryBtn")
        self.btn_tab_snapshots.setObjectName("PrimaryBtn" if index == 1 else "SecondaryBtn")
        self.btn_restore_selected.setVisible(index == 0)
        for b in (self.btn_tab_deleted, self.btn_tab_snapshots):
            b.style().unpolish(b)
            b.style().polish(b)

    def _populate_backups_views(self) -> None:
        if not hasattr(self, "deleted_table"):
            return
        p = self.palette
        q = self.backup_search_edit.text().strip().lower()
        status_mode = (
            str(self.deleted_status_filter.currentData() or "still_deleted")
            if hasattr(self, "deleted_status_filter")
            else "still_deleted"
        )

        source_deleted = (
            self._deleted_entries
            if status_mode == "still_deleted"
            else (
                [d for d in self._all_deleted_entries if d.get("recovery_state") == "recovered"]
                if status_mode == "recovered"
                else self._all_deleted_entries
            )
        )

        del_rows = [
            d
            for d in source_deleted
            if not q
            or q in str(d.get("rel_path", "")).lower()
            or q in str(d.get("label", "")).lower()
            or q in str(d.get("vault_id", "")).lower()
        ]
        snap_rows = [
            s
            for s in self._snapshot_entries
            if not q
            or q in str(s.get("label", "")).lower()
            or q in str(s.get("vault_id", "")).lower()
        ]

        active_del_count = len(self._deleted_entries)
        self.btn_tab_deleted.setText(f"Deleted Files ({active_del_count})")
        self.btn_tab_snapshots.setText(f"15-Day Snapshots ({len(snap_rows)})")

        # Populate Deleted / Recovered Files Table
        self.deleted_table.setRowCount(0)
        self.deleted_table.setRowCount(len(del_rows))
        for idx, d in enumerate(del_rows):
            self.deleted_table.setRowHeight(idx, 40)
            is_rec = d.get("recovery_state") == "recovered"
            path_item = QTableWidgetItem(str(d.get("rel_path", "")))
            if not is_rec:
                path_item.setFlags(path_item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                path_item.setCheckState(Qt.CheckState.Unchecked)
            path_item.setToolTip(
                f"Recovered at: {d.get('restored_to') or d.get('original_path', '')}"
                if is_rec
                else str(d.get("original_path", ""))
            )
            path_item.setData(Qt.ItemDataRole.UserRole, d)
            self.deleted_table.setItem(idx, 0, path_item)
            self.deleted_table.setItem(idx, 1, QTableWidgetItem(str(d.get("label", d["vault_id"]))))
            self.deleted_table.setItem(
                idx, 2, QTableWidgetItem(_format_bytes(int(d.get("size_bytes", 0))))
            )
            status_txt = (
                f"✓ {d.get('reason', 'Recovered')}"
                if is_rec
                else f"● Still Deleted — {d.get('reason', 'Deleted')}"
            )
            reason_item = QTableWidgetItem(status_txt)
            reason_item.setForeground(QColor(p.green_pill_fg if is_rec else p.amber_pill_fg))
            self.deleted_table.setItem(idx, 3, reason_item)
            days_left = int(d.get("days_remaining", 0))
            ttl_item = QTableWidgetItem("Restored" if is_rec else f"{days_left}d left")
            ttl_item.setForeground(QColor(p.green_pill_fg if (is_rec or days_left > 3) else p.amber_pill_fg))
            self.deleted_table.setItem(idx, 4, ttl_item)

            btn_rest = QPushButton("Restore Copy" if is_rec else "Restore")
            btn_rest.setObjectName("SmallPillBtn")
            btn_rest.setCursor(Qt.CursorShape.PointingHandCursor)
            btn_rest.clicked.connect(lambda _chk=False, entry=d: self._on_restore_deleted_entry(entry))
            self.deleted_table.setCellWidget(idx, 5, btn_rest)

        # Populate 15-Day Snapshots Table
        self.snapshots_table.setRowCount(0)
        self.snapshots_table.setRowCount(len(snap_rows))
        for idx, s in enumerate(snap_rows):
            self.snapshots_table.setRowHeight(idx, 40)
            lbl = f"{s.get('label', s['vault_id'])} ({s.get('entry_count', 0)} items)"
            v_item = QTableWidgetItem(lbl)
            v_item.setToolTip(str(s.get("backup_path", "")))
            v_item.setData(Qt.ItemDataRole.UserRole, s)
            self.snapshots_table.setItem(idx, 0, v_item)
            raw_snap_ts = str(s.get("created_utc", ""))
            snap_ts_item = QTableWidgetItem(_format_modified(raw_snap_ts, self._timeline_pref))
            snap_ts_item.setToolTip(format_full_timeline_tooltip(raw_snap_ts, self._timeline_pref))
            self.snapshots_table.setItem(idx, 1, snap_ts_item)
            self.snapshots_table.setItem(
                idx, 2, QTableWidgetItem(_format_bytes(int(s.get("size_bytes", 0))))
            )
            mir_txt = "Mirrored" if s.get("mirror_exists") else ("Off" if not s.get("mirror_path") else "Missing")
            self.snapshots_table.setItem(idx, 3, QTableWidgetItem(mir_txt))
            days_left = int(s.get("days_remaining", 0))
            self.snapshots_table.setItem(idx, 4, QTableWidgetItem(f"{days_left}d left"))

            act_w = QWidget()
            al = QHBoxLayout(act_w)
            al.setContentsMargins(2, 2, 2, 2)
            al.setSpacing(4)
            btn_all = QPushButton("Restore")
            btn_all.setObjectName("SmallPillBtn")
            btn_all.setCursor(Qt.CursorShape.PointingHandCursor)
            btn_all.clicked.connect(lambda _chk=False, rec=s: self._on_restore_snapshot(rec))
            btn_purge = QPushButton("Purge")
            btn_purge.setObjectName("SmallPillBtn")
            btn_purge.setCursor(Qt.CursorShape.PointingHandCursor)
            btn_purge.clicked.connect(lambda _chk=False, rec=s: self._on_purge_snapshot(rec))
            al.addWidget(btn_all)
            al.addWidget(btn_purge)
            self.snapshots_table.setCellWidget(idx, 5, act_w)

    def _prompt_auth_dialog(self, title: str, prompt_text: str) -> tuple[str, str] | None:
        dlg = QDialog(self)
        dlg.setWindowTitle(title)
        dlg.setMinimumWidth(380)
        lay = QVBoxLayout(dlg)
        lay.setSpacing(10)

        lbl = QLabel(prompt_text)
        lbl.setWordWrap(True)
        lay.addWidget(lbl)

        pw_box = _PasswordBox("Master passphrase (min 12 chars)")
        pw_box.apply_theme(self.palette)
        pw_box.edit.setText(self.pass_box.edit.text())
        otp_in = QLineEdit(self.otp_edit.text().strip())
        otp_in.setPlaceholderText("6-digit Google Authenticator code")
        otp_in.setMaxLength(6)
        otp_in.setFont(QFont(FONT_MONO, 10))

        lay.addWidget(QLabel("Master Passphrase"))
        lay.addWidget(pw_box)
        lay.addWidget(QLabel("2FA Code (6 digits)"))
        lay.addWidget(otp_in)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dlg.accept)
        buttons.rejected.connect(dlg.reject)
        lay.addWidget(buttons)

        if dlg.exec() != QDialog.DialogCode.Accepted:
            return None
        return pw_box.edit.text(), otp_in.text().strip()

    def _on_restore_deleted_entry(self, entry: dict[str, Any]) -> None:
        orig_p = Path(str(entry.get("original_path", "")))
        custom_dest: str | None = None
        if entry.get("original_path") and orig_p.is_file():
            box = QMessageBox(self)
            box.setWindowTitle(APP_NAME)
            box.setIcon(QMessageBox.Icon.Question)
            box.setText(f"'{entry['rel_path']}' already exists on disk.")
            box.setInformativeText(
                f"Existing file: {orig_p}\n\n"
                "You can mark it as Recovered (automatically removed from Deleted), or restore a copy to a different folder."
            )
            b_mark = box.addButton("Mark Recovered && Remove", QMessageBox.ButtonRole.AcceptRole)
            b_copy = box.addButton("Restore Copy to Folder...", QMessageBox.ButtonRole.ActionRole)
            box.addButton(QMessageBox.StandardButton.Cancel)
            box.exec()
            clicked = box.clickedButton()
            if clicked == b_mark:
                self.engine.mark_recovered(
                    snapshot_id=str(entry["snapshot_id"]),
                    rel_paths={str(entry["rel_path"])},
                    restored_to=str(orig_p),
                )
                self._refresh_vaults(select_vault_id=str(entry.get("record_id") or entry["vault_id"]))
                self._set_footer(f"Marked '{entry['rel_path']}' as recovered and removed from active Deleted list.")
                return
            if clicked != b_copy:
                return
            chosen_dir = QFileDialog.getExistingDirectory(self, "Choose Folder to Restore Copy Into")
            if not chosen_dir:
                return
            custom_dest = chosen_dir

        creds = self._prompt_auth_dialog(
            "Restore Deleted File",
            f"Restore '{entry['rel_path']}' from encrypted 15-day backup snapshot "
            f"({entry.get('days_remaining', 0)}d left)?",
        )
        if not creds:
            return
        pw, otp = creds
        vid = str(entry["vault_id"])
        rec_id = str(entry.get("record_id") or vid)
        snap_id = str(entry["snapshot_id"])
        only = [str(entry["rel_path"])]

        def _do():
            return self.engine.restore_from_backup(
                vid,
                passphrase=pw,
                otp_code=otp,
                snapshot_id=snap_id,
                record_id=rec_id,
                only_paths=only,
                dest_dir=custom_dest,
            )

        def _done(res: dict[str, Any]) -> None:
            self._refresh_vaults(select_vault_id=rec_id)
            self._refresh_activity()
            self._set_footer(f"Recovered '{entry['rel_path']}' to {res['restored_path']}.")
            self._push_notification(
                "File Recovered & Removed from Deleted",
                f"Restored '{entry['rel_path']}' (100% SHA-256 & AES-GCM verified) to {res['restored_path']}.",
                level="success",
            )

        self._run_bg(_do, _done, f"Verifying 2FA & restoring {entry['rel_path']}...")

    def _on_restore_selected_deleted(self) -> None:
        grouped: dict[tuple[str, str], list[str]] = {}
        for row in range(self.deleted_table.rowCount()):
            item = self.deleted_table.item(row, 0)
            if item and item.checkState() == Qt.CheckState.Checked:
                entry = item.data(Qt.ItemDataRole.UserRole) or {}
                key = (str(entry["vault_id"]), str(entry["snapshot_id"]))
                grouped.setdefault(key, []).append(str(entry["rel_path"]))
        if not grouped:
            QMessageBox.information(
                self, APP_NAME, "Check one or more deleted files above first, then click Restore Selected."
            )
            return
        if len(grouped) > 1:
            QMessageBox.information(
                self,
                APP_NAME,
                "Please select deleted files belonging to one vault snapshot at a time.",
            )
            return
        (vid, snap_id), paths = next(iter(grouped.items()))
        creds = self._prompt_auth_dialog(
            "Restore Selected Deleted Files",
            f"Restore {len(paths)} selected file(s) from 15-day encrypted backup?",
        )
        if not creds:
            return
        pw, otp = creds

        def _do():
            return self.engine.restore_from_backup(
                vid, passphrase=pw, otp_code=otp, snapshot_id=snap_id, only_paths=paths
            )

        def _done(res: dict[str, Any]) -> None:
            self._refresh_vaults(select_vault_id=res.get("record_id") or vid)
            self._refresh_activity()
            self._set_footer(f"Recovered {len(paths)} file(s) to {res['restored_path']}.")
            self._push_notification(
                "Deleted Files Recovered",
                f"Restored {len(paths)} file(s) cleanly and moved out of active Deleted list.",
                level="success",
            )

        self._run_bg(_do, _done, f"Restoring {len(paths)} deleted files...")

    def _on_restore_snapshot(self, rec: dict[str, Any]) -> None:
        creds = self._prompt_auth_dialog(
            "Restore 100% of Snapshot",
            f"Restore all {rec.get('entry_count', 0)} item(s) for '{rec.get('label', rec['vault_id'])}' "
            f"from snapshot {rec['snapshot_id']}?",
        )
        if not creds:
            return
        pw, otp = creds
        vid = str(rec["vault_id"])
        rec_id = str(rec.get("record_id") or vid)
        snap_id = str(rec["snapshot_id"])

        def _do():
            return self.engine.restore_from_backup(
                vid, passphrase=pw, otp_code=otp, snapshot_id=snap_id, record_id=rec_id
            )

        def _done(res: dict[str, Any]) -> None:
            self._refresh_vaults(select_vault_id=rec_id)
            self._refresh_activity()
            self._set_footer(f"100% restored to {res['restored_path']}.")
            self._push_notification(
                "15-Day Snapshot Restored",
                f"Restored 100% of vault to {res['restored_path']}.",
                level="success",
            )

        self._run_bg(_do, _done, "Verifying 2FA, AES-256-GCM tags, and restoring snapshot...")

    def _on_purge_snapshot(self, rec: dict[str, Any]) -> None:
        if not self._verify_delete_pin_if_required("purging a protected 15-day backup snapshot"):
            return
        creds = self._prompt_auth_dialog(
            "Purge Protected 15-Day Snapshot",
            f"Authenticate with Passphrase + 2FA to permanently purge protected snapshot "
            f"{rec['snapshot_id']} before its 15-day expiry:",
        )
        if not creds:
            return
        pw, otp = creds

        def _do():
            return self.engine.purge_backup(str(rec["snapshot_id"]), passphrase=pw, otp_code=otp)

        def _done(_res: dict[str, Any]) -> None:
            self._refresh_vaults()
            self._refresh_activity()
            self._set_footer(f"Purged snapshot {rec['snapshot_id']}.")

        self._run_bg(_do, _done, "Authenticating 2FA and removing NTFS Delete-Guard...")

    def _verify_delete_pin_if_required(self, action_desc: str) -> bool:
        st = self.app_lock.get_status()
        if not (st.get("enabled") and st.get("require_on_delete", True)):
            return True
        return _verify_pin_modal(
            self,
            self.app_lock,
            f"{APP_NAME} — Application PIN Required",
            f"Enter your {st['pin_length']}-digit Application PIN before {action_desc}.",
        )

    def _on_toggle_delete_guard(self, checked: bool) -> None:
        if not checked and not self._verify_delete_pin_if_required("disabling NTFS Delete-Guard"):
            self.chk_delete_guard.blockSignals(True)
            self.chk_delete_guard.setChecked(True)
            self.chk_delete_guard.blockSignals(False)
            return
        self._save_protection_settings()

    def _on_toggle_protect_backups(self, checked: bool) -> None:
        if not checked and not self._verify_delete_pin_if_required(
            "disabling 15-day backup snapshot Delete-Guard"
        ):
            self.chk_protect_backups.blockSignals(True)
            self.chk_protect_backups.setChecked(True)
            self.chk_protect_backups.blockSignals(False)
            return
        self._save_protection_settings()

    def _on_timeline_pref_changed(self) -> None:
        if not hasattr(self, "combo_timeline_tz"):
            return
        self._timeline_pref = str(self.combo_timeline_tz.currentData() or "system")
        self._last_tz_badge = tz_badge_text(self._timeline_pref)
        if hasattr(self, "clock_lbl"):
            self.clock_lbl.setText(format_live_clock(self._timeline_pref))
        self._save_protection_settings()
        self._refresh_vaults()
        self._refresh_activity()
        self._set_footer(f"Updated timeline display to {self._last_tz_badge}.")

    def _refresh_app_lock_ui(self) -> None:
        st = self.app_lock.get_status()
        enabled = bool(st.get("enabled"))
        pin_len = int(st.get("pin_length", 4))
        if hasattr(self, "app_lock_badge"):
            self.app_lock_badge.setText(
                f"Enabled ({pin_len}-digit PIN)" if enabled else "Not Configured"
            )
            self.app_lock_badge.setObjectName("GreenBadge" if enabled else "NeutralBadge")
            self.app_lock_badge.style().unpolish(self.app_lock_badge)
            self.app_lock_badge.style().polish(self.app_lock_badge)
        if hasattr(self, "combo_pin_len"):
            idx = self.combo_pin_len.findData(pin_len)
            if idx >= 0:
                self.combo_pin_len.setCurrentIndex(idx)
        for chk, val in (
            (getattr(self, "chk_pin_launch", None), st.get("require_on_launch", True)),
            (getattr(self, "chk_pin_delete", None), st.get("require_on_delete", True)),
        ):
            if chk is not None:
                chk.blockSignals(True)
                chk.setChecked(bool(val))
                chk.setEnabled(enabled)
                chk.blockSignals(False)
        if hasattr(self, "btn_disable_pin"):
            self.btn_disable_pin.setEnabled(enabled)
        if hasattr(self, "btn_lock_app"):
            self.btn_lock_app.setText("Lock App" if enabled else "Set App PIN")

    def _on_lock_app_clicked(self) -> None:
        if self.app_lock.is_enabled():
            self._set_app_locked(True)
            self._set_footer("SecureLocker locked with Application PIN.")
        else:
            self._on_configure_app_pin()

    def _on_pin_flags_changed(self) -> None:
        if not self.app_lock.is_enabled():
            return
        cur = self._prompt_pin_value(
            "Confirm PIN Preference Change",
            "Enter your current Application PIN to update launch/delete lock rules:",
        )
        if cur is None:
            self._refresh_app_lock_ui()
            return
        try:
            self.app_lock.update_preferences(
                current_pin=cur,
                require_on_launch=self.chk_pin_launch.isChecked(),
                require_on_delete=self.chk_pin_delete.isChecked(),
            )
            self._refresh_app_lock_ui()
            self._set_footer("Updated Application PIN enforcement settings.")
        except Exception as exc:
            self._refresh_app_lock_ui()
            QMessageBox.critical(self, APP_NAME, str(exc))

    def _prompt_pin_value(self, title: str, subtitle: str) -> str | None:
        st = self.app_lock.get_status()
        pin_len = int(st.get("pin_length", 4))
        dlg = QDialog(self)
        dlg.setWindowTitle(title)
        dlg.setWindowIcon(render_app_icon("brand_shield"))
        dlg.setMinimumWidth(360)
        lay = QVBoxLayout(dlg)
        lay.setSpacing(10)
        lbl = QLabel(subtitle)
        lbl.setWordWrap(True)
        lay.addWidget(lbl)
        e = QLineEdit()
        e.setEchoMode(QLineEdit.EchoMode.Password)
        e.setMaxLength(pin_len)
        e.setValidator(QRegularExpressionValidator(QRegularExpression(rf"\d{{0,{pin_len}}}")))
        e.setPlaceholderText(f"Current {pin_len}-digit PIN")
        e.setFont(QFont(FONT_MONO, 12))
        lay.addWidget(e)
        btns = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        btns.accepted.connect(dlg.accept)
        btns.rejected.connect(dlg.reject)
        lay.addWidget(btns)
        e.returnPressed.connect(dlg.accept)
        e.setFocus()
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return None
        return e.text().strip()

    def _on_configure_app_pin(self) -> None:
        st = self.app_lock.get_status()
        already_enabled = bool(st.get("enabled"))
        cur_len = int(st.get("pin_length", 4))
        pref_len = int(
            self.combo_pin_len.currentData() if hasattr(self, "combo_pin_len") else cur_len
        )

        dlg = QDialog(self)
        dlg.setWindowTitle(f"{APP_NAME} — Configure Application Lock PIN")
        dlg.setWindowIcon(render_app_icon("brand_shield"))
        dlg.setMinimumWidth(410)
        lay = QVBoxLayout(dlg)
        lay.setSpacing(10)

        len_combo = QComboBox()
        for digits in VALID_PIN_LENGTHS:
            len_combo.addItem(f"{digits}-digit numeric PIN", digits)
        len_combo.setCurrentIndex(1 if pref_len == 6 else 0)
        lay.addWidget(QLabel("Choose PIN length:"))
        lay.addWidget(len_combo)

        e_cur: QLineEdit | None = None
        if already_enabled:
            lay.addWidget(QLabel(f"Current {cur_len}-digit PIN:"))
            e_cur = QLineEdit()
            e_cur.setEchoMode(QLineEdit.EchoMode.Password)
            e_cur.setMaxLength(cur_len)
            e_cur.setValidator(
                QRegularExpressionValidator(QRegularExpression(rf"\d{{0,{cur_len}}}"))
            )
            e_cur.setFont(QFont(FONT_MONO, 11))
            lay.addWidget(e_cur)

        lay.addWidget(QLabel("New Application PIN:"))
        e_new = QLineEdit()
        e_new.setEchoMode(QLineEdit.EchoMode.Password)
        e_new.setFont(QFont(FONT_MONO, 11))
        lay.addWidget(e_new)

        lay.addWidget(QLabel("Confirm New Application PIN:"))
        e_cnf = QLineEdit()
        e_cnf.setEchoMode(QLineEdit.EchoMode.Password)
        e_cnf.setFont(QFont(FONT_MONO, 11))
        lay.addWidget(e_cnf)

        chk_l = QCheckBox("Require PIN when opening SecureLocker")
        chk_l.setChecked(bool(st.get("require_on_launch", True)))
        chk_d = QCheckBox("Require PIN to uninstall SecureLocker or purge protected backups")
        chk_d.setChecked(bool(st.get("require_on_delete", True)))
        lay.addWidget(chk_l)
        lay.addWidget(chk_d)

        err_lbl = QLabel("")
        err_lbl.setStyleSheet("color: #DC2626; font-size: 11.5px; font-weight: 600;")
        err_lbl.setWordWrap(True)
        err_lbl.hide()
        lay.addWidget(err_lbl)

        def _sync_validators() -> None:
            dlen = int(len_combo.currentData() or 4)
            rx = QRegularExpressionValidator(QRegularExpression(rf"\d{{0,{dlen}}}"))
            for field in (e_new, e_cnf):
                field.setMaxLength(dlen)
                field.setValidator(rx)
                field.setPlaceholderText(f"Enter {dlen} digits (0-9)")
                if len(field.text()) > dlen:
                    field.setText(field.text()[:dlen])

        len_combo.currentIndexChanged.connect(_sync_validators)
        _sync_validators()

        btns = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        btns.rejected.connect(dlg.reject)
        lay.addWidget(btns)

        def _on_save() -> None:
            dlen = int(len_combo.currentData() or 4)
            p1 = e_new.text().strip()
            p2 = e_cnf.text().strip()
            if p1 != p2:
                err_lbl.setText("PIN entries do not match.")
                err_lbl.show()
                return
            try:
                self.app_lock.configure_pin(
                    p1,
                    pin_length=dlen,
                    current_pin=e_cur.text().strip() if e_cur is not None else None,
                    require_on_launch=chk_l.isChecked(),
                    require_on_delete=chk_d.isChecked(),
                )
                dlg.accept()
            except Exception as exc:
                err_lbl.setText(str(exc))
                err_lbl.show()

        btns.accepted.connect(_on_save)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self._refresh_app_lock_ui()
            self._set_footer("Saved DPAPI-sealed Application Lock PIN.")
            self._push_notification(
                "Application Lock Enabled",
                f"{int(len_combo.currentData())}-digit Application PIN is now active for launch & uninstall/delete actions.",
                level="success",
            )

    def _on_disable_app_pin(self) -> None:
        if not self.app_lock.is_enabled():
            return
        cur = self._prompt_pin_value(
            "Disable Application Lock PIN",
            "Enter your current Application PIN to disable launch & uninstall/delete PIN protection:",
        )
        if cur is None:
            return
        try:
            self.app_lock.disable_pin(cur)
            self._refresh_app_lock_ui()
            self._set_footer("Application Lock PIN disabled.")
            self._push_notification(
                "Application Lock Disabled",
                "Application PIN requirement has been turned off.",
                level="warn",
            )
        except Exception as exc:
            QMessageBox.critical(self, APP_NAME, str(exc))

    def _save_protection_settings(self) -> None:
        existing = self.engine.store.load_settings()
        min_tray = self.chk_minimize_tray.isChecked()
        if hasattr(self, "act_minimize_tray") and self.act_minimize_tray.isChecked() != min_tray:
            self.act_minimize_tray.blockSignals(True)
            self.act_minimize_tray.setChecked(min_tray)
            self.act_minimize_tray.blockSignals(False)
        existing.update(
            {
                "enable_delete_guard": self.chk_delete_guard.isChecked(),
                "enable_shadow_backup": self.chk_shadow_backup.isChecked(),
                "keep_backup_after_unlock": self.chk_keep_backup.isChecked(),
                "protect_backup_snapshots": self.chk_protect_backups.isChecked(),
                "backup_retention_days": int(self.spin_retention_days.value()),
                "secondary_backup_dir": self.mirror_dir_edit.text().strip(),
                "minimize_to_tray": min_tray,
                "auto_check_updates": self.chk_auto_updates.isChecked(),
                "auto_health_check": self.chk_auto_health.isChecked(),
                "timeline_tz": self._timeline_pref,
                "theme": self.palette.name,
            }
        )
        self.engine.store.save_settings(existing)
        self._set_footer("Saved protection, backup & desktop settings.")

    def _choose_mirror_dir(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Select Secondary Mirror Folder")
        if folder:
            self.mirror_dir_edit.setText(folder)
            self._save_protection_settings()

    def _clear_mirror_dir(self) -> None:
        self.mirror_dir_edit.clear()
        self._save_protection_settings()

    def _use_shadow_backup_for_recovery(self) -> None:
        vid = self._selected_vault_id()
        if vid:
            bp = self.engine.store.get_backup_path(vid)
            if bp.is_file():
                self.rec_container_edit.setText(str(bp))
                self._set_footer(f"Loaded shadow backup {bp.name} for recovery.")
                return
        backups = sorted(self.engine.store.backups_dir.rglob(f"*{CONTAINER_EXT}"))
        if backups:
            self.rec_container_edit.setText(str(backups[0]))
            self._set_footer(f"Loaded shadow backup {backups[0].name} for recovery.")
        else:
            QMessageBox.information(
                self, APP_NAME, "No shadow backups found in %LOCALAPPDATA%\\SecureLocker\\backups."
            )

    def _on_lock(self) -> None:
        target = self._target_path
        pw = self.pass_box.edit.text()
        vid = self._selected_vault_id()
        keep = self.chk_keep_source.isChecked()
        readme = self.chk_readme.isChecked()
        use_guard = self.chk_delete_guard.isChecked()
        use_backup = self.chk_shadow_backup.isChecked()

        def _do():
            return self.engine.lock(
                target,
                passphrase=pw,
                vault_id=vid,
                keep_plaintext=keep,
                create_folder_artifacts=readme,
                enable_delete_guard=use_guard,
                enable_shadow_backup=use_backup,
            )

        def _done(res: dict[str, Any]) -> None:
            self.pass_box.edit.clear()
            self.set_target_path(res["container_path"])
            self._refresh_vaults(select_vault_id=res.get("record_id") or res["vault_id"])
            self._refresh_activity()
            guard_note = "Delete-Guard ON" if res.get("delete_guard") else "Delete-Guard OFF"
            backup_note = "Shadow Backup Saved" if res.get("backup_path") else "No Backup"
            self._set_footer(
                f"Locked {res['entry_count']} entries • {guard_note} • {backup_note}."
            )
            self._push_notification(
                "Vault Sealed & Verified",
                f"Sealed {res['entry_count']} entry(s) • {guard_note} • {backup_note}.",
                level="success",
                action_key="backups",
                action_label="Backups",
            )

        self._run_bg(_do, _done, "Deriving keys, compressing, encrypting, and self-verifying...")

    def _on_unlock(self) -> None:
        container = self._target_path
        pw = self.pass_box.edit.text()
        otp = self.otp_edit.text().strip()
        keep = self.chk_keep_source.isChecked()

        c_path = Path(container).resolve()
        backups_root = self.engine.store.backups_dir.resolve()
        is_shadow_backup = backups_root in c_path.parents
        vid = self._selected_vault_id()

        def _do():
            if is_shadow_backup:
                fallback_vid = (
                    c_path.parent.name
                    if c_path.parent.parent.resolve() == backups_root
                    else c_path.stem
                )
                target_vid = vid or fallback_vid
                return self.engine.restore_from_backup(
                    target_vid,
                    passphrase=pw,
                    otp_code=otp,
                    keep_backup=True if keep else None,
                )
            return self.engine.unlock(
                container, passphrase=pw, otp_code=otp, keep_vault=keep
            )

        def _done(res: dict[str, Any]) -> None:
            self.pass_box.edit.clear()
            self.otp_edit.clear()
            self.set_target_path(res["restored_path"])
            self._refresh_vaults(select_vault_id=res.get("record_id") or res["vault_id"])
            self._refresh_activity()
            self._set_footer(f"Unlocked to {res['restored_path']}.")
            self._push_notification(
                "Vault Unlocked",
                f"Restored {res['entry_count']} item(s) cleanly to {res['restored_path']}.",
                level="success",
            )

        self._run_bg(_do, _done, "Verifying 2FA + passphrase and restoring files...")

    def _on_verify(self) -> None:
        container = self._target_path
        pw = self.pass_box.edit.text()
        otp = self.otp_edit.text().strip()
        if not container or not Path(container).is_file() or not container.endswith(CONTAINER_EXT):
            self._push_notification(
                "Select a Container",
                "Open or drop a .vlslock container and enter Passphrase + 6-digit 2FA to verify.",
                level="warn",
            )
            return

        def _do():
            return self.engine.verify(container, passphrase=pw, otp_code=otp)

        def _done(res: dict[str, Any]) -> None:
            self.otp_edit.clear()
            self._refresh_vaults(select_vault_id=res.get("record_id") or res["vault_id"])
            self._refresh_activity()
            self._set_footer(
                f"Verified {res['chunk_count']} chunks • SHA-256 {res['manifest_sha256'][:12]}..."
            )
            self._push_notification(
                "Integrity 100% Verified",
                f"{res['entry_count']} entries & {res['chunk_count']} chunks verified (SHA-256 {res['manifest_sha256'][:12]}...).",
                level="success",
            )

        self._run_bg(_do, _done, "Verifying 2FA, AES-256-GCM tags, EOF, and SHA-256...")

    def _on_pair_generate(self) -> None:
        pw1 = self.pair_pass1_box.edit.text()
        pw2 = self.pair_pass2_box.edit.text()
        if pw1 != pw2 or len(pw1) < MIN_PASSPHRASE_LEN:
            return
        label = self.pair_label_edit.text().strip() or None
        target = self._target_path or None

        def _do():
            return self.engine.begin_pairing(passphrase=pw1, target_path=target, label=label)

        def _done(pending: PendingPairing) -> None:
            self._pending_pairing = pending
            self.pair_b32_edit.setText(pending.totp_secret_b32)
            self.pair_rec_edit.clear()
            self.pair_qr_lbl.setPixmap(_render_qr_pixmap(pending.otpauth_uri, 208))
            self.btn_pair_complete.setEnabled(True)
            self.pair_otp_edit.setFocus()
            self._set_footer("Scan QR in Google Authenticator and enter the 6-digit code.")

        self._run_bg(_do, _done, "Generating TOTP secret and stretching passphrase...")

    def _on_pair_complete(self) -> None:
        if not self._pending_pairing:
            return
        pending = self._pending_pairing
        otp = self.pair_otp_edit.text().strip()

        def _do():
            return self.engine.complete_pairing(pending, otp)

        def _done(res: dict[str, Any]) -> None:
            self._pending_pairing = None
            self.pair_pass1_box.edit.clear()
            self.pair_pass2_box.edit.clear()
            self.pair_otp_edit.clear()
            self.pair_rec_edit.setText(res["recovery_key"])
            self.btn_pair_complete.setEnabled(False)
            self._refresh_vaults(select_vault_id=res["vault_id"])
            self._refresh_activity()
            self._set_footer(f"Vault '{res['label']}' paired and sealed to Windows DPAPI.")
            QMessageBox.warning(
                self,
                APP_NAME,
                "Pairing complete!\n\nSave your one-time Emergency Recovery Key offline now:\n\n"
                f"{res['recovery_key']}",
            )

        self._run_bg(_do, _done, "Verifying live OTP and sealing DPAPI auth state...")

    def _on_recover_begin(self) -> None:
        c = self.rec_container_edit.text().strip()
        k = self.rec_key_edit.text().strip()
        pw = self.rec_pass_box.edit.text()

        def _do():
            return self.engine.begin_recovery(c, recovery_key=k, passphrase=pw)

        def _done(pending: PendingRecovery) -> None:
            self._pending_recovery = pending
            self.rec_b32_edit.setText(pending.totp_secret_b32)
            self.rec_qr_lbl.setPixmap(_render_qr_pixmap(pending.otpauth_uri, 208))
            self.btn_rec_complete.setEnabled(True)
            self.rec_otp_edit.setFocus()
            self._set_footer("Recovery key verified. Scan new QR and enter 6-digit code.")

        self._run_bg(_do, _done, "Unwrapping recovery key and verifying container...")

    def _on_recover_complete(self) -> None:
        if not self._pending_recovery:
            return
        pending = self._pending_recovery
        otp = self.rec_otp_edit.text().strip()

        def _do():
            return self.engine.complete_recovery(pending, otp)

        def _done(res: dict[str, Any]) -> None:
            self._pending_recovery = None
            self.rec_key_edit.clear()
            self.rec_pass_box.edit.clear()
            self.rec_otp_edit.clear()
            self.btn_rec_complete.setEnabled(False)
            self._refresh_vaults(select_vault_id=res["vault_id"])
            self._refresh_activity()
            self._set_footer(f"Recovered DPAPI state for vault {res['vault_id']}.")
            QMessageBox.information(
                self,
                APP_NAME,
                f"Recovery complete! You can now unlock {res['container_path']}.",
            )

        self._run_bg(_do, _done, "Verifying new OTP and restoring DPAPI state...")

    def _on_rotate_recovery_key(self) -> None:
        if self._busy:
            return
        vid = self.rot_vault_combo.currentData(Qt.ItemDataRole.UserRole)
        pw = self.rot_pass_box.edit.text()
        otp = self.rot_otp_edit.text().strip()
        if not vid or len(pw) < MIN_PASSPHRASE_LEN or len(otp) != 6:
            return
        st_lock = self.app_lock.get_status()
        if st_lock.get("enabled"):
            ok = _verify_pin_modal(
                self,
                self.app_lock,
                f"{APP_NAME} — Application PIN Required",
                f"Enter your {st_lock['pin_length']}-digit Application PIN before rotating your Recovery Key:",
            )
            if not ok:
                return

        def _do():
            return self.engine.rotate_recovery_key(vault_id=str(vid), passphrase=pw, otp_code=otp)

        def _done(res: dict[str, Any]) -> None:
            self.rot_pass_box.edit.clear()
            self.rot_otp_edit.clear()
            self.rot_new_key_edit.setText(res["recovery_key"])
            self._refresh_vaults(select_vault_id=res["vault_id"])
            self._refresh_activity()
            c_cnt = len(res.get("updated_containers", []))
            b_cnt = len(res.get("updated_backups", []))
            skip_cnt = len(res.get("skipped_paths", []))
            note = f"Updated {c_cnt} container(s) & {b_cnt} backup(s)."
            if skip_cnt:
                note += f" ({skip_cnt} offline/missing path(s) skipped)"
            self._set_footer(f"New recovery key issued for {res['label']}. {note}")
            self._push_notification(
                "Recovery Key Rotated",
                f"Issued new SLK-REC key for '{res['label']}' ({note}). Old key permanently revoked.",
                level="success",
            )
            QMessageBox.warning(
                self,
                APP_NAME,
                "New Emergency Recovery Key issued and old key permanently revoked!\n\n"
                f"{note}\n\n"
                "Save this new key offline now:\n\n"
                f"{res['recovery_key']}",
            )

        self._run_bg(_do, _done, "Verifying 2FA, passphrase & re-wrapping containers cleanly...")

    def _on_pin_desktop(self) -> None:
        self._run_bg(
            lambda: pin_to_desktop(self.engine.store.root),
            lambda lnk: (
                self._set_footer(f"Pinned shortcut to Desktop: {lnk}"),
                self._push_notification("Desktop Shortcut Created", str(lnk), level="success"),
            ),
            "Creating Desktop shortcut...",
        )

    def _on_add_start_menu(self) -> None:
        self._run_bg(
            lambda: install_start_menu_shortcut(self.engine.store.root),
            lambda lnk: (
                self._set_footer(f"Created Start Menu shortcut: {lnk}"),
                self._push_notification("Start Menu Shortcut Created", str(lnk), level="success"),
            ),
            "Creating Start Menu shortcut...",
        )

    def _on_sync_app(self) -> None:
        self._run_bg(
            lambda: sync_runtime_to_appdata(self.engine.store.root),
            lambda app_dir: (
                self._set_footer(f"Synced app runtime to {app_dir}"),
                self._push_notification("AppData Runtime Synced", str(app_dir), level="success"),
            ),
            "Syncing standalone runtime to AppData...",
        )

    # ---- Notifications Center ----

    def _push_notification(
        self,
        title: str,
        message: str,
        *,
        level: str = "info",
        action_key: str = "",
        action_label: str = "",
        dedupe_key: str = "",
        show_toast: bool = True,
        tray_popup: bool = False,
    ) -> None:
        ts_str = format_live_clock(self._timeline_pref)
        if dedupe_key:
            for existing in self._notifications:
                if existing.get("dedupe_key") == dedupe_key:
                    existing.update(
                        {
                            "timestamp": ts_str,
                            "title": title,
                            "message": message,
                            "level": level,
                            "read": False,
                            "action_key": action_key,
                            "action_label": action_label,
                        }
                    )
                    break
            else:
                self._notifications.insert(
                    0,
                    {
                        "timestamp": ts_str,
                        "title": title,
                        "message": message,
                        "level": level,
                        "read": False,
                        "action_key": action_key,
                        "action_label": action_label,
                        "dedupe_key": dedupe_key,
                    },
                )
        else:
            self._notifications.insert(
                0,
                {
                    "timestamp": ts_str,
                    "title": title,
                    "message": message,
                    "level": level,
                    "read": False,
                    "action_key": action_key,
                    "action_label": action_label,
                    "dedupe_key": "",
                },
            )
        self._notifications = self._notifications[:50]
        self._update_notification_ui()

        if show_toast and hasattr(self, "toast_banner"):
            self.toast_banner.show_toast(
                title,
                message,
                level=level,
                action_key=action_key,
                action_label=action_label,
                palette=self.palette,
            )
            self._position_toast()

        if tray_popup and self.tray_icon is not None and QSystemTrayIcon.supportsMessages():
            ico = (
                QSystemTrayIcon.MessageIcon.Warning
                if level == "warn"
                else (
                    QSystemTrayIcon.MessageIcon.Critical
                    if level == "error"
                    else QSystemTrayIcon.MessageIcon.Information
                )
            )
            self.tray_icon.showMessage(f"{APP_NAME} — {title}", message, ico, 4000)

    def _update_notification_ui(self) -> None:
        unread = sum(1 for n in self._notifications if not n.get("read"))
        if hasattr(self, "btn_notifications"):
            p = self.palette
            icon_clr = p.amber_pill_fg if unread > 0 else p.icon_muted
            self.btn_notifications.setIcon(render_svg_icon("bell", 14, icon_clr))
            self.btn_notifications.setText(f" {unread}")
        if hasattr(self, "tray_act_notif") and self.tray_act_notif is not None:
            self.tray_act_notif.setText(f"Notifications ({unread} unread)")

    def _dispatch_notification_action(self, action_key: str) -> None:
        if action_key in ("workspace", "vaults", "backups", "recovery", "pair", "activity", "guide", "settings"):
            self._navigate(action_key)
        elif action_key == "updates":
            self._open_updates_dialog()
        elif action_key == "release_notes":
            self._open_release_notes_dialog()
        elif action_key == "troubleshooter":
            self._open_troubleshooter_dialog()

    def _open_notifications_dialog(self) -> None:
        if self._app_locked:
            return
        dlg = QDialog(self)
        dlg.setWindowTitle(f"{APP_NAME} — Notification Center")
        dlg.resize(560, 440)
        lay = QVBoxLayout(dlg)
        lay.setSpacing(10)

        hdr = QHBoxLayout()
        title_lbl = QLabel("Recent Security, Backup & Update Alerts")
        title_lbl.setStyleSheet("font-weight: 700; font-size: 13px;")
        hdr.addWidget(title_lbl, 1)
        b_read = QPushButton("Mark All Read")
        b_read.setObjectName("SmallPillBtn")
        b_clr = QPushButton("Clear All")
        b_clr.setObjectName("SmallPillBtn")
        hdr.addWidget(b_read)
        hdr.addWidget(b_clr)
        lay.addLayout(hdr)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        host = QWidget()
        l_lay = QVBoxLayout(host)
        l_lay.setContentsMargins(0, 2, 6, 2)
        l_lay.setSpacing(8)
        scroll.setWidget(host)
        lay.addWidget(scroll, 1)

        def _render() -> None:
            while l_lay.count():
                item = l_lay.takeAt(0)
                if item.widget():
                    item.widget().deleteLater()
            if not self._notifications:
                empty = QLabel("No notifications yet — all vault checks and events will appear here.")
                empty.setObjectName("MutedLabel")
                empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
                l_lay.addWidget(empty)
            else:
                for n in self._notifications:
                    card = QFrame()
                    card.setObjectName("SurfaceCard")
                    cl = QHBoxLayout(card)
                    cl.setContentsMargins(12, 9, 12, 9)
                    cl.setSpacing(10)

                    txt_col = QVBoxLayout()
                    txt_col.setSpacing(2)
                    dot = "● " if not n.get("read") else ""
                    top = QLabel(f"{dot}{n['title']}  •  {n['timestamp']}")
                    top.setStyleSheet("font-weight: 700; font-size: 12px;")
                    msg = QLabel(n["message"])
                    msg.setObjectName("MutedLabel")
                    msg.setWordWrap(True)
                    txt_col.addWidget(top)
                    txt_col.addWidget(msg)
                    cl.addLayout(txt_col, 1)

                    act_k = str(n.get("action_key", ""))
                    if act_k:
                        b_act = QPushButton(n.get("action_label") or "Open")
                        b_act.setObjectName("SmallPillBtn")
                        b_act.clicked.connect(
                            lambda _chk=False, k=act_k: (dlg.accept(), self._dispatch_notification_action(k))
                        )
                        cl.addWidget(b_act)
                    l_lay.addWidget(card)
            l_lay.addStretch(1)

        def _mark_read() -> None:
            for n in self._notifications:
                n["read"] = True
            self._update_notification_ui()
            _render()

        def _clear_all() -> None:
            self._notifications.clear()
            self._update_notification_ui()
            _render()

        b_read.clicked.connect(_mark_read)
        b_clr.clicked.connect(_clear_all)
        b_close = QPushButton("Close")
        b_close.setObjectName("SecondaryBtn")
        b_close.clicked.connect(dlg.accept)
        lay.addWidget(b_close, 0, Qt.AlignmentFlag.AlignRight)

        _render()
        dlg.exec()
        for n in self._notifications:
            n["read"] = True
        self._update_notification_ui()

    # ---- Desktop Menu Bar Actions & Dialogs ----

    def _open_state_folder(self) -> None:
        root = self.engine.store.root
        root.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            subprocess.Popen(["explorer", str(root.resolve())])

    def _prune_expired_action(self) -> None:
        def _done(removed: list[str]) -> None:
            self._refresh_vaults()
            self._set_footer(f"Pruned {len(removed)} expired backup snapshot(s).")
            self._push_notification(
                "Expired Backups Pruned",
                f"Removed {len(removed)} expired (>15d) backup snapshot(s).",
                level="info",
            )

        self._run_bg(
            self.engine.prune_backups,
            _done,
            "Cleaning up expired 15-day backup snapshots...",
        )

    def _audit_backups_action(self) -> None:
        def _done(report: dict[str, Any]) -> None:
            chk = next((c for c in report["checks"] if c["key"] == "backup_integrity"), None)
            msg = f"{chk['summary']} — {chk['detail']}" if chk else "No backup check data."
            lvl = "error" if (chk and chk["status"] == "fail") else "success"
            self._push_notification("Backup Integrity Audit", msg, level=lvl)

        self._run_bg(
            lambda: run_diagnostics(self.engine),
            _done,
            "Auditing 15-day encrypted backup SHA-256 digests...",
        )

    def _on_copy_mcp_config(self) -> None:
        import json

        from .mcp_server import build_mcp_client_config

        cfg_json = json.dumps(build_mcp_client_config(), indent=2)
        QApplication.clipboard().setText(cfg_json)
        self._set_footer("Copied local zero-secret MCP config JSON to clipboard.")
        self._push_notification(
            "MCP Config Copied",
            "Paste into Antigravity, Claude Desktop, or Cursor MCP settings (local stdio, zero secrets).",
            level="info",
        )

    def _open_git_protect_dialog(self) -> None:
        if self._app_locked:
            return
        import subprocess
        from PySide6.QtWidgets import QFormLayout
        from .constants import LOCKED_README_NAME
        from .exceptions import ValidationError
        from .git_protect import (
            audit_git_repo,
            install_git_guard_hooks,
            seal_repo_for_git_push,
            unlock_repo_from_git,
        )

        dlg = QDialog(self)
        dlg.setWindowTitle(f"{APP_NAME} — Protect GitHub Repo (Encrypted Mode)")
        dlg.setWindowIcon(render_app_icon("brand_shield"))
        dlg.resize(700, 560)
        lay = QVBoxLayout(dlg)
        lay.setSpacing(10)

        intro = QLabel(
            "GitHub cannot disable git clone on public repos. Encrypted Repo Mode installs a "
            "default-deny .gitignore + pre-commit/pre-push hooks, encrypts your files into "
            "vault.vlslock (preserving .git/ locally), and lets you lock, unlock, commit, and "
            "push directly from this window."
        )
        intro.setObjectName("MutedLabel")
        intro.setWordWrap(True)
        lay.addWidget(intro)

        p_row = QHBoxLayout()
        repo_edit = QLineEdit(self._target_path or "")
        repo_edit.setPlaceholderText("Select local Git repository folder...")
        b_pick = QPushButton("Browse...")
        b_pick.setObjectName("SecondaryBtn")
        p_row.addWidget(repo_edit, 1)
        p_row.addWidget(b_pick)
        lay.addLayout(p_row)

        auth_form = QFormLayout()
        auth_form.setSpacing(8)
        vault_combo = QComboBox()
        vault_entries = self.engine.list_vaults()
        current_vid = self._selected_vault_id()
        selected_idx = 0
        for i, entry in enumerate(vault_entries):
            vid = str(entry.get("vault_id", ""))
            label = str(entry.get("label") or entry.get("name") or vid)
            display = f"{label} ({vid[:8]})" if vid else label
            vault_combo.addItem(display, vid)
            if current_vid and vid == current_vid:
                selected_idx = i
        if vault_entries:
            vault_combo.setCurrentIndex(selected_idx)
        else:
            vault_combo.addItem("No paired vault — use Pair 2FA first", "")
        auth_form.addRow("Vault Identity:", vault_combo)

        pw_edit = QLineEdit()
        pw_edit.setEchoMode(QLineEdit.EchoMode.Password)
        pw_edit.setPlaceholderText("Master passphrase (min 12 chars) — required for Lock / Unlock")
        auth_form.addRow("Passphrase:", pw_edit)

        otp_edit = QLineEdit()
        otp_edit.setPlaceholderText("6-digit Authenticator code — required for Unlock")
        otp_edit.setMaxLength(6)
        auth_form.addRow("2FA Code:", otp_edit)
        lay.addLayout(auth_form)

        report_box = QTextEdit()
        report_box.setReadOnly(True)
        report_box.setPlaceholderText("Select a Git repository and click Audit Repo.")
        lay.addWidget(report_box, 1)

        status_lbl = QLabel("")
        status_lbl.setObjectName("MutedLabel")
        status_lbl.setWordWrap(True)
        lay.addWidget(status_lbl)

        dlg_state: dict[str, Any] = {"thread": None, "worker": None, "busy": False}
        action_buttons: list[QPushButton] = []

        def _stamp() -> str:
            return datetime.now().strftime("%H:%M:%S")

        def _set_busy(busy: bool, msg: str = "") -> None:
            dlg_state["busy"] = busy
            for btn in action_buttons:
                btn.setEnabled(not busy)
            repo_edit.setEnabled(not busy)
            vault_combo.setEnabled(not busy)
            pw_edit.setEnabled(not busy)
            otp_edit.setEnabled(not busy)
            if msg:
                status_lbl.setText(f"[{_stamp()}] {msg}")

        def _render_audit(res: dict[str, Any]) -> None:
            lines = [
                f"Repository: {res['repo_path']}",
                f"Allowlist .gitignore   : {'PASS' if res['gitignore_ok'] else 'MISSING'}",
                f"pre-commit hook guard  : {'PASS' if res['pre_commit_installed'] else 'MISSING'}",
                f"pre-push hook guard    : {'PASS' if res['pre_push_installed'] else 'MISSING'}",
                f"vault.vlslock present  : {'YES' if res['container_exists'] else 'NO'}",
                f"Tracked plaintext files: {len(res['tracked_plaintext'])}",
                f"History leak files     : {len(res['historical_plaintext'])}",
                f"Safe for public push   : {'YES' if res['safe_for_public_push'] else 'NO'}",
            ]
            if res["tracked_plaintext"]:
                lines.append("\nCurrently tracked plaintext (will be unstaged by Commit Vault):")
                lines.extend(f"  - {f}" for f in res["tracked_plaintext"][:15])
            if res["historical_plaintext"]:
                lines.append("\nPreviously committed plaintext in Git history (clean history before public push):")
                lines.extend(f"  - {f}" for f in res["historical_plaintext"][:15])
            if not res["container_exists"]:
                lines.append("\nNext step: enter Master Passphrase above and click 'Lock Repo' to create vault.vlslock.")
            elif res["tracked_plaintext"]:
                lines.append("\nNext step: click 'Commit Vault' to remove tracked plaintext from Git index and commit vault.vlslock.")
            elif res["historical_plaintext"]:
                lines.append("\nNext step: rewrite Git history (or click 'Copy CLI Commands' for a clean orphan commit) before pushing publicly.")
            elif res["safe_for_public_push"]:
                lines.append("\nReady! Click 'Push to GitHub' whenever you want to upload the encrypted vault.")
            report_box.setPlainText("\n".join(lines))

        def _run_git_cmd(repo_dir: str, args: list[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["git", *args],
                cwd=repo_dir,
                capture_output=True,
                text=True,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )

        def _run_dlg_bg(fn: Callable[[], Any], on_ok: Callable[[Any], None], busy_msg: str) -> None:
            if dlg_state["busy"]:
                return
            _set_busy(True, busy_msg)
            thread = QThread(dlg)
            worker = _Worker(fn)
            worker.moveToThread(thread)
            thread.started.connect(worker.run)

            def _done(res: Any) -> None:
                thread.quit()
                thread.wait(3000)
                dlg_state["thread"] = None
                dlg_state["worker"] = None
                _set_busy(False)
                on_ok(res)

            def _fail(err_msg: str) -> None:
                thread.quit()
                thread.wait(3000)
                dlg_state["thread"] = None
                dlg_state["worker"] = None
                _set_busy(False, f"Error: {err_msg}")
                QMessageBox.warning(dlg, APP_NAME, err_msg)

            worker.finished.connect(_done, Qt.ConnectionType.QueuedConnection)
            worker.failed.connect(_fail, Qt.ConnectionType.QueuedConnection)
            dlg_state["thread"] = thread
            dlg_state["worker"] = worker
            thread.start()

        def _pick_repo() -> None:
            folder = QFileDialog.getExistingDirectory(dlg, "Select Local Git Repository")
            if folder:
                repo_edit.setText(folder)
                _do_audit()

        def _do_audit() -> None:
            raw = repo_edit.text().strip()
            if not raw:
                status_lbl.setText("Select a Git repository folder first.")
                return
            try:
                res = audit_git_repo(raw)
                _render_audit(res)
                verdict = "Safe for public push" if res["safe_for_public_push"] else "Action needed before push"
                status_lbl.setText(f"[{_stamp()}] Audit completed — {verdict}.")
            except Exception as exc:
                report_box.setPlainText(f"[ERROR] {exc}")
                status_lbl.setText(f"[{_stamp()}] Audit failed: {exc}")

        def _do_install() -> None:
            raw = repo_edit.text().strip()
            if not raw:
                status_lbl.setText("Select a Git repository folder first.")
                return
            try:
                res = install_git_guard_hooks(raw, overwrite_gitignore=True)
                _render_audit(res)
                msg = "Installed allowlist .gitignore + pre-commit/pre-push hooks."
                status_lbl.setText(f"[{_stamp()}] {msg}")
                self._set_footer(f"{msg} ({raw})")
            except Exception as exc:
                status_lbl.setText(f"[{_stamp()}] Install failed: {exc}")
                QMessageBox.warning(dlg, APP_NAME, str(exc))

        def _do_lock_repo() -> None:
            raw = repo_edit.text().strip()
            vid = str(vault_combo.currentData() or "").strip() or None
            pw = pw_edit.text()
            if not raw:
                status_lbl.setText("Select a Git repository folder first.")
                return
            if not vid:
                QMessageBox.information(
                    dlg,
                    APP_NAME,
                    "No paired vault selected. Open 'Pair 2FA' from the sidebar first, then return here.",
                )
                return
            if len(pw) < MIN_PASSPHRASE_LEN:
                QMessageBox.warning(
                    dlg,
                    APP_NAME,
                    f"Enter your Master Passphrase (at least {MIN_PASSPHRASE_LEN} characters).",
                )
                return
            reply = QMessageBox.question(
                dlg,
                f"{APP_NAME} — Lock Git Repository",
                f"Encrypt working files in:\n{raw}\n\n"
                "into vault.vlslock (keeping .git/, .gitignore, and LOCKED_README.txt outside)?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

            def _work() -> dict[str, Any]:
                return seal_repo_for_git_push(
                    self.engine,
                    raw,
                    passphrase=pw,
                    vault_id=vid,
                )

            def _on_ok(res: dict[str, Any]) -> None:
                pw_edit.clear()
                _render_audit(res["git_audit"])
                self._refresh_vaults()
                msg = f"Repository locked into vault.vlslock ({res.get('entry_count', 0)} file(s))."
                status_lbl.setText(f"[{_stamp()}] {msg}")
                self._set_footer(msg)

            _run_dlg_bg(_work, _on_ok, "Encrypting repository into vault.vlslock...")

        def _do_unlock_repo() -> None:
            raw = repo_edit.text().strip()
            pw = pw_edit.text()
            otp = otp_edit.text().strip()
            if not raw:
                status_lbl.setText("Select a Git repository folder first.")
                return
            if not pw or len(otp) != 6 or not otp.isdigit():
                QMessageBox.warning(
                    dlg,
                    APP_NAME,
                    "Enter both your Master Passphrase and a valid 6-digit Authenticator code to unlock.",
                )
                return

            def _work() -> dict[str, Any]:
                return unlock_repo_from_git(
                    self.engine,
                    raw,
                    passphrase=pw,
                    otp_code=otp,
                    keep_vault=True,
                )

            def _on_ok(res: dict[str, Any]) -> None:
                pw_edit.clear()
                otp_edit.clear()
                _render_audit(res["git_audit"])
                self._refresh_vaults()
                msg = "Repository unlocked locally (.git/ and hooks preserved)."
                status_lbl.setText(f"[{_stamp()}] {msg}")
                self._set_footer(msg)

            _run_dlg_bg(_work, _on_ok, "Decrypting vault.vlslock...")

        def _do_commit_vault() -> None:
            raw = repo_edit.text().strip()
            if not raw:
                status_lbl.setText("Select a Git repository folder first.")
                return
            try:
                res = audit_git_repo(raw)
                if not res["container_exists"]:
                    QMessageBox.warning(
                        dlg,
                        APP_NAME,
                        "vault.vlslock does not exist yet. Click 'Lock Repo' first.",
                    )
                    return
                if res["tracked_plaintext"]:
                    rm_reply = QMessageBox.question(
                        dlg,
                        f"{APP_NAME} — Untrack Plaintext Files",
                        "These plaintext files are still tracked by Git:\n"
                        + "\n".join(f"  - {f}" for f in res["tracked_plaintext"][:10])
                        + "\n\nRemove them from Git tracking (keeps files inside vault.vlslock) and commit?",
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                        QMessageBox.StandardButton.Yes,
                    )
                    if rm_reply != QMessageBox.StandardButton.Yes:
                        return
                    for rel in res["tracked_plaintext"]:
                        _run_git_cmd(raw, ["rm", "--cached", "--ignore-unmatch", rel])

                stage_files = [".gitignore", LOCKED_README_NAME, f"vault{CONTAINER_EXT}"]
                existing_stage = [f for f in stage_files if (Path(raw) / f).is_file()]
                add_res = _run_git_cmd(raw, ["add", "--", *existing_stage])
                if add_res.returncode != 0:
                    raise ValidationError((add_res.stderr or add_res.stdout or "git add failed").strip())

                commit_res = _run_git_cmd(raw, ["commit", "-m", "chore: update encrypted vault"])
                out = (commit_res.stdout or commit_res.stderr or "").strip()
                if commit_res.returncode != 0 and "nothing to commit" not in out.lower():
                    raise ValidationError(out or "git commit failed")

                updated = audit_git_repo(raw)
                _render_audit(updated)
                msg = "Nothing new to commit." if "nothing to commit" in out.lower() else "Committed encrypted vault locally."
                status_lbl.setText(f"[{_stamp()}] {msg}")
                self._set_footer(msg)
            except Exception as exc:
                status_lbl.setText(f"[{_stamp()}] Commit failed: {exc}")
                QMessageBox.warning(dlg, APP_NAME, str(exc))

        def _do_push_repo() -> None:
            raw = repo_edit.text().strip()
            if not raw:
                status_lbl.setText("Select a Git repository folder first.")
                return
            try:
                res = audit_git_repo(raw)
                if not res["safe_for_public_push"]:
                    QMessageBox.warning(
                        dlg,
                        APP_NAME,
                        "Push blocked by SecureLocker safety check.\n\n"
                        "Ensure guardrails are installed, tracked plaintext is 0, and Git history has 0 leaked plaintext files.",
                    )
                    _render_audit(res)
                    return
                br_res = _run_git_cmd(raw, ["rev-parse", "--abbrev-ref", "HEAD"])
                branch = (br_res.stdout or "").strip() or "main"

                def _work() -> subprocess.CompletedProcess[str]:
                    return _run_git_cmd(raw, ["push", "-u", "origin", branch])

                def _on_ok(push_res: subprocess.CompletedProcess[str]) -> None:
                    if push_res.returncode != 0:
                        err = (push_res.stderr or push_res.stdout or "git push failed").strip()
                        status_lbl.setText(f"[{_stamp()}] Push failed: {err}")
                        QMessageBox.warning(dlg, APP_NAME, err)
                        return
                    msg = f"Pushed encrypted vault to origin/{branch}."
                    status_lbl.setText(f"[{_stamp()}] {msg}")
                    self._set_footer(msg)

                _run_dlg_bg(_work, _on_ok, f"Pushing encrypted vault to origin/{branch}...")
            except Exception as exc:
                status_lbl.setText(f"[{_stamp()}] Push failed: {exc}")
                QMessageBox.warning(dlg, APP_NAME, str(exc))

        def _copy_cli_guide() -> None:
            raw = repo_edit.text().strip() or r"D:\MyRepo"
            snippet = (
                f'python -B -m secure_locker.cli git-protect init "{raw}"\n'
                f'python -B -m secure_locker.cli git-protect lock "{raw}"\n'
                f'git -C "{raw}" add .gitignore LOCKED_README.txt vault.vlslock\n'
                f'git -C "{raw}" commit -m "chore: update encrypted vault"\n'
                f'git -C "{raw}" push origin main'
            )
            QApplication.clipboard().setText(snippet)
            status_lbl.setText(f"[{_stamp()}] Copied git-protect CLI commands to clipboard.")
            self._set_footer("Copied git-protect CLI commands to clipboard.")

        b_pick.clicked.connect(_pick_repo)

        row1 = QHBoxLayout()
        b_aud = QPushButton("Audit Repo")
        b_aud.setObjectName("SecondaryBtn")
        b_aud.clicked.connect(_do_audit)
        b_inst = QPushButton("Install Guardrails")
        b_inst.setObjectName("SecondaryBtn")
        b_inst.clicked.connect(_do_install)
        b_lock = QPushButton("Lock Repo")
        b_lock.setObjectName("PrimaryBtn")
        b_lock.clicked.connect(_do_lock_repo)
        b_unlock = QPushButton("Unlock Repo")
        b_unlock.setObjectName("SecondaryBtn")
        b_unlock.clicked.connect(_do_unlock_repo)
        row1.addWidget(b_aud)
        row1.addWidget(b_inst)
        row1.addWidget(b_lock)
        row1.addWidget(b_unlock)
        row1.addStretch(1)
        lay.addLayout(row1)

        row2 = QHBoxLayout()
        b_commit = QPushButton("Commit Vault")
        b_commit.setObjectName("SecondaryBtn")
        b_commit.clicked.connect(_do_commit_vault)
        b_push = QPushButton("Push to GitHub")
        b_push.setObjectName("PrimaryBtn")
        b_push.clicked.connect(_do_push_repo)
        b_cmd = QPushButton("Copy CLI")
        b_cmd.setObjectName("SecondaryBtn")
        b_cmd.clicked.connect(_copy_cli_guide)
        b_cls = QPushButton("Close")
        b_cls.setObjectName("SecondaryBtn")
        b_cls.clicked.connect(dlg.accept)
        row2.addWidget(b_commit)
        row2.addWidget(b_push)
        row2.addWidget(b_cmd)
        row2.addStretch(1)
        row2.addWidget(b_cls)
        lay.addLayout(row2)

        action_buttons.extend([b_pick, b_aud, b_inst, b_lock, b_unlock, b_commit, b_push, b_cmd, b_cls])
        if repo_edit.text().strip():
            _do_audit()
        dlg.exec()

    def _export_diagnostics_action(self, report: dict[str, Any] | None = None) -> None:
        default_name = f"securelocker-diagnostics-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
        out_path, _ = QFileDialog.getSaveFileName(
            self, "Export Sanitized Diagnostic Report", str(Path.home() / default_name), "JSON (*.json)"
        )
        if not out_path:
            return
        rep = report or run_diagnostics(self.engine)
        export_diagnostic_report(rep, Path(out_path))
        self._set_footer(f"Exported sanitized diagnostics to {out_path}")
        self._push_notification("Diagnostic Report Exported", str(out_path), level="success")

    def _open_troubleshooter_dialog(self) -> None:
        if self._app_locked:
            return
        dlg = QDialog(self)
        dlg.setWindowTitle(f"{APP_NAME} — Troubleshooter & Health Diagnostics")
        dlg.setWindowIcon(render_app_icon("brand_shield"))
        dlg.resize(760, 540)
        lay = QVBoxLayout(dlg)
        lay.setSpacing(10)

        hdr = QLabel("Non-destructive 13-point system, DPAPI, 2FA clock, crash log, ACL, App Lock, updater & backup audit (zero secrets logged):")
        hdr.setWordWrap(True)
        lay.addWidget(hdr)

        summary_lbl = QLabel("Running 13-point system diagnostics...")
        summary_lbl.setStyleSheet("font-weight: 700; font-size: 12.5px;")
        lay.addWidget(summary_lbl)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        list_host = QWidget()
        list_lay = QVBoxLayout(list_host)
        list_lay.setContentsMargins(0, 2, 6, 2)
        list_lay.setSpacing(8)
        scroll.setWidget(list_host)
        lay.addWidget(scroll, 1)

        latest_report: dict[str, Any] = {}
        dlg_closed = False

        def _on_dlg_finished(_code: int) -> None:
            nonlocal dlg_closed
            dlg_closed = True

        dlg.finished.connect(_on_dlg_finished)

        def _render_report(rep: dict[str, Any]) -> None:
            nonlocal latest_report
            if dlg_closed:
                return
            latest_report = rep
            while list_lay.count():
                item = list_lay.takeAt(0)
                if item.widget():
                    item.widget().deleteLater()
            cnt = rep["counts"]
            summary_lbl.setText(
                f"Results: {cnt['pass']} Passed  |  {cnt['warn']} Warning(s)  |  {cnt['fail']} Failed"
            )
            p = self.palette
            for chk in rep["checks"]:
                card = QFrame()
                card.setObjectName("SurfaceCard")
                cl = QVBoxLayout(card)
                cl.setContentsMargins(12, 9, 12, 9)
                cl.setSpacing(4)

                top = QHBoxLayout()
                st = chk["status"]
                pill = QLabel(st.upper())
                pill.setFixedWidth(54)
                pill.setAlignment(Qt.AlignmentFlag.AlignCenter)
                if st == "pass":
                    bg, fg = p.green_pill_bg, p.green_pill_fg
                elif st == "warn":
                    bg, fg = p.amber_pill_bg, p.amber_pill_fg
                else:
                    bg, fg = p.red_pill_bg, p.red_pill_fg
                pill.setStyleSheet(
                    f"background-color: {bg}; color: {fg}; border-radius: 7px; "
                    "padding: 2px 6px; font-size: 10.5px; font-weight: 700;"
                )
                title_l = QLabel(f"{chk['title']} — {chk['summary']}")
                title_l.setStyleSheet("font-weight: 700; font-size: 12px;")
                top.addWidget(pill)
                top.addWidget(title_l, 1)

                fix_labels = {
                    "open_state_dir": "Open Folder",
                    "prune_backups": "Prune Now",
                    "sync_runtime": "Sync Now",
                    "clean_update_tmp": "Clean .tmp",
                    "open_backups_tab": "View Backups",
                    "clear_crash_reports": "Clear Logs",
                }
                fix_act = chk.get("fix_action", "")
                if fix_act:
                    fix_txt = fix_labels.get(fix_act, "Fix Now")
                    b_fix = QPushButton(fix_txt)
                    b_fix.setObjectName("SmallPillBtn")
                    b_fix.clicked.connect(
                        lambda _chk=False, act=fix_act: _run_fix(act)
                    )
                    top.addWidget(b_fix)
                cl.addLayout(top)

                det = QLabel(chk["detail"])
                det.setObjectName("MutedLabel")
                det.setWordWrap(True)
                cl.addWidget(det)
                list_lay.addWidget(card)
            list_lay.addStretch(1)
            self._apply_startup_health_report(rep, notify=False)
            b_rerun.setEnabled(True)
            b_exp.setEnabled(True)
            b_copy_issue.setEnabled(True)
            b_gh_issue.setEnabled(True)

        def _populate() -> None:
            if dlg_closed:
                return
            b_rerun.setEnabled(False)
            b_exp.setEnabled(False)
            b_copy_issue.setEnabled(False)
            b_gh_issue.setEnabled(False)
            summary_lbl.setText("Running 13-point system, DPAPI, crash log, ACL, App Lock & SHA-256 diagnostics...")

            def _fail(msg: str) -> None:
                if not dlg_closed:
                    b_rerun.setEnabled(True)
                    summary_lbl.setText(f"Diagnostics failed: {msg}")

            self._spawn_job(lambda: run_diagnostics(self.engine), _render_report, _fail)

        def _run_fix(action_name: str) -> None:
            if action_name == "open_state_dir":
                self._open_state_folder()
                return
            if action_name == "open_backups_tab":
                dlg.accept()
                self._navigate("backups")
                return
            msg = apply_diagnostic_fix(self.engine, action_name)
            self._refresh_vaults()
            _populate()
            self._set_footer(msg)

        def _copy_issue_md() -> None:
            rep = latest_report or self._latest_health_report
            md = build_github_issue_markdown(rep, state_root=self.engine.store.root)
            QApplication.clipboard().setText(md)
            self._set_footer("Copied secret-scrubbed GitHub issue report to clipboard.")
            self._push_notification(
                "Issue Report Copied",
                "Sanitized diagnostics and traceback copied to clipboard (zero secrets).",
                level="info",
            )

        def _open_gh_issue() -> None:
            rep = latest_report or self._latest_health_report
            url, md = build_github_issue_url(rep, state_root=self.engine.store.root)
            QApplication.clipboard().setText(md)
            QDesktopServices.openUrl(QUrl(url))
            self._set_footer("Opened GitHub Issues form (full scrubbed markdown also copied to clipboard).")

        btns = QHBoxLayout()
        b_rerun = QPushButton("Re-Run Checks")
        b_rerun.setObjectName("PrimaryBtn")
        b_rerun.clicked.connect(_populate)
        b_exp = QPushButton("Export Report (No Secrets)")
        b_exp.setObjectName("SecondaryBtn")
        b_exp.clicked.connect(lambda: self._export_diagnostics_action(latest_report))
        b_copy_issue = QPushButton("Copy Issue Summary")
        b_copy_issue.setObjectName("SecondaryBtn")
        b_copy_issue.clicked.connect(_copy_issue_md)
        b_gh_issue = QPushButton("Report Issue on GitHub...")
        b_gh_issue.setObjectName("SecondaryBtn")
        b_gh_issue.clicked.connect(_open_gh_issue)
        b_cls = QPushButton("Close")
        b_cls.setObjectName("SecondaryBtn")
        b_cls.clicked.connect(dlg.accept)
        btns.addWidget(b_rerun)
        btns.addWidget(b_exp)
        btns.addWidget(b_copy_issue)
        btns.addWidget(b_gh_issue)
        btns.addStretch(1)
        btns.addWidget(b_cls)
        lay.addLayout(btns)

        QTimer.singleShot(0, _populate)
        dlg.exec()

    def _open_explorer_dialog(self) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle("Windows Explorer & .vlslock Integration")
        dlg.setMinimumWidth(460)
        lay = QVBoxLayout(dlg)
        lay.setSpacing(10)

        st_lbl = QLabel("")
        st_lbl.setWordWrap(True)
        lay.addWidget(st_lbl)

        desc = QLabel(
            "Registers per-user keys under HKEY_CURRENT_USER\\Software\\Classes (no UAC Admin prompt):\n"
            "• Double-clicking any .vlslock file opens it in SecureLocker\n"
            "• Right-clicking files or folders adds 'Open in SecureLocker'"
        )
        desc.setObjectName("MutedLabel")
        desc.setWordWrap(True)
        lay.addWidget(desc)

        def _refresh_status() -> None:
            enabled = is_explorer_integration_enabled()
            st_lbl.setText(
                "Current Status: ENABLED (per-user HKCU)"
                if enabled
                else "Current Status: NOT CONFIGURED"
            )
            b_en.setEnabled(not enabled and os.name == "nt")
            b_dis.setEnabled(enabled and os.name == "nt")

        row = QHBoxLayout()
        b_en = QPushButton("Enable Explorer Integration")
        b_en.setObjectName("PrimaryBtn")
        b_dis = QPushButton("Remove Explorer Entries")
        b_dis.setObjectName("SecondaryBtn")
        b_cls = QPushButton("Close")
        b_cls.setObjectName("SecondaryBtn")

        def _do_enable() -> None:
            register_explorer_integration()
            _refresh_status()
            self._set_footer("Registered .vlslock association & Explorer menu in HKCU.")

        def _do_disable() -> None:
            if not self._verify_delete_pin_if_required("removing Windows Explorer integration"):
                return
            unregister_explorer_integration()
            _refresh_status()
            self._set_footer("Removed SecureLocker HKCU Explorer entries.")

        b_en.clicked.connect(_do_enable)
        b_dis.clicked.connect(_do_disable)
        b_cls.clicked.connect(dlg.accept)
        row.addWidget(b_en)
        row.addWidget(b_dis)
        row.addStretch(1)
        row.addWidget(b_cls)
        lay.addLayout(row)
        _refresh_status()
        dlg.exec()

    def _apply_update_check_result(self, res: dict[str, Any], *, announce: bool = True) -> None:
        self._latest_update_info = dict(res)
        if res.get("update_available"):
            ver = str(res.get("latest_version", ""))
            self.btn_update_pill.setText(f" Update v{ver}")
            self.btn_update_pill.show()
            if announce:
                self._set_footer(
                    f"Update v{ver} available — click 'Update v{ver}' or Help -> Check for Updates.",
                    tone="busy",
                )
                self._push_notification(
                    f"Update v{ver} Available",
                    f"New desktop release v{ver} ({_format_bytes(int(res.get('size_bytes', 0)))}) is ready to download and SHA-256 verify.",
                    level="update",
                    action_key="updates",
                    action_label="Review Update",
                    dedupe_key=f"app_update_{ver}",
                    show_toast=not self.isHidden(),
                    tray_popup=self.isHidden(),
                )
        else:
            self.btn_update_pill.hide()

    def _open_updates_dialog(self) -> None:
        if self._app_locked:
            return
        from urllib.parse import urlparse

        dlg = QDialog(self)
        dlg.setWindowTitle(f"{APP_NAME} — Application Updates & Release Channel")
        dlg.setWindowIcon(render_app_icon("brand_shield"))
        dlg.setMinimumWidth(610)
        lay = QVBoxLayout(dlg)
        lay.setSpacing(12)

        hdr = QHBoxLayout()
        ver_lbl = QLabel(f"Installed Version: v{APP_VERSION}")
        ver_lbl.setStyleSheet("font-weight: 700; font-size: 13.5px;")
        hdr.addWidget(ver_lbl)
        latest_pill = QLabel("Up to Date")
        latest_pill.setObjectName("NeutralBadge")
        hdr.addWidget(latest_pill)
        hdr.addStretch(1)
        sec_badge = QLabel("TLS + SHA-256 Verified")
        sec_badge.setObjectName("GreenBadge")
        hdr.addWidget(sec_badge)
        lay.addLayout(hdr)

        cfg = self.engine.store.load_settings()
        url_row = QHBoxLayout()
        lbl_feed = QLabel("Update Feed:")
        lbl_feed.setFixedWidth(84)
        url_row.addWidget(lbl_feed)
        url_edit = QLineEdit(str(cfg.get("update_manifest_url", DEFAULT_UPDATE_MANIFEST_URL)))
        url_edit.setCursorPosition(0)
        url_row.addWidget(url_edit, 1)
        lay.addLayout(url_row)

        info_card = QFrame()
        info_card.setObjectName("SurfaceCard")
        il = QVBoxLayout(info_card)
        il.setContentsMargins(14, 12, 14, 12)
        il.setSpacing(8)

        status_lbl = QLabel(
            "Click 'Check Now' to query release manifest (HTTPS + SHA-256 verified)."
        )
        status_lbl.setStyleSheet("font-weight: 700; font-size: 12.5px;")
        status_lbl.setWordWrap(True)
        il.addWidget(status_lbl)

        time_lbl = QLabel(f"Timeline: {tz_badge_text(self._timeline_pref)}")
        time_lbl.setObjectName("MutedLabel")
        il.addWidget(time_lbl)

        notes_box = QTextEdit()
        notes_box.setReadOnly(True)
        notes_box.setMaximumHeight(112)
        notes_box.setPlaceholderText("Structured What's New highlights for the next release will appear here.")
        il.addWidget(notes_box)

        sha_row = QHBoxLayout()
        sha_edit = QLineEdit()
        sha_edit.setReadOnly(True)
        sha_edit.setPlaceholderText("Expected SHA-256 checksum will appear here")
        sha_edit.setFont(QFont(FONT_MONO, 8.5))
        b_copy_sha = QPushButton("Copy SHA")
        b_copy_sha.setObjectName("SmallPillBtn")
        b_copy_sha.clicked.connect(lambda: self._copy_text(sha_edit.text(), "Update SHA-256"))
        sha_row.addWidget(sha_edit, 1)
        sha_row.addWidget(b_copy_sha)
        il.addLayout(sha_row)

        pbar = QProgressBar()
        pbar.setRange(0, 100)
        pbar.setFormat("%p%")
        pbar.hide()
        il.addWidget(pbar)
        lay.addWidget(info_card)

        update_info: dict[str, Any] = dict(self._latest_update_info)
        verified_pkg_path: Path | None = None
        dlg_closed = False

        def _on_dlg_finished(_code: int) -> None:
            nonlocal dlg_closed
            dlg_closed = True

        dlg.finished.connect(_on_dlg_finished)

        b_row = QHBoxLayout()
        b_check = QPushButton("Check Now")
        b_check.setObjectName("SecondaryBtn")
        b_dl = QPushButton("Download & Verify SHA-256")
        b_dl.setObjectName("PrimaryBtn")
        b_dl.setEnabled(False)
        b_install = QPushButton("Apply Update && Relaunch (In-Place)")
        b_install.setObjectName("SuccessActionBtn")
        b_install.setToolTip(
            "Automatically updates app files silently in place while preserving all vaults, 2FA, App PIN & backups."
        )
        b_install.hide()
        b_open_dir = QPushButton("Open Folder")
        b_open_dir.setObjectName("SecondaryBtn")
        b_open_dir.hide()
        b_cls = QPushButton("Close")
        b_cls.setObjectName("SecondaryBtn")
        b_cls.clicked.connect(dlg.reject)
        b_row.addWidget(b_check)
        b_row.addWidget(b_dl)
        b_row.addWidget(b_install)
        b_row.addWidget(b_open_dir)
        b_row.addStretch(1)
        b_row.addWidget(b_cls)
        lay.addLayout(b_row)

        def _find_cached_verified_update(res: dict[str, Any]) -> Path | None:
            dl_url = str(res.get("download_url", "")).strip()
            sha_expect = str(res.get("sha256", "")).strip().lower()
            if not dl_url or len(sha_expect) != 64:
                return None
            fname = Path(urlparse(dl_url).path).name
            safe_name = "".join(c for c in fname if c.isalnum() or c in ("-", "_", "."))
            if not safe_name:
                return None
            cand = self.engine.store.root / "updates" / safe_name
            if not cand.is_file():
                return None
            h = hashlib.sha256()
            with open(cand, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            return cand if h.hexdigest().lower() == sha_expect else None

        def _set_ready_to_install(pkg_path: Path) -> None:
            nonlocal verified_pkg_path
            verified_pkg_path = pkg_path
            pbar.setRange(0, 100)
            pbar.setValue(100)
            pbar.show()
            status_lbl.setText(f"Verified & Ready to Install: {pkg_path.name}")
            latest_pill.setText("Verified Ready")
            latest_pill.setObjectName("GreenBadge")
            latest_pill.style().unpolish(latest_pill)
            latest_pill.style().polish(latest_pill)
            b_dl.setText("Re-Download")
            b_dl.setObjectName("SecondaryBtn")
            b_dl.style().unpolish(b_dl)
            b_dl.style().polish(b_dl)
            b_dl.setEnabled(True)
            b_install.show()
            b_install.setEnabled(True)
            b_open_dir.show()

        def _format_highlights_html(
            highlights: list[dict[str, str]], fallback_notes: str
        ) -> str:
            if not highlights:
                return f"<p style='margin:2px 0;'>{html.escape(fallback_notes or 'No release notes provided.')}</p>"
            cat_colors = {
                "New": ("#DCFCE7", "#15803D"),
                "Improved": ("#DBEAFE", "#1D4ED8"),
                "Fixed": ("#FEF3C7", "#B45309"),
                "Security": ("#FEE2E2", "#B91C1C"),
            }
            rows_html: list[str] = []
            for entry in highlights:
                cat = str(entry.get("category", "Update")).capitalize()
                txt = html.escape(str(entry.get("text", "")))
                bg, fg = cat_colors.get(cat, ("#E2E8F0", "#334155"))
                rows_html.append(
                    f"<div style='margin:3px 0;'>"
                    f"<span style='background:{bg};color:{fg};font-weight:700;"
                    f"padding:1px 6px;border-radius:4px;font-size:10px;'>{html.escape(cat.upper())}</span> "
                    f"<span>{txt}</span></div>"
                )
            return "".join(rows_html)

        def _render_result(res: dict[str, Any]) -> None:
            nonlocal verified_pkg_path
            if res is not update_info:
                update_info.clear()
                update_info.update(res)
            self._apply_update_check_result(res, announce=False)
            if res.get("authenticode_signed"):
                pub_txt = str(res.get("publisher") or "Signed Publisher")
                sec_badge.setText("Signed Publisher + SHA-256")
                sec_badge.setToolTip(f"Verified Windows Authenticode publisher: {pub_txt}")
            else:
                sec_badge.setText("TLS + SHA-256 Verified")
                sec_badge.setToolTip(
                    "HTTPS + SHA-256 verified community release (SignPath OSS Authenticode onboarding)."
                )
            if res.get("update_available"):
                ver = str(res.get("latest_version", ""))
                sz_txt = _format_bytes(int(res.get("size_bytes", 0)))
                status_lbl.setText(
                    f"Upgrading v{APP_VERSION} -> v{ver} ({sz_txt}) • Preserves all vaults & PIN"
                )
                latest_pill.setText(f"Upgrade -> v{ver}")
                latest_pill.setObjectName("AmberBadge")
                latest_pill.style().unpolish(latest_pill)
                latest_pill.style().polish(latest_pill)
                pub_raw = str(res.get("published_utc", ""))
                chk_raw = str(res.get("checked_utc", ""))
                meta_parts = []
                if pub_raw:
                    meta_parts.append(
                        f"Published: {format_timeline_timestamp(pub_raw, self._timeline_pref)}"
                    )
                if chk_raw:
                    meta_parts.append(
                        f"Checked: {format_timeline_timestamp(chk_raw, self._timeline_pref, include_seconds=True)}"
                    )
                time_lbl.setText("  •  ".join(meta_parts) or tz_badge_text(self._timeline_pref))
                notes_box.setHtml(
                    _format_highlights_html(
                        list(res.get("highlights") or []),
                        str(res.get("release_notes") or ""),
                    )
                )
                sha_edit.setText(str(res.get("sha256", "")))
                sha_edit.setCursorPosition(0)

                cached = _find_cached_verified_update(res)
                if cached is not None:
                    _set_ready_to_install(cached)
                else:
                    verified_pkg_path = None
                    pbar.hide()
                    b_install.hide()
                    b_open_dir.hide()
                    b_dl.setText("Download && Verify SHA-256")
                    b_dl.setObjectName("PrimaryBtn")
                    b_dl.style().unpolish(b_dl)
                    b_dl.style().polish(b_dl)
                    b_dl.setEnabled(bool(res.get("download_url") and res.get("sha256")))
            elif res:
                verified_pkg_path = None
                pbar.hide()
                b_install.hide()
                b_open_dir.hide()
                latest_pill.setText("Latest")
                latest_pill.setObjectName("GreenBadge")
                latest_pill.style().unpolish(latest_pill)
                latest_pill.style().polish(latest_pill)
                status_lbl.setText(f"You are running the latest version (v{APP_VERSION}).")
                chk_raw = str(res.get("checked_utc", ""))
                time_lbl.setText(
                    f"Last checked: {format_timeline_timestamp(chk_raw, self._timeline_pref, include_seconds=True)}"
                )
                notes_box.setPlainText(f"No newer release found for v{APP_VERSION}.")
                sha_edit.clear()
                b_dl.setEnabled(False)

        if update_info:
            _render_result(update_info)

        def _save_manifest_url() -> str:
            u = url_edit.text().strip() or DEFAULT_UPDATE_MANIFEST_URL
            s = self.engine.store.load_settings()
            s["update_manifest_url"] = u
            s["last_update_check_epoch"] = time.time()
            self.engine.store.save_settings(s)
            return u

        def _on_check() -> None:
            m_url = _save_manifest_url()
            b_check.setEnabled(False)
            b_dl.setEnabled(False)
            b_install.hide()
            status_lbl.setText("Checking GitHub release manifest...")

            def _done(res: dict[str, Any]) -> None:
                if dlg_closed:
                    return
                b_check.setEnabled(True)
                _render_result(res)
                if res.get("update_available"):
                    self._apply_update_check_result(res, announce=True)

            def _fail(msg: str) -> None:
                if dlg_closed:
                    return
                b_check.setEnabled(True)
                status_lbl.setText(f"Update check failed: {msg}")
                notes_box.clear()

            self._spawn_job(
                lambda: check_for_updates(APP_VERSION, manifest_url=m_url), _done, _fail
            )

        def _on_install_now() -> None:
            if verified_pkg_path is None or not verified_pkg_path.is_file():
                QMessageBox.warning(dlg, APP_NAME, "Downloaded update file was not found.")
                return
            apply_verified_update(verified_pkg_path)
            self._set_footer(
                "Applying seamless in-place update — SecureLocker will relaunch automatically...",
                tone="busy",
            )
            dlg.accept()
            self._exit_application()

        def _on_open_folder() -> None:
            upd_dir = self.engine.store.root / "updates"
            upd_dir.mkdir(parents=True, exist_ok=True)
            if os.name == "nt":
                if verified_pkg_path is not None and verified_pkg_path.is_file():
                    subprocess.Popen(["explorer", "/select,", str(verified_pkg_path)])
                else:
                    os.startfile(str(upd_dir))

        def _on_download() -> None:
            dl_url = str(update_info.get("download_url", ""))
            sha = str(update_info.get("sha256", ""))
            if not dl_url or not sha:
                return
            b_check.setEnabled(False)
            b_dl.setEnabled(False)
            b_install.hide()
            pbar.show()
            pbar.setRange(0, 100)
            pbar.setValue(0)
            status_lbl.setText("Downloading & verifying SHA-256 checksum...")
            upd_dir = self.engine.store.root / "updates"

            def _on_prog(done_b: int, total_b: int) -> None:
                if dlg_closed:
                    return
                if total_b > 0:
                    pct = min(99, int(done_b * 100 / total_b))
                    pbar.setRange(0, 100)
                    pbar.setValue(pct)
                    status_lbl.setText(
                        f"Downloading: {_format_bytes(done_b)} / {_format_bytes(total_b)} ({pct}%)"
                    )
                else:
                    pbar.setRange(0, 0)
                    status_lbl.setText(f"Downloading: {_format_bytes(done_b)}...")

            bridge = _ProgressBridge(dlg, _on_prog)

            def _dl_done(pkg_path: Path) -> None:
                if dlg_closed:
                    return
                b_check.setEnabled(True)
                _set_ready_to_install(pkg_path)
                self._push_notification(
                    "Update Verified & Ready",
                    f"{pkg_path.name} passed SHA-256 verification. Click Install Update Now when ready.",
                    level="success",
                )
                reply = QMessageBox.question(
                    dlg,
                    APP_NAME,
                    f"Downloaded and SHA-256 verified {pkg_path.name}.\n\n"
                    "Apply seamless in-place update and automatically relaunch SecureLocker now?\n"
                    "(All vaults, 2FA keys, App PIN & 15-day backups stay preserved.)",
                )
                if reply == QMessageBox.StandardButton.Yes:
                    _on_install_now()

            def _dl_fail(msg: str) -> None:
                if dlg_closed:
                    return
                pbar.hide()
                b_check.setEnabled(True)
                b_dl.setEnabled(True)
                status_lbl.setText(f"Download/verification failed: {msg}")
                self._push_notification("Update Verification Failed", msg, level="error")

            self._spawn_job(
                lambda: download_and_verify_update(
                    dl_url,
                    sha,
                    upd_dir,
                    require_authenticode=bool(update_info.get("authenticode_signed", False)),
                    progress_cb=bridge.changed.emit,
                ),
                _dl_done,
                _dl_fail,
            )

        b_check.clicked.connect(_on_check)
        b_dl.clicked.connect(_on_download)
        b_install.clicked.connect(_on_install_now)
        b_open_dir.clicked.connect(_on_open_folder)
        dlg.exec()

    def _open_shortcuts_dialog(self) -> None:
        QMessageBox.information(
            self,
            f"{APP_NAME} — Keyboard Shortcuts",
            "Ctrl+1  —  Vault Workspace\n"
            "Ctrl+2  —  Pair 2FA Identity\n"
            "Ctrl+D  —  Deleted Files & 15-Day Backups\n"
            "Ctrl+N  —  Notification Center\n"
            "Ctrl+O  —  Choose File to Lock\n"
            "Ctrl+Shift+O  —  Choose Folder to Lock\n"
            "Ctrl+U  —  Open .vlslock Container\n"
            "Ctrl+Shift+D  —  Run Troubleshooter & Diagnostics\n"
            "Ctrl+T  —  Toggle Light / Dark Theme\n"
            "Ctrl+,  —  Settings\n"
            "F1  —  Step-by-Step User Guide",
        )

    def _load_current_changelog_summary(self) -> str:
        ch_path = resolve_asset_path("CHANGELOG.md")
        if ch_path is not None:
            summary, _ = extract_changelog_for_version(ch_path, APP_VERSION)
            if summary:
                return summary
        return (
            "• New: Seamless silent in-place updates & What's New summary\n"
            "• Improved: Clean Vault dropdown naming & Right Inspector layout\n"
            "• Fixed: Per-target vault tracking & intelligent Deleted-vs-Recovered sync"
        )

    def _open_release_notes_dialog(self) -> None:
        QMessageBox.information(
            self,
            f"{APP_NAME} v{APP_VERSION} — What's New",
            f"SecureLocker v{APP_VERSION}\n\n{self._load_current_changelog_summary()}",
        )

    def _maybe_announce_just_updated(self) -> None:
        if self._app_locked:
            return
        cfg = self.engine.store.load_settings()
        prev_ver = str(cfg.get("last_seen_app_version", "") or "").strip()
        if prev_ver == APP_VERSION:
            return
        cfg["last_seen_app_version"] = APP_VERSION
        self.engine.store.save_settings(cfg)
        if prev_ver and is_newer_version(APP_VERSION, prev_ver):
            self._set_footer(f"Upgraded v{prev_ver} -> v{APP_VERSION} (all vaults & settings preserved).")
            self._push_notification(
                f"Updated to SecureLocker v{APP_VERSION}",
                f"Upgraded seamlessly from v{prev_ver}. Click 'What's New' to see changes.",
                level="success",
                action_key="release_notes",
                action_label="What's New",
                dedupe_key=f"upgraded_to_{APP_VERSION}",
                show_toast=not self.isHidden(),
            )

    def _open_about_dialog(self) -> None:
        QMessageBox.about(
            self,
            f"About {APP_NAME}",
            f"<h3>{APP_NAME} v{APP_VERSION}</h3>"
            "<p>Zero-plaintext File &amp; Folder Vault protected with Passphrase, Windows DPAPI, "
            "Google Authenticator 2FA, NTFS Delete-Guard, and 15-day verified backups.</p>"
            f"<p><b>Runtime:</b> Python {platform.python_version()} • PySide6 {PYSIDE_VERSION} • "
            f"cryptography {cryptography.__version__}</p>"
            f"<p><b>Repository:</b> https://github.com/{GITHUB_REPO}<br>"
            "<b>License:</b> MIT License</p>",
        )

    def _apply_startup_health_report(
        self, report: dict[str, Any], *, notify: bool = True
    ) -> None:
        self._latest_health_report = report
        cnt = report.get("counts", {})
        fails = int(cnt.get("fail", 0))
        warns = int(cnt.get("warn", 0))
        checks = list(report.get("checks", []))
        crash_chk = next((c for c in checks if c.get("key") == "runtime_crashes"), None)
        has_crashes = bool(crash_chk and crash_chk.get("status") != "pass")

        if fails > 0:
            self.sys_title.setText("Issue Detected")
            self.sys_sub.setText(f"● {fails} check(s) failed — Review")
            self.sys_sub.setStyleSheet("font-size: 10.5px; color: #DC2626; font-weight: 700;")
        elif warns > 0 and (
            has_crashes or self.sys_title.text() in ("All Systems Secure", "Health Attention")
        ):
            self.sys_title.setText("Health Attention")
            self.sys_sub.setText(f"● {warns} warning(s) — Review")
            self.sys_sub.setStyleSheet("font-size: 10.5px; color: #D97706; font-weight: 600;")
        elif fails == 0 and warns == 0 and self.sys_title.text() in ("Issue Detected", "Health Attention"):
            self.sys_title.setText("All Systems Secure")
            self.sys_sub.setText("● Ready to use")
            self.sys_sub.setStyleSheet("font-size: 10.5px; color: #16A34A; font-weight: 600;")

        if notify and (fails > 0 or has_crashes):
            flagged = [c["title"] for c in checks if c.get("status") in ("fail", "warn")]
            summary = ", ".join(flagged[:3]) if flagged else "Check Troubleshooter for details."
            self._push_notification(
                "Automatic Bug / Health Alert",
                f"{fails} failed, {warns} warning(s): {summary}",
                level="error" if fails > 0 else "warn",
                action_key="troubleshooter",
                action_label="Open Troubleshooter",
                dedupe_key=f"startup_health_{fails}_{warns}_{has_crashes}",
                show_toast=not self.isHidden(),
            )
            if has_crashes and not self._app_locked and not self.isHidden():
                self._maybe_prompt_crash_report(report)

    def _maybe_prompt_crash_report(self, report: dict[str, Any] | None = None) -> bool:
        """Detect any new unreported crash and prompt the user with a pre-filled GitHub Issue."""
        if getattr(self, "_crash_prompt_open", False):
            return False
        cfg = self.engine.store.load_settings()
        if not bool(cfg.get("auto_prompt_crash_report", True)):
            return False
        crashes = list_crash_reports(self.engine.store.root)
        if not crashes:
            return False
        latest = crashes[0]
        exc_type = str(latest.get("exception_type") or "Crash").strip()
        exc_msg = sanitize_crash_text(str(latest.get("exception_message") or "Unexpected runtime error."))
        recorded = str(latest.get("recorded_utc") or "").strip()
        context = str(latest.get("context") or "runtime").strip()
        crash_id = f"{recorded}|{exc_type}"
        if crash_id and str(cfg.get("last_prompted_crash_id") or "") == crash_id:
            return False

        self._crash_prompt_open = True
        try:
            dlg = QDialog(self)
            dlg.setWindowTitle(f"{APP_NAME} — Crash Detected")
            dlg.setWindowIcon(render_app_icon("brand_shield"))
            dlg.resize(640, 440)
            lay = QVBoxLayout(dlg)
            lay.setSpacing(10)

            hdr = QLabel(f"A previous crash was detected: {exc_type}")
            hdr.setStyleSheet("font-size: 14px; font-weight: 700; color: #DC2626;")
            hdr.setWordWrap(True)
            lay.addWidget(hdr)

            info = QLabel(
                f"Reason: {exc_msg}\n"
                f"Time: {recorded or 'unknown'}   •   Context: {context}\n\n"
                "All secrets (passphrases, 2FA seeds, recovery keys, and usernames) are automatically "
                "removed before opening the pre-filled GitHub Issue."
            )
            info.setObjectName("MutedLabel")
            info.setWordWrap(True)
            lay.addWidget(info)

            tb_box = QTextEdit()
            tb_box.setReadOnly(True)
            tb_text = sanitize_crash_text(str(latest.get("traceback") or "")).strip()
            tb_box.setPlainText(tb_text[-3000:] if tb_text else f"{exc_type}: {exc_msg}")
            lay.addWidget(tb_box, 1)

            def _mark_seen() -> None:
                cur = self.engine.store.load_settings()
                cur["last_prompted_crash_id"] = crash_id
                self.engine.store.save_settings(cur)

            def _report_gh() -> None:
                issue_title = f"[Crash] {APP_NAME} v{APP_VERSION}: {exc_type}"
                url, md = build_github_issue_url(
                    report or self._latest_health_report,
                    state_root=self.engine.store.root,
                    issue_title=issue_title,
                )
                QApplication.clipboard().setText(md)
                QDesktopServices.openUrl(QUrl(url))
                _mark_seen()
                self._set_footer("Opened pre-filled GitHub crash report (full scrubbed report copied).")
                dlg.accept()

            def _copy_only() -> None:
                md = build_github_issue_markdown(
                    report or self._latest_health_report,
                    state_root=self.engine.store.root,
                )
                QApplication.clipboard().setText(md)
                self._set_footer("Copied secret-scrubbed crash report to clipboard.")

            def _clear_and_close() -> None:
                clear_crash_reports(self.engine.store.root)
                _mark_seen()
                self._set_footer("Cleared resolved crash logs.")
                dlg.accept()
                self._maybe_run_startup_health_check()

            def _dismiss() -> None:
                _mark_seen()
                dlg.reject()

            btns = QHBoxLayout()
            b_gh = QPushButton("Report on GitHub")
            b_gh.setObjectName("PrimaryBtn")
            b_gh.clicked.connect(_report_gh)
            b_copy = QPushButton("Copy Report")
            b_copy.setObjectName("SecondaryBtn")
            b_copy.clicked.connect(_copy_only)
            b_clr = QPushButton("Clear Logs")
            b_clr.setObjectName("SecondaryBtn")
            b_clr.clicked.connect(_clear_and_close)
            b_dis = QPushButton("Dismiss")
            b_dis.setObjectName("SecondaryBtn")
            b_dis.clicked.connect(_dismiss)
            btns.addWidget(b_gh)
            btns.addWidget(b_copy)
            btns.addWidget(b_clr)
            btns.addStretch(1)
            btns.addWidget(b_dis)
            lay.addLayout(btns)
            dlg.exec()
            return True
        finally:
            self._crash_prompt_open = False

    def _maybe_run_startup_health_check(self) -> None:
        if self._app_locked:
            return
        cfg = self.engine.store.load_settings()
        if not bool(cfg.get("auto_health_check", True)):
            return
        self._spawn_job(
            lambda: run_diagnostics(self.engine),
            lambda rep: self._apply_startup_health_report(rep, notify=True),
            None,
        )

    def _maybe_auto_check_updates(self) -> None:
        cfg = self.engine.store.load_settings()
        if not cfg.get("auto_check_updates", False):
            return
        last_chk = float(cfg.get("last_update_check_epoch", 0.0) or 0.0)
        if time.time() - last_chk < 86400.0:
            return
        m_url = str(cfg.get("update_manifest_url", DEFAULT_UPDATE_MANIFEST_URL))

        def _done(res: dict[str, Any]) -> None:
            s = self.engine.store.load_settings()
            s["last_update_check_epoch"] = time.time()
            self.engine.store.save_settings(s)
            self._apply_update_check_result(res, announce=True)

        self._spawn_job(
            lambda: check_for_updates(APP_VERSION, manifest_url=m_url), _done, None
        )


# Alias for backward compatibility in imports
SecureLockerApp = SecureLockerWindow


def _set_windows_app_user_model_id() -> None:
    """Bind Windows Taskbar grouping and icon identity to SecureLocker."""
    if os.name != "nt":
        return
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            "SumitPatel.SecureLocker.Desktop.1"
        )
    except Exception:
        pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secure-locker-gui", add_help=True)
    parser.add_argument(
        "--target", default=None, help="Pre-populate target file, folder, or .vlslock."
    )
    parser.add_argument(
        "--state-dir", default=None, help="Override SecureLocker state directory."
    )
    parser.add_argument(
        "--theme", choices=("light", "dark"), default=None, help="Initial UI color theme."
    )
    parser.add_argument(
        "--no-single-instance",
        action="store_true",
        help="Allow launching a separate window instance (for tests).",
    )
    parser.add_argument(
        "--verify-pin-for-uninstall",
        action="store_true",
        help="Verify configured Application PIN before allowing uninstall (returns 0 on success).",
    )
    args = parser.parse_args(argv)

    _set_windows_app_user_model_id()
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    app.setWindowIcon(render_app_icon("brand_shield"))

    if args.verify_pin_for_uninstall:
        mgr = AppLockManager(args.state_dir)
        st = mgr.get_status()
        if not (st.get("enabled") and st.get("require_on_delete", True)):
            return 0
        ok = _verify_pin_modal(
            None,
            mgr,
            f"{APP_NAME} — Uninstall PIN Required",
            f"Enter your {st['pin_length']}-digit Application PIN to authorize uninstalling {APP_NAME}:",
        )
        return 0 if ok else 1

    if not args.no_single_instance and SingleInstanceBridge.send_activation(args.target or ""):
        return 0

    store = VaultStateStore(args.state_dir)
    # Disable CPython Windows VEH faulthandler in Qt GUI so handled COM/RPC SEH (0x8001010d) isn't logged as a crash.
    install_crash_handlers(args.state_dir, enable_qt=True, enable_faulthandler=(os.name != "nt"))
    app.aboutToQuit.connect(uninstall_crash_handlers)
    saved_theme = str(store.load_settings().get("theme", "light"))
    chosen_theme = args.theme or (saved_theme if saved_theme in PALETTES else "light")

    win = SecureLockerWindow(
        state_root=args.state_dir, initial_target=args.target, theme_name=chosen_theme
    )

    bridge: SingleInstanceBridge | None = None
    if not args.no_single_instance:
        bridge = SingleInstanceBridge()

        def _on_activate(remote_target: str) -> None:
            win._restore_from_tray()
            if remote_target:
                win.set_target_path(remote_target)

        bridge.start(_on_activate)
        app.aboutToQuit.connect(bridge.stop)

    win.show()
    QTimer.singleShot(900, win._maybe_announce_just_updated)
    QTimer.singleShot(1800, win._maybe_run_startup_health_check)
    QTimer.singleShot(2500, win._maybe_auto_check_updates)
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
