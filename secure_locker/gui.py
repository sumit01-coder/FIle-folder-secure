"""Modern PySide6 + QtSvg desktop UI for SecureLocker matching the cloud-vault design."""

from __future__ import annotations

import argparse
from datetime import datetime
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Callable

sys.dont_write_bytecode = True

from PySide6.QtCore import QObject, QRectF, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QColor, QDragEnterEvent, QDropEvent, QFont, QImage, QKeySequence, QPainter, QPen, QPixmap, QShortcut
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
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .constants import (
    APP_NAME,
    CONTAINER_EXT,
    DEFAULT_BACKUP_RETENTION_DAYS,
    MAX_BACKUP_RETENTION_DAYS,
    MIN_BACKUP_RETENTION_DAYS,
    MIN_PASSPHRASE_LEN,
    TOTP_PERIOD,
)
from .crypto_core import assess_passphrase_strength, totp_seconds_remaining
from .icons import render_svg_icon, render_svg_pixmap
from .qr_pure import generate_qr_matrix
from .shortcuts import (
    install_start_menu_shortcut,
    pin_to_desktop,
    sync_runtime_to_appdata,
)
from .theme import FONT_MONO, PALETTES, ThemePalette, build_qss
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


def _format_modified(iso_str: str) -> str:
    if not iso_str:
        return "—"
    try:
        dt = datetime.strptime(iso_str, "%Y-%m-%dT%H:%M:%SZ")
        return dt.strftime("%d %b, %H:%M")
    except ValueError:
        return iso_str[:16]


def _render_qr_pixmap(uri: str, size: int = 160) -> QPixmap:
    """Render pure-Python QR matrix into a crisp QPixmap with white quiet zone."""
    mat = generate_qr_matrix(uri)
    n = len(mat)
    quiet = 2
    total = n + quiet * 2
    cell = max(3, size // total)
    dim = cell * total
    img = QImage(dim, dim, QImage.Format.Format_RGB32)
    img.fill(QColor("#FFFFFF"))
    painter = QPainter(img)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#0F172A"))
    for r, row in enumerate(mat):
        for c, dark in enumerate(row):
            if dark:
                painter.drawRect((c + quiet) * cell, (r + quiet) * cell, cell, cell)
    painter.end()
    return QPixmap.fromImage(img).scaled(
        size, size, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.FastTransformation
    )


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
            self.failed.emit(str(exc))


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
        self.palette: ThemePalette = PALETTES.get(theme_name, PALETTES["light"])
        self._busy = False
        self._target_path = ""
        self._target_kind = "none"
        self._active_nav = "vaults"
        self._pending_pairing: PendingPairing | None = None
        self._pending_recovery: PendingRecovery | None = None
        self._vault_entries: list[dict[str, Any]] = []
        self._deleted_entries: list[dict[str, Any]] = []
        self._snapshot_entries: list[dict[str, Any]] = []
        self._vault_map: dict[str, str] = {}
        self._thread: QThread | None = None
        self._worker: _Worker | None = None
        self._shadows: list[QGraphicsDropShadowEffect] = []

        self.setWindowTitle(f"{APP_NAME} — Quick File & Folder Vault")
        self.setWindowIcon(render_svg_icon("brand_shield", 32))
        self.resize(1160, 700)
        self.setMinimumSize(1020, 635)
        self.setAcceptDrops(True)

        self._build_ui()
        self._setup_shortcuts()
        self._apply_theme()
        self._refresh_vaults()
        self._refresh_activity()

        if initial_target:
            self.set_target_path(initial_target)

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

        outer = QVBoxLayout(root)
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

        row.addStretch(1)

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

        row.addWidget(self.btn_pin_desktop)
        row.addWidget(self.btn_start_menu)
        row.addWidget(self.btn_sync)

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
        self.vault_table.setColumnWidth(4, 112)
        hh.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        self.vault_table.setColumnWidth(5, 34)
        self.vault_table.itemClicked.connect(self._on_table_row_clicked)
        lay.addWidget(self.vault_table, 1)

        # Interactive Quick-Start Step-by-Step Guide (shown when 0 vaults in view)
        self.empty_frame = QFrame()
        self.empty_frame.setObjectName("DropZone")
        ef_lay = QVBoxLayout(self.empty_frame)
        ef_lay.setContentsMargins(24, 20, 24, 20)
        ef_lay.setSpacing(10)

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
            sc_l.setContentsMargins(12, 8, 12, 8)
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

        bar.addWidget(self.btn_tab_deleted)
        bar.addWidget(self.btn_tab_snapshots)
        bar.addWidget(self.backup_search_edit, 1)
        lay.addLayout(bar)

        self.backup_stack = QStackedWidget()

        # Tab 0: Deleted Files Table
        self.deleted_table = QTableWidget(0, 6)
        self.deleted_table.setHorizontalHeaderLabels(
            ["File / Folder Path", "Vault", "Size", "Deletion Reason", "TTL", "Restore"]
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
        self.pair_label_edit.setPlaceholderText("e.g., Project Documents")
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
        self.pair_qr_lbl.setFixedSize(158, 158)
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
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(12)

        title = QLabel("Disaster Recovery")
        title.setObjectName("SectionHeading")
        sub = QLabel(
            "Restore Windows DPAPI auth state and re-pair 2FA using your SLK-REC-... Recovery Key."
        )
        sub.setObjectName("MutedLabel")
        lay.addWidget(title)
        lay.addWidget(sub)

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
        lay.addLayout(r1)

        r2 = QHBoxLayout()
        l2 = QLabel("Recovery key")
        l2.setFixedWidth(120)
        self.rec_key_edit = QLineEdit()
        self.rec_key_edit.setFont(QFont(FONT_MONO, 9))
        self.rec_key_edit.setPlaceholderText("SLK-REC-XXXX-XXXX-...")
        self.rec_key_edit.textChanged.connect(self._update_recovery_validation)
        r2.addWidget(l2)
        r2.addWidget(self.rec_key_edit, 1)
        lay.addLayout(r2)

        r3 = QHBoxLayout()
        l3 = QLabel("Passphrase")
        l3.setFixedWidth(120)
        self.rec_pass_box = _PasswordBox("Master passphrase")
        self.rec_pass_box.edit.textChanged.connect(self._update_recovery_validation)
        r3.addWidget(l3)
        r3.addWidget(self.rec_pass_box, 1)
        lay.addLayout(r3)

        self.rec_val_lbl = QLabel("Select a .vlslock container, recovery key, and passphrase.")
        self.rec_val_lbl.setObjectName("NeutralBadge")
        lay.addWidget(self.rec_val_lbl)

        self.btn_rec_begin = QPushButton("1. Unwrap Key && Generate New 2FA QR")
        self.btn_rec_begin.setObjectName("PrimaryBtn")
        self.btn_rec_begin.setEnabled(False)
        self.btn_rec_begin.clicked.connect(self._on_recover_begin)
        lay.addWidget(self.btn_rec_begin, 0, Qt.AlignmentFlag.AlignLeft)

        qr_row = QHBoxLayout()
        qr_row.setSpacing(16)
        self.rec_qr_lbl = QLabel("New QR")
        self.rec_qr_lbl.setFixedSize(158, 158)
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
        lay.addLayout(qr_row)
        lay.addStretch(1)
        return page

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
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 18, 20, 18)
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

        # Connect persistence signals after all widgets exist
        self.chk_delete_guard.toggled.connect(self._save_protection_settings)
        self.chk_shadow_backup.toggled.connect(self._save_protection_settings)
        self.chk_keep_backup.toggled.connect(self._save_protection_settings)
        self.chk_protect_backups.toggled.connect(self._save_protection_settings)
        self.spin_retention_days.valueChanged.connect(lambda _v: self._save_protection_settings())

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
        row.addWidget(b1)
        row.addWidget(b2)
        row.addWidget(b3)
        row.addStretch(1)
        lay.addLayout(row)
        lay.addStretch(1)
        return page

    def _build_right_inspector(self) -> QWidget:
        col = QWidget()
        col.setFixedWidth(324)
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
        self.action_lock_icon = QLabel()
        a_title = QLabel("Lock / Unlock / Verify")
        a_title.setObjectName("CardTitle")
        self.btn_help = QPushButton()
        self.btn_help.setObjectName("IconBtn")
        self.btn_help.setFixedSize(22, 22)
        self.btn_help.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_help.setToolTip("Open Step-by-Step User Guide")
        self.btn_help.clicked.connect(lambda: self._navigate("guide"))
        a_hdr.addWidget(self.action_lock_icon)
        a_hdr.addWidget(a_title)
        a_hdr.addStretch(1)
        a_hdr.addWidget(self.btn_help)
        a_lay.addLayout(a_hdr)

        r_v = QHBoxLayout()
        lbl_v = QLabel("Vault")
        lbl_v.setFixedWidth(74)
        self.vault_combo = QComboBox()
        self.vault_combo.setPlaceholderText("Pair a vault first...")
        r_v.addWidget(lbl_v)
        r_v.addWidget(self.vault_combo, 1)
        a_lay.addLayout(r_v)

        r_p = QHBoxLayout()
        lbl_p = QLabel("Passphrase")
        lbl_p.setFixedWidth(74)
        self.pass_box = _PasswordBox("Minimum 12 characters")
        self.pass_box.edit.textChanged.connect(self._update_action_controls)
        self.pass_box.edit.returnPressed.connect(self._on_enter_in_action)
        r_p.addWidget(lbl_p)
        r_p.addWidget(self.pass_box, 1)
        a_lay.addLayout(r_p)

        r_m = QHBoxLayout()
        spacer_m = QLabel("")
        spacer_m.setFixedWidth(74)
        self.strength_bar = _StrengthBarWidget()
        self.pass_ready_lbl = QLabel("Min 12 chars")
        self.pass_ready_lbl.setObjectName("MutedLabel")
        r_m.addWidget(spacer_m)
        r_m.addWidget(self.strength_bar, 1)
        r_m.addWidget(self.pass_ready_lbl)
        a_lay.addLayout(r_m)

        r_o = QHBoxLayout()
        lbl_o = QLabel("2FA Code")
        lbl_o.setFixedWidth(74)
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

    def _setup_shortcuts(self) -> None:
        QShortcut(QKeySequence("Ctrl+1"), self, activated=lambda: self._navigate("workspace"))
        QShortcut(QKeySequence("Ctrl+2"), self, activated=lambda: self._navigate("pair"))
        QShortcut(QKeySequence("Ctrl+,"), self, activated=lambda: self._navigate("settings"))
        QShortcut(
            QKeySequence("Ctrl+T"),
            self,
            activated=lambda: self._set_theme(
                "dark" if self.palette.name == "light" else "light"
            ),
        )

    # ---- Drag & Drop on Window ----

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent) -> None:
        urls = event.mimeData().urls()
        if urls:
            local = urls[0].toLocalFile()
            if local:
                self.set_target_path(local)

    # ---- Theme & Icons ----

    def _set_theme(self, name: str) -> None:
        self.palette = PALETTES[name]
        self._apply_theme()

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
        self.btn_pin_desktop.setIcon(render_svg_icon("pin", 14, p.accent_primary))
        self.btn_start_menu.setIcon(render_svg_icon("workspace", 14, p.text_primary))
        self.btn_sync.setIcon(render_svg_icon("refresh", 14, p.text_primary))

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

    def _refresh_vaults(self, select_vault_id: str | None = None) -> None:
        self._vault_entries = self.engine.list_vaults()
        self._snapshot_entries = self.engine.list_backups()
        self._deleted_entries = self.engine.list_deleted_files()
        self._vault_map.clear()

        current_text = self.vault_combo.currentText()
        self.vault_combo.clear()
        target_idx = -1
        needs_rec = 0

        for idx, item in enumerate(self._vault_entries):
            vid = item["vault_id"]
            label = item.get("label") or vid
            dpapi_ok = bool(item.get("dpapi_state_present"))
            if not dpapi_ok:
                needs_rec += 1
            disp = f"{label} ({'Ready' if dpapi_ok else 'Needs Recovery'})"
            # Disambiguate duplicate labels
            if disp in self._vault_map:
                disp = f"{label} [{vid[-6:]}]"
            self._vault_map[disp] = vid
            self.vault_combo.addItem(disp)
            if select_vault_id and vid == select_vault_id:
                target_idx = idx

        if target_idx >= 0:
            self.vault_combo.setCurrentIndex(target_idx)
        elif current_text in self._vault_map:
            self.vault_combo.setCurrentText(current_text)
        elif self.vault_combo.count() > 0:
            self.vault_combo.setCurrentIndex(0)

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
            f"Verified: {_format_modified(latest_ver)}" if latest_ver else "Local DPAPI sealed"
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
            modified = _format_modified(item.get("updated_utc", ""))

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

            # Store vid in hidden item on col 1
            type_str = "Folder" if mode == "folder" else ("File" if mode == "file" else "Vault")
            type_item = QTableWidgetItem(type_str)
            type_item.setData(Qt.ItemDataRole.UserRole, vid)
            self.vault_table.setItem(r_idx, 1, type_item)

            size_str = f"{entry_cnt} items" if (mode == "folder" and entry_cnt) else _format_bytes(size_b)
            self.vault_table.setItem(r_idx, 2, QTableWidgetItem(size_str))
            self.vault_table.setItem(r_idx, 3, QTableWidgetItem(modified))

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
        vid = type_item.data(Qt.ItemDataRole.UserRole)
        entry = next((v for v in self._vault_entries if v["vault_id"] == vid), None)
        if not entry:
            return
        self._select_vault_in_combo(vid)
        candidate = entry.get("container_path") or entry.get("target_path") or ""
        if candidate and Path(candidate).exists():
            self.set_target_path(candidate)
        elif entry.get("backup_exists") and entry.get("backup_path"):
            self.set_target_path(entry["backup_path"])
            self._set_footer(
                f"Original path missing — loaded shadow backup for {entry.get('label', vid)}.",
                tone="busy",
            )

    def _show_row_menu(self, entry: dict[str, Any], anchor: QPushButton) -> None:
        vid = entry["vault_id"]
        menu = QMenu(self)
        act_load = menu.addAction("Load into action panel")
        act_deleted = None
        if int(entry.get("deleted_file_count", 0)) > 0 or entry.get("backup_exists"):
            act_deleted = menu.addAction(
                f"View Deleted Files & Backups ({int(entry.get('deleted_file_count', 0))})"
            )
        act_restore = None
        if entry.get("backup_exists") and entry.get("backup_path"):
            act_restore = menu.addAction("Restore from Shadow Backup")
        fav_label = "Remove from Favorites" if entry.get("favorite") else "Add to Favorites"
        act_fav = menu.addAction(fav_label)
        act_open = menu.addAction("Show in Explorer")

        chosen = menu.exec(anchor.mapToGlobal(anchor.rect().bottomLeft()))
        if chosen == act_load:
            self._select_vault_in_combo(vid)
            cand = entry.get("container_path") or entry.get("target_path") or ""
            if cand and Path(cand).exists():
                self.set_target_path(cand)
            elif entry.get("backup_exists") and entry.get("backup_path"):
                self.set_target_path(entry["backup_path"])
        elif act_deleted is not None and chosen == act_deleted:
            self.backup_search_edit.setText(entry.get("label") or vid)
            self._switch_backup_tab(0)
            self._navigate("backups")
        elif act_restore is not None and chosen == act_restore:
            self._select_vault_in_combo(vid)
            self.set_target_path(entry["backup_path"])
            self.pass_box.edit.setFocus()
            self._set_footer(
                "Shadow backup loaded — enter passphrase + 6-digit 2FA and click Unlock Vault."
            )
        elif chosen == act_fav:
            self.engine.store.set_favorite(vid, not bool(entry.get("favorite")))
            self._refresh_vaults(select_vault_id=vid)
        elif chosen == act_open:
            cand = (
                entry.get("container_path")
                or entry.get("target_path")
                or entry.get("backup_path")
                or ""
            )
            if cand and Path(cand).exists() and os.name == "nt":
                subprocess.Popen(["explorer", "/select,", str(Path(cand).resolve())])

    def _select_vault_in_combo(self, vid: str) -> None:
        for disp, mapped in self._vault_map.items():
            if mapped == vid:
                self.vault_combo.setCurrentText(disp)
                return

    def _refresh_activity(self) -> None:
        items = self.engine.store.load_activity()
        self.activity_table.setRowCount(len(items))
        for idx, row in enumerate(items):
            self.activity_table.setRowHeight(idx, 32)
            self.activity_table.setItem(
                idx, 0, QTableWidgetItem(_format_modified(row.get("timestamp", "")))
            )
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
                self._select_vault_in_combo(info["vault_id"])
            except Exception:
                pass
        elif p.is_file():
            self._target_kind = "file"
            self.drop_badge.setText("Single File")
            self.drop_badge.setObjectName("NeutralBadge")
            matched = self.engine.store.find_vault_for_path(p)
            if matched:
                self._select_vault_in_combo(matched)
        elif p.is_dir():
            self._target_kind = "folder"
            self.drop_badge.setText("Folder")
            self.drop_badge.setObjectName("NeutralBadge")
            matched = self.engine.store.find_vault_for_path(p)
            if matched:
                self._select_vault_in_combo(matched)
            if not self.pair_label_edit.text().strip():
                self.pair_label_edit.setText(p.name or str(p))
        else:
            self._target_kind = "none"
            self.drop_badge.setText("Not Found")
            self.drop_badge.setObjectName("AmberBadge")

        self.drop_badge.style().unpolish(self.drop_badge)
        self.drop_badge.style().polish(self.drop_badge)
        self._update_action_controls()

    def clear_target(self) -> None:
        self._target_path = ""
        self._target_kind = "none"
        self.drop_label.setText("Drop files or folders here, or choose a target")
        self.drop_badge.hide()
        self.btn_clear_target.hide()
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
        self.btn_verify.setEnabled(not self._busy and is_container and pw_ok and otp_ok)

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

    def _on_tick(self) -> None:
        self.totp_ring.set_remaining(totp_seconds_remaining())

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
        dot_color = {"ok": "#22C55E", "busy": "#F59E0B", "error": "#EF4444"}.get(tone, "#22C55E")
        self.footer_status.setText(f"●  {text}")
        self.footer_status.setStyleSheet(
            f"font-size: 11.5px; font-weight: 500; color: {self.palette.text_secondary};"
        )
        if tone == "error":
            self.footer_status.setStyleSheet("font-size: 11.5px; font-weight: 600; color: #DC2626;")

    # ---- Background Thread Execution ----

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

        self._worker.finished.connect(_ok)
        self._worker.failed.connect(_err)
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

        del_rows = [
            d
            for d in self._deleted_entries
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

        self.btn_tab_deleted.setText(f"Deleted Files ({len(del_rows)})")
        self.btn_tab_snapshots.setText(f"15-Day Snapshots ({len(snap_rows)})")

        # Populate Deleted Files Table
        self.deleted_table.setRowCount(0)
        self.deleted_table.setRowCount(len(del_rows))
        for idx, d in enumerate(del_rows):
            self.deleted_table.setRowHeight(idx, 40)
            path_item = QTableWidgetItem(str(d.get("rel_path", "")))
            path_item.setFlags(path_item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            path_item.setCheckState(Qt.CheckState.Unchecked)
            path_item.setToolTip(str(d.get("original_path", "")))
            path_item.setData(Qt.ItemDataRole.UserRole, d)
            self.deleted_table.setItem(idx, 0, path_item)
            self.deleted_table.setItem(idx, 1, QTableWidgetItem(str(d.get("label", d["vault_id"]))))
            self.deleted_table.setItem(
                idx, 2, QTableWidgetItem(_format_bytes(int(d.get("size_bytes", 0))))
            )
            reason_item = QTableWidgetItem(str(d.get("reason", "Deleted")))
            reason_item.setForeground(QColor(p.amber_pill_fg))
            self.deleted_table.setItem(idx, 3, reason_item)
            days_left = int(d.get("days_remaining", 0))
            ttl_item = QTableWidgetItem(f"{days_left}d left")
            ttl_item.setForeground(QColor(p.green_pill_fg if days_left > 3 else p.amber_pill_fg))
            self.deleted_table.setItem(idx, 4, ttl_item)

            btn_rest = QPushButton("Restore")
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
            self.snapshots_table.setItem(
                idx, 1, QTableWidgetItem(_format_modified(str(s.get("created_utc", ""))))
            )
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
        creds = self._prompt_auth_dialog(
            "Restore Deleted File",
            f"Restore '{entry['rel_path']}' from encrypted 15-day backup snapshot "
            f"({entry.get('days_remaining', 0)}d left)?",
        )
        if not creds:
            return
        pw, otp = creds
        vid = str(entry["vault_id"])
        snap_id = str(entry["snapshot_id"])
        only = [str(entry["rel_path"])]

        def _do():
            return self.engine.restore_from_backup(
                vid, passphrase=pw, otp_code=otp, snapshot_id=snap_id, only_paths=only
            )

        def _done(res: dict[str, Any]) -> None:
            self._refresh_vaults(select_vault_id=vid)
            self._refresh_activity()
            self._set_footer(f"Restored '{entry['rel_path']}' to {res['restored_path']}.")
            QMessageBox.information(
                self,
                APP_NAME,
                f"Restored '{entry['rel_path']}' (100% verified)!\n\nDestination: {res['restored_path']}",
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
            self._refresh_vaults(select_vault_id=vid)
            self._refresh_activity()
            self._set_footer(f"Restored {len(paths)} deleted file(s) to {res['restored_path']}.")
            QMessageBox.information(
                self,
                APP_NAME,
                f"Restored {len(paths)} deleted file(s)!\n\nDestination: {res['restored_path']}",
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
        snap_id = str(rec["snapshot_id"])

        def _do():
            return self.engine.restore_from_backup(
                vid, passphrase=pw, otp_code=otp, snapshot_id=snap_id
            )

        def _done(res: dict[str, Any]) -> None:
            self._refresh_vaults(select_vault_id=vid)
            self._refresh_activity()
            self._set_footer(f"100% restored to {res['restored_path']}.")
            QMessageBox.information(
                self, APP_NAME, f"Full vault restored (100% verified)!\n\nDestination: {res['restored_path']}"
            )

        self._run_bg(_do, _done, "Verifying 2FA, AES-256-GCM tags, and restoring snapshot...")

    def _on_purge_snapshot(self, rec: dict[str, Any]) -> None:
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

    def _save_protection_settings(self) -> None:
        self.engine.store.save_settings(
            {
                "enable_delete_guard": self.chk_delete_guard.isChecked(),
                "enable_shadow_backup": self.chk_shadow_backup.isChecked(),
                "keep_backup_after_unlock": self.chk_keep_backup.isChecked(),
                "protect_backup_snapshots": self.chk_protect_backups.isChecked(),
                "backup_retention_days": int(self.spin_retention_days.value()),
                "secondary_backup_dir": self.mirror_dir_edit.text().strip(),
            }
        )
        self._set_footer("Saved protection & 15-day backup settings.")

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
            self._refresh_vaults(select_vault_id=res["vault_id"])
            self._refresh_activity()
            guard_note = "Delete-Guard ON" if res.get("delete_guard") else "Delete-Guard OFF"
            backup_note = "Shadow Backup Saved" if res.get("backup_path") else "No Backup"
            self._set_footer(
                f"Locked {res['entry_count']} entries • {guard_note} • {backup_note}."
            )
            QMessageBox.information(
                self,
                APP_NAME,
                f"Sealed and verified!\n\nContainer: {res['container_path']}\n"
                f"Entries: {res['entry_count']}\nSHA-256: {res['manifest_sha256'][:16]}...\n"
                f"Protection: {guard_note} | {backup_note}",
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
            self._refresh_vaults(select_vault_id=res["vault_id"])
            self._refresh_activity()
            self._set_footer(f"Unlocked to {res['restored_path']}.")
            QMessageBox.information(
                self,
                APP_NAME,
                f"Unlocked successfully!\n\nRestored: {res['restored_path']}\nEntries: {res['entry_count']}",
            )

        self._run_bg(_do, _done, "Verifying 2FA + passphrase and restoring files...")

    def _on_verify(self) -> None:
        container = self._target_path
        pw = self.pass_box.edit.text()
        otp = self.otp_edit.text().strip()

        def _do():
            return self.engine.verify(container, passphrase=pw, otp_code=otp)

        def _done(res: dict[str, Any]) -> None:
            self.otp_edit.clear()
            self._refresh_vaults(select_vault_id=res["vault_id"])
            self._refresh_activity()
            self._set_footer(
                f"Verified {res['chunk_count']} chunks • SHA-256 {res['manifest_sha256'][:12]}..."
            )
            QMessageBox.information(
                self,
                APP_NAME,
                f"Container integrity 100% verified!\n\nEntries: {res['entry_count']}\n"
                f"Chunks: {res['chunk_count']}\nSHA-256: {res['manifest_sha256']}",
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
            self.pair_qr_lbl.setPixmap(_render_qr_pixmap(pending.otpauth_uri, 152))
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
            self.rec_qr_lbl.setPixmap(_render_qr_pixmap(pending.otpauth_uri, 152))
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

    def _on_pin_desktop(self) -> None:
        try:
            lnk = pin_to_desktop(self.engine.store.root)
            self._set_footer(f"Pinned shortcut to Desktop: {lnk}")
            QMessageBox.information(self, APP_NAME, f"Desktop shortcut created:\n{lnk}")
        except Exception as exc:
            QMessageBox.critical(self, APP_NAME, str(exc))

    def _on_add_start_menu(self) -> None:
        try:
            lnk = install_start_menu_shortcut(self.engine.store.root)
            self._set_footer(f"Created Start Menu shortcut: {lnk}")
            QMessageBox.information(self, APP_NAME, f"Start Menu shortcut created:\n{lnk}")
        except Exception as exc:
            QMessageBox.critical(self, APP_NAME, str(exc))

    def _on_sync_app(self) -> None:
        try:
            app_dir = sync_runtime_to_appdata(self.engine.store.root)
            self._set_footer(f"Synced app runtime to {app_dir}")
            QMessageBox.information(self, APP_NAME, f"Runtime synced to:\n{app_dir}")
        except Exception as exc:
            QMessageBox.critical(self, APP_NAME, str(exc))


# Alias for backward compatibility in imports
SecureLockerApp = SecureLockerWindow


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secure-locker-gui", add_help=True)
    parser.add_argument(
        "--target", default=None, help="Pre-populate target file, folder, or .vlslock."
    )
    parser.add_argument(
        "--state-dir", default=None, help="Override SecureLocker state directory."
    )
    parser.add_argument(
        "--theme", choices=("light", "dark"), default="light", help="Initial UI color theme."
    )
    args = parser.parse_args(argv)

    app = QApplication.instance() or QApplication(sys.argv)
    win = SecureLockerWindow(
        state_root=args.state_dir, initial_target=args.target, theme_name=args.theme
    )
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
