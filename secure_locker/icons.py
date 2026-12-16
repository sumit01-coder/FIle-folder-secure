"""Crisp Lucide-style open-source SVG vector icons rendered via PySide6.QtSvg."""

from __future__ import annotations

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QRectF, Qt
from PySide6.QtGui import QIcon, QImage, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
import struct
import sys
from pathlib import Path

# Open-source Lucide-compatible 24x24 SVG paths (stroke-based & multi-color brand glyphs)
_SVG_TEMPLATES: dict[str, str] = {
    "brand_shield": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36">
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#2575FC"/>
      <stop offset="100%" stop-color="#155EEF"/>
    </linearGradient>
  </defs>
  <path d="M18 3L31 7.8V16.8C31 24.8 25.4 30.8 18 33.4C10.6 30.8 5 24.8 5 16.8V7.8L18 3Z" fill="url(#bg)"/>
  <rect x="12.5" y="16.5" width="11" height="8.5" rx="2" fill="#FFFFFF"/>
  <path d="M14.5 16.5V13.8C14.5 11.8 16.1 10.3 18 10.3C19.9 10.3 21.5 11.8 21.5 13.8V16.5" fill="none" stroke="#FFFFFF" stroke-width="2.1" stroke-linecap="round"/>
  <circle cx="18" cy="20.6" r="1.2" fill="#155EEF"/>
</svg>""",
    "shield_check_green": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <path d="M12 2.5L20 5.5V11.5C20 16.8 16.6 20.6 12 22.3C7.4 20.6 4 16.8 4 11.5V5.5L12 2.5Z" fill="#22C55E"/>
  <path d="M8.7 12.3L10.9 14.5L15.6 9.8" fill="none" stroke="#FFFFFF" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>
</svg>""",
    "shield_check_soft": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <path d="M12 2.5L20 5.5V11.5C20 16.8 16.6 20.6 12 22.3C7.4 20.6 4 16.8 4 11.5V5.5L12 2.5Z" fill="#DCFCE7" stroke="#22C55E" stroke-width="1.5"/>
  <path d="M8.7 12.3L10.9 14.5L15.6 9.8" fill="none" stroke="#16A34A" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
</svg>""",
    "folder_blue": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <path d="M3 6.5C3 5.4 3.9 4.5 5 4.5H9.3L11.2 6.8H19C20.1 6.8 21 7.7 21 8.8V17.5C21 18.6 20.1 19.5 19 19.5H5C3.9 19.5 3 18.6 3 17.5V6.5Z" fill="#2563EB"/>
  <path d="M3 9.2H21V17.5C21 18.6 20.1 19.5 19 19.5H5C3.9 19.5 3 18.6 3 17.5V9.2Z" fill="#3B82F6"/>
</svg>""",
    "folder_yellow": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <path d="M3 6.5C3 5.4 3.9 4.5 5 4.5H9.3L11.2 6.8H19C20.1 6.8 21 7.7 21 8.8V17.5C21 18.6 20.1 19.5 19 19.5H5C3.9 19.5 3 18.6 3 17.5V6.5Z" fill="#F59E0B"/>
  <path d="M3 9.4H21V17.5C21 18.6 20.1 19.5 19 19.5H5C3.9 19.5 3 18.6 3 17.5V9.4Z" fill="#FBBF24"/>
</svg>""",
    "file_pdf": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <path d="M6 3H14.5L19 7.5V19.5C19 20.3 18.3 21 17.5 21H6.5C5.7 21 5 20.3 5 19.5V4.5C5 3.7 5.7 3 6.5 3Z" fill="#EF4444"/>
  <path d="M14.5 3V7.5H19" fill="#FCA5A5"/>
  <rect x="7" y="12.2" width="10" height="5" rx="1" fill="#FFFFFF" opacity="0.92"/>
</svg>""",
    "file_doc": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <path d="M6 3H14.5L19 7.5V19.5C19 20.3 18.3 21 17.5 21H6.5C5.7 21 5 20.3 5 19.5V4.5C5 3.7 5.7 3 6.5 3Z" fill="#2563EB"/>
  <path d="M14.5 3V7.5H19" fill="#93C5FD"/>
  <path d="M8.2 12.5H15.8M8.2 15.5H13.5" stroke="#FFFFFF" stroke-width="1.6" stroke-linecap="round"/>
</svg>""",
    "file_vault": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <path d="M6 3H14.5L19 7.5V19.5C19 20.3 18.3 21 17.5 21H6.5C5.7 21 5 20.3 5 19.5V4.5C5 3.7 5.7 3 6.5 3Z" fill="#0D9488"/>
  <path d="M14.5 3V7.5H19" fill="#5EEAD4"/>
  <rect x="9.5" y="13.2" width="5" height="4" rx="0.8" fill="#FFFFFF"/>
  <path d="M10.5 13.2V12C10.5 11.2 11.2 10.6 12 10.6C12.8 10.6 13.5 11.2 13.5 12V13.2" fill="none" stroke="#FFFFFF" stroke-width="1.2"/>
</svg>""",
    "workspace": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <rect x="3" y="3" width="7" height="7" rx="1.5"/>
  <rect x="14" y="3" width="7" height="7" rx="1.5"/>
  <rect x="3" y="14" width="7" height="7" rx="1.5"/>
  <rect x="14" y="14" width="7" height="7" rx="1.5"/>
</svg>""",
    "lock": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <rect x="5" y="11" width="14" height="10" rx="2"/>
  <path d="M8 11V7a4 4 0 0 1 8 0v4"/>
</svg>""",
    "unlock": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <rect x="5" y="11" width="14" height="10" rx="2"/>
  <path d="M8 11V7a4 4 0 0 1 7.7-1.5"/>
</svg>""",
    "clock": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <circle cx="12" cy="12" r="9"/>
  <polyline points="12 7 12 12 15.5 14"/>
</svg>""",
    "star": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <polygon points="12 3 14.9 8.9 21.4 9.8 16.7 14.4 17.8 20.9 12 17.8 6.2 20.9 7.3 14.4 2.6 9.8 9.1 8.9 12 3"/>
</svg>""",
    "star_filled": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="#F59E0B" stroke="#F59E0B" stroke-width="1.5" stroke-linejoin="round">
  <polygon points="12 3 14.9 8.9 21.4 9.8 16.7 14.4 17.8 20.9 12 17.8 6.2 20.9 7.3 14.4 2.6 9.8 9.1 8.9 12 3"/>
</svg>""",
    "shield": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M12 3l7.5 3v5.5c0 4.8-3.2 8.2-7.5 9.7-4.3-1.5-7.5-4.9-7.5-9.7V6L12 3z"/>
</svg>""",
    "shield_check": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M12 3l7.5 3v5.5c0 4.8-3.2 8.2-7.5 9.7-4.3-1.5-7.5-4.9-7.5-9.7V6L12 3z"/>
  <path d="M9 12.2l2 2 4-4"/>
</svg>""",
    "activity": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/>
  <circle cx="4" cy="6" r="1" fill="{color}"/><circle cx="4" cy="12" r="1" fill="{color}"/><circle cx="4" cy="18" r="1" fill="{color}"/>
</svg>""",
    "settings": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <circle cx="12" cy="12" r="3"/>
  <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>
</svg>""",
    "pin": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M12 17v5"/><path d="M9 10.8V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v5.8l2 2.2v2H7v-2l2-2.2z"/>
</svg>""",
    "refresh": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/>
  <path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/>
</svg>""",
    "sun": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="{color}" stroke="{color}" stroke-width="2" stroke-linecap="round">
  <circle cx="12" cy="12" r="4"/>
  <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>
</svg>""",
    "moon": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="{color}" stroke="{color}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
  <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>
</svg>""",
    "file": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>
</svg>""",
    "folder_plus": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9l-2-2H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2z"/>
  <line x1="12" y1="10" x2="12" y2="16"/><line x1="9" y1="13" x2="15" y2="13"/>
</svg>""",
    "folder_lock": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M10 20H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h4.2l2 2H20a2 2 0 0 1 2 2v2"/>
  <rect x="14" y="14" width="8" height="6" rx="1.2"/><path d="M16 14v-1.5a2 2 0 0 1 4 0V14"/>
</svg>""",
    "search": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
</svg>""",
    "eye": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7-11-7-11-7z"/><circle cx="12" cy="12" r="3"/>
</svg>""",
    "eye_off": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M17.9 17.9A10.9 10.9 0 0 1 12 19c-7 0-11-7-11-7a18.5 18.5 0 0 1 5.1-5.9"/>
  <path d="M9.9 4.2A10.4 10.4 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.2 3.2"/>
  <line x1="1" y1="1" x2="23" y2="23"/>
</svg>""",
    "check": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round">
  <polyline points="20 6 9 17 4 12"/>
</svg>""",
    "plus": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round">
  <line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>
</svg>""",
    "help": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <circle cx="12" cy="12" r="9"/><path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/>
</svg>""",
    "more": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="{color}">
  <circle cx="12" cy="5" r="1.7"/><circle cx="12" cy="12" r="1.7"/><circle cx="12" cy="19" r="1.7"/>
</svg>""",
    "history": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 2"/>
</svg>""",
    "copy": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>
</svg>""",
    "book_open": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"/>
  <path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"/>
</svg>""",
    "bell": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/>
  <path d="M13.73 21a2 2 0 0 1-3.46 0"/>
</svg>""",
    "download": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
  <polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>
</svg>""",
    "alert_triangle": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
  <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
</svg>""",
    "info": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>
</svg>""",
    "clock": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 13.5"/>
</svg>""",
    "key_round": """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <circle cx="7.5" cy="15.5" r="4.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>
</svg>""",
}


def render_svg_pixmap(name: str, size: int = 20, color: str = "#334155", dpr: float = 2.0) -> QPixmap:
    """Render an inline SVG at HiDPI resolution into a crisp QPixmap."""
    svg_src = _SVG_TEMPLATES[name].replace("{color}", color)
    renderer = QSvgRenderer(QByteArray(svg_src.encode("utf-8")))
    px_size = max(1, int(round(size * dpr)))
    pixmap = QPixmap(px_size, px_size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    renderer.render(painter, QRectF(0, 0, px_size, px_size))
    painter.end()
    pixmap.setDevicePixelRatio(dpr)
    return pixmap


def render_svg_icon(name: str, size: int = 18, color: str = "#334155") -> QIcon:
    """Create a QIcon backed by crisp HiDPI SVG pixmaps."""
    icon = QIcon()
    icon.addPixmap(render_svg_pixmap(name, size=size, color=color, dpr=2.0))
    return icon


def render_app_icon(icon_name: str = "brand_shield") -> QIcon:
    """Create a multi-resolution QIcon (16..256px) for Windows titlebar, Taskbar & tray."""
    icon = QIcon()
    for sz in (16, 24, 32, 48, 64, 128, 256):
        icon.addPixmap(render_svg_pixmap(icon_name, size=sz, dpr=1.0))
    return icon


def resolve_asset_path(filename: str, app_dir: Path | None = None) -> Path | None:
    """Locate a bundled asset across source, AppData synced, and PyInstaller _internal layouts."""
    candidates: list[Path] = []
    if app_dir is not None:
        base = Path(app_dir)
        candidates.extend(
            [
                base / filename,
                base / "_internal" / "secure_locker" / "assets" / filename,
                base / "secure_locker" / "assets" / filename,
                base / "assets" / filename,
            ]
        )
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        candidates.extend(
            [
                exe_dir / filename,
                exe_dir / "_internal" / filename,
                exe_dir / "_internal" / "secure_locker" / "assets" / filename,
            ]
        )
    candidates.append(Path(__file__).resolve().parent / "assets" / filename)
    candidates.append(Path(__file__).resolve().parent.parent / filename)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def resolve_ico_path(app_dir: Path | None = None) -> Path | None:
    """Locate bundled securelocker.ico across source, AppData synced, and PyInstaller _internal layouts."""
    return resolve_asset_path("securelocker.ico", app_dir=app_dir)


def _encode_dib_bmp_frame(img: QImage, sz: int) -> bytes:
    """Encode a square QImage as a 32-bit BI_RGB DIB frame (bottom-up BGRA + 1-bpp AND mask)."""
    argb = img.convertToFormat(QImage.Format.Format_ARGB32)
    bpl = argb.bytesPerLine()
    raw = memoryview(argb.constBits())[: bpl * sz]
    row_bytes = sz * 4
    xor_buf = bytearray(sz * row_bytes)
    for out_y in range(sz):
        src_y = sz - 1 - out_y
        src_off = src_y * bpl
        dst_off = out_y * row_bytes
        xor_buf[dst_off : dst_off + row_bytes] = raw[src_off : src_off + row_bytes]

    # 1-bpp AND mask (padded to 32-bit DWORD boundaries per scanline; 0 = use 8-bit alpha)
    and_stride = ((sz + 31) // 32) * 4
    and_buf = bytes(and_stride * sz)
    info_hdr = struct.pack(
        "<IIIHHIIIIII",
        40,  # biSize (BITMAPINFOHEADER)
        sz,  # biWidth
        sz * 2,  # biHeight (XOR + AND masks combined)
        1,  # biPlanes
        32,  # biBitCount
        0,  # biCompression (BI_RGB)
        len(xor_buf) + len(and_buf),  # biSizeImage
        0,
        0,
        0,
        0,
    )
    return info_hdr + bytes(xor_buf) + and_buf


def generate_multi_res_ico(
    out_path: Path,
    icon_name: str = "brand_shield",
    sizes: tuple[int, ...] = (16, 24, 32, 48, 64, 128, 256),
) -> Path:
    """Render SVG brand glyph into a Windows multi-size .ico (32-bit DIB for <=128, PNG for 256)."""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    frames: list[tuple[int, bytes]] = []
    for sz in sizes:
        pix = render_svg_pixmap(icon_name, size=sz, dpr=1.0)
        if sz >= 256:
            qbuf = QBuffer()
            qbuf.open(QIODevice.OpenModeFlag.WriteOnly)
            pix.save(qbuf, "PNG")
            data = bytes(qbuf.data())
            qbuf.close()
        else:
            data = _encode_dib_bmp_frame(pix.toImage(), sz)
        frames.append((sz, data))

    header = struct.pack("<HHH", 0, 1, len(frames))
    offset = 6 + 16 * len(frames)
    entries = bytearray()
    payload = bytearray()
    for sz, blob in frames:
        dim = 0 if sz >= 256 else sz
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(blob), offset)
        payload += blob
        offset += len(blob)

    tmp = out_path.with_name(f".{out_path.name}.tmp")
    tmp.write_bytes(bytes(header) + bytes(entries) + bytes(payload))
    tmp.replace(out_path)
    return out_path
