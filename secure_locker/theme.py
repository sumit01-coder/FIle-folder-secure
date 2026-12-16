"""Design tokens and Qt QSS stylesheets for SecureLocker (Airy Light Vault + Dark Obsidian)."""

from __future__ import annotations

from dataclasses import dataclass

FONT_UI = "Segoe UI"
FONT_MONO = "Cascadia Mono"


@dataclass(frozen=True)
class ThemePalette:
    name: str
    bg_gradient_top: str
    bg_gradient_bot: str
    bg_card: str
    bg_card_alt: str
    bg_input: str
    bg_dropzone: str
    bg_dropzone_active: str
    border_subtle: str
    border_strong: str
    border_focus: str
    text_primary: str
    text_secondary: str
    text_muted: str
    text_on_accent: str
    accent_primary: str
    accent_primary_hover: str
    accent_soft_bg: str
    accent_soft_fg: str
    green_pill_bg: str
    green_pill_fg: str
    amber_pill_bg: str
    amber_pill_fg: str
    red_pill_bg: str
    red_pill_fg: str
    icon_muted: str
    shadow_rgba: tuple[int, int, int, int]


LIGHT_VAULT_PALETTE = ThemePalette(
    name="light",
    bg_gradient_top="#F3F7FE",
    bg_gradient_bot="#EBF2FC",
    bg_card="#FFFFFF",
    bg_card_alt="#F8FAFE",
    bg_input="#FFFFFF",
    bg_dropzone="#F9FBFF",
    bg_dropzone_active="#EFF6FF",
    border_subtle="#E2E9F5",
    border_strong="#CBD6E8",
    border_focus="#2563EB",
    text_primary="#0F172A",
    text_secondary="#334155",
    text_muted="#64748B",
    text_on_accent="#FFFFFF",
    accent_primary="#1668E3",
    accent_primary_hover="#1458C4",
    accent_soft_bg="#EFF6FF",
    accent_soft_fg="#1D4ED8",
    green_pill_bg="#DCFCE7",
    green_pill_fg="#15803D",
    amber_pill_bg="#FEF3C7",
    amber_pill_fg="#B45309",
    red_pill_bg="#FEE2E2",
    red_pill_fg="#B91C1C",
    icon_muted="#475569",
    shadow_rgba=(15, 35, 80, 18),
)

DARK_VAULT_PALETTE = ThemePalette(
    name="dark",
    bg_gradient_top="#0D111A",
    bg_gradient_bot="#111827",
    bg_card="#161D2B",
    bg_card_alt="#1D2638",
    bg_input="#111722",
    bg_dropzone="#141B29",
    bg_dropzone_active="#1B2844",
    border_subtle="#242E42",
    border_strong="#32405A",
    border_focus="#3B82F6",
    text_primary="#F1F5F9",
    text_secondary="#CBD5E1",
    text_muted="#94A3B8",
    text_on_accent="#FFFFFF",
    accent_primary="#2563EB",
    accent_primary_hover="#3B82F6",
    accent_soft_bg="#172554",
    accent_soft_fg="#93C5FD",
    green_pill_bg="#052E16",
    green_pill_fg="#4ADE80",
    amber_pill_bg="#422006",
    amber_pill_fg="#FBBF24",
    red_pill_bg="#450A0A",
    red_pill_fg="#FCA5A5",
    icon_muted="#94A3B8",
    shadow_rgba=(0, 0, 0, 75),
)

PALETTES: dict[str, ThemePalette] = {
    "light": LIGHT_VAULT_PALETTE,
    "dark": DARK_VAULT_PALETTE,
}


def build_qss(p: ThemePalette) -> str:
    """Build cohesive QSS stylesheet matching the frosted rounded cloud-vault UI."""
    from .icons import resolve_asset_path

    chk_path = resolve_asset_path("checkbox_check.svg")
    up_path = resolve_asset_path("chevron_up.svg")
    down_path = resolve_asset_path("chevron_down.svg")
    chk_rule = f'image: url("{chk_path.as_posix()}");' if chk_path is not None else ""
    up_rule = f'image: url("{up_path.as_posix()}");' if up_path is not None else ""
    down_rule = f'image: url("{down_path.as_posix()}");' if down_path is not None else ""
    return f"""
QWidget {{
    font-family: "{FONT_UI}";
    color: {p.text_primary};
}}
QMainWindow, QWidget#CentralRoot {{
    background: qlineargradient(
        x1:0, y1:0, x2:0, y2:1,
        stop:0 {p.bg_gradient_top},
        stop:1 {p.bg_gradient_bot}
    );
}}
QFrame#SurfaceCard {{
    background-color: {p.bg_card};
    border: 1px solid {p.border_subtle};
    border-radius: 14px;
}}
QFrame#StatusFooterCard {{
    background-color: {p.bg_card};
    border: 1px solid {p.border_subtle};
    border-radius: 12px;
}}
QFrame#DropZone {{
    background-color: {p.bg_dropzone};
    border: 1.5px dashed {p.border_strong};
    border-radius: 12px;
}}
QFrame#DropZone[dragActive="true"] {{
    background-color: {p.bg_dropzone_active};
    border: 1.5px dashed {p.accent_primary};
}}
QFrame#InputBox {{
    background-color: {p.bg_input};
    border: 1px solid {p.border_strong};
    border-radius: 9px;
}}
QFrame#InputBox[focused="true"] {{
    border: 1.5px solid {p.border_focus};
}}
QFrame#ThemeTrack {{
    background-color: {p.bg_card_alt};
    border: 1px solid {p.border_subtle};
    border-radius: 15px;
}}
QLabel {{
    background: transparent;
}}
QLabel#BrandTitle {{
    font-size: 17px;
    font-weight: 700;
    color: {p.text_primary};
}}
QLabel#BrandSubtitle {{
    font-size: 11px;
    color: {p.text_muted};
}}
QLabel#SectionHeading {{
    font-size: 15px;
    font-weight: 700;
    color: {p.text_primary};
}}
QLabel#CardTitle {{
    font-size: 13px;
    font-weight: 700;
    color: {p.text_primary};
}}
QLabel#MutedLabel {{
    font-size: 11px;
    color: {p.text_muted};
}}
QLabel#SidebarGroupLabel {{
    font-size: 11px;
    font-weight: 700;
    color: {p.text_muted};
    padding: 4px 10px 2px 10px;
}}
QLabel#CryptoPill {{
    background-color: {p.bg_card};
    border: 1px solid {p.border_subtle};
    border-radius: 15px;
    padding: 5px 12px;
    font-size: 11px;
    font-weight: 600;
    color: {p.text_secondary};
}}
QLabel#GreenBadge {{
    background-color: {p.green_pill_bg};
    color: {p.green_pill_fg};
    border-radius: 10px;
    padding: 3px 9px;
    font-size: 11px;
    font-weight: 600;
}}
QLabel#AmberBadge {{
    background-color: {p.amber_pill_bg};
    color: {p.amber_pill_fg};
    border-radius: 10px;
    padding: 3px 9px;
    font-size: 11px;
    font-weight: 600;
}}
QLabel#NeutralBadge {{
    background-color: {p.bg_card_alt};
    color: {p.text_secondary};
    border: 1px solid {p.border_subtle};
    border-radius: 10px;
    padding: 3px 9px;
    font-size: 11px;
    font-weight: 600;
}}
QPushButton#HeaderPillBtn {{
    background-color: {p.bg_card};
    border: 1px solid {p.border_subtle};
    border-radius: 9px;
    padding: 6px 12px;
    font-size: 12px;
    font-weight: 600;
    color: {p.text_primary};
}}
QPushButton#HeaderPillBtn:hover {{
    background-color: {p.bg_card_alt};
    border-color: {p.border_strong};
}}
QPushButton#ThemeIconBtn {{
    background: transparent;
    border: none;
    border-radius: 12px;
    padding: 3px;
}}
QPushButton#ThemeIconBtn[active="true"] {{
    background-color: {p.bg_card};
    border: 1px solid {p.border_subtle};
}}
QPushButton#PrimaryBtn {{
    background-color: {p.accent_primary};
    color: {p.text_on_accent};
    border: none;
    border-radius: 9px;
    padding: 8px 15px;
    font-size: 12px;
    font-weight: 600;
}}
QPushButton#PrimaryBtn:hover {{
    background-color: {p.accent_primary_hover};
}}
QPushButton#PrimaryBtn:disabled {{
    background-color: {p.border_subtle};
    color: {p.text_muted};
}}
QPushButton#SecondaryBtn {{
    background-color: {p.bg_card};
    color: {p.text_primary};
    border: 1px solid {p.border_strong};
    border-radius: 9px;
    padding: 7px 14px;
    font-size: 12px;
    font-weight: 600;
}}
QPushButton#SecondaryBtn:hover {{
    background-color: {p.bg_card_alt};
}}
QPushButton#SecondaryBtn:disabled {{
    color: {p.text_muted};
    border-color: {p.border_subtle};
}}
QPushButton#SmallPillBtn {{
    background-color: {p.bg_card_alt};
    color: {p.text_primary};
    border: 1px solid {p.border_subtle};
    border-radius: 8px;
    padding: 5px 11px;
    font-size: 11px;
    font-weight: 600;
}}
QPushButton#SmallPillBtn:hover {{
    background-color: {p.accent_soft_bg};
    color: {p.accent_soft_fg};
    border-color: {p.border_strong};
}}
QPushButton#IconBtn {{
    background: transparent;
    border: none;
    border-radius: 6px;
    padding: 2px;
}}
QPushButton#IconBtn:hover {{
    background-color: {p.bg_card_alt};
}}
QPushButton#NavItemBtn {{
    background: transparent;
    border: none;
    border-radius: 10px;
    padding: 8px 10px;
    text-align: left;
    font-size: 12.5px;
    font-weight: 600;
    color: {p.text_secondary};
}}
QPushButton#NavItemBtn:hover {{
    background-color: {p.bg_card};
    color: {p.text_primary};
}}
QPushButton#NavItemBtn[active="true"] {{
    background-color: {p.accent_primary};
    color: {p.text_on_accent};
}}
QLineEdit {{
    background-color: {p.bg_input};
    border: 1px solid {p.border_strong};
    border-radius: 9px;
    padding: 7px 10px;
    font-size: 12px;
    color: {p.text_primary};
    selection-background-color: {p.accent_primary};
    selection-color: {p.text_on_accent};
}}
QLineEdit:focus {{
    border: 1.5px solid {p.border_focus};
}}
QLineEdit#InnerLineEdit {{
    background: transparent;
    border: none;
    padding: 6px 8px;
}}
QComboBox {{
    background-color: {p.bg_input};
    border: 1px solid {p.border_strong};
    border-radius: 9px;
    padding: 6px 26px 6px 10px;
    min-height: 20px;
    font-size: 12px;
    color: {p.text_primary};
}}
QComboBox:focus {{
    border: 1.5px solid {p.border_focus};
}}
QComboBox::drop-down {{
    border: none;
    width: 24px;
}}
QComboBox::down-arrow {{
    width: 11px;
    height: 11px;
    {down_rule}
}}
QComboBox QAbstractItemView {{
    background-color: {p.bg_card};
    border: 1px solid {p.border_strong};
    selection-background-color: {p.accent_soft_bg};
    selection-color: {p.text_primary};
}}
QCheckBox {{
    font-size: 12px;
    color: {p.text_secondary};
    spacing: 9px;
    padding: 2px 0px;
}}
QCheckBox::indicator {{
    width: 17px;
    height: 17px;
    border-radius: 5px;
    border: 1.5px solid {p.border_strong};
    background-color: {p.bg_input};
}}
QCheckBox::indicator:hover {{
    border-color: {p.accent_primary};
}}
QCheckBox::indicator:checked {{
    background-color: {p.accent_primary};
    border-color: {p.accent_primary};
    {chk_rule}
}}
QCheckBox::indicator:checked:hover {{
    background-color: {p.accent_primary_hover};
    border-color: {p.accent_primary_hover};
    {chk_rule}
}}
QSpinBox {{
    background-color: {p.bg_input};
    border: 1px solid {p.border_strong};
    border-radius: 9px;
    padding: 5px 26px 5px 10px;
    min-height: 22px;
    font-size: 12px;
    color: {p.text_primary};
}}
QSpinBox:focus {{
    border: 1.5px solid {p.border_focus};
}}
QSpinBox::up-button {{
    subcontrol-origin: border;
    subcontrol-position: top right;
    width: 22px;
    border-left: 1px solid {p.border_subtle};
    border-top-right-radius: 8px;
    background: transparent;
}}
QSpinBox::down-button {{
    subcontrol-origin: border;
    subcontrol-position: bottom right;
    width: 22px;
    border-left: 1px solid {p.border_subtle};
    border-top: 1px solid {p.border_subtle};
    border-bottom-right-radius: 8px;
    background: transparent;
}}
QSpinBox::up-button:hover, QSpinBox::down-button:hover {{
    background-color: {p.accent_soft_bg};
}}
QSpinBox::up-arrow {{
    width: 10px;
    height: 10px;
    {up_rule}
}}
QSpinBox::down-arrow {{
    width: 10px;
    height: 10px;
    {down_rule}
}}
QTableWidget {{
    background-color: {p.bg_card};
    border: none;
    gridline-color: {p.border_subtle};
    font-size: 12px;
    selection-background-color: {p.accent_soft_bg};
    selection-color: {p.text_primary};
    outline: 0;
}}
QTableWidget::item {{
    border-bottom: 1px solid {p.border_subtle};
    padding: 6px 8px;
}}
QHeaderView::section {{
    background-color: {p.bg_card};
    color: {p.text_muted};
    border: none;
    border-bottom: 1px solid {p.border_subtle};
    padding: 7px 8px;
    font-size: 11px;
    font-weight: 700;
    text-align: left;
}}
QProgressBar {{
    background-color: {p.bg_card_alt};
    border: 1px solid {p.border_subtle};
    border-radius: 10px;
    min-height: 20px;
    max-height: 20px;
    text-align: center;
    font-size: 11px;
    font-weight: 700;
    color: {p.text_primary};
}}
QProgressBar::chunk {{
    background-color: {p.accent_primary};
    border-radius: 9px;
}}
QProgressBar#BusyBar {{
    background-color: {p.bg_card_alt};
    border: none;
    border-radius: 3px;
    min-height: 5px;
    max-height: 5px;
}}
QProgressBar#BusyBar::chunk {{
    background-color: {p.accent_primary};
    border-radius: 3px;
}}
QPushButton#SuccessActionBtn {{
    background-color: #16A34A;
    color: #FFFFFF;
    border: none;
    border-radius: 9px;
    padding: 8px 16px;
    font-size: 12px;
    font-weight: 700;
}}
QPushButton#SuccessActionBtn:hover {{
    background-color: #15803D;
}}
QPushButton#SuccessActionBtn:disabled {{
    background-color: {p.border_subtle};
    color: {p.text_muted};
}}
QMessageBox, QDialog {{
    background-color: {p.bg_card};
    color: {p.text_primary};
}}
QMessageBox QLabel {{
    color: {p.text_primary};
    background-color: transparent;
    font-size: 12.5px;
}}
QMessageBox QPushButton {{
    background-color: {p.accent_primary};
    color: {p.text_on_accent};
    border: none;
    border-radius: 8px;
    padding: 6px 18px;
    min-width: 72px;
    font-size: 12px;
    font-weight: 600;
}}
QMessageBox QPushButton:hover {{
    background-color: {p.accent_primary_hover};
}}
QMenuBar {{
    background-color: {p.bg_card};
    color: {p.text_primary};
    border: none;
    border-bottom: 1px solid {p.border_subtle};
    border-radius: 0px;
    padding: 3px 14px;
    spacing: 4px;
    min-height: 28px;
    font-size: 12px;
    font-weight: 500;
}}
QMenuBar::item {{
    background: transparent;
    border: none;
    padding: 5px 11px;
    margin: 2px 1px;
    border-radius: 6px;
    color: {p.text_secondary};
}}
QMenuBar::item:selected, QMenuBar::item:pressed {{
    background-color: {p.accent_soft_bg};
    color: {p.accent_soft_fg};
}}
QFrame#ToastBanner {{
    background-color: {p.bg_card};
    border: 1px solid {p.border_strong};
    border-radius: 12px;
}}
QFrame#ToastBanner[level="warn"] {{
    background-color: {p.amber_pill_bg};
    border: 1px solid {p.amber_pill_fg};
}}
QFrame#ToastBanner[level="error"] {{
    background-color: {p.red_pill_bg};
    border: 1px solid {p.red_pill_fg};
}}
QFrame#ToastBanner[level="success"] {{
    background-color: {p.bg_card};
    border: 1.5px solid {p.green_pill_fg};
}}
QPushButton#UpdatePillBtn {{
    background-color: {p.green_pill_bg};
    color: {p.green_pill_fg};
    border: 1px solid {p.green_pill_fg};
    border-radius: 9px;
    padding: 5px 11px;
    font-size: 11.5px;
    font-weight: 700;
}}
QPushButton#UpdatePillBtn:hover {{
    background-color: {p.accent_soft_bg};
    color: {p.accent_soft_fg};
    border-color: {p.accent_primary};
}}
QMenu {{
    background-color: {p.bg_card};
    color: {p.text_primary};
    border: 1px solid {p.border_strong};
    border-radius: 10px;
    padding: 5px;
}}
QMenu::item {{
    padding: 6px 16px;
    border-radius: 6px;
}}
QMenu::item:selected {{
    background-color: {p.accent_soft_bg};
    color: {p.accent_soft_fg};
}}
QMenu::separator {{
    height: 1px;
    background-color: {p.border_subtle};
    margin: 4px 8px;
}}
"""
