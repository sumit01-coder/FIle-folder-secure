"""System-driven local & IST timeline formatting with live OS timezone refresh."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
import time

IST_TZ = timezone(timedelta(hours=5, minutes=30), "IST")

VALID_TIMELINE_PREFS = ("system", "ist", "utc")


def _normalize_tz_name(raw_name: str, offset_min: int) -> str:
    clean = (raw_name or "").strip()
    if offset_min == 330 or "india" in clean.lower() or clean.upper() == "IST":
        return "IST"
    if offset_min == 0 and clean.upper() in ("", "UTC", "COORDINATED UNIVERSAL TIME"):
        return "UTC"
    if not clean:
        sign = "+" if offset_min >= 0 else "-"
        hh, mm = divmod(abs(offset_min), 60)
        return f"UTC{sign}{hh:02d}:{mm:02d}"
    # Turn multi-word Windows names like "Pacific Standard Time" into crisp initials ("PST")
    words = [w for w in clean.split() if w]
    if len(words) >= 2 and all(w[0].isalpha() for w in words):
        abbr = "".join(w[0].upper() for w in words)
        if 2 <= len(abbr) <= 5:
            return abbr
    return clean[:12]


def get_system_local_tz() -> timezone:
    """Query live OS local timezone (auto-updating if Windows timezone changes mid-session)."""
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            class SYSTEMTIME(ctypes.Structure):
                _fields_ = [
                    ("wYear", wintypes.WORD),
                    ("wMonth", wintypes.WORD),
                    ("wDayOfWeek", wintypes.WORD),
                    ("wDay", wintypes.WORD),
                    ("wHour", wintypes.WORD),
                    ("wMinute", wintypes.WORD),
                    ("wSecond", wintypes.WORD),
                    ("wMilliseconds", wintypes.WORD),
                ]

            class TIME_ZONE_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("Bias", wintypes.LONG),
                    ("StandardName", wintypes.WCHAR * 32),
                    ("StandardDate", SYSTEMTIME),
                    ("StandardBias", wintypes.LONG),
                    ("DaylightName", wintypes.WCHAR * 32),
                    ("DaylightDate", SYSTEMTIME),
                    ("DaylightBias", wintypes.LONG),
                ]

            tzi = TIME_ZONE_INFORMATION()
            mode = ctypes.windll.kernel32.GetTimeZoneInformation(ctypes.byref(tzi))
            if mode != 0xFFFFFFFF:
                if mode == 2:  # TIME_ZONE_ID_DAYLIGHT
                    bias_min = int(tzi.Bias) + int(tzi.DaylightBias)
                    raw_name = tzi.DaylightName
                else:
                    bias_min = int(tzi.Bias) + int(tzi.StandardBias)
                    raw_name = tzi.StandardName
                # Win32 Bias satisfies: UTC = local + Bias => local offset = -Bias
                offset_min = -bias_min
                short = _normalize_tz_name(raw_name, offset_min)
                return timezone(timedelta(minutes=offset_min), short)
        except Exception:
            pass
    elif hasattr(time, "tzset"):
        try:
            time.tzset()
        except Exception:
            pass

    now_local = datetime.now().astimezone()
    td = now_local.utcoffset() or timedelta(0)
    offset_min = int(round(td.total_seconds() / 60.0))
    short = _normalize_tz_name(now_local.tzname() or "", offset_min)
    return timezone(timedelta(minutes=offset_min), short)


def resolve_display_tz(preference: str = "system") -> timezone:
    """Resolve 'system' (live OS TZ), 'ist' (+05:30), or 'utc' (+00:00)."""
    pref = (preference or "system").strip().lower()
    if pref == "ist":
        return IST_TZ
    if pref == "utc":
        return timezone.utc
    return get_system_local_tz()


def format_offset(tz: timezone, ref_dt: datetime | None = None) -> str:
    """Format a timezone UTC offset as '+05:30' or '-04:00'."""
    td = tz.utcoffset(ref_dt) or timedelta(0)
    total_min = int(round(td.total_seconds() / 60.0))
    sign = "+" if total_min >= 0 else "-"
    hh, mm = divmod(abs(total_min), 60)
    return f"{sign}{hh:02d}:{mm:02d}"


def tz_badge_text(preference: str = "system") -> str:
    """Return short display label such as 'IST (+05:30)' or 'UTC (+00:00)'."""
    tz = resolve_display_tz(preference)
    now = datetime.now(tz)
    name = tz.tzname(now) or "LOCAL"
    return f"{name} ({format_offset(tz, now)})"


def parse_utc_iso(iso_str: str) -> datetime | None:
    """Parse stored UTC ISO-8601 timestamp into an aware UTC datetime."""
    raw = (iso_str or "").strip()
    if not raw:
        return None
    try:
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def format_live_clock(preference: str = "system", now_utc: datetime | None = None) -> str:
    """Format live wall clock in the active timeline, e.g. '12:41:12 PM IST (+05:30)'."""
    tz = resolve_display_tz(preference)
    ref = (now_utc or datetime.now(timezone.utc)).astimezone(tz)
    name = tz.tzname(ref) or "LOCAL"
    return f"{ref.strftime('%I:%M:%S %p').lstrip('0')} {name} ({format_offset(tz, ref)})"


def format_timeline_timestamp(
    iso_str: str,
    preference: str = "system",
    *,
    include_seconds: bool = False,
) -> str:
    """Convert stored UTC ISO timestamp into clean local/IST timeline display."""
    dt_utc = parse_utc_iso(iso_str)
    if dt_utc is None:
        return (iso_str or "").strip()[:16] or "—"
    tz = resolve_display_tz(preference)
    local_dt = dt_utc.astimezone(tz)
    name = tz.tzname(local_dt) or "LOCAL"
    time_fmt = "%d %b, %I:%M:%S %p" if include_seconds else "%d %b, %I:%M %p"
    return f"{local_dt.strftime(time_fmt)} {name}"


def format_full_timeline_tooltip(iso_str: str, preference: str = "system") -> str:
    """Format detailed tooltip showing both converted local/IST time and canonical UTC."""
    dt_utc = parse_utc_iso(iso_str)
    if dt_utc is None:
        return (iso_str or "").strip() or "—"
    tz = resolve_display_tz(preference)
    local_dt = dt_utc.astimezone(tz)
    name = tz.tzname(local_dt) or "LOCAL"
    return (
        f"{local_dt.strftime('%Y-%m-%d %I:%M:%S %p')} {name} ({format_offset(tz, local_dt)})"
        f"  •  UTC: {dt_utc.strftime('%Y-%m-%d %H:%M:%SZ')}"
    )
