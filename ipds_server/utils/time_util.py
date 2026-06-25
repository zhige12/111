"""Time conversion utilities."""

import time
from datetime import datetime, timezone, timedelta


def now_utc() -> int:
    """Get current UTC timestamp as 4-byte integer.

    Returns:
        Current UTC time in seconds since epoch.
    """
    return int(time.time())


def utc_to_str(ts: int) -> str:
    """Convert UTC timestamp to human-readable string.

    Args:
        ts: UTC timestamp in seconds.

    Returns:
        Formatted string: "YYYY-MM-DD HH:MM:SS".
    """
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def str_to_utc(s: str, tz: str = "utc") -> int:
    """Convert human-readable string to UTC timestamp.

    Args:
        s:  String in "YYYY-MM-DD HH:MM:SS" format.
        tz: Timezone the string is in — "utc" or "utc+8" (Beijing).
            "utc"     — no conversion.
            "utc+8"   — Beijing time, subtract 8 hours to get UTC.

    Returns:
        UTC timestamp in seconds.
    """
    dt = datetime.strptime(s, "%Y-%m-%d %H:%M:%S")
    if tz and tz.strip().lower() != "utc":
        offset = _parse_tz_offset(tz)
        dt = dt - timedelta(hours=offset)
    dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def _parse_tz_offset(tz: str) -> int:
    """Parse 'utc+8' → 8, 'utc-5' → -5, 'utc' → 0."""
    tz = tz.strip().lower()
    if tz == "utc":
        return 0
    sign = 1
    if "+" in tz:
        num = tz.split("+", 1)[1]
    elif "-" in tz:
        sign = -1
        num = tz.split("-", 1)[1]
    else:
        return 0
    try:
        return sign * int(num)
    except ValueError:
        return 0
