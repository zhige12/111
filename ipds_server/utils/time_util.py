"""Time conversion utilities."""

import time
from datetime import datetime, timezone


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


def str_to_utc(s: str, is_utc: bool = True) -> int:
    """Convert human-readable string to UTC timestamp.

    Args:
        s: String in "YYYY-MM-DD HH:MM:SS" format.
        is_utc: If True, the string is UTC (no conversion).
                If False, the string is local time (Beijing, UTC+8), subtract 8 hours.

    Returns:
        UTC timestamp in seconds.
    """
    dt = datetime.strptime(s, "%Y-%m-%d %H:%M:%S")
    if not is_utc:
        from datetime import timedelta
        dt = dt - timedelta(hours=8)
    dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())
