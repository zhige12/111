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


def str_to_utc(s: str) -> int:
    """Convert human-readable string to UTC timestamp.

    Args:
        s: String in "YYYY-MM-DD HH:MM:SS" format.

    Returns:
        UTC timestamp in seconds.
    """
    dt = datetime.strptime(s, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return int(dt.timestamp())
