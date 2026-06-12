"""Terminal device list persistence — JSON file storage.

Reference: DeviceFactory.cs UpdateTerminalList() / PublishTermOffline()
Original uses comma-separated text file named terminal.db.
We use JSON for better structure and readability.

File format (data/terminals.json):
{
  "last_update": "2026-06-12T10:30:00",
  "terminals": ["170188034921", "170188034922"]
}
"""

import json
import logging
import os
import time

logger = logging.getLogger(__name__)

_DEFAULT_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    "terminals.json",
)


def _ensure_dir(path: str):
    d = os.path.dirname(path)
    if d and not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)


def load_terminals(path: str = "") -> list[str]:
    """Load terminal PhyAddr list from JSON file.

    Returns:
        List of PhyAddr strings. Empty list if file not found.
    """
    path = path or _DEFAULT_PATH
    if not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        terminals = data.get("terminals", [])
        if isinstance(terminals, list):
            logger.debug(f"Loaded {len(terminals)} terminals from {path}")
            return [str(t) for t in terminals]
        return []
    except Exception as e:
        logger.warning(f"Failed to load terminals from {path}: {e}")
        return []


def save_terminals(terminals: list[str], path: str = ""):
    """Save terminal PhyAddr list to JSON file.

    Args:
        terminals: List of PhyAddr strings (offline devices).
        path: File path. Defaults to data/terminals.json.
    """
    path = path or _DEFAULT_PATH
    _ensure_dir(path)
    data = {
        "last_update": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "terminals": sorted(set(terminals)),
    }
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        logger.debug(f"Saved {len(data['terminals'])} terminals to {path}")
    except Exception as e:
        logger.warning(f"Failed to save terminals to {path}: {e}")
