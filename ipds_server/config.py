"""Server configuration management.

Configuration source priority (highest first):
    1. Environment variable (IPDS_*)          — legacy override, kept for backwards compat
    2. config.json (next to main.py)           — user-facing config file
    3. Dataclass default                       — built-in fallback

If config.json does not exist, all defaults are used (current behaviour unchanged).
If a key in config.json is ``null`` or missing, that field falls back to default.
If a key has the wrong type (e.g. "tcp_port": "abc"), a WARNING is logged and the
default is used.
"""

import json
import logging
import os
from dataclasses import dataclass, field, fields, asdict
from typing import Any, get_type_hints

logger = logging.getLogger("ipds.config")


@dataclass
class ServerConfig:
    """IPDS server configuration."""

    # TCP server
    tcp_host: str = "192.168.31.67"
    tcp_port: int = 53610

    # Web server
    web_host: str = "0.0.0.0"
    web_port: int = 8080

    # Authentication
    auth_username: str = "admin"
    auth_password: str = "admin123"

    # Heartbeat
    heartbeat_timeout: int = 60  # seconds
    heartbeat_interval: int = 30  # seconds

    # Platform resource encoding (18-digit BCD, 9 bytes)
    # Reference: App.config SourceCode default "061245000000000000"
    source_object_code: str = "061245000000000000"

    # Platform area code — administrative region this IPDS instance belongs to.
    # Only the first 6 digits are significant (省2 + 市2 + 县/区2).
    # Example: "450225" = 广西壮族自治区 桂林市 兴安县; pad to 12 digits with zeros.
    # Used for: area-broadcast routing fallback, Web display, etc.
    platform_area_code: str = "450225000000"

    # Push stream mode — affects RTSP URL construction.
    # Valid values: "TCP" or "UDP".
    push_mode: str = "TCP"

    # Adapter vendor — controls whether dexin (or other) extensions are active.
    # Valid values: "dexin" / "tunan" / "xindalu" / "xiyida" / "lutong" / "null".
    # "null" (case-insensitive, also matches "" / "none") = standard protocol only, no vendor extensions.
    vendor: str = "null"

    # Log file directory (relative to CWD, i.e. next to main.py).
    # Log files: ipds_YYYYMMDD_HHMMSS.log — one per process start.
    log_dir: str = "logs"

    # EasyDarwin 流媒体服务器管理 API 地址.
    # 空字符串表示不调用拉转推 (如不需要 dexin 终端双路径拉流).
    # 示例: "http://172.16.3.77:10008"
    easydarwin_api_url: str = ""

    # SM2 private key (hex, 32 bytes = 64 hex chars)
    sm2_private_key: str = "3945208f7b2144b13f36e38ac6d39f95889393692860b51a42fb81ef4df7c5b8"

    # MQTT
    mqtt_host: str = "172.16.3.77"
    mqtt_port: int = 1883
    mqtt_username: str = "yjgb"
    mqtt_password: str = "m7VsaytKPTFfGENI"
    mqtt_secret_key: str = "bigdata450000000000"
    mqtt_keepalive: int = 60
    mqtt_log_enabled: bool = True

    # RTSP (内网)
    rtsp_push_host: str = "172.16.3.77"
    rtsp_push_port: int = 54172
    rtsp_pull_host: str = "172.16.3.77"
    rtsp_pull_port: int = 54172

    # RTSP (外网)
    rtsp_push_host_out: str = "219.232.84.32"
    rtsp_push_port_out: int = 55082
    rtsp_pull_host_out: str = "219.232.84.32"
    rtsp_pull_port_out: int = 55082

    # RTSP (通用)
    rtsp_lan_template: str = "192."
    live_duration_hours: int = 24

    # Cleanup interval
    cleanup_interval: int = 30  # seconds

    # IP Mic 00-end logic address fix
    ip_mic_00_modify: str = "00"

    # Logging level: DEBUG / INFO / WARNING / ERROR
    log_level: str = "DEBUG"

    # Time zone of platform-sent play_time string.
    # Valid values: "utc" or "utc+8" (Beijing).
    # "utc"     — platform sends UTC timestamps, no conversion.
    # "utc+8"   — platform sends Beijing time, subtract 8 hours to get UTC.
    play_time_timezone: str = "utc"

    # Timing offset (hours) applied to heartbeat response timestamp and time sync (0x18)
    # Reference: App.config TimingOffset
    timing_offset: int = 0

    # Time sync interval: send 0x18 time sync packet every N heartbeats
    # Reference: GxDevice.cs line 1149 — if ((cnt % 60) == 0) TimeSync()
    time_sync_interval: int = 60

    # Offline detection: seconds without heartbeat before device is considered offline
    # Reference: App.config OutlineOffset default 120
    outline_offset: int = 120

    # Max TCP connections
    # Reference: DeviceFactory.cs MaxConnectCount = 30000
    max_connections: int = 30000


# ── config.json helpers ─────────────────────────────────────────

_CONFIG_FILENAME = "config.json"


def _check_type(raw: Any, target_type: type) -> bool:
    """Check if *raw* matches *target_type* (JSON is already typed, no coercion).

    bool must be checked before int (isinstance(True, int) == True).
    """
    if target_type is bool:
        return isinstance(raw, bool)
    if target_type is int:
        return isinstance(raw, int) and not isinstance(raw, bool)
    if target_type is str:
        return isinstance(raw, str)
    return isinstance(raw, target_type)


def _load_json_config(path: str) -> dict[str, Any]:
    """Read and parse *path* as JSON.  Returns empty dict on any failure."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError as exc:
        logger.warning("config.json parse error (%s); using built-in defaults", exc)
        return {}
    except OSError as exc:
        logger.warning("config.json read error (%s); using built-in defaults", exc)
        return {}

    if not isinstance(data, dict):
        logger.warning("config.json top-level must be an object; using built-in defaults")
        return {}
    return data


def load_config() -> ServerConfig:
    """Load configuration.

    Priority (highest wins):
        1. Environment variable IPDS_*
        2. config.json (next to main.py)
        3. Dataclass default
    """
    # Locate config.json next to this module (config.py lives beside main.py).
    module_dir = os.path.dirname(os.path.abspath(__file__))
    config_path = os.path.join(module_dir, _CONFIG_FILENAME)

    file_data = _load_json_config(config_path)
    if file_data:
        logger.info("Loaded config.json from %s", config_path)

    type_hints = get_type_hints(ServerConfig)
    overrides: dict[str, Any] = {}

    for f in fields(ServerConfig):
        name = f.name
        target_type = type_hints.get(name, str)

        # --- Layer 2: config.json ----------------------------------------
        file_val = file_data.get(name, None)
        if file_val is not None:
            if _check_type(file_val, target_type):
                overrides[name] = file_val
            else:
                logger.warning(
                    "config.json key %r = %r has wrong type (expected %s); using default",
                    name, file_val, target_type.__name__,
                )

    # --- Layer 1: environment variables (legacy overrides) -------------
    # Only a subset of fields currently have IPDS_* env support; keep them
    # so existing deployments don't break.  Env wins over file.
    env_map: dict[str, str] = {
        "web_host": "IPDS_WEB_HOST",
        "web_port": "IPDS_WEB_PORT",
        "auth_username": "IPDS_AUTH_USERNAME",
        "auth_password": "IPDS_AUTH_PASSWORD",
        "heartbeat_timeout": "IPDS_HEARTBEAT_TIMEOUT",
        "heartbeat_interval": "IPDS_HEARTBEAT_INTERVAL",
        "source_object_code": "IPDS_SOURCE_CODE",
        "sm2_private_key": "IPDS_SM2_PRIVATE_KEY",
        "cleanup_interval": "IPDS_CLEANUP_INTERVAL",
        "rtsp_lan_template": "IPDS_RTSP_LAN_TEMPLATE",
        "live_duration_hours": "IPDS_LIVE_DURATION_HOURS",
        "ip_mic_00_modify": "IPDS_IP_MIC_00_MODIFY",
        "timing_offset": "IPDS_TIMING_OFFSET",
        "outline_offset": "IPDS_OUTLINE_OFFSET",
        "max_connections": "IPDS_MAX_CONNECTIONS",
    }
    type_hints = get_type_hints(ServerConfig)
    for field_name, env_key in env_map.items():
        raw = os.getenv(env_key)
        if raw is None:
            continue
        target = type_hints.get(field_name, str)
        if target is bool:
            overrides[field_name] = raw == "1"
        elif target is int:
            try:
                overrides[field_name] = int(raw)
            except ValueError:
                pass
        else:
            overrides[field_name] = raw

    return ServerConfig(**overrides)
