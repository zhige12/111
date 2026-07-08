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
    heartbeat_interval: int = 30  # seconds

    # Platform resource encoding (18-digit BCD, 9 bytes)
    # Reference: App.config SourceCode default "061245000000000000"
    source_object_code: str = "061245000000000000"

    # Platform area code — administrative region this IPDS instance belongs to.
    # Only the first 6 digits are significant (省2 + 市2 + 县/区2).
    # Example: "450225" = 广西壮族自治区 桂林市 兴安县; pad to 12 digits with zeros.
    # Used for: area-broadcast routing fallback, Web display, etc.
    platform_area_code: str = "450225000000"

    # Default push stream mode — affects RTSP URL construction.
    # Valid values: "TCP" or "UDP".
    default_push_mode: str = "TCP"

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
    outline_offset: int = 200  # seconds — heartbeat threshold (1× = kick + State=2, 3× = forget)

    # Max TCP connections
    # Reference: DeviceFactory.cs MaxConnectCount = 30000
    max_connections: int = 30000

    # ── Vendor-specific: dexin ──
    dexin_audio_codec: str = "MPEG1-LII"
    dexin_stream_pid: int = 512
    dexin_push_mode: str = "TCP"
    dexin_channel_format: str = "ch"
    dexin_channel_number: int = 0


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


# ── Config metadata for Web UI ─────────────────────────────────

CONFIG_META: dict[str, dict[str, Any]] = {
    "tcp_host": {"label": "TCP 监听地址", "group": "服务", "readonly": True, "desc": "TCP 服务监听地址"},
    "tcp_port": {"label": "TCP 监听端口", "group": "服务", "readonly": True, "desc": "TCP 服务监听端口"},
    "web_host": {"label": "Web 监听地址", "group": "服务", "readonly": True, "desc": "Web 控制台监听地址"},
    "web_port": {"label": "Web 监听端口", "group": "服务", "readonly": True, "desc": "Web 控制台端口"},

    "auth_username": {"label": "认证用户名", "group": "认证", "desc": "终端用户名密码认证的用户名"},
    "auth_password": {"label": "认证密码", "group": "认证", "desc": "终端认证密码"},

    "heartbeat_interval": {"label": "心跳间隔(秒)", "group": "心跳与协议", "desc": "心跳间隔秒数"},
    "source_object_code": {"label": "平台资源编码", "group": "心跳与协议", "desc": "18位 BCD，9字节"},
    "platform_area_code": {"label": "平台区域码", "group": "心跳与协议", "desc": "前6位有效：省2+市2+县2，补零至12位"},
    "default_push_mode": {"label": "默认推流方式", "group": "心跳与协议", "options": ["TCP", "UDP"], "desc": "影响 RTSP URL 构造"},
    "vendor": {"label": "厂家适配", "group": "厂家适配", "options": ["dexin", "tunan", "xindalu", "xiyida", "lutong", "null"], "desc": "选择厂家后下方显示对应配置；null 表示仅标准协议"},
    "play_time_timezone": {"label": "平台时间格式", "group": "心跳与协议", "options": ["utc", "utc+8"], "desc": "utc=平台发UTC时间; utc+8=平台发北京时间需减8小时"},
    "timing_offset": {"label": "时间戳偏移(小时)", "group": "心跳与协议", "desc": "心跳响应与授时的时间偏移"},
    "time_sync_interval": {"label": "授时间隔(次)", "group": "心跳与协议", "desc": "每N次心跳发送一次0x18授时包"},
    "outline_offset": {"label": "离线判定阈值(秒)", "group": "心跳与协议", "desc": "1×=踢出+State=2，3×=彻底遗忘"},
    "ip_mic_00_modify": {"label": "IP话筒00修正", "group": "心跳与协议", "desc": "IP话筒00结尾逻辑地址修正"},

    "easydarwin_api_url": {"label": "EasyDarwin API", "group": "流媒体", "desc": "管理API地址，空则不调用拉转推"},
    "rtsp_push_host": {"label": "RTSP推流地址(内网)", "group": "流媒体", "desc": "内网RTSP推流主机"},
    "rtsp_push_port": {"label": "RTSP推流端口(内网)", "group": "流媒体", "desc": "内网RTSP推流端口"},
    "rtsp_pull_host": {"label": "RTSP拉流地址(内网)", "group": "流媒体", "desc": "内网RTSP拉流主机"},
    "rtsp_pull_port": {"label": "RTSP拉流端口(内网)", "group": "流媒体", "desc": "内网RTSP拉流端口"},
    "rtsp_push_host_out": {"label": "RTSP推流地址(外网)", "group": "流媒体", "desc": "外网RTSP推流主机"},
    "rtsp_push_port_out": {"label": "RTSP推流端口(外网)", "group": "流媒体", "desc": "外网RTSP推流端口"},
    "rtsp_pull_host_out": {"label": "RTSP拉流地址(外网)", "group": "流媒体", "desc": "外网RTSP拉流主机"},
    "rtsp_pull_port_out": {"label": "RTSP拉流端口(外网)", "group": "流媒体", "desc": "外网RTSP拉流端口"},
    "rtsp_lan_template": {"label": "内网判定前缀", "group": "流媒体", "desc": "以此前缀开头的地址判定为内网"},
    "live_duration_hours": {"label": "直播默认时长(小时)", "group": "流媒体", "desc": "直播默认时长"},

    "mqtt_host": {"label": "MQTT 主机", "group": "MQTT", "desc": "MQTT broker 地址"},
    "mqtt_port": {"label": "MQTT 端口", "group": "MQTT", "desc": "MQTT broker 端口"},
    "mqtt_username": {"label": "MQTT 用户名", "group": "MQTT", "desc": "MQTT 认证用户名"},
    "mqtt_password": {"label": "MQTT 密码", "group": "MQTT", "desc": "MQTT 认证密码"},
    "mqtt_secret_key": {"label": "MQTT 校验密钥", "group": "MQTT", "desc": "MQTT 消息 MD5 校验密钥"},
    "mqtt_keepalive": {"label": "MQTT Keepalive(秒)", "group": "MQTT", "desc": "MQTT keepalive 秒数"},
    "mqtt_log_enabled": {"label": "MQTT 日志开关", "group": "MQTT", "desc": "是否记录 MQTT 报文日志"},

    "sm2_private_key": {"label": "SM2 私钥", "group": "加密", "desc": "hex，32字节=64字符"},

    "log_dir": {"label": "日志目录", "group": "日志", "desc": "相对CWD，与main.py同目录"},
    "log_level": {"label": "日志级别", "group": "日志", "options": ["DEBUG", "INFO", "WARNING", "ERROR"], "desc": "日志输出级别"},

    "cleanup_interval": {"label": "清理周期(秒)", "group": "其他", "desc": "死连接清理周期"},
    "max_connections": {"label": "最大连接数", "group": "其他", "desc": "最大 TCP 连接数"},

    "dexin_audio_codec": {"label": "推流封装", "group": "厂家适配", "vendor": "dexin", "options": ["MPEG1-LII", "MP3"], "desc": "音频编码格式"},
    "dexin_stream_pid": {"label": "流PID", "group": "厂家适配", "vendor": "dexin", "desc": "10进制，范围 512-8191"},
    "dexin_push_mode": {"label": "修正推流方式", "group": "厂家适配", "vendor": "dexin", "options": ["TCP", "UDP"], "desc": "dexin 专用推流方式"},
    "dexin_channel_format": {"label": "通道格式", "group": "厂家适配", "vendor": "dexin", "options": ["ch", "auto"], "desc": "通道格式"},
    "dexin_channel_number": {"label": "通道号", "group": "厂家适配", "vendor": "dexin", "desc": "范围 1-1024"},
}

CONFIG_GROUP_ORDER = ["服务", "认证", "心跳与协议", "厂家适配", "流媒体", "MQTT", "加密", "日志", "其他"]


def get_config_snapshot() -> dict[str, Any]:
    """Return current config values with metadata and comments for Web UI."""
    config = load_config()
    type_hints = get_type_hints(ServerConfig)

    module_dir = os.path.dirname(os.path.abspath(__file__))
    config_path = os.path.join(module_dir, _CONFIG_FILENAME)
    file_data = _load_json_config(config_path)
    comments = {k: v for k, v in file_data.items() if k.startswith("_comment")}

    groups_map: dict[str, list[dict[str, Any]]] = {}
    for f in fields(ServerConfig):
        name = f.name
        meta = CONFIG_META.get(name, {})
        group_name = meta.get("group", "其他")
        groups_map.setdefault(group_name, [])

        target_type = type_hints.get(name, str)
        if target_type is bool:
            type_str = "bool"
        elif target_type is int:
            type_str = "int"
        else:
            type_str = "str"

        groups_map[group_name].append({
            "key": name,
            "label": meta.get("label", name),
            "value": getattr(config, name),
            "type": type_str,
            "readonly": meta.get("readonly", False),
            "desc": meta.get("desc", ""),
            "options": meta.get("options"),
            "vendor": meta.get("vendor"),
        })

    groups = []
    for gname in CONFIG_GROUP_ORDER:
        if gname in groups_map:
            groups.append({"name": gname, "fields": groups_map[gname]})

    return {"groups": groups, "comments": comments}


def save_config(updates: dict[str, Any]) -> tuple[bool, str]:
    """Write config updates to config.json (atomic, preserves _comment* keys).

    Returns (ok, message).
    """
    module_dir = os.path.dirname(os.path.abspath(__file__))
    config_path = os.path.join(module_dir, _CONFIG_FILENAME)
    type_hints = get_type_hints(ServerConfig)

    file_data = _load_json_config(config_path)

    errors: list[str] = []
    updated_keys: list[str] = []

    for key, value in updates.items():
        if key not in type_hints:
            errors.append(f"未知字段: {key}")
            continue

        meta = CONFIG_META.get(key, {})
        if meta.get("readonly", False):
            errors.append(f"只读字段不可修改: {key}")
            continue

        target_type = type_hints[key]
        if not _check_type(value, target_type):
            errors.append(f"字段 {key} 类型错误（期望 {target_type.__name__}）")
            continue

        file_data[key] = value
        updated_keys.append(key)

    if errors:
        return False, "；".join(errors)

    tmp_path = config_path + ".tmp"
    try:
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(file_data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.replace(tmp_path, config_path)
    except OSError as exc:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        logger.error("写入 config.json 失败: %s", exc)
        return False, f"写入文件失败: {exc}"

    logger.info("config.json 已更新，修改字段: %s", ", ".join(updated_keys))
    return True, f"配置已保存（更新 {len(updated_keys)} 个字段），请手动重启服务使新配置生效"
