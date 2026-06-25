"""Server configuration management."""

import os
from dataclasses import dataclass, field


@dataclass
class ServerConfig:
    """IPDS server configuration."""

    # TCP server
    # tcp_host: str = "192.168.200.122"
    # tcp_port: int = 53610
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
    # mqtt_host: str = "192.168.200.122"  # 172.16.3.77
    # mqtt_port: int = 1883
    # mqtt_username: str = "zhang"        # yjgb
    # mqtt_password: str = "mqtt1884829"  # m7VsaytKPTFfGENI
    # mqtt_secret_key: str = "bigdata450000000000"  
    # mqtt_keepalive: int = 60
    # mqtt_log_enabled: bool = True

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

    # Logging
    log_level: str = "DEBUG"

    # Time handling for plat2dev
    play_time_use_utc: bool = True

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


def load_config() -> ServerConfig:
    """Load configuration from environment variables or defaults."""
    return ServerConfig(
        # tcp_host=os.getenv("IPDS_TCP_HOST", "192.168.200.122"),
        # tcp_port=int(os.getenv("IPDS_TCP_PORT", "53610")),
        web_host=os.getenv("IPDS_WEB_HOST", "0.0.0.0"),
        web_port=int(os.getenv("IPDS_WEB_PORT", "8080")),
        auth_username=os.getenv("IPDS_AUTH_USERNAME", "admin"),
        auth_password=os.getenv("IPDS_AUTH_PASSWORD", "admin123"),
        heartbeat_timeout=int(os.getenv("IPDS_HEARTBEAT_TIMEOUT", "60")),
        heartbeat_interval=int(os.getenv("IPDS_HEARTBEAT_INTERVAL", "30")),
        source_object_code=os.getenv("IPDS_SOURCE_CODE", "061245000000000000"),
        sm2_private_key=os.getenv("IPDS_SM2_PRIVATE_KEY", "3945208f7b2144b13f36e38ac6d39f95889393692860b51a42fb81ef4df7c5b8"),
        cleanup_interval=int(os.getenv("IPDS_CLEANUP_INTERVAL", "30")),
        # rtsp_push_host=os.getenv("IPDS_RTSP_PUSH_HOST", "127.0.0.1"),
        # rtsp_push_port=int(os.getenv("IPDS_RTSP_PUSH_PORT", "555")),
        # rtsp_pull_host=os.getenv("IPDS_RTSP_PULL_HOST", "127.0.0.1"),
        # rtsp_pull_port=int(os.getenv("IPDS_RTSP_PULL_PORT", "555")),
        # rtsp_push_host_out=os.getenv("IPDS_RTSP_PUSH_HOST_OUT", "127.0.0.1"),
        # rtsp_push_port_out=int(os.getenv("IPDS_RTSP_PUSH_PORT_OUT", "555")),
        # rtsp_pull_host_out=os.getenv("IPDS_RTSP_PULL_HOST_OUT", "127.0.0.1"),
        # rtsp_pull_port_out=int(os.getenv("IPDS_RTSP_PULL_PORT_OUT", "555")),
        rtsp_lan_template=os.getenv("IPDS_RTSP_LAN_TEMPLATE", "192."),
        live_duration_hours=int(os.getenv("IPDS_LIVE_DURATION_HOURS", "24")),
        ip_mic_00_modify=os.getenv("IPDS_IP_MIC_00_MODIFY", "00"),
        # log_level=os.getenv("IPDS_LOG_LEVEL", "DEBUG"),
        play_time_use_utc=os.getenv("IPDS_PLAY_TIME_USE_UTC", "1") == "1",
        timing_offset=int(os.getenv("IPDS_TIMING_OFFSET", "0")),
        # time_sync_interval=int(os.getenv("IPDS_TIME_SYNC_INTERVAL", "60")),
        outline_offset=int(os.getenv("IPDS_OUTLINE_OFFSET", "120")),
        max_connections=int(os.getenv("IPDS_MAX_CONNECTIONS", "30000")),
    )
