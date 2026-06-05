"""Server configuration management."""

import os
from dataclasses import dataclass, field


@dataclass
class ServerConfig:
    """IPDS server configuration."""

    # TCP server
    tcp_host: str = "0.0.0.0"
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
    source_object_code: str = "000000000000000001"

    # SM2 private key (hex, 32 bytes = 64 hex chars)
    sm2_private_key: str = "3945208f7b2144b13f36e38ac6d39f95889393692860b51a42fb81ef4df7c5b8"

    # MQTT
    # mqtt_host: str = "127.0.0.1"
    # mqtt_port: int = 1883
    # mqtt_username: str = "yjgb"
    # mqtt_password: str = "m7VsaytKPTFfGENI"
    # mqtt_secret_key: str = "bigdata450000000000"
    # mqtt_keepalive: int = 60
    # mqtt_log_enabled: bool = True
    mqtt_host: str = "192.168.200.122"
    mqtt_port: int = 1883
    mqtt_username: str = "zhang"
    mqtt_password: str = "mqtt1884829"
    mqtt_secret_key: str = "bigdata450000000000"
    mqtt_keepalive: int = 60
    mqtt_log_enabled: bool = True

    # Cleanup interval
    cleanup_interval: int = 30  # seconds


def load_config() -> ServerConfig:
    """Load configuration from environment variables or defaults."""
    return ServerConfig(
        tcp_host=os.getenv("IPDS_TCP_HOST", "0.0.0.0"),
        tcp_port=int(os.getenv("IPDS_TCP_PORT", "53610")),
        web_host=os.getenv("IPDS_WEB_HOST", "0.0.0.0"),
        web_port=int(os.getenv("IPDS_WEB_PORT", "8080")),
        auth_username=os.getenv("IPDS_AUTH_USERNAME", "admin"),
        auth_password=os.getenv("IPDS_AUTH_PASSWORD", "admin123"),
        heartbeat_timeout=int(os.getenv("IPDS_HEARTBEAT_TIMEOUT", "60")),
        heartbeat_interval=int(os.getenv("IPDS_HEARTBEAT_INTERVAL", "30")),
        source_object_code=os.getenv("IPDS_SOURCE_CODE", "000000000000000001"),
        sm2_private_key=os.getenv("IPDS_SM2_PRIVATE_KEY", "3945208f7b2144b13f36e38ac6d39f95889393692860b51a42fb81ef4df7c5b8"),
        cleanup_interval=int(os.getenv("IPDS_CLEANUP_INTERVAL", "30")),
        # mqtt_host=os.getenv("IPDS_MQTT_HOST", "127.0.0.1"),
        # mqtt_port=int(os.getenv("IPDS_MQTT_PORT", "1883")),
        # mqtt_username=os.getenv("IPDS_MQTT_USERNAME", "yjgb"),
        # mqtt_password=os.getenv("IPDS_MQTT_PASSWORD", "m7VsaytKPTFfGENI"),
        # mqtt_secret_key=os.getenv("IPDS_MQTT_SECRET_KEY", "bigdata450000000000"),
        # mqtt_keepalive=int(os.getenv("IPDS_MQTT_KEEPALIVE", "60")),
        # mqtt_log_enabled=os.getenv("IPDS_MQTT_LOG", "1") == "1",
    )
