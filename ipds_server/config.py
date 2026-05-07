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
        cleanup_interval=int(os.getenv("IPDS_CLEANUP_INTERVAL", "30")),
    )
