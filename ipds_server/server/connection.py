"""IPDS TCP connection — single client session."""

import asyncio
import logging
import time
from typing import Optional

from protocol.packet import PacketBuffer, parse_packet, build_packet
from protocol.models import PacketHeader, PacketBody, VerifyData, ParseResult

logger = logging.getLogger(__name__)


class Connection:
    """Represents a single TCP client session."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, config):
        self.reader = reader
        self.writer = writer
        self.remote_addr = writer.get_extra_info("peername")
        self.connect_time = time.time()
        self.last_heartbeat = time.time()
        self.session_id_counter = 0
        self._heartbeat_count: int = 0
        self._time_synced: bool = False  # 首次时间同步是否已发送 (单次触发)
        self.physical_addr: Optional[str] = None
        self.logic_addr: Optional[str] = None
        self.work_status: int = 0
        self.network_mode: str = "其它"
        self.back_mode: str = ""
        self.remote_ip: str = str(self.remote_addr[0]) if self.remote_addr else ""
        self.auth_status: bool = False
        self.params: dict = {}
        self.read_buffer = PacketBuffer()
        self._config = config
        self._closed = False
        self._is_dexin: bool = False
        self._dexin_push_url: str = ""
        self._dexin_stream_id: str = ""  # EasyDarwin 拉转推 ID (stream_start 返回)
        self._dexin_pull_task = None  # asyncio.Task for background pull-and-push
        self._dexin_ffmpeg_proc: Optional[asyncio.subprocess.Process] = None  # ffmpeg 转码子进程
        self._self_ffmpeg_proc: Optional[asyncio.subprocess.Process] = None  # 自研适配器场景的 ffmpeg 子进程 (vendor=dexin 时启动)
        self._self_pull_task = None  # asyncio.Task for self-adapter ffmpeg relay (vendor=dexin)
        self._send_lock = asyncio.Lock()
        self.on_send_packet = None  # Optional callback(raw_bytes: bytes)
        self._on_send_failure = None  # Optional callback() for outbound health

    async def send_packet(self, data: bytes):
        """Send raw bytes to the client (serialized via lock)."""
        if self._closed:
            logger.warning(f"[{self.remote_addr}] Attempted to send on closed connection")
            return
        async with self._send_lock:
            try:
                self.writer.write(data)
                await self.writer.drain()
                logger.debug(f"[{self.remote_addr}] Sent {len(data)} bytes")
                if self.on_send_packet:
                    try:
                        self.on_send_packet(self, data)
                    except Exception:
                        pass
            except Exception as e:
                logger.error(f"[{self.remote_addr}] Send failed: {e}")
                if self._on_send_failure:
                    try: self._on_send_failure()
                    except Exception: pass
                await self.close()

    async def send_response(self, header: PacketHeader, body: PacketBody, verify_data: Optional[VerifyData] = None):
        """Build and send a response packet."""
        header.session_id = self.next_session_id()
        header.packet_type = 2  # RESPONSE
        packet = build_packet(header, body, verify_data)
        await self.send_packet(packet)

    def next_session_id(self) -> int:
        """Generate an incrementing session ID (1-65535)."""
        self.session_id_counter = (self.session_id_counter % 65535) + 1
        return self.session_id_counter

    def tick_heartbeat_count(self) -> int:
        """Return current heartbeat count then increment (starts at 0).
        
        Reference: GxDevice.cs cnt=0, check cnt%60 then cnt++.
        """
        count = self._heartbeat_count
        self._heartbeat_count += 1
        return count

    def is_alive(self) -> bool:
        """Check if connection is still alive based on heartbeat timeout.

        Uses outline_offset as the single heartbeat threshold (matching C# ClearInvalidLink).
        cleanup_dead_connections removes entries past outline_offset, so
        anything still in connections dict should be alive.
        """
        elapsed = time.time() - self.last_heartbeat
        return not self._closed and elapsed < self._config.outline_offset

    def mark_heartbeat(self):
        """Update last heartbeat timestamp."""
        self.last_heartbeat = time.time()

    async def close(self):
        """Close the connection gracefully."""
        if self._closed:
            return
        self._closed = True
        try:
            self.writer.close()
            await self.writer.wait_closed()
        except Exception:
            pass
        logger.info(
            f"[{self.physical_addr or self.remote_addr}] Connection closed "
            f"(alive={time.time() - self.connect_time:.0f}s)"
        )

    def to_dict(self) -> dict:
        """Serialize connection info for Web API."""
        return {
            "remote_addr": str(self.remote_addr),
            "physical_addr": self.physical_addr or "未注册",
            "logic_addr": self.logic_addr or "未注册",
            "work_status": self.work_status,
            "network_mode": self.network_mode,
            "back_mode": self.back_mode,
            "remote_ip": self.remote_ip,
            "connect_time": self.connect_time,
            "last_heartbeat": self.last_heartbeat,
            "auth_status": self.auth_status,
            "alive": self.is_alive(),
            "session_id": self.session_id_counter,
            "params": self.params,
        }

    def __repr__(self):
        return (
            f"Connection(addr={self.remote_addr}, "
            f"phys={self.physical_addr}, auth={self.auth_status}, "
            f"alive={self.is_alive()})"
        )
