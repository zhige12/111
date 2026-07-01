"""IPDS TCP server — manages client connections."""

import asyncio
import logging
import time
from typing import Optional

from server.connection import Connection
from server.dispatcher import Dispatcher
from protocol.packet import parse_packet
from protocol.ip_phone import is_ip_phone_packet, parse_ip_phone_packet

logger = logging.getLogger(__name__)


class TCPServer:
    """TCP long-connection server for IPDS terminals."""

    def __init__(self, config, dispatcher: Dispatcher):
        self.config = config
        self.dispatcher = dispatcher
        dispatcher.tcp_server = self
        self.connections: dict[str, Connection] = {}
        self._offline_devices: dict[str, dict] = {}
        self._server: Optional[asyncio.Server] = None
        self._cleanup_task: Optional[asyncio.Task] = None
        self._stats = {
            "total_connections": 0,
            "total_packets_received": 0,
            "total_packets_sent": 0,
            "total_errors": 0,
        }
        self._send_failures: int = 0
        self._last_failure_check: float = time.time()

    async def start(self):
        """Start the TCP server."""
        self._server = await asyncio.start_server(
            self.handle_client,
            self.config.tcp_host,
            self.config.tcp_port,
        )
        addr = self._server.sockets[0].getsockname()
        logger.info(f"TCP server listening on {addr[0]}:{addr[1]}")

        # Start background cleanup task
        self._cleanup_task = asyncio.create_task(self._cleanup_loop())

        return self._server

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Handle a new client connection."""
        remote = writer.get_extra_info("peername")

        # Max connection check
        if len(self.connections) >= self.config.max_connections:
            logger.warning(f"[{remote}] Rejected: max connections ({self.config.max_connections}) reached")
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return

        logger.info(f"[{remote}] New connection")

        conn = Connection(reader, writer, self.config)
        conn.on_send_packet = self.dispatcher.log_sent_packet
        conn._on_send_failure = self._register_send_failure
        self._stats["total_connections"] += 1

        # Register connection (use remote addr as temp key until physical addr is known)
        temp_key = str(remote)
        self.connections[temp_key] = conn

        try:
            while not conn._closed:
                try:
                    data = await asyncio.wait_for(reader.read(4096), timeout=60.0)
                except asyncio.TimeoutError:
                    # Polling timeout — just a wake-up interval.
                    # The connection is NOT killed here; only cleanup does that.
                    continue

                if not data:
                    logger.info(f"[{remote}] Connection closed by peer")
                    break

                self._stats["total_packets_received"] += 1

                # Log raw hex for debugging (first 64 bytes)
                raw_hex = data[:64].hex()
                if len(data) > 64:
                    raw_hex += "..."
                logger.debug(f"[{remote}] RAW [{len(data)}B]: {raw_hex}")

                # Check for IP Phone protocol (0x49 header)
                if is_ip_phone_packet(data):
                    ip_result = parse_ip_phone_packet(data)
                    if ip_result.success:
                        await self.dispatcher.dispatch_ip_phone(conn, ip_result.data, data.hex())
                    else:
                        self._stats["total_errors"] += 1
                        logger.warning(f"[{remote}] IP Phone parse error: {ip_result.error}")
                    continue

                # Dexin 0x00 push-URL request (after 0x49 response)
                if len(data) >= 8 and data[:7] == b"\x00" * 7:
                    ebm_len = data[7]
                    if len(data) >= 8 + ebm_len:
                        push = getattr(conn, "_dexin_push_url", "")
                        if push:
                            body = bytes([len(push)]) + push.encode("ascii")
                            response = b"\x00" * 7 + body
                            await conn.send_packet(response)
                            logger.info(
                                f"[{remote}] dexin 0x00 push-URL replied "
                                f"({len(response)}B)"
                            )
                        else:
                            logger.warning(
                                f"[{remote}] dexin 0x00 request ignored — "
                                f"no push URL stored"
                            )
                    continue

                # Feed data to standard packet buffer (handles sticky/half packets)
                results = conn.read_buffer.feed(data)

                for result in results:
                    if result.success:
                        # Attach raw hex for web visualization
                        result.data["_raw_hex"] = result.raw_bytes.hex()
                        await self.dispatcher.dispatch(conn, result.data)
                    else:
                        self._stats["total_errors"] += 1
                        logger.warning(f"[{remote}] Parse error: {result.error}")

        except ConnectionResetError:
            logger.warning(f"[{remote}] Connection reset")
        except Exception as e:
            self._stats["total_errors"] += 1
            logger.exception(f"[{remote}] Unexpected error: {e}")
        finally:
            # Unique teardown exit: remove from dict + cache as offline.
            # cleanup_dead_connections may already have done this,
            # but here we handle peer-disconnect / unauthenticated paths.
            remove_key = conn.physical_addr or str(conn.remote_addr)
            self.connections.pop(remove_key, None)
            phy = conn.physical_addr
            if phy and phy not in self._offline_devices:
                self._offline_devices[phy] = {
                    "LogicAddr": conn.logic_addr or "",
                    "terminalHost": conn.remote_ip or "",
                    "NetworkMode": conn.network_mode or 0,
                    "BackMode": conn.back_mode or 0,
                    "removed_at": time.time(),
                }
            # 清理 dexin 场景残留的 ffmpeg 子进程 (避免连接断开后 ffmpeg 继续占用资源)
            if getattr(conn, '_dexin_ffmpeg_proc', None):
                try:
                    from utils import ffmpeg_bridge
                    await ffmpeg_bridge.stop_transcode(conn._dexin_ffmpeg_proc)
                    conn._dexin_ffmpeg_proc = None
                except Exception as exc:
                    logger.warning(f"[{phy or remote}] ffmpeg cleanup on disconnect: {exc}")
            # 清理自研适配器场景的 ffmpeg 子进程 (vendor=dexin 时启动)
            if getattr(conn, '_self_ffmpeg_proc', None):
                try:
                    from utils import ffmpeg_bridge
                    await ffmpeg_bridge.stop_transcode(conn._self_ffmpeg_proc)
                    conn._self_ffmpeg_proc = None
                except Exception as exc:
                    logger.warning(f"[{phy or remote}] self-ffmpeg cleanup on disconnect: {exc}")
            await conn.close()

    def register_physical_addr(self, conn: Connection, physical_addr: str):
        """Migrate connection key from temp remote addr to physical_addr.

        Only replaces an existing connection with the same physical_addr
        if the existing one is already dead.  An alive connection is never
        silently evicted — this prevents a short-lived bogus connection
        from kicking a healthy one.
        """
        old_key = None
        for key, c in list(self.connections.items()):
            if c is conn:
                old_key = key
            elif c.physical_addr == physical_addr or c.logic_addr == physical_addr:
                if c.is_alive():
                    logger.warning(
                        f"[{physical_addr}] Alive connection already exists "
                        f"(key={key}) — discarding new connection"
                    )
                    if old_key is not None and old_key != physical_addr:
                        self.connections.pop(old_key, None)
                    conn.physical_addr = None
                    asyncio.ensure_future(conn.close())
                    return
                logger.info(f"[{physical_addr}] Replacing dead connection (old key={key})")
                self.connections.pop(key, None)
                asyncio.ensure_future(c.close())

        if old_key is not None and old_key != physical_addr:
            self.connections.pop(old_key, None)

        self.connections[physical_addr] = conn
        self._offline_devices.pop(physical_addr, None)

    def get_connection(self, key: str):
        """Get a connection by physical address, logic address, or remote addr key.

        Lookup order:
          1. Direct dict key (physical_addr or temp remote-addr key)
          2. Match by physical_addr field
          3. Match by logic_addr field (used by MQTT broadcast dispatch
             where target is an 18-digit logic address)
        """
        conn = self.connections.get(key)
        if conn:
            logger.debug(f"[get_connection] key={key!r} -> dict hit")
            return conn
        for k, c in self.connections.items():
            if c.physical_addr == key:
                logger.debug(f"[get_connection] key={key!r} -> physical_addr match (dict key={k!r})")
                return c
        for k, c in self.connections.items():
            if c.logic_addr == key:
                logger.debug(f"[get_connection] key={key!r} -> logic_addr match (dict key={k!r})")
                return c
        snapshot = ", ".join(
            f"key={k!r}/phys={c.physical_addr!r}/logic={c.logic_addr!r}"
            for k, c in list(self.connections.items())[:10]
        )
        logger.warning(
            f"[get_connection] key={key!r} NOT FOUND. "
            f"Current connections ({len(self.connections)}): {snapshot}"
        )
        return None

    def find_logic_addr_by_phy_addr(self, phy_addr: str, area_prefix: str) -> str | None:
        """Reverse-lookup a logic_addr by physical address + area prefix.

        Equivalent to Ipds_net6 LogicAddrToPhyAddr reverse lookup.
        Used by the 00-suffix logic address fix for IP mic/adapter 0x49 packets.

        Args:
            phy_addr: Physical address (MAC hex string).
            area_prefix: The 16-digit area prefix (logic_addr without last 2 digits).
                         Only connections in the same area segment are considered.

        Returns:
            A matching non-00-suffix logic_addr, or None.
        """
        for conn in self.connections.values():
            if conn.physical_addr != phy_addr:
                continue
            if not conn.logic_addr or len(conn.logic_addr) < 18:
                continue
            if conn.logic_addr[:16] == area_prefix and conn.logic_addr[-2:] != "00":
                return conn.logic_addr
        return None

    def list_connections(self) -> list[dict]:
        """Return list of all active connections (for Web API)."""
        return [conn.to_dict() for conn in self.connections.values()]

    def cleanup_dead_connections(self):
        """Single-tier cleanup — matches C# ClearInvalidLink(s).

        Uses outline_offset as the ONLY heartbeat threshold:
          - 1× outline_offset: close socket + move from connections to _offline_devices
          - 3× outline_offset: remove from _offline_devices (completely forgotten)

        handle_client is NOT involved in the kick decision — it only responds
        to the socket being closed (triggered by this function or peer disconnect).

        Returns:
            List of removed connection keys.
        """
        s = self.config.outline_offset
        discard = s * 3
        now = time.time()
        dead = []

        for key, conn in list(self.connections.items()):
            elapsed = now - conn.last_heartbeat
            if elapsed > s:
                dead.append(key)

        for key in dead:
            conn = self.connections.pop(key, None)
            if conn:
                elapsed = now - conn.last_heartbeat
                logger.warning(
                    f"[{key}] Heartbeat timeout "
                    f"({elapsed:.0f}s > {s}s) — removing"
                )
                phy = conn.physical_addr or key
                if phy and phy not in self._offline_devices:
                    self._offline_devices[phy] = {
                        "LogicAddr": conn.logic_addr or "",
                        "terminalHost": conn.remote_ip or "",
                        "NetworkMode": conn.network_mode or 0,
                        "BackMode": conn.back_mode or 0,
                        "removed_at": now,
                    }
                asyncio.ensure_future(conn.close())

        expired = [
            k for k, v in list(self._offline_devices.items())
            if now - v["removed_at"] > discard
        ]
        for k in expired:
            self._offline_devices.pop(k, None)

        return dead

    async def _cleanup_loop(self):
        """Periodic cleanup of dead connections and outbound health check."""
        while True:
            try:
                await asyncio.sleep(self.config.cleanup_interval)
                dead = self.cleanup_dead_connections()
                if dead:
                    logger.info(f"Cleanup: removed {len(dead)} dead connection(s)")

                now = time.time()
                if now - self._last_failure_check >= 60:
                    if self._send_failures > 0:
                        logger.warning(
                            f"⚠️ OUTBOUND ISSUE: {self._send_failures} send "
                            f"failure(s) in the last 60s. "
                            f"Possible gateway / routing / DNS problem."
                        )
                    self._send_failures = 0
                    self._last_failure_check = now
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.exception(f"Cleanup loop error: {e}")

    def _register_send_failure(self):
        """Called from Connection.send_packet() on write failure."""
        self._send_failures += 1

    def get_stats(self) -> dict:
        """Return server statistics."""
        return {
            **self._stats,
            "active_connections": len(self.connections),
        }

    async def stop(self):
        """Stop the TCP server and close all connections."""
        logger.info("Stopping TCP server...")

        if self._cleanup_task:
            self._cleanup_task.cancel()
            try:
                await self._cleanup_task
            except asyncio.CancelledError:
                pass

        # Close all connections
        for addr, conn in list(self.connections.items()):
            await conn.close()
        self.connections.clear()

        if self._server:
            self._server.close()
            await self._server.wait_closed()

        logger.info("TCP server stopped")
