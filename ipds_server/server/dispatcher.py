"""IPDS message dispatcher — routes packets to business handlers."""

import asyncio
import logging
import time
from typing import Callable, Awaitable, Optional

from protocol.constants import BusinessType, ErrorCode, IP_PHONE_HEAD, PacketType
from protocol.models import (
    PacketHeader, PacketBody, ParseResult, GeneralResponseData,
)
from protocol.codec import pack_body
from protocol.templates import templates, register_defaults, TemplateParseResult
from utils.time_util import now_utc, utc_to_str

logger = logging.getLogger(__name__)

# Handler type: async function(conn, packet_data) -> None
HandlerType = Callable[["Connection", dict], Awaitable[None]]


class Dispatcher:
    """Routes incoming packets to registered business handlers."""

    def __init__(self, config):
        self.config = config
        self._handlers: dict[int, HandlerType] = {}
        self._log_buffer: list[dict] = []  # Recent log entries (max 200)
        self._max_log = 200
        self._packet_details: list[dict] = []  # Detailed packet info for web
        self._max_details = 100
        self.tcp_server = None  # Set by TCPServer after creation
        self.mqtt_handler = None  # Set by main.py after MQTT init

        # Register built-in packet templates
        register_defaults()

    def register(self, business_type, handler: HandlerType):
        """Register a handler for a business type or named handler."""
        self._handlers[business_type] = handler
        if isinstance(business_type, int):
            logger.debug(f"Registered handler for business_type=0x{business_type:02X}")
        else:
            logger.debug(f"Registered handler for '{business_type}'")

    async def dispatch(self, connection, packet_data: dict):
        """Dispatch a parsed packet to the appropriate handler.

        Args:
            connection: The Connection object.
            packet_data: Dict with keys 'header', 'body', 'verify'.
        """
        header: PacketHeader = packet_data.get("header")
        body: PacketBody = packet_data.get("body")

        if not header or not body:
            await self._send_error_response(connection, ErrorCode.PARSE_ERROR, "解析失败")
            return

        # Update connection heartbeat on any received packet
        connection.mark_heartbeat()

        # Update logic_addr from body.source_code if not yet set
        if body.source_code and not connection.logic_addr:
            connection.logic_addr = body.source_code
            if self.tcp_server:
                self.tcp_server.register_physical_addr(connection, body.source_code)

        # If physical_addr still unknown, use source_code as connection key
        if body.source_code and not connection.physical_addr:
            connection.physical_addr = body.source_code
            if self.tcp_server:
                self.tcp_server.register_physical_addr(connection, body.source_code)

        # Log the packet
        raw_hex = packet_data.get("_raw_hex", "")
        self._log_packet(connection, header, body, raw_hex)

        # Check for IP phone protocol (first byte of raw data = 0x49)
        # This is handled at a higher level; here we route by business_type

        biz = body.business_type

        if biz in self._handlers:
            try:
                await self._handlers[biz](connection, packet_data)
            except Exception as e:
                logger.exception(f"Handler error for biz=0x{biz:02X}: {e}")
                await self._send_error_response(connection, ErrorCode.PARSE_ERROR, f"处理异常: {e}")
        else:
            logger.warning(f"Unknown business type: 0x{biz:02X}")
            await self._send_error_response(connection, ErrorCode.UNKNOWN_CMD, f"未知业务类型 0x{biz:02X}")

    async def dispatch_ip_phone(self, connection, ip_phone_data: dict, raw_hex: str = ""):
        """Dispatch an IP Phone packet to the registered handler.

        Args:
            connection: The Connection object.
            ip_phone_data: Dict with keys 'header' and 'data' from parse_ip_phone_packet.
            raw_hex: Hex string of the raw packet bytes.
        """
        connection.mark_heartbeat()

        ip_hdr = ip_phone_data.get("header")
        ip_data = ip_phone_data.get("data")
        self._log_ip_phone(connection, ip_hdr, ip_data, raw_hex)

        ip_phone_data["_raw_hex"] = raw_hex

        if "ip_phone" in self._handlers:
            try:
                await self._handlers["ip_phone"](connection, ip_phone_data)
            except Exception as e:
                logger.exception(f"IP Phone handler error: {e}")
        else:
            logger.debug("IP Phone packet received (no handler registered)")

    async def _send_error_response(self, connection, error_code: int, desc: str):
        """Send a general error response."""
        header = PacketHeader(
            session_id=connection.next_session_id(),
            packet_type=PacketType.RESPONSE,
        )
        body = PacketBody(
            source_code=self.config.source_object_code,
            business_type=0,
            data_length=7,  # 1 + 1 + len(desc) + 4
            data=self._pack_general_response(error_code, desc),
        )
        await connection.send_response(header, body)

    def _pack_general_response(self, result_code: int, desc: str) -> bytes:
        """Pack a GeneralResponseData into bytes."""
        desc_bytes = desc.encode("gbk", errors="replace")
        buf = bytearray()
        buf.append(result_code & 0xFF)          # 1B result_code
        buf.append(len(desc_bytes) & 0xFF)      # 1B desc_length
        buf.extend(desc_bytes)                   # N bytes desc
        buf.extend(now_utc().to_bytes(4, "big")) # 4B timestamp
        return bytes(buf)

    def _log_packet(self, connection, header: PacketHeader, body: PacketBody, raw_hex: str = ""):
        """Log received packet, parse business data via template, store in buffer."""
        biz_name = self._biz_name(body.business_type)
        addr = connection.physical_addr or connection.logic_addr or str(connection.remote_addr)
        logic_addr = connection.logic_addr or body.source_code or ""
        ptype = "REQ" if header.packet_type == PacketType.REQUEST else "RES"

        # Parse business data using template
        parsed_fields = []
        parsed_data = {}
        parsed_display = {}
        if body.data and templates.has_template(body.business_type, "in"):
            tpl_result: TemplateParseResult = templates.parse(body.business_type, "in", body.data)
            if tpl_result.success:
                parsed_fields = [
                    {"name": f.name, "display": f.display, "offset": f.offset,
                     "length": f.length, "hex": f.hex}
                    for f in tpl_result.fields
                ]
                parsed_data = tpl_result.data
                parsed_display = tpl_result.display

        entry = {
            "time": time.time(),
            "addr": addr,
            "logic_addr": logic_addr,
            "session": header.session_id,
            "type": ptype,
            "biz": f"0x{body.business_type:02X} ({biz_name})",
            "source": body.source_code,
            "detail": f"targets={body.target_count}, data_len={body.data_length}",
        }
        self._log_buffer.append(entry)
        if len(self._log_buffer) > self._max_log:
            self._log_buffer = self._log_buffer[-self._max_log:]

        # Store detailed packet info for web visualization
        detail_entry = {
            "time": time.time(),
            "time_str": time.strftime("%H:%M:%S", time.localtime()),
            "addr": addr,
            "logic_addr": logic_addr,
            "session": header.session_id,
            "type": ptype,
            "biz": body.business_type,
            "biz_name": biz_name,
            "source": body.source_code,
            "target_count": body.target_count,
            "target_codes": body.target_codes,
            "data_length": body.data_length,
            "data_hex": body.data.hex() if body.data else "",
            "full_hex": raw_hex,
            "detail": f"targets={body.target_count}, data_len={body.data_length}",
            # Template-parsed fields
            "parsed_fields": parsed_fields,
            "parsed_data": self._json_safe(parsed_data),
            "parsed_display": self._json_safe(parsed_display),
        }
        self._packet_details.append(detail_entry)
        if len(self._packet_details) > self._max_details:
            self._packet_details = self._packet_details[-self._max_details:]

        # Only log non-heartbeat packets at INFO; heartbeat at DEBUG
        log_level = logging.DEBUG if body.business_type == BusinessType.HEARTBEAT else logging.INFO
        logger.log(log_level,
            f"[{addr}] {ptype} session={header.session_id} "
            f"biz={entry['biz']} src={body.source_code} {entry['detail']}"
        )

    def _biz_name(self, biz_type: int) -> str:
        """Get human-readable business type name."""
        try:
            return BusinessType(biz_type).name
        except ValueError:
            return "UNKNOWN"

    @staticmethod
    def _json_safe(obj):
        """Recursively convert bytes → hex strings for JSON serialization."""
        if isinstance(obj, bytes):
            return obj.hex()
        if isinstance(obj, dict):
            return {k: Dispatcher._json_safe(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [Dispatcher._json_safe(v) for v in obj]
        return obj

    def _log_ip_phone(self, connection, ip_hdr, ip_data, raw_hex: str = ""):
        """Log IP Phone packet info and store in packet details."""
        addr = connection.physical_addr or str(connection.remote_addr)
        ebm_id = ip_data.ebm_id if ip_data else "N/A"

        entry = {
            "time": time.time(),
            "addr": addr,
            "type": "IP_PHONE",
            "biz": f"IP话筒 (0x{IP_PHONE_HEAD:02X})",
            "source": ebm_id,
        }
        self._log_buffer.append(entry)
        if len(self._log_buffer) > self._max_log:
            self._log_buffer = self._log_buffer[-self._max_log:]

        power_switch_name = {0x01: "开播", 0x02: "停播"}.get(
            ip_data.power_switch if ip_data else 0, f"未知({ip_data.power_switch})" if ip_data else "N/A"
        )

        parsed_fields = []
        if ip_data:
            parsed_fields = [
                {"name": "source_logic", "display": ip_data.source_logic or ""},
                {"name": "ebm_id", "display": ip_data.ebm_id or ""},
                {"name": "power_switch", "display": f"{ip_data.power_switch} ({power_switch_name})"},
                {"name": "ebm_class", "display": str(ip_data.ebm_class)},
                {"name": "ebm_type", "display": ip_data.ebm_type or ""},
                {"name": "ebm_level", "display": str(ip_data.ebm_level)},
                {"name": "volume", "display": str(ip_data.volume)},
                {"name": "resource_codes", "display": ", ".join(ip_data.resource_codes or [])},
            ]
        if ip_hdr:
            parsed_fields.insert(0, {"name": "version", "display": str(ip_hdr.version)})
            parsed_fields.insert(1, {"name": "protocol_type", "display": str(ip_hdr.protocol_type)})

        detail_entry = {
            "time": time.time(),
            "time_str": time.strftime("%H:%M:%S", time.localtime()),
            "addr": addr,
            "type": "IP_PHONE",
            "biz": f"0x{IP_PHONE_HEAD:02X}",
            "biz_name": "IP话筒",
            "source": ebm_id,
            "is_ip_phone": True,
            "full_hex": raw_hex,
            "parsed_fields": parsed_fields,
            "parsed_data": {},
            "parsed_display": {},
        }
        self._packet_details.append(detail_entry)
        if len(self._packet_details) > self._max_details:
            self._packet_details = self._packet_details[-self._max_details:]

        logger.info(
            f"[{addr}] IP话筒 | ebm_id={ebm_id} | {power_switch_name}"
        )

    def mark_last_ip_phone_dexin(self):
        """Tag the most recent IP Phone log/detail entry as dexin."""
        for entry in reversed(self._log_buffer):
            if "biz" in entry and "IP话筒" in str(entry.get("biz", "")):
                entry["biz"] = "IP话筒 (dexin)"
                break
        for detail in reversed(self._packet_details):
            if detail.get("is_ip_phone"):
                detail["biz_name"] = "IP话筒 (dexin)"
                break

    def log_sent_packet(self, connection, raw_bytes: bytes):
        """Log an outgoing (server->terminal) packet."""
        from protocol.codec import unpack_header, unpack_body

        raw_hex = raw_bytes.hex()
        hdr_result = unpack_header(raw_bytes)
        if not hdr_result.success:
            return
        header: PacketHeader = hdr_result.data

        body_result = unpack_body(raw_bytes[12:])
        if not body_result.success:
            return
        body: PacketBody = body_result.data

        biz_name = self._biz_name(body.business_type)
        addr = connection.physical_addr or connection.logic_addr or str(connection.remote_addr)
        logic_addr = connection.logic_addr or (body.target_codes[0] if body.target_codes else "")

        # Parse business data using template (out direction)
        parsed_fields = []
        parsed_data = {}
        parsed_display = {}
        if body.data and templates.has_template(body.business_type, "out"):
            tpl_result: TemplateParseResult = templates.parse(body.business_type, "out", body.data)
            if tpl_result.success:
                parsed_fields = [
                    {"name": f.name, "display": f.display, "offset": f.offset,
                     "length": f.length, "hex": f.hex}
                    for f in tpl_result.fields
                ]
                parsed_data = tpl_result.data
                parsed_display = tpl_result.display

        entry = {
            "time": time.time(),
            "addr": addr,
            "logic_addr": logic_addr,
            "session": header.session_id,
            "type": "SND",
            "biz": f"0x{body.business_type:02X} ({biz_name})",
            "source": body.source_code,
            "detail": f"targets={body.target_count}, data_len={body.data_length}",
            "direction": "out",
        }
        self._log_buffer.append(entry)
        if len(self._log_buffer) > self._max_log:
            self._log_buffer = self._log_buffer[-self._max_log:]

        # Store detailed packet info
        detail_entry = {
            "time": time.time(),
            "time_str": time.strftime("%H:%M:%S", time.localtime()),
            "addr": addr,
            "logic_addr": logic_addr,
            "session": header.session_id,
            "type": "SND",
            "direction": "out",
            "biz": body.business_type,
            "biz_name": biz_name,
            "source": body.source_code,
            "target_count": body.target_count,
            "target_codes": body.target_codes,
            "data_length": body.data_length,
            "data_hex": body.data.hex() if body.data else "",
            "full_hex": raw_hex,
            "detail": f"targets={body.target_count}, data_len={body.data_length}",
            # Template-parsed fields
            "parsed_fields": parsed_fields,
            "parsed_data": self._json_safe(parsed_data),
            "parsed_display": self._json_safe(parsed_display),
        }
        self._packet_details.append(detail_entry)
        if len(self._packet_details) > self._max_details:
            self._packet_details = self._packet_details[-self._max_details:]

        logger.info(
            f"[{addr}] SND session={header.session_id} "
            f"biz=0x{body.business_type:02X} ({biz_name}) "
            f"targets={body.target_count} data_len={body.data_length}"
        )

    def get_logs(self, limit: int = 50) -> list[dict]:
        """Get recent log entries."""
        return self._log_buffer[-limit:]

    def get_packet_details(self, limit: int = 50) -> list[dict]:
        """Get recent detailed packet info for web visualization."""
        return self._packet_details[-limit:]
