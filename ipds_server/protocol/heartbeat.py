"""IPDS heartbeat protocol — encode/decode."""

import logging
import struct

from protocol.models import HeartbeatData, ParseResult, PacketHeader, PacketBody
from protocol.constants import PacketType, HEADER_SIZE
from protocol.codec import pack_body
from protocol.packet import build_packet
from utils.time_util import now_utc

logger = logging.getLogger(__name__)


def parse_heartbeat_data(raw: bytes) -> ParseResult:
    """Parse heartbeat data per spec 2.5.3.1.

    Layout: [1B work_status][1B first_register][1B phys_addr_len][N B phys_addr]
            [extension data...]
    """
    try:
        if len(raw) < 3:
            return ParseResult(success=False, error="Heartbeat data too short", raw_bytes=raw)

        off = 0
        work_status = raw[off]; off += 1
        first_register = raw[off]; off += 1
        phys_addr_len = raw[off]; off += 1

        if off + phys_addr_len > len(raw):
            return ParseResult(success=False, error="Phys addr truncated", raw_bytes=raw)

        phys_raw = raw[off:off + phys_addr_len]
        phys_addr = ''.join(['%02X' % b for b in phys_raw])
        off += phys_addr_len

        ext_type = 0
        ext_length = 0
        ext_data = b""
        if off < len(raw):
            ext_type = raw[off]; off += 1
        if off + 4 <= len(raw):
            ext_length = struct.unpack_from(">I", raw, off)[0]; off += 4
            if off + ext_length <= len(raw):
                ext_data = raw[off:off + ext_length]
                off += ext_length

        remaining = raw[off:] if off < len(raw) else b""

        hb = HeartbeatData(
            work_status=work_status, first_register=first_register,
            physical_addr_len=phys_addr_len, physical_addr=phys_addr,
            ext_type=ext_type, ext_length=ext_length, ext_data=ext_data,
        )

        if remaining:
            logger.debug(f"  Heartbeat remaining ({len(remaining)}B): {remaining.hex()}")

        return ParseResult(success=True, data=hb, raw_bytes=raw)

    except Exception as e:
        return ParseResult(success=False, error=str(e), raw_bytes=raw)


def build_heartbeat_response(session_id: int, timestamp: int | None = None, business_type: int = 0x10) -> bytes:
    """Build heartbeat response (一般应答 with timestamp for time sync)."""
    if timestamp is None:
        timestamp = now_utc()

    header = PacketHeader(session_id=session_id, packet_type=PacketType.RESPONSE)

    desc = "OK"
    desc_bytes = desc.encode("gbk")
    data = bytearray()
    data.append(0)
    data.append(len(desc_bytes))
    data.extend(desc_bytes)
    data.extend(struct.pack(">I", timestamp))

    body = PacketBody(
        source_code="000000000000000000",
        target_count=0,
        business_type=business_type,
        data_length=len(data),
        data=bytes(data),
    )
    return build_packet(header, body)
