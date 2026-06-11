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


def build_heartbeat_response(
    session_id: int,
    source_code: str = "061245000000000000",
    target_code: str = "",
    timestamp: int | None = None,
    business_type: int = 0x10,
    timing_offset: int = 0,
) -> bytes:
    """Build heartbeat response (一般应答 with timestamp for time sync).

    Reference: GxDevice.cs HeartResPkt()
    Packet type = 0x02 (RESPONSE).
    Data area: [ResCode 1B][ResDescLen 2B][ResDesc 4B timestamp] = 7 bytes.
    """
    if timestamp is None:
        timestamp = now_utc() + timing_offset * 3600

    header = PacketHeader(session_id=session_id, packet_type=PacketType.RESPONSE)

    data = bytearray()
    data.append(0x00)                              # _ResCode
    data.extend(struct.pack(">H", 4))              # _ResDescLen = 4
    data.extend(struct.pack(">I", timestamp))      # _ResDesc = UTC timestamp

    target_codes = [target_code] if target_code else []
    target_count = 1 if target_code else 0

    body = PacketBody(
        source_code=source_code,
        target_count=target_count,
        target_codes=target_codes,
        business_type=business_type,
        data_length=len(data),
        data=bytes(data),
    )
    return build_packet(header, body)


def build_time_sync_packet(
    session_id: int,
    source_code: str,
    target_code: str,
    timing_offset: int = 0,
) -> bytes:
    """Build standalone time sync packet (0x18).

    Reference: GxDevice.cs TimeSync()
    Packet type = 0x01 (REQUEST).
    Data area: only 4B UTC timestamp (no ResCode/ResDescLen/ResDesc).
    """
    timestamp = now_utc() + timing_offset * 3600

    header = PacketHeader(session_id=session_id, packet_type=PacketType.REQUEST)

    body = PacketBody(
        source_code=source_code,
        target_count=1,
        target_codes=[target_code],
        business_type=0x18,
        data_length=4,
        data=struct.pack(">I", timestamp),
    )
    return build_packet(header, body)
