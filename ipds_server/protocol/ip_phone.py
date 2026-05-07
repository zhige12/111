"""IP Phone protocol — encode/decode for IP microphone terminals."""

import logging
import struct

from protocol.models import IPPhoneHeader, IPPhoneData, IPPhoneResponse, ParseResult
from protocol.constants import IP_PHONE_HEAD
from utils.bcd import decode_bcd
from utils.time_util import now_utc

logger = logging.getLogger(__name__)

# IP Phone packet format (no magic, no CRC):
# [1B head=0x49][1B version][1B protocol_type][1B platform_type][1B data_length]
# [data_length bytes of IPPhoneData]

def parse_ip_phone_packet(raw: bytes) -> ParseResult:
    """Parse an IP Phone packet.

    Args:
        raw: Raw bytes starting with 0x49 header.

    Returns:
        ParseResult with IPPhoneHeader + IPPhoneData or error.
    """
    try:
        if len(raw) < 6:  # 5 header + at least 1 data byte
            return ParseResult(success=False, error="IP Phone packet too short", raw_bytes=raw)

        if raw[0] != IP_PHONE_HEAD:
            return ParseResult(
                success=False,
                error=f"Bad IP Phone header: 0x{raw[0]:02X} (expected 0x{IP_PHONE_HEAD:02X})",
                raw_bytes=raw,
            )

        offset = 0

        # Parse 5-byte header
        head = raw[offset]; offset += 1
        version = raw[offset]; offset += 1
        protocol_type = raw[offset]; offset += 1
        platform_type = raw[offset]; offset += 1
        data_length = raw[offset]; offset += 1

        ip_hdr = IPPhoneHeader(
            head=head,
            version=version,
            protocol_type=protocol_type,
            platform_type=platform_type,
            data_length=data_length,
        )

        # Validate data length
        if len(raw) < 5 + data_length:
            return ParseResult(
                success=False,
                error=f"IP Phone data truncated: need {data_length}, got {len(raw) - 5}",
                raw_bytes=raw,
            )

        data_bytes = raw[5:5 + data_length]

        # Parse IPPhoneData from data_bytes
        ip_data = _parse_ip_phone_data(data_bytes)

        return ParseResult(
            success=True,
            data={"header": ip_hdr, "data": ip_data},
            raw_bytes=raw,
        )

    except Exception as e:
        logger.exception("Failed to parse IP Phone packet")
        return ParseResult(success=False, error=str(e), raw_bytes=raw)


def _parse_ip_phone_data(raw: bytes) -> IPPhoneData:
    """Parse IP Phone data payload.

    Layout (approximate, based on protocol spec):
    [N bytes ebm_id][1B power_switch][1B ebm_class][1B ebm_type][1B ebm_level]
    [4B start_time][4B end_time][1B volume][1B resource_code_type]
    [1B resource_code_number][1B resource_code_length][N×resource_codes]
    [2B rds_freq][...]
    """
    if len(raw) < 16:
        return IPPhoneData()

    offset = 0

    # ebm_id: variable length string (read until null or fixed 20 bytes)
    ebm_id_end = raw.find(b'\x00', 0, min(20, len(raw)))
    if ebm_id_end == -1:
        ebm_id_end = min(20, len(raw))
    ebm_id = raw[:ebm_id_end].decode("gbk", errors="replace").strip()
    offset = 20  # fixed 20 bytes for ebm_id field

    if offset + 10 > len(raw):
        return IPPhoneData(ebm_id=ebm_id)

    power_switch = raw[offset]; offset += 1
    ebm_class = raw[offset]; offset += 1
    ebm_type = raw[offset]; offset += 1
    ebm_level = raw[offset]; offset += 1

    start_time = struct.unpack_from(">I", raw, offset)[0]; offset += 4
    end_time = struct.unpack_from(">I", raw, offset)[0]; offset += 4

    volume = raw[offset]; offset += 1
    resource_code_type = raw[offset]; offset += 1
    resource_code_number = raw[offset]; offset += 1
    resource_code_length = raw[offset]; offset += 1

    # Parse resource codes
    resource_codes = []
    for _ in range(resource_code_number):
        if offset + resource_code_length > len(raw):
            break
        rc = raw[offset:offset + resource_code_length].decode("gbk", errors="replace").strip()
        resource_codes.append(rc)
        offset += resource_code_length

    rds_freq = 0
    if offset + 2 <= len(raw):
        rds_freq = struct.unpack_from(">H", raw, offset)[0]

    return IPPhoneData(
        ebm_id=ebm_id,
        power_switch=power_switch,
        ebm_class=ebm_class,
        ebm_type=ebm_type,
        ebm_level=ebm_level,
        start_time=start_time,
        end_time=end_time,
        volume=volume,
        resource_code_type=resource_code_type,
        resource_code_number=resource_code_number,
        resource_code_length=resource_code_length,
        resource_codes=resource_codes,
        rds_freq=rds_freq,
    )


def build_ip_phone_response(back_code: int, back_data: bytes = b"") -> bytes:
    """Build an IP Phone response (no header magic, no CRC).

    Format: [1B back_code][1B back_data_len][back_data]

    Args:
        back_code: Response code (e.g., 0=success).
        back_data: Optional response data bytes.

    Returns:
        Raw bytes (no packet wrapper).
    """
    buf = bytearray()
    buf.append(back_code & 0xFF)
    buf.append(len(back_data) & 0xFF)
    buf.extend(back_data)
    return bytes(buf)


def is_ip_phone_packet(raw: bytes) -> bool:
    """Check if raw bytes start with IP Phone header (0x49)."""
    return len(raw) > 0 and raw[0] == IP_PHONE_HEAD
