"""IPDS terminal status query protocol (0x11) — encode/decode.

Reference: EBSXProtocolHexUnpack StatusQueryParser.cs

Status query REQUEST (IPDS → terminal):
  [1B param_count][2B×N param_id LE]

Status query RESPONSE (terminal → IPDS):
  [1B ResCode][2B ResDescLen BE][ResDescLenB ASCII]
  [1B param_count]
  repeated: [2B param_id LE][1B param_len][param_lenB value]

Note: param_id fields are little-endian on wire (matching heartbeat DUP TLV).
"""

import logging
import struct

from protocol.models import ParseResult, PacketHeader, PacketBody
from protocol.constants import PacketType, BusinessType
from protocol.packet import build_packet

logger = logging.getLogger(__name__)


def parse_status_query_request(raw: bytes) -> ParseResult:
    """Parse status query request data (IPDS → terminal).

    Format: [1B param_count][2B×N param_id LE]

    Returns:
        ParseResult with data = list[int] of param IDs.
    """
    try:
        if len(raw) < 1:
            return ParseResult(success=False, error="Status query request too short", raw_bytes=raw)

        offset = 0
        count = raw[offset]; offset += 1
        param_ids = []

        for _ in range(count):
            if offset + 2 > len(raw):
                break
            pid = struct.unpack_from("<H", raw, offset)[0]; offset += 2
            param_ids.append(pid)

        return ParseResult(success=True, data=param_ids, raw_bytes=raw)

    except Exception as e:
        logger.exception("Failed to parse status query request")
        return ParseResult(success=False, error=str(e), raw_bytes=raw)


def build_status_query_request(
    session_id: int,
    source_code: str,
    target_code: str,
    param_ids: list[int],
) -> bytes:
    """Build a 0x11 status query request packet.

    Args:
        session_id: Session ID.
        source_code: 18-digit source object code.
        target_code: 18-digit target terminal code.
        param_ids: List of parameter IDs (uint16) to query.
    """
    data = bytearray()
    data.append(len(param_ids) & 0xFF)
    for pid in param_ids:
        data.extend(struct.pack("<H", pid))

    header = PacketHeader(
        session_id=session_id,
        packet_type=PacketType.REQUEST,
    )
    body = PacketBody(
        source_code=source_code,
        target_count=1,
        target_codes=[target_code],
        business_type=BusinessType.STATUS_QUERY,
        data_length=len(data),
        data=bytes(data),
    )
    return build_packet(header, body)


def parse_status_query_response(raw: bytes) -> ParseResult:
    """Parse terminal status query response data.

    Format:
      [1B ResCode][2B ResDescLen BE][ResDescLenB ASCII]
      [1B param_count]
      repeated: [2B param_id LE][1B param_len][param_lenB value]

    Returns:
        ParseResult with data = dict:
          {
            "result_code": int,
            "result_desc": str,
            "params": {param_id: bytes, ...}
          }
    """
    try:
        if len(raw) < 3:
            return ParseResult(success=False, error="Status query response too short", raw_bytes=raw)

        offset = 0
        result_code = raw[offset]; offset += 1
        desc_len = struct.unpack_from(">H", raw, offset)[0]; offset += 2

        result_desc = ""
        if desc_len > 0 and offset + desc_len <= len(raw):
            result_desc = raw[offset:offset + desc_len].decode("ascii", errors="replace")
            offset += desc_len

        if offset >= len(raw):
            return ParseResult(success=False, error="Status query response missing param count", raw_bytes=raw)

        param_count = raw[offset]; offset += 1
        params = {}

        for _ in range(param_count):
            if offset + 3 > len(raw):
                break
            param_id = struct.unpack_from("<H", raw, offset)[0]; offset += 2
            param_len = raw[offset]; offset += 1
            if offset + param_len > len(raw):
                break
            params[param_id] = raw[offset:offset + param_len]
            offset += param_len

        return ParseResult(
            success=True,
            data={
                "result_code": result_code,
                "result_desc": result_desc,
                "params": params,
            },
            raw_bytes=raw,
        )

    except Exception as e:
        logger.exception("Failed to parse status query response")
        return ParseResult(success=False, error=str(e), raw_bytes=raw)


def build_status_query_response(
    session_id: int,
    source_code: str,
    target_code: str,
    result_code: int = 0,
    result_desc: str = "",
    params: dict[int, bytes] | None = None,
    sign_flag: int = 0,
) -> bytes:
    """Build a 0x11 status query response packet (placeholder).

    Reserved for future implementation.
    """
    raise NotImplementedError("build_status_query_response not yet implemented")
