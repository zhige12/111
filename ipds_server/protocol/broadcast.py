"""IPDS broadcast protocol — start/stop encode/decode."""

import logging
import struct

from protocol.models import (
    BroadcastStartData, BroadcastStopData, GeneralResponseData,
    PacketHeader, PacketBody, ParseResult,
)
from protocol.constants import PacketType, BusinessType
from protocol.packet import build_packet
from utils.bcd import encode_bcd, decode_bcd
from utils.time_util import now_utc

logger = logging.getLogger(__name__)

# ── Broadcast Start ────────────────────────────────────────────
# Data layout:
# [N bytes ebm_id][1B broadcast_type][1B event_level][1B event_type]
# [1B volume][4B start_time][4B end_time][aux_data...]

def parse_broadcast_start(raw: bytes) -> ParseResult:
    """Parse broadcast start data bytes."""
    try:
        if len(raw) < 12:
            return ParseResult(success=False, error="Broadcast start data too short", raw_bytes=raw)

        offset = 0

        # ebm_id: variable length string (null-terminated or fixed)
        # In practice, read until we hit the broadcast_type byte
        # Simplified: assume first 20 bytes are ebm_id (padded)
        ebm_id_bytes = raw[:20]
        ebm_id = ebm_id_bytes.decode("gbk", errors="replace").rstrip("\x00").strip()
        offset = 20

        if offset + 8 > len(raw):
            return ParseResult(success=False, error="Broadcast start truncated", raw_bytes=raw)

        broadcast_type = raw[offset]; offset += 1
        event_level = raw[offset]; offset += 1
        event_type = raw[offset]; offset += 1
        volume = raw[offset]; offset += 1

        start_time = struct.unpack_from(">I", raw, offset)[0]; offset += 4
        end_time = struct.unpack_from(">I", raw, offset)[0]; offset += 4

        # aux_data: remaining bytes
        aux_data_list = []
        if offset < len(raw):
            aux_data_list.append(raw[offset:])

        data = BroadcastStartData(
            ebm_id=ebm_id,
            broadcast_type=broadcast_type,
            event_level=event_level,
            event_type=event_type,
            volume=volume,
            start_time=start_time,
            end_time=end_time,
            aux_data_list=aux_data_list,
        )
        return ParseResult(success=True, data=data, raw_bytes=raw)

    except Exception as e:
        logger.exception("Failed to parse broadcast start")
        return ParseResult(success=False, error=str(e), raw_bytes=raw)


def build_broadcast_start(
    session_id: int,
    source_code: str,
    target_code: str,
    data: BroadcastStartData,
) -> bytes:
    """Build a broadcast start request packet."""
    # Encode ebm_id as bytes
    ebm_bytes = data.ebm_id.encode("gbk", errors="replace").ljust(20, b"\x00")[:20]

    body_data = bytearray()
    body_data.extend(ebm_bytes)
    body_data.append(data.broadcast_type & 0xFF)
    body_data.append(data.event_level & 0xFF)
    body_data.append(data.event_type & 0xFF)
    body_data.append(data.volume & 0xFF)
    body_data.extend(struct.pack(">I", data.start_time))
    body_data.extend(struct.pack(">I", data.end_time))
    for aux in data.aux_data_list:
        body_data.extend(aux)

    header = PacketHeader(
        session_id=session_id,
        packet_type=PacketType.REQUEST,
    )
    body = PacketBody(
        source_code=source_code,
        target_count=1,
        target_codes=[target_code],
        business_type=BusinessType.START,
        data_length=len(body_data),
        data=bytes(body_data),
    )
    return build_packet(header, body)


# ── Broadcast Stop ─────────────────────────────────────────────

def parse_broadcast_stop(raw: bytes) -> ParseResult:
    """Parse broadcast stop data bytes."""
    try:
        if len(raw) < 1:
            return ParseResult(success=False, error="Broadcast stop data too short", raw_bytes=raw)

        ebm_id = raw.decode("gbk", errors="replace").rstrip("\x00").strip()
        data = BroadcastStopData(ebm_id=ebm_id)
        return ParseResult(success=True, data=data, raw_bytes=raw)

    except Exception as e:
        logger.exception("Failed to parse broadcast stop")
        return ParseResult(success=False, error=str(e), raw_bytes=raw)


def build_broadcast_stop(
    session_id: int,
    source_code: str,
    target_code: str,
    ebm_id: str,
) -> bytes:
    """Build a broadcast stop request packet."""
    ebm_bytes = ebm_id.encode("gbk", errors="replace")

    header = PacketHeader(
        session_id=session_id,
        packet_type=PacketType.REQUEST,
    )
    body = PacketBody(
        source_code=source_code,
        target_count=1,
        target_codes=[target_code],
        business_type=BusinessType.STOP,
        data_length=len(ebm_bytes),
        data=ebm_bytes,
    )
    return build_packet(header, body)


# ── General Response ───────────────────────────────────────────

def parse_general_response(raw: bytes) -> ParseResult:
    """Parse a general response data block."""
    try:
        if len(raw) < 6:
            return ParseResult(success=False, error="General response too short", raw_bytes=raw)

        offset = 0
        result_code = raw[offset]; offset += 1
        desc_length = raw[offset]; offset += 1

        if offset + desc_length + 4 > len(raw):
            return ParseResult(success=False, error="General response truncated", raw_bytes=raw)

        result_desc = raw[offset:offset + desc_length].decode("gbk", errors="replace")
        offset += desc_length

        timestamp = struct.unpack_from(">I", raw, offset)[0]

        data = GeneralResponseData(
            result_code=result_code,
            result_desc_length=desc_length,
            result_desc=result_desc,
            timestamp=timestamp,
        )
        return ParseResult(success=True, data=data, raw_bytes=raw)

    except Exception as e:
        logger.exception("Failed to parse general response")
        return ParseResult(success=False, error=str(e), raw_bytes=raw)
