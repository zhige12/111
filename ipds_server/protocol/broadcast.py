"""IPDS broadcast protocol — start/stop encode/decode."""

import logging
import struct

from gmssl import sm2

from protocol.models import (
    BroadcastStartData, BroadcastStopData, GeneralResponseData,
    PacketHeader, PacketBody, ParseResult, VerifyData,
)
from protocol.constants import PacketType, BusinessType
from protocol.packet import build_packet
from utils.bcd import encode_bcd, decode_bcd
from utils.time_util import now_utc

logger = logging.getLogger(__name__)

_sm2_instance: sm2.CryptSM2 | None = None


def _get_sm2(private_key: str) -> sm2.CryptSM2:
    global _sm2_instance
    if _sm2_instance is None:
        _sm2_instance = sm2.CryptSM2(private_key=private_key, public_key="")
    return _sm2_instance


def _make_sign_func(private_key: str):
    def sign(data: bytes) -> bytes:
        sm2_crypt = _get_sm2(private_key)
        sig_hex = sm2_crypt.sign_with_sm3(data)
        return bytes.fromhex(sig_hex)
    return sign

# ── Broadcast Start ────────────────────────────────────────────
# Data layout:
# [15B ebm_id][1B broadcast_type][1B event_level][5B event_type]
# [1B volume][4B start_time][4B end_time][aux_data...]

def parse_broadcast_start(raw: bytes) -> ParseResult:
    """Parse broadcast start data bytes."""
    try:
        # 最小长度: 15(ebm_id) + 1(broadcast_type) + 1(event_level) + 5(event_type)
        #          + 1(volume) + 4(start_time) + 4(end_time) = 31
        if len(raw) < 31:
            return ParseResult(success=False, error="Broadcast start data too short", raw_bytes=raw)

        offset = 0

        # ebm_id: 15 bytes BCD (30 digits)
        ebm_id_bytes = raw[:15]
        ebm_id = decode_bcd(ebm_id_bytes, 30)
        offset = 15

        if offset + 16 > len(raw):
            return ParseResult(success=False, error="Broadcast start truncated", raw_bytes=raw)

        broadcast_type = raw[offset]; offset += 1
        event_level = raw[offset]; offset += 1
        # event_type: 5 bytes ASCII (默认 "11111" → 0x31 0x31 0x31 0x31 0x31)
        event_type = raw[offset:offset + 5].decode("ascii", errors="replace")
        offset += 5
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
    sign_flag: int = 0,
    sm2_private_key: str = "",
) -> bytes:
    from protocol.ip_phone import to_message_code30
    ebm_30 = to_message_code30(data.ebm_id) if len(data.ebm_id) == 35 else data.ebm_id
    ebm_bytes = encode_bcd(ebm_30.ljust(30, "0")[:30]) or b"\x00" * 15

    event_type_str = str(data.event_type or "11111")
    event_type_bytes = event_type_str.encode("ascii")[:5].ljust(5, b"0")

    body_data = bytearray()
    body_data.extend(ebm_bytes)
    body_data.append(data.broadcast_type & 0xFF)
    body_data.append(data.event_level & 0xFF)
    body_data.extend(event_type_bytes)
    body_data.append(data.volume & 0xFF)
    body_data.extend(struct.pack(">I", data.start_time))
    body_data.extend(struct.pack(">I", data.end_time))
    for aux in data.aux_data_list:
        body_data.extend(aux)

    header = PacketHeader(
        session_id=session_id,
        packet_type=PacketType.REQUEST,
        sign_flag=sign_flag,
    )
    body = PacketBody(
        source_code=source_code,
        target_count=1,
        target_codes=[target_code],
        business_type=BusinessType.START,
        data_length=len(body_data),
        data=bytes(body_data),
    )

    verify_data = None
    sign_func = None
    if sign_flag == 1:
        verify_data = VerifyData(
            sig_info_length=0,
            sig_time=now_utc(),
            cert_no="000000000000",
            signature=b"\x00" * 64,
            crc32=0,
        )
        if sm2_private_key:
            sign_func = _make_sign_func(sm2_private_key)

    return build_packet(header, body, verify_data, sign_func)


# ── Broadcast Stop ─────────────────────────────────────────────

def parse_broadcast_stop(raw: bytes) -> ParseResult:
    """Parse broadcast stop data bytes."""
    try:
        if len(raw) < 1:
            return ParseResult(success=False, error="Broadcast stop data too short", raw_bytes=raw)

        # ebm_id: 15 bytes BCD (30 digits)
        ebm_id = decode_bcd(raw[:15], 30) if len(raw) >= 15 else raw.hex()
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
    sign_flag: int = 0,
    sm2_private_key: str = "",
) -> bytes:
    from protocol.ip_phone import to_message_code30
    ebm_30 = to_message_code30(ebm_id) if len(ebm_id) == 35 else ebm_id
    ebm_bytes = encode_bcd(ebm_30.ljust(30, "0")[:30]) or b"\x00" * 15

    header = PacketHeader(
        session_id=session_id,
        packet_type=PacketType.REQUEST,
        sign_flag=sign_flag,
    )
    body = PacketBody(
        source_code=source_code,
        target_count=1,
        target_codes=[target_code],
        business_type=BusinessType.STOP,
        data_length=len(ebm_bytes),
        data=ebm_bytes,
    )

    verify_data = None
    sign_func = None
    if sign_flag == 1:
        verify_data = VerifyData(
            sig_info_length=0,
            sig_time=now_utc(),
            cert_no="000000000000",
            signature=b"\x00" * 64,
            crc32=0,
        )
        if sm2_private_key:
            sign_func = _make_sign_func(sm2_private_key)

    return build_packet(header, body, verify_data, sign_func)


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
