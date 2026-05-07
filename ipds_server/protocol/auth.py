"""IPDS authentication protocol — encode/decode."""

import logging
import struct

from protocol.models import AuthRequestData, AuthResponseData, ParseResult
from protocol.models import PacketHeader, PacketBody, GeneralResponseData
from protocol.constants import PacketType, BusinessType
from protocol.packet import build_packet
from utils.bcd import decode_bcd

logger = logging.getLogger(__name__)

# Auth request data layout:
# [10B source_code (BCD)][1B auth_type][N bytes username][M bytes password][K bytes physical_code]
# In practice: username and password are variable-length strings

def parse_auth_request(raw: bytes) -> ParseResult:
    """Parse authentication request data bytes.

    Layout: [10B source_code][1B auth_type][1B username_len][username]
            [1B password_len][password][1B physical_code_len][physical_code]
    """
    try:
        if len(raw) < 13:  # 10 + 1 + 1 + 1 minimum
            return ParseResult(success=False, error="Auth request data too short", raw_bytes=raw)

        offset = 0

        # source_code: 10 bytes BCD
        source_code = decode_bcd(raw[offset:offset + 10], 10)
        offset += 10

        # auth_type: 1B
        auth_type = raw[offset]
        offset += 1

        # username: [1B length][string]
        if offset >= len(raw):
            return ParseResult(success=False, error="Auth request truncated at username", raw_bytes=raw)
        username_len = raw[offset]
        offset += 1
        if offset + username_len > len(raw):
            return ParseResult(success=False, error="Auth request truncated at username data", raw_bytes=raw)
        username = raw[offset:offset + username_len].decode("gbk", errors="replace")
        offset += username_len

        # password: [1B length][string]
        if offset >= len(raw):
            return ParseResult(success=False, error="Auth request truncated at password", raw_bytes=raw)
        password_len = raw[offset]
        offset += 1
        if offset + password_len > len(raw):
            return ParseResult(success=False, error="Auth request truncated at password data", raw_bytes=raw)
        password = raw[offset:offset + password_len].decode("gbk", errors="replace")
        offset += password_len

        # physical_code: [1B length][string] (optional)
        physical_code = ""
        if offset < len(raw):
            phys_code_len = raw[offset]
            offset += 1
            if offset + phys_code_len <= len(raw):
                physical_code = raw[offset:offset + phys_code_len].decode("gbk", errors="replace")
                offset += phys_code_len

        data = AuthRequestData(
            source_code=source_code,
            auth_type=auth_type,
            username=username,
            password=password,
            physical_code=physical_code,
        )
        return ParseResult(success=True, data=data, raw_bytes=raw)

    except Exception as e:
        logger.exception("Failed to parse auth request")
        return ParseResult(success=False, error=str(e), raw_bytes=raw)


def build_auth_response(session_id: int, success: bool, desc: str = "") -> bytes:
    """Build an authentication response packet.

    Args:
        session_id: Session ID for the response header.
        success: Whether authentication succeeded.
        desc: Description text (optional).

    Returns:
        Complete packet bytes.
    """
    result_code = 0 if success else 51  # 0=success, 51=auth fail
    if not desc:
        desc = "认证成功" if success else "用户名或密码错误"

    desc_bytes = desc.encode("gbk", errors="replace")
    data = bytearray()
    data.append(result_code & 0xFF)           # 1B result_code
    data.append(len(desc_bytes) & 0xFF)       # 1B desc_length
    data.extend(desc_bytes)                    # N bytes desc

    header = PacketHeader(
        session_id=session_id,
        packet_type=PacketType.RESPONSE,
    )
    body = PacketBody(
        source_code="0000000000",
        business_type=BusinessType.AUTH,
        data_length=len(data),
        data=bytes(data),
    )
    return build_packet(header, body)


def parse_auth_response(raw: bytes) -> ParseResult:
    """Parse authentication response data bytes."""
    try:
        if len(raw) < 2:
            return ParseResult(success=False, error="Auth response too short", raw_bytes=raw)

        offset = 0
        result_code = raw[offset]; offset += 1
        desc_length = raw[offset]; offset += 1

        if offset + desc_length > len(raw):
            return ParseResult(success=False, error="Auth response truncated", raw_bytes=raw)

        result_desc = raw[offset:offset + desc_length].decode("gbk", errors="replace")

        data = AuthResponseData(
            result_code=result_code,
            result_desc=result_desc,
        )
        return ParseResult(success=True, data=data, raw_bytes=raw)

    except Exception as e:
        logger.exception("Failed to parse auth response")
        return ParseResult(success=False, error=str(e), raw_bytes=raw)
