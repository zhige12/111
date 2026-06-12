"""IPDS authentication protocol — encode/decode.

Reference: DeviceFactory.cs ParseAuthPkt()
Protocol tool: AuthParser.cs

Auth request data layout (after body business data):
  [9B source_code BCD][1B auth_type]
  auth_type=1 (password): [1B user_len][user][1B pass_len][pass][1B phy_len][phy_addr]
  auth_type=2 (cert):     [2B cert_len BE][cert][1B phy_len][phy_addr]
  auth_type=3 (biometric):[2B bio_len BE][bio][1B phy_len][phy_addr]

Auth response data layout (same as CommonResponseParser):
  [1B ResCode][2B ResDescLen BE][ResDesc]
  When ResDescLen >= 4: first 4 bytes = UTC timestamp, rest = optional text

Reference: GxDevice.cs PostAuthPkt() lines 150-203
"""

import logging
import struct

from protocol.models import AuthRequestData, AuthResponseData, ParseResult
from protocol.models import PacketHeader, PacketBody
from protocol.constants import PacketType, BusinessType
from protocol.packet import build_packet
from utils.bcd import decode_bcd
from utils.time_util import now_utc

logger = logging.getLogger(__name__)


def parse_auth_request(raw: bytes) -> ParseResult:
    """Parse authentication request data bytes.

    Handles auth_type 1 (password), 2 (certificate), 3 (biometric).
    Reference: DeviceFactory.cs:779-812 ParseAuthPkt()
    """
    try:
        if len(raw) < 10:
            return ParseResult(success=False, error="Auth request data too short", raw_bytes=raw)

        offset = 0

        # Source code: 9 bytes BCD → 18 digits
        source_code = decode_bcd(raw[offset:offset + 9])
        offset += 9

        # Auth type: 1B
        auth_type = raw[offset]
        offset += 1

        username = ""
        password = ""
        cert_data = b""

        if auth_type == 1:
            # Password auth: [1B user_len][user GBK][1B pass_len][pass GBK]
            if offset >= len(raw):
                return ParseResult(success=False, error="Auth truncated at username length", raw_bytes=raw)
            user_len = raw[offset]; offset += 1
            username = raw[offset:offset + user_len].decode("gbk", errors="replace")
            offset += user_len

            if offset >= len(raw):
                return ParseResult(success=False, error="Auth truncated at password length", raw_bytes=raw)
            pass_len = raw[offset]; offset += 1
            password = raw[offset:offset + pass_len].decode("gbk", errors="replace")
            offset += pass_len

        elif auth_type == 2:
            # Certificate auth: [2B cert_len BE][cert data]
            if offset + 2 > len(raw):
                return ParseResult(success=False, error="Auth truncated at cert length", raw_bytes=raw)
            cert_len = struct.unpack_from(">H", raw, offset)[0]; offset += 2
            cert_data = raw[offset:offset + cert_len]
            offset += cert_len

        elif auth_type == 3:
            # Biometric auth: [2B bio_len BE][bio data]
            if offset + 2 > len(raw):
                return ParseResult(success=False, error="Auth truncated at bio length", raw_bytes=raw)
            bio_len = struct.unpack_from(">H", raw, offset)[0]; offset += 2
            cert_data = raw[offset:offset + bio_len]
            offset += bio_len

        else:
            logger.warning(f"Unknown auth_type={auth_type}, skipping credential data")

        # Physical address: [1B phy_len][phy_addr BCD]
        physical_code = ""
        if offset < len(raw):
            phy_len = raw[offset]; offset += 1
            if phy_len > 0 and offset + phy_len <= len(raw):
                physical_code = decode_bcd(raw[offset:offset + phy_len])
                offset += phy_len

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


def build_auth_response(
    session_id: int,
    success: bool,
    source_code: str = "061245000000000000",
    target_code: str = "",
    timing_offset: int = 0,
    sign_flag: int = 0,
    sm2_private_key: str = "",
) -> bytes:
    """Build authentication response packet.

    Reference: GxDevice.cs PostAuthPkt() lines 150-203
    Data area: [ResCode 1B][ResDescLen 2B=0x0004][ResDesc 4B=UTC timestamp]
    Same format as heartbeat response.
    """
    result_code = 0 if success else 51

    timestamp = now_utc() + timing_offset * 3600

    data = bytearray()
    data.append(result_code & 0xFF)           # ResCode
    data.extend(struct.pack(">H", 4))         # ResDescLen = 4
    data.extend(struct.pack(">I", timestamp)) # ResDesc = UTC timestamp

    header = PacketHeader(
        session_id=session_id,
        packet_type=PacketType.RESPONSE,
        sign_flag=sign_flag,
    )

    target_codes = [target_code] if target_code else []
    target_count = 1 if target_code else 0

    body = PacketBody(
        source_code=source_code,
        target_count=target_count,
        target_codes=target_codes,
        business_type=BusinessType.AUTH,
        data_length=len(data),
        data=bytes(data),
    )
    return build_packet(header, body)


def parse_auth_response(raw: bytes) -> ParseResult:
    """Parse authentication response data bytes.

    Format: [1B ResCode][2B ResDescLen BE][ResDesc]
    When ResDescLen >= 4: first 4 bytes = UTC timestamp.
    """
    try:
        if len(raw) < 3:
            return ParseResult(success=False, error="Auth response too short", raw_bytes=raw)

        offset = 0
        result_code = raw[offset]; offset += 1
        desc_length = struct.unpack_from(">H", raw, offset)[0]; offset += 2

        result_desc = ""
        if offset + desc_length <= len(raw) and desc_length >= 4:
            # First 4 bytes = timestamp, rest = optional text
            timestamp = struct.unpack_from(">I", raw, offset)[0]
            text_len = desc_length - 4
            if text_len > 0:
                result_desc = raw[offset + 4:offset + desc_length].decode("gbk", errors="replace")
            else:
                result_desc = ""
        elif offset + desc_length <= len(raw) and desc_length > 0:
            result_desc = raw[offset:offset + desc_length].decode("gbk", errors="replace")

        data = AuthResponseData(
            result_code=result_code,
            result_desc=result_desc,
        )
        return ParseResult(success=True, data=data, raw_bytes=raw)

    except Exception as e:
        logger.exception("Failed to parse auth response")
        return ParseResult(success=False, error=str(e), raw_bytes=raw)
