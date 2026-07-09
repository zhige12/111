"""IP Phone protocol — encode/decode for IP microphone/adapter terminals.

Reference: Ipds_net6 DeviceFactory.ParseIPMicroPkt / ParseIPMicroCmd
"""

import logging
import struct

from protocol.models import IPPhoneHeader, IPPhoneData, IPPhoneResponse, ParseResult
from protocol.constants import IP_PHONE_HEAD

logger = logging.getLogger(__name__)


def parse_ip_phone_packet(raw: bytes) -> ParseResult:
    """Parse an IP Phone packet (0x49).

    Packet format:
      [1B head=0x49][2B version][1B serv_type][1B platform_type][4B data_length]
      [data_length bytes of cmd_data]

    Args:
        raw: Raw bytes starting with 0x49 header.

    Returns:
        ParseResult with {"header": IPPhoneHeader, "data": IPPhoneData}.
    """
    try:
        if len(raw) < 9:
            return ParseResult(success=False, error="IP Phone packet too short", raw_bytes=raw)

        if raw[0] != IP_PHONE_HEAD:
            return ParseResult(
                success=False,
                error=f"Bad IP Phone header: 0x{raw[0]:02X} (expected 0x{IP_PHONE_HEAD:02X})",
                raw_bytes=raw,
            )

        offset = 0
        head = raw[offset]; offset += 1
        version = struct.unpack_from(">H", raw, offset)[0]; offset += 2
        serv_type = raw[offset]; offset += 1
        platform_type = raw[offset]; offset += 1
        data_length = struct.unpack_from(">I", raw, offset)[0]; offset += 4

        ip_hdr = IPPhoneHeader(
            head=head,
            version=version,
            protocol_type=serv_type,
            platform_type=platform_type,
            data_length=data_length,
        )

        if len(raw) < 9 + data_length:
            return ParseResult(
                success=False,
                error=f"IP Phone data truncated: need {data_length}, got {len(raw) - 9}",
                raw_bytes=raw,
            )

        cmd_data = raw[9:9 + data_length]
        ip_data = _parse_ip_phone_data(cmd_data)

        return ParseResult(
            success=True,
            data={"header": ip_hdr, "data": ip_data},
            raw_bytes=raw,
        )

    except Exception as e:
        logger.exception("Failed to parse IP Phone packet")
        return ParseResult(success=False, error=str(e), raw_bytes=raw)


def _parse_ip_phone_data(cmd: bytes) -> IPPhoneData:
    """Parse IP Phone command data payload.

    Layout (Reference: ParseIPMicroCmd):
      [9B  source_logic (BCD, overlaps with ebm_id prefix)]
      [15B ebm_id (BCD, first 9 bytes = source_logic)]
      [1B  power_switch]
      [1B  ebm_class]
      [5B  ebm_type]
      [1B  ebm_level]
      [4B  start_time]
      [4B  end_time]
      [1B  volume]
      [1B  resource_code_type]
      [1B  resource_code_number]
      [1B  resource_code_length]
      [N×L resource_codes (BCD)]
    """
    if len(cmd) < 35:
        return IPPhoneData()

    def _bcd(b: bytes) -> str:
        return ''.join(['%02X' % x for x in b])

    source_logic = _bcd(cmd[0:9])
    ebm_id = _bcd(cmd[0:15])
    power_switch = cmd[15]
    ebm_class = cmd[16]
    ebm_type = cmd[17:22].decode("ascii", errors="replace")
    ebm_level = cmd[22]
    start_time = struct.unpack_from(">I", cmd, 23)[0]
    end_time = struct.unpack_from(">I", cmd, 27)[0]
    volume = cmd[31]
    resource_code_type = cmd[32]
    resource_code_number = cmd[33]
    resource_code_length = cmd[34]

    resource_codes = []
    off = 35
    for _ in range(resource_code_number):
        if off + resource_code_length > len(cmd):
            break
        rc_raw = cmd[off:off + resource_code_length]
        resource_codes.append(_bcd(rc_raw))
        off += resource_code_length

    return IPPhoneData(
        ebm_id=ebm_id,
        source_logic=source_logic,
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
    )


def build_ip_phone_response(back_code: int, back_data: bytes = b"") -> bytes:
    """Build an IP Phone response.

    Format: [4B res_code(0)][4B back_data_len][N B back_data]
    For power_switch=1: back_data = "distribution:RTSP,rtsp://..."
    For power_switch=2: back_data = 8 bytes of zeros
    """
    buf = bytearray()
    buf.extend(back_code.to_bytes(4, "big"))
    buf.extend(len(back_data).to_bytes(4, "big"))
    buf.extend(back_data)
    return bytes(buf)


def is_ip_phone_packet(raw: bytes) -> bool:
    """Check if raw bytes start with IP Phone header (0x49)."""
    return len(raw) > 0 and raw[0] == IP_PHONE_HEAD


def to_message_code35(ebm_id_30: str) -> str:
    """Convert 30-digit BCD ebm_id to 35-digit MessageCode.

    Reference: Ipds_net6 LogicAddrHelper.ToMessageCode35

    Input (30 digits):
      [0612][area 12][seq 2][date 12]
      例: "061245130200100001202606101910"

    Output (35 digits):
      level(1) + area(12) + "03140102" + seq(2) + date(12)
      例: "54513020010000314010201202606101910"

    level 计算同 _logic_addr_18_to_ebr_23:
      region segments 非零越多 level 越高 (省/市/县/镇/村)
    """
    if len(ebm_id_30) != 30:
        return ebm_id_30
    area = ebm_id_30[4:16]
    seq = ebm_id_30[16:18]
    date = ebm_id_30[18:30]

    regions = [area[0:2], area[2:4], area[4:6], area[6:9], area[9:12]]
    level = 1
    for r in regions:
        if int(r) == 0:
            break
        level += 1

    return f"{level}{area}03140102{seq}{date}"


def to_message_code30(ebm_id_35: str) -> str:
    """Convert 35-digit ebmId (from platform) to 30-digit MessageCode for TCP packet.

    Reference: Ipds_net6 LogicAddrHelper.ToMessageCode30

    Input (35 digits):
      "6" + area(12) + "03140102" + seq(2) + date(12)
      例: "64513020010000314010201201803098877"

    Output (30 digits):
      "0612" + area(12) + seq(2) + date(12)
      例: "061245130200100001201803098877"
    """
    if len(ebm_id_35) != 35:
        return ebm_id_35
    area = ebm_id_35[1:13]
    seq = ebm_id_35[21:23]
    date = ebm_id_35[23:35]
    return f"0612{area}{seq}{date}"
