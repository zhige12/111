"""IPDS packet assembly and parsing — full packet with 12-byte header."""

import logging
from typing import Callable

from protocol.constants import HEADER_SIZE, PACKET_MAGIC, PROTOCOL_VERSION
from protocol.codec import unpack_header, unpack_body, pack_body, pack_header, pack_verify
from protocol.models import PacketHeader, PacketBody, VerifyData, ParseResult
from utils.crc32 import calc_crc32_bytes

logger = logging.getLogger(__name__)

MIN_PACKET_SIZE = HEADER_SIZE + 9 + 2 + 1 + 2  # header + src + tc + biz + dlen = 26

SIG_INFO_LENGTH = 4 + 6 + 64  # sig_time(4) + cert_no(6) + signature(64) = 74
VERIFY_BYTES_LEN = 2 + SIG_INFO_LENGTH  # sig_info_length(2) + sig_info = 76


def build_packet(
    header: PacketHeader,
    body: PacketBody,
    verify_data: VerifyData | None = None,
    sign_func: Callable[[bytes], bytes] | None = None,
) -> bytes:
    body_bytes = pack_body(body)

    header.magic = PACKET_MAGIC
    header.version = PROTOCOL_VERSION

    verify_bytes = b""
    if header.sign_flag == 1:
        verify_len = VERIFY_BYTES_LEN
        header.total_length = HEADER_SIZE + len(body_bytes) + verify_len + 4
        header_bytes = pack_header(header)
        data_to_sign = header_bytes + body_bytes

        if sign_func:
            sig_bytes = sign_func(data_to_sign)
        else:
            sig_bytes = verify_data.signature if verify_data else b"\x00" * 64

        vd = VerifyData(
            sig_info_length=SIG_INFO_LENGTH,
            sig_time=verify_data.sig_time if verify_data else 0,
            cert_no=verify_data.cert_no if verify_data else "000000000000",
            signature=sig_bytes[:64].ljust(64, b"\x00"),
            crc32=0,
        )
        verify_bytes = pack_verify(vd)
    else:
        header.total_length = HEADER_SIZE + len(body_bytes) + 4
        header_bytes = pack_header(header)

    crc_data = header_bytes + body_bytes + verify_bytes
    crc_bytes = calc_crc32_bytes(crc_data)

    return crc_data + crc_bytes


def parse_packet(raw: bytes) -> ParseResult:
    if len(raw) < MIN_PACKET_SIZE:
        return ParseResult(success=False, error=f"Packet too short: {len(raw)}B", raw_bytes=raw)

    hdr_result = unpack_header(raw)
    if not hdr_result.success:
        return hdr_result

    header: PacketHeader = hdr_result.data

    # Use packet_length from header if available and reasonable
    body_data = raw[HEADER_SIZE:]
    if header.total_length > HEADER_SIZE and header.total_length <= len(raw):
        body_data = raw[HEADER_SIZE:header.total_length]

    body_result = unpack_body(body_data)
    if not body_result.success:
        return body_result

    return ParseResult(
        success=True,
        data={"header": header, "body": body_result.data, "verify": None},
        raw_bytes=raw,
    )


class PacketBuffer:
    """Read buffer for handling sticky/half packets."""

    def __init__(self):
        self._buffer = bytearray()

    def feed(self, data: bytes) -> list[ParseResult]:
        self._buffer.extend(data)
        results = []

        while len(self._buffer) >= MIN_PACKET_SIZE:
            if len(self._buffer) < HEADER_SIZE:
                break

            hdr_result = unpack_header(bytes(self._buffer[:HEADER_SIZE]))
            if not hdr_result.success:
                self._buffer.pop(0)
                continue

            hdr = hdr_result.data
            # Determine packet boundary
            if hdr.total_length >= HEADER_SIZE and hdr.total_length <= len(self._buffer):
                total_len = hdr.total_length
            elif hdr.total_length > len(self._buffer):
                # Half packet — wait for more data
                break
            else:
                # Fallback: try to parse body to determine length
                body_result = unpack_body(bytes(self._buffer[HEADER_SIZE:]))
                if not body_result.success:
                    break
                total_len = len(self._buffer)  # use entire buffer

            if len(self._buffer) < total_len:
                break

            packet_bytes = bytes(self._buffer[:total_len])
            self._buffer = self._buffer[total_len:]

            result = parse_packet(packet_bytes)
            results.append(result)

        return results

    def clear(self):
        self._buffer.clear()

    @property
    def pending_bytes(self) -> int:
        return len(self._buffer)
