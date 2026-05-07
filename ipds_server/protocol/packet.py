"""IPDS packet assembly and parsing — full packet with 12-byte header."""

import logging

from protocol.constants import HEADER_SIZE, PACKET_MAGIC, PROTOCOL_VERSION
from protocol.codec import unpack_header, unpack_body, pack_body, pack_header, pack_verify
from protocol.models import PacketHeader, PacketBody, VerifyData, ParseResult

logger = logging.getLogger(__name__)

MIN_PACKET_SIZE = HEADER_SIZE + 9 + 2 + 1 + 2  # header + src + tc + biz + dlen = 26


def build_packet(header: PacketHeader, body: PacketBody, verify_data: VerifyData | None = None) -> bytes:
    body_bytes = pack_body(body)
    verify_bytes = pack_verify(verify_data) if verify_data else b""

    header.magic = PACKET_MAGIC
    header.version = PROTOCOL_VERSION
    header.total_length = HEADER_SIZE + len(body_bytes) + len(verify_bytes)

    return pack_header(header) + body_bytes + verify_bytes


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
