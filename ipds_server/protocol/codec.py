"""IPDS protocol codec — encode/decode per Guangxi IP specification V1.2."""

import logging
import struct

from protocol.constants import (
    PACKET_MAGIC, PROTOCOL_VERSION, HEADER_SIZE,
    SOURCE_CODE_BYTES, TARGET_CODE_BYTES, TARGET_COUNT_BYTES, DATA_LENGTH_BYTES,
    PacketType,
)
from protocol.models import PacketHeader, PacketBody, VerifyData, ParseResult
from utils.crc32 import calc_crc32

logger = logging.getLogger(__name__)

# ── Header helpers (12 bytes) ─────────────────────────────────
# Layout: 2B magic + 2B version + 4B session_id + 1B packet_type + 1B sign_flag + 2B packet_length
_HEADER_FMT = struct.Struct(">HHIBbH")  # note: sign_flag is signed per spec, but we use unsigned

def pack_header(hdr: PacketHeader) -> bytes:
    return struct.pack(">HHIBBH",
        hdr.magic,
        hdr.version,
        hdr.session_id,
        hdr.packet_type,
        hdr.sign_flag,
        hdr.total_length,
    )


def unpack_header(data: bytes) -> ParseResult:
    try:
        if len(data) < HEADER_SIZE:
            return ParseResult(success=False, error=f"Header too short: {len(data)}B", raw_bytes=data)
        magic, version, sid, ptype, sflag, pkt_len = struct.unpack_from(">HHIBBH", data)
        if magic != PACKET_MAGIC:
            return ParseResult(success=False, error=f"Bad magic: 0x{magic:04X}", raw_bytes=data)
        hdr = PacketHeader(
            magic=magic, version=version, session_id=sid,
            packet_type=ptype, sign_flag=sflag, total_length=pkt_len,
        )
        return ParseResult(success=True, data=hdr, raw_bytes=data[:HEADER_SIZE])
    except Exception as e:
        return ParseResult(success=False, error=str(e), raw_bytes=data)


# ── BCD helpers ────────────────────────────────────────────────

def bcd_encode_9(code: str) -> bytes:
    """Encode 18-digit code string into 9-byte BCD.
    Non-digit characters are silently stripped.
    """
    digits = ''.join(c for c in (code or '') if c.isdigit())
    digits = digits.ljust(18, '0')[:18]
    buf = bytearray()
    for i in range(0, 18, 2):
        buf.append((int(digits[i]) << 4) | int(digits[i+1]))
    return bytes(buf)


def bcd_decode_9(data: bytes) -> str:
    """Decode 9-byte BCD into 18-digit string, strip trailing zeros."""
    digits = []
    for b in data:
        digits.append(str((b >> 4) & 0xF))
        digits.append(str(b & 0xF))
    return ''.join(digits)


# ── Body helpers ───────────────────────────────────────────────
# Layout: source_code(9B) + target_count(2B) + target_codes(N*9B)
#         + business_type(1B) + data_length(2B) + data

def pack_body(body: PacketBody) -> bytes:
    buf = bytearray()
    buf.extend(bcd_encode_9(body.source_code))
    buf.extend(struct.pack(">H", body.target_count))
    for code in body.target_codes:
        buf.extend(bcd_encode_9(code))
    buf.append(body.business_type & 0xFF)
    buf.extend(struct.pack(">H", len(body.data)))
    buf.extend(body.data)
    return bytes(buf)


def unpack_body(data: bytes) -> ParseResult:
    try:
        off = 0
        # source_code: 9B BCD
        if off + SOURCE_CODE_BYTES > len(data):
            return ParseResult(success=False, error="Body too short for source_code", raw_bytes=data)
        source_code = bcd_decode_9(data[off:off + SOURCE_CODE_BYTES])
        off += SOURCE_CODE_BYTES

        # target_count: 2B
        if off + TARGET_COUNT_BYTES > len(data):
            return ParseResult(success=False, error="Body too short for target_count", raw_bytes=data)
        tc = struct.unpack_from(">H", data, off)[0]
        off += TARGET_COUNT_BYTES

        # target_codes: tc * 9B
        target_codes = []
        for _ in range(tc):
            if off + TARGET_CODE_BYTES > len(data):
                break
            target_codes.append(bcd_decode_9(data[off:off + TARGET_CODE_BYTES]))
            off += TARGET_CODE_BYTES

        # business_type: 1B
        if off >= len(data):
            return ParseResult(success=False, error="Body truncated at business_type", raw_bytes=data)
        business_type = data[off]
        off += 1

        # data_length: 2B
        if off + DATA_LENGTH_BYTES > len(data):
            return ParseResult(success=False, error="Body truncated at data_length", raw_bytes=data)
        data_length = struct.unpack_from(">H", data, off)[0]
        off += DATA_LENGTH_BYTES

        # data: min(data_length, remaining)
        payload = data[off:off + data_length] if data_length > 0 else b""
        actual_len = min(data_length, len(data) - off)
        payload = data[off:off + actual_len]

        body = PacketBody(
            source_code=source_code, target_count=tc, target_codes=target_codes,
            business_type=business_type, data_length=data_length, data=payload,
        )
        return ParseResult(success=True, data=body, raw_bytes=data)
    except Exception as e:
        return ParseResult(success=False, error=str(e), raw_bytes=data)


# ── Verify data helpers ────────────────────────────────────────

def pack_verify(vd: VerifyData) -> bytes:
    buf = bytearray()
    buf.extend(struct.pack(">H", vd.sig_info_length))
    buf.extend(struct.pack(">I", vd.sig_time))
    cert = vd.cert_no.encode("ascii", errors="replace")
    if len(cert) % 2 != 0:
        cert += b"\x00"
    buf.extend(cert)
    sig = vd.signature[:64].ljust(64, b"\x00")
    buf.extend(sig)
    buf.extend(struct.pack(">I", vd.crc32))
    return bytes(buf)


def unpack_verify(data: bytes) -> ParseResult:
    try:
        if len(data) < 6:
            return ParseResult(success=False, error="Verify data too short", raw_bytes=data)
        off = 0
        sig_info_length = struct.unpack_from(">H", data, off)[0]; off += 2
        sig_time = struct.unpack_from(">I", data, off)[0]; off += 4
        remaining = data[off:]
        if len(remaining) >= 68:
            cert_no_bytes = remaining[:len(remaining) - 68]
            cert_no = cert_no_bytes.decode("ascii", errors="replace").rstrip("\x00")
            signature = remaining[len(remaining) - 68:len(remaining) - 4]
            crc32_val = struct.unpack_from(">I", remaining, len(remaining) - 4)[0]
        else:
            cert_no = ""
            signature = b"\x00" * 64
            crc32_val = 0
        vd = VerifyData(sig_info_length=sig_info_length, sig_time=sig_time,
                        cert_no=cert_no, signature=signature, crc32=crc32_val)
        return ParseResult(success=True, data=vd, raw_bytes=data)
    except Exception as e:
        return ParseResult(success=False, error=str(e), raw_bytes=data)
