"""BCD (Binary-Coded Decimal) encoding/decoding utilities."""

import logging

logger = logging.getLogger(__name__)


def encode_bcd(digits: str) -> bytes | None:
    """Encode a string of digits into compressed BCD bytes.

    Args:
        digits: A string of decimal digits (e.g. "18位数字").

    Returns:
        Compressed BCD bytes (len(digits) // 2 + len(digits) % 2 bytes),
        or None if input contains non-digit characters.
    """
    if not digits or not digits.isdigit():
        logger.warning(f"Invalid BCD input: {digits!r}")
        return None

    # Pad with leading zero if odd length
    if len(digits) % 2 != 0:
        digits = "0" + digits

    result = bytearray()
    for i in range(0, len(digits), 2):
        high = int(digits[i])
        low = int(digits[i + 1])
        result.append((high << 4) | low)

    return bytes(result)


def decode_bcd(data: bytes, length: int = -1) -> str:
    """Decode compressed BCD bytes into a digit string.

    Args:
        data: Compressed BCD bytes.
        length: Expected output length. If -1, use 2*len(data).

    Returns:
        Decoded digit string.
    """
    if not data:
        return ""

    result = []
    for byte in data:
        high = (byte >> 4) & 0x0F
        low = byte & 0x0F
        result.append(str(high))
        result.append(str(low))

    decoded = "".join(result)

    # If length specified, trim to exact length (right-aligned)
    if length > 0:
        decoded = decoded[-length:]

    return decoded
