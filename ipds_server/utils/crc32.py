"""CRC32 calculation utilities."""

import binascii


def calc_crc32(data: bytes) -> int:
    """Calculate CRC32 checksum.

    Args:
        data: Input bytes.

    Returns:
        CRC32 value as unsigned 32-bit integer.
    """
    return binascii.crc32(data) & 0xFFFFFFFF


def calc_crc32_bytes(data: bytes) -> bytes:
    """Calculate CRC32 and return as 4-byte big-endian.

    Args:
        data: Input bytes.

    Returns:
        4-byte big-endian CRC32.
    """
    crc = calc_crc32(data)
    return crc.to_bytes(4, byteorder="big")
