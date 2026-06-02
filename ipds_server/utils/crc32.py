"""CRC32 calculation utilities (CRC-32/MPEG-2)."""

_CRC32_TABLE = None


def _build_table():
    global _CRC32_TABLE
    table = []
    for i in range(256):
        crc = i << 24
        for _ in range(8):
            if crc & 0x80000000:
                crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF
            else:
                crc = (crc << 1) & 0xFFFFFFFF
        table.append(crc)
    _CRC32_TABLE = table


def calc_crc32(data: bytes) -> int:
    if _CRC32_TABLE is None:
        _build_table()
    crc = 0xFFFFFFFF
    for b in data:
        crc = ((crc << 8) & 0xFFFFFFFF) ^ _CRC32_TABLE[((crc >> 24) ^ b) & 0xFF]
    return crc


def calc_crc32_bytes(data: bytes) -> bytes:
    crc = calc_crc32(data)
    return crc.to_bytes(4, byteorder="big")
