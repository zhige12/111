"""Packet field templates — declarative protocol parsing & encoding.

Each template is an ordered list of PacketField descriptors. The TemplateEngine
walks the list to parse raw bytes into a dict of {name: value, ...} or encode
a dict back into bytes. New business types just register a template — no bespoke
parse/build code needed.

Usage:
    from protocol.templates import templates

    # Register (done once at startup)
    templates.register(0x10, "in", heartbeat_in_fields, biz_name="HEARTBEAT")
    templates.register(0x10, "out", heartbeat_out_fields, biz_name="HEARTBEAT")

    # Parse
    result = templates.parse(0x10, "in", raw_bytes)

    # Encode
    raw = templates.encode(0x10, "out", {"result_code": 0, "desc": "OK", "timestamp": 1234567890})
"""

import logging
import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

logger = logging.getLogger(__name__)


# ── Field types ────────────────────────────────────────────────

class FieldType(Enum):
    """Supported field encoding types."""
    UINT8 = "uint8"           # 1-byte unsigned int
    UINT16_BE = "uint16be"    # 2-byte big-endian unsigned
    UINT32_BE = "uint32be"    # 4-byte big-endian unsigned
    BCD = "bcd"               # N-byte BCD (each byte = 2 digits)
    BYTES = "bytes"           # Fixed-length raw bytes
    GBK_STRING = "gbk"        # Fixed-length GBK string (null-padded)
    LEN_PREFIXED_BYTES = "lprefix_bytes"   # [1B len][N bytes]
    LEN_PREFIXED_GBK = "lprefix_gbk"       # [1B len][N bytes GBK]
    REMAINING = "remaining"   # All remaining bytes
    # Special: dynamic-length field whose length depends on another field
    DYNAMIC_BCD = "dynamic_bcd"             # length read from another field
    DYNAMIC_BYTES = "dynamic_bytes"         # length read from another field
    # Conditional: skip if condition not met
    OPTIONAL_BYTES = "optional_bytes"       # bytes, only present if remaining > 0


@dataclass
class PacketField:
    """Descriptor for a single protocol field."""

    name: str                   # Field name (used as dict key)
    field_type: FieldType       # Encoding type
    length: int = 0             # Fixed byte length (for BCD, BYTES, GBK_STRING, etc.)
    length_field: str = ""      # Name of field that holds dynamic length
    description: str = ""       # Human-readable description (for web display)
    enum_class: type | None = None  # Optional enum for pretty-printing values


@dataclass
class ParseFieldResult:
    """Result of parsing a single field."""
    name: str
    value: Any
    display: str           # Human-readable value (enum name, hex, etc.)
    offset: int            # Byte offset in the raw data
    length: int            # Byte length consumed
    hex: str               # Raw hex of this field


@dataclass
class TemplateParseResult:
    """Result of parsing an entire template."""
    success: bool
    fields: list[ParseFieldResult] = field(default_factory=list)
    data: dict = field(default_factory=dict)     # {name: raw_value}
    display: dict = field(default_factory=dict)  # {name: display_string}
    raw_bytes: bytes = b""
    error: str = ""


# ── Template definitions per business type ─────────────────────

HEARTBEAT_IN_FIELDS: list[PacketField] = [
    PacketField("work_status", FieldType.UINT8, description="工作状态", enum_class=None),
    PacketField("first_register", FieldType.UINT8, description="首次注册"),
    PacketField("phys_addr_len", FieldType.UINT8, description="物理地址长度"),
    PacketField("physical_addr", FieldType.DYNAMIC_BCD, length_field="phys_addr_len", description="物理地址"),
    PacketField("ext_type", FieldType.UINT8, description="扩展类型"),
    PacketField("ext_length", FieldType.UINT8, description="扩展数据长度"),
    PacketField("ext_data", FieldType.DYNAMIC_BYTES, length_field="ext_length", description="扩展数据"),
    PacketField("remaining", FieldType.REMAINING, description="剩余数据"),
]

HEARTBEAT_OUT_FIELDS: list[PacketField] = [
    PacketField("result_code", FieldType.UINT8, description="结果码"),
    PacketField("desc_len", FieldType.UINT8, description="描述长度"),
    PacketField("desc", FieldType.LEN_PREFIXED_GBK, length_field="desc_len", description="结果描述"),
    PacketField("timestamp", FieldType.UINT32_BE, description="UTC时间戳"),
]

BROADCAST_START_IN_FIELDS: list[PacketField] = [
    PacketField("ebm_id", FieldType.BCD, length=15, description="消息编码(30位BCD)"),
    PacketField("broadcast_type", FieldType.UINT8, description="播发类型"),
    PacketField("event_level", FieldType.UINT8, description="事件级别"),
    PacketField("event_type", FieldType.GBK_STRING, length=5, description="事件类型(5B ASCII, 默认11111)"),
    PacketField("volume", FieldType.UINT8, description="音量"),
    PacketField("start_time", FieldType.UINT32_BE, description="开始时间"),
    PacketField("end_time", FieldType.UINT32_BE, description="结束时间"),
    PacketField("aux_data", FieldType.REMAINING, description="辅助数据"),
]

BROADCAST_START_OUT_FIELDS: list[PacketField] = [
    PacketField("result_code", FieldType.UINT8, description="结果码"),
    PacketField("desc_len", FieldType.UINT8, description="描述长度"),
    PacketField("desc", FieldType.LEN_PREFIXED_GBK, length_field="desc_len", description="结果描述"),
    PacketField("timestamp", FieldType.UINT32_BE, description="UTC时间戳"),
]

BROADCAST_STOP_IN_FIELDS: list[PacketField] = [
    PacketField("ebm_id", FieldType.BCD, length=15, description="消息编码(30位BCD)"),
]

BROADCAST_STOP_OUT_FIELDS: list[PacketField] = [
    PacketField("result_code", FieldType.UINT8, description="结果码"),
    PacketField("desc_len", FieldType.UINT8, description="描述长度"),
    PacketField("desc", FieldType.LEN_PREFIXED_GBK, length_field="desc_len", description="结果描述"),
    PacketField("timestamp", FieldType.UINT32_BE, description="UTC时间戳"),
]

AUTH_IN_FIELDS: list[PacketField] = [
    PacketField("source_code", FieldType.BCD, length=10, description="源地址编码"),
    PacketField("auth_type", FieldType.UINT8, description="认证类型"),
    PacketField("username_len", FieldType.UINT8, description="用户名长度"),
    PacketField("username", FieldType.LEN_PREFIXED_GBK, length_field="username_len", description="用户名"),
    PacketField("password_len", FieldType.UINT8, description="密码长度"),
    PacketField("password", FieldType.LEN_PREFIXED_GBK, length_field="password_len", description="密码"),
    PacketField("phys_code_len", FieldType.UINT8, description="物理编码长度"),
    PacketField("physical_code", FieldType.LEN_PREFIXED_GBK, length_field="phys_code_len", description="物理编码"),
]

AUTH_OUT_FIELDS: list[PacketField] = [
    PacketField("result_code", FieldType.UINT8, description="结果码"),
    PacketField("desc_len", FieldType.UINT8, description="描述长度"),
    PacketField("desc", FieldType.LEN_PREFIXED_GBK, length_field="desc_len", description="结果描述"),
]


# ── Template engine ────────────────────────────────────────────

class TemplateEngine:
    """Registry and parser/encoder for packet templates."""

    def __init__(self):
        self._templates: dict[tuple[int, str], list[PacketField]] = {}
        self._biz_names: dict[tuple[int, str], str] = {}

    def register(self, biz_type: int, direction: str, fields: list[PacketField], biz_name: str = ""):
        """Register a template for a business type + direction.

        Args:
            biz_type: Business type code (e.g. 0x10).
            direction: "in" for received, "out" for sent.
            fields: Ordered list of PacketField descriptors.
            biz_name: Human-readable name for this business type.
        """
        key = (biz_type, direction)
        self._templates[key] = fields
        if biz_name:
            self._biz_names[key] = biz_name

    def parse(self, biz_type: int, direction: str, raw: bytes) -> TemplateParseResult:
        """Parse raw bytes using the registered template.

        Args:
            biz_type: Business type code.
            direction: "in" or "out".
            raw: Raw business data bytes (body.data, not the full packet).

        Returns:
            TemplateParseResult with parsed fields.
        """
        key = (biz_type, direction)
        fields = self._templates.get(key)
        if not fields:
            return TemplateParseResult(success=False, error=f"No template for biz=0x{biz_type:02X} dir={direction}", raw_bytes=raw)

        result = TemplateParseResult(success=True, raw_bytes=raw)
        off = 0

        for f in fields:
            try:
                val, display, consumed = self._parse_field(f, raw, off, result.data)
                hex_str = raw[off:off + consumed].hex() if consumed > 0 else ""
                pfr = ParseFieldResult(
                    name=f.name, value=val, display=display,
                    offset=off, length=consumed, hex=hex_str,
                )
                result.fields.append(pfr)
                result.data[f.name] = val
                result.display[f.name] = display
                off += consumed
            except Exception as e:
                # Best-effort: record what we got, stop on error
                logger.debug(f"Template parse error at field '{f.name}' offset {off}: {e}")
                break

        return result

    def encode(self, biz_type: int, direction: str, data: dict) -> bytes:
        """Encode a dict of values into raw bytes using the registered template.

        Args:
            biz_type: Business type code.
            direction: "in" or "out".
            data: Dict of {field_name: value}.

        Returns:
            Encoded bytes.
        """
        key = (biz_type, direction)
        fields = self._templates.get(key)
        if not fields:
            raise ValueError(f"No template for biz=0x{biz_type:02X} dir={direction}")

        buf = bytearray()
        for f in fields:
            val = data.get(f.name)
            buf.extend(self._encode_field(f, val, data))
        return bytes(buf)

    def get_template(self, biz_type: int, direction: str) -> list[PacketField] | None:
        """Get the field list for a business type + direction."""
        return self._templates.get((biz_type, direction))

    def has_template(self, biz_type: int, direction: str) -> bool:
        return (biz_type, direction) in self._templates

    # ── Internal: field-level parse/encode ─────────────────────

    def _parse_field(self, f: PacketField, raw: bytes, off: int, context: dict) -> tuple[Any, str, int]:
        """Parse one field. Returns (value, display_string, bytes_consumed)."""
        remaining = len(raw) - off

        if f.field_type == FieldType.UINT8:
            if remaining < 1:
                raise ValueError(f"Need 1B, have {remaining}")
            val = raw[off]
            disp = self._enum_display(f, val)
            return val, disp, 1

        elif f.field_type == FieldType.UINT16_BE:
            if remaining < 2:
                raise ValueError(f"Need 2B, have {remaining}")
            val = struct.unpack_from(">H", raw, off)[0]
            return val, str(val), 2

        elif f.field_type == FieldType.UINT32_BE:
            if remaining < 4:
                raise ValueError(f"Need 4B, have {remaining}")
            val = struct.unpack_from(">I", raw, off)[0]
            disp = str(val)
            # Try timestamp display
            if "time" in f.name.lower():
                import time as _time
                try:
                    disp = f"{val} ({_time.strftime('%Y-%m-%d %H:%M:%S', _time.gmtime(val))})"
                except Exception:
                    pass
            return val, disp, 4

        elif f.field_type == FieldType.BCD:
            n = f.length
            if remaining < n:
                raise ValueError(f"Need {n}B, have {remaining}")
            val = self._decode_bcd(raw[off:off + n])
            return val, val, n

        elif f.field_type == FieldType.GBK_STRING:
            n = f.length
            if remaining < n:
                raise ValueError(f"Need {n}B, have {remaining}")
            val = raw[off:off + n].decode("gbk", errors="replace").rstrip("\x00").strip()
            return val, val, n

        elif f.field_type == FieldType.DYNAMIC_BCD:
            n = context.get(f.length_field, 0)
            if remaining < n:
                raise ValueError(f"Need {n}B (from {f.length_field}), have {remaining}")
            val = self._decode_bcd(raw[off:off + n]) if n > 0 else ""
            return val, val, n

        elif f.field_type == FieldType.DYNAMIC_BYTES:
            n = context.get(f.length_field, 0)
            if n > remaining:
                n = remaining
            val = raw[off:off + n]
            return val, val.hex(), n

        elif f.field_type == FieldType.LEN_PREFIXED_GBK:
            # Length already parsed into context by a prior field
            n = context.get(f.length_field, 0)
            if n > remaining:
                n = remaining
            val = raw[off:off + n].decode("gbk", errors="replace") if n > 0 else ""
            return val, val, n

        elif f.field_type == FieldType.LEN_PREFIXED_BYTES:
            n = context.get(f.length_field, 0)
            if n > remaining:
                n = remaining
            val = raw[off:off + n] if n > 0 else b""
            return val, val.hex(), n

        elif f.field_type == FieldType.REMAINING:
            val = raw[off:]
            return val, f"{len(val)}B remaining", len(val)

        elif f.field_type == FieldType.OPTIONAL_BYTES:
            n = min(f.length, remaining)
            val = raw[off:off + n] if n > 0 else b""
            return val, val.hex(), n

        elif f.field_type == FieldType.BYTES:
            n = f.length
            if remaining < n:
                n = remaining
            val = raw[off:off + n]
            return val, val.hex(), n

        else:
            raise ValueError(f"Unknown field type: {f.field_type}")

    def _encode_field(self, f: PacketField, val: Any, context: dict) -> bytes:
        """Encode one field value to bytes."""
        if f.field_type == FieldType.UINT8:
            return bytes([int(val) & 0xFF])

        elif f.field_type == FieldType.UINT16_BE:
            return struct.pack(">H", int(val) & 0xFFFF)

        elif f.field_type == FieldType.UINT32_BE:
            return struct.pack(">I", int(val) & 0xFFFFFFFF)

        elif f.field_type == FieldType.BCD:
            return self._encode_bcd(str(val), f.length)

        elif f.field_type == FieldType.GBK_STRING:
            encoded = (str(val) or "").encode("gbk", errors="replace")
            return encoded[:f.length].ljust(f.length, b"\x00")

        elif f.field_type == FieldType.DYNAMIC_BCD:
            n = context.get(f.length_field, 0)
            return self._encode_bcd(str(val), n) if n > 0 else b""

        elif f.field_type == FieldType.DYNAMIC_BYTES:
            n = context.get(f.length_field, 0)
            if isinstance(val, bytes):
                return val[:n].ljust(n, b"\x00") if n > 0 else b""
            return bytes(n) if n > 0 else b""

        elif f.field_type == FieldType.LEN_PREFIXED_GBK:
            n = context.get(f.length_field, 0)
            encoded = (str(val) or "").encode("gbk", errors="replace")
            return encoded[:n].ljust(n, b"\x00") if n > 0 else b""

        elif f.field_type == FieldType.REMAINING:
            return val if isinstance(val, bytes) else b""

        elif f.field_type == FieldType.BYTES:
            if isinstance(val, bytes):
                return val[:f.length].ljust(f.length, b"\x00")
            return bytes(f.length)

        else:
            raise ValueError(f"Cannot encode field type: {f.field_type}")

    # ── Helpers ────────────────────────────────────────────────

    @staticmethod
    def _decode_bcd(data: bytes) -> str:
        return ''.join(str((b >> 4) & 0xF) + str(b & 0xF) for b in data)

    @staticmethod
    def _encode_bcd(digits: str, length: int) -> bytes:
        d = ''.join(c for c in (digits or '') if c.isdigit())
        d = d.ljust(length * 2, '0')[:length * 2]
        buf = bytearray()
        for i in range(0, len(d), 2):
            buf.append((int(d[i]) << 4) | int(d[i + 1]))
        return bytes(buf)

    @staticmethod
    def _enum_display(f: PacketField, val: int) -> str:
        if f.enum_class:
            try:
                return f"{val} ({f.enum_class(val).name})"
            except ValueError:
                pass
        return str(val)


# ── Global singleton ───────────────────────────────────────────

templates = TemplateEngine()


def register_defaults():
    """Register all built-in templates. Call once at startup."""
    from protocol.constants import BusinessType

    templates.register(0x10, "in",  HEARTBEAT_IN_FIELDS,       biz_name="HEARTBEAT")
    templates.register(0x10, "out", HEARTBEAT_OUT_FIELDS,      biz_name="HEARTBEAT")
    templates.register(0x01, "in",  BROADCAST_START_IN_FIELDS,  biz_name="START")
    templates.register(0x01, "out", BROADCAST_START_OUT_FIELDS, biz_name="START")
    templates.register(0x02, "in",  BROADCAST_STOP_IN_FIELDS,   biz_name="STOP")
    templates.register(0x02, "out", BROADCAST_STOP_OUT_FIELDS,  biz_name="STOP")
    templates.register(0x30, "in",  AUTH_IN_FIELDS,             biz_name="AUTH")
    templates.register(0x30, "out", AUTH_OUT_FIELDS,            biz_name="AUTH")
