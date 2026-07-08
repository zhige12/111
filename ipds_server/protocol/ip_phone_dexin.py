"""Dexin 0x49 extension — parse and build custom IP phone packets.

Dexin adapters wrap the standard GY/T 383 0x49 format with an extended tail
after the resource-code section.  The distinguishing marker is the 2-byte
``subType`` (保留数据长度/自定义) field near the end of cmd_data.  When its
value is 0x0005 the frame is a dexin local broadcast request/response.

Reference:
  EBSXProtocolHexUnpack/Services/IPMicDataParser.cs  ParseType04()
"""

import logging
import struct

logger = logging.getLogger(__name__)

# ── field sizes (cmd_data offsets) ─────────────────────────────

_SZ_EBMID      = 15
_SZ_PWRSWITCH  = 1
_SZ_EBMCLASS   = 1
_SZ_EBMTYPE    = 5
_SZ_EBMLEVEL   = 1
_SZ_STARTTIME  = 4
_SZ_ENDTIME    = 4
_SZ_VOLUME     = 1
_SZ_RCTYPE     = 1
_SZ_RCNUM      = 1
_SZ_RCLEN      = 1
_BASE_RESOURCE = _SZ_EBMID + _SZ_PWRSWITCH + _SZ_EBMCLASS + _SZ_EBMTYPE + \
                 _SZ_EBMLEVEL + _SZ_STARTTIME + _SZ_ENDTIME + _SZ_VOLUME + \
                 _SZ_RCTYPE + _SZ_RCNUM + _SZ_RCLEN  # 35


# ── subType walker ──────────────────────────────────────────────


def find_subtype(cmd: bytes, rc_end: int) -> tuple[int, int] | None:
    """Walk cmd_data from *rc_end* through dexin extended fields
    until the 2-byte ``subType`` field is reached.

    Returns ``(offset, subType_value)`` or ``None`` if the data
    is too short or does not have the expected structure.
    """
    o = rc_end
    if o + 3 + 2 + 1 > len(cmd):
        return None

    # RDS频点 3B
    o += 3

    # origNetId 2B
    o += 2

    # detailCh 1B
    if o + 1 > len(cmd):
        return None
    detail_ch = cmd[o]
    o += 1

    # TS Stream Info (conditional)
    if detail_ch == 1:
        if o + 10 > len(cmd):
            return None
        o += 2                        # tsId
        o += 2                        # progNum
        o += 2                        # pcrPid
        d1l = struct.unpack_from(">H", cmd, o)[0]; o += 2
        if d1l > 0:
            if o + d1l > len(cmd):
                return None
            o += d1l
        if o + 1 > len(cmd):
            return None
        stream_num = cmd[o]; o += 1
        for _ in range(stream_num):
            if o + 5 > len(cmd):
                return None
            o += 1                    # stream type
            o += 2                    # elemPid
            d2l = struct.unpack_from(">H", cmd, o)[0]; o += 2
            if d2l > 0:
                if o + d2l > len(cmd):
                    return None
                o += d2l

    # multilingualNum 1B
    if o + 1 > len(cmd):
        return None
    ml_num = cmd[o]
    o += 1

    # skip multilingual entries
    for _ in range(ml_num):
        if o + 3 > len(cmd):
            return None
        o += 3                        # langCode
        if o + 1 > len(cmd):
            return None
        o += 1                        # charset
        if o + 2 > len(cmd):
            return None
        tl = struct.unpack_from(">H", cmd, o)[0]; o += 2
        if tl > 0:
            if o + tl > len(cmd):
                return None
            o += tl
        if o + 1 > len(cmd):
            return None
        al = cmd[o]; o += 1
        if al > 0:
            if o + al > len(cmd):
                return None
            o += al
        if o + 1 > len(cmd):
            return None
        an = cmd[o]; o += 1
        for _ in range(an):
            if o + 5 > len(cmd):
                return None
            o += 1                    # aux type
            auxl = struct.unpack_from(">I", cmd, o)[0]; o += 4
            if auxl > 0:
                if o + auxl > len(cmd):
                    return None
                o += auxl

    # ipIdLen 1B
    if o + 1 > len(cmd):
        return None
    ipl = cmd[o]; o += 1
    if ipl > 0:
        if o + ipl > len(cmd):
            return None
        o += ipl

    # subType 2B
    if o + 2 > len(cmd):
        return None
    sub = struct.unpack_from(">H", cmd, o)[0]
    return (o, sub)


# ── response builder ────────────────────────────────────────────


def _extract_mac_from_request(cmd: bytes) -> bytes:
    """Extract 6-byte MAC from ipIdData of a dexin request; falls back to
    zeroes."""
    o = 0
    o += _BASE_RESOURCE
    rcn = cmd[33]
    rcl = cmd[34]
    o += rcn * rcl
    if o + 3 + 2 + 1 > len(cmd):
        return bytes(6)
    o += 3 + 2
    dc = cmd[o]; o += 1
    if dc == 1:
        if o + 10 > len(cmd):
            return bytes(6)
        o += 2 + 2 + 2
        d1l = struct.unpack_from(">H", cmd, o)[0]; o += 2
        if d1l > 0:
            if o + d1l > len(cmd):
                return bytes(6)
            o += d1l
        sn = cmd[o]; o += 1
        for _ in range(sn):
            if o + 5 > len(cmd):
                return bytes(6)
            o += 1 + 2
            d2l = struct.unpack_from(">H", cmd, o)[0]; o += 2
            if d2l > 0:
                if o + d2l > len(cmd):
                    return bytes(6)
                o += d2l
    ml_num = cmd[o]; o += 1
    for _ in range(ml_num):
        if o + 3 + 1 + 2 > len(cmd):
            return bytes(6)
        o += 3 + 1
        tl = struct.unpack_from(">H", cmd, o)[0]; o += 2
        if tl > 0:
            if o + tl > len(cmd):
                return bytes(6)
            o += tl
        al = cmd[o]; o += 1
        if al > 0:
            if o + al > len(cmd):
                return bytes(6)
            o += al
        an = cmd[o]; o += 1
        for _ in range(an):
            if o + 5 > len(cmd):
                return bytes(6)
            o += 1
            auxl = struct.unpack_from(">I", cmd, o)[0]; o += 4
            if auxl > 0:
                if o + auxl > len(cmd):
                    return bytes(6)
                o += auxl
    if o + 1 > len(cmd):
        return bytes(6)
    ipl = cmd[o]; o += 1
    if ipl >= 6 and o + ipl <= len(cmd):
        return cmd[o:o + 6]
    return bytes(6)


def build_dexin_response(request_cmd: bytes,
                         push_host: str,
                         push_port: int,
                         stream_pid: int,
                         urlnum: int,
                         push_mode: str,
                         channel_format: str,
                         stream_type: int = 0x01,
                         tail_word: int = 0x0001) -> bytes:
    """Build a dexin 0x49 cmd_data response block.

    Constructed from-scratch using fixed protocol fields.

    Args:
        request_cmd:  91+ bytes of dexin request cmd_data (body after 9B header).
        push_host:    RTSP server host.  Pass "" for stop.
        push_port:    RTSP server port.
        stream_pid:   stream elemental PID. Also used in the pull/push URL paths
                      and aux[2] 0xF0 data.
        urlnum:       numeric suffix for pull/push URL paths.
        push_mode:    "TCP" or "UDP" — first distribution value.
        channel_format: "auto" or "ch" — pull/push URL path prefix.
        stream_type:  stream type byte (default 0x01).
        tail_word:    first 2 bytes of tail reserved data (default 0x0001).
    """
    rcn = request_cmd[33]
    rcl = request_cmd[34]
    buf = bytearray()
    pid_str = f"{stream_pid:04X}"

    # ── 1.  request-preserved fields ─────────────────────────────
    is_stop = not push_host
    buf.extend(request_cmd[0:15])            # ebmId 15B
    buf.append(request_cmd[15])              # power_switch
    buf.append(request_cmd[16])              # ebm_class
    buf.extend(b"\x00\x00\x00\x00\x00" if is_stop else b"\x30\x30\x30\x30\x30")  # ebm_type
    buf.append(0x00 if is_stop else request_cmd[22])  # ebm_level
    buf.extend(request_cmd[23:27])           # start_time
    buf.extend(request_cmd[27:31])           # end_time
    buf.append(0xFF if is_stop else request_cmd[31])  # volume
    buf.append(request_cmd[32])              # rcType
    buf.append(rcn)                          # rcNum
    buf.append(rcl)                          # rcLen
    rc_start = 35
    buf.extend(request_cmd[rc_start:rc_start + rcn * rcl])

    # ── 2.  RDS / TS stream info (fixed values) ──────────────────
    buf.extend(b"\x00\x00\x00")              # RDS频点 3B — zero
    buf.extend(b"\x00\x00")                  # origNetId 2B — zero
    buf.append(0x01)                          # detailCh 1B
    buf.extend(b"\x00\x00")                  # tsId 2B — zero
    buf.extend(b"\x00\x00")                  # progNum 2B — zero
    buf.extend(b"\x00\x00")                  # pcrPid 2B — zero
    buf.extend(b"\x00\x00")                  # desc1Len 2B — zero
    buf.append(0x01)                          # streamNum 1B
    buf.extend(struct.pack(">B", stream_type))  # stream type 1B
    buf.extend(struct.pack(">H", stream_pid)) # elemPid 2B — fixed PID
    buf.extend(b"\x00\x00")                  # desc2Len 2B — zero

    # ── 3.  multilingual block ───────────────────────────────────
    if is_stop:
        buf.append(0x00)                      # multiLingualNum = 0
        buf.append(0x00)                      # ipIdLen = 0
        buf.extend(b"\x05\x01")              # subType — 0x0501
        buf.extend(b"\x00\x03\x0A\x00")      # reserved
        return bytes(buf)

    buf.append(0x01)                          # multiLingualNum 1B
    buf.extend(b"\x7A\x68\x6F")              # lang code — "zho"
    buf.append(0x00)                          # charset — GB 2312
    buf.extend(b"\x00\x00")                  # textLen — zero
    buf.append(0x05)                          # agencyLen
    buf.extend(b"\x64\x65\x78\x69\x6E")      # agency — "dexin"

    #   auxiliary data — three entries (0x3D / 0xF0 / 0xF2)
    mac = _extract_mac_from_request(request_cmd)

    dist1 = "UDP" if push_mode == "UDP" else "RTSP"
    if push_host:
        # aux[1] 0x3D — 终端拉流地址 (EasyDarwin pull-and-push 输出)
        pull_url_s = f"rtsp://{push_host}:{push_port}/{channel_format}{urlnum}"
        # desc 里 — 适配器推流地址
        push_url_s = f"rtsp://{push_host}:{push_port}/designated_{channel_format}{urlnum}"
        desc_s = (f"distribution:{dist1},distribution:RTSP,"
                  f"{push_url_s},{stream_pid},{stream_pid}")
    else:
        pull_url_s = ""
        push_url_s = ""
        desc_s = f"distribution:{dist1},distribution:RTSP,"

    pull_url = pull_url_s.encode("ascii")
    desc = desc_s.encode("utf-8")
    reserved_f2 = bytes([0x00, 0x06]) + struct.pack(">H", len(desc))

    #   aux[2] 0xF0 — 12B (stream_type + PID + FF + 8B零)
    aux2_data = (bytes([stream_type])
                 + bytes.fromhex(pid_str)
                 + bytes([0xFF])
                 + bytes(8))

    #   aux[3] 0xF2 terminal-info block
    level_code = 0x06                       # 固定未知字段
    f2_data = bytes([level_code]) + mac + reserved_f2 + desc

    buf.append(0x03)                          # auxNum — three entries
    # aux[1] 0x3D — pull URL
    buf.append(0x3D)
    buf.extend(struct.pack(">I", len(pull_url)))
    buf.extend(pull_url)
    # aux[2] 0xF0
    buf.append(0xF0)
    buf.extend(struct.pack(">I", len(aux2_data)))
    buf.extend(aux2_data)
    # aux[3] 0xF2 — push URL terminal-info
    buf.append(0xF2)
    buf.extend(struct.pack(">I", len(f2_data)))
    buf.extend(f2_data)

    # ── 4.  ipId / subType / reserved ────────────────────────────
    buf.append(0x06)                          # ipIdLen — 6 bytes
    buf.extend(bytes([0x20, 0x18, 0x00, 0x00, 0x00, 0x01]))
    buf.extend(b"\x00\x05")                  # subType — 0x0005 dexin
    buf.extend(struct.pack(">H", tail_word))  # reserved[0:2] — tail word
    buf.extend(b"\xFF\x02\xFF")               # reserved[2:5] — fixed trailer

    return bytes(buf)
