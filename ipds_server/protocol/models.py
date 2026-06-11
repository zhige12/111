"""IPDS protocol data models."""

from dataclasses import dataclass, field
from typing import Any


# ── Parse result wrapper ───────────────────────────────────────
@dataclass
class ParseResult:
    """Unified parse result for all unpack functions."""
    success: bool
    data: Any = None
    error: str = ""
    raw_bytes: bytes = b""


# ── Packet header (12 bytes) ───────────────────────────────────
@dataclass
class PacketHeader:
    magic: int = 0xFEFD            # 2B 包头标记
    version: int = 0x0200          # 2B 协议版本
    session_id: int = 0            # 4B 会话ID
    packet_type: int = 1           # 1B 包类型 (1=请求 2=应答)
    sign_flag: int = 0             # 1B 签名标识 (0=无签名 1=有签名)
    total_length: int = 0          # 2B 包总长度


# ── Packet body ────────────────────────────────────────────────
@dataclass
class PacketBody:
    source_code: str = ""                  # 9B 源地址编码 (BCD)
    target_count: int = 0                  # 2B 目标地址个数
    target_codes: list[str] = field(default_factory=list)  # N×9B 目标地址编码
    business_type: int = 0                 # 1B 业务类型
    data_length: int = 0                   # 2B 数据区长度
    data: bytes = b""                      # 数据区


# ── Verify data (signature block) ──────────────────────────────
@dataclass
class VerifyData:
    sig_info_length: int = 0       # 2B 签名信息长度
    sig_time: int = 0              # 4B 签名时间
    cert_no: str = ""              # 6B证书编号
    signature: bytes = b"\x00" * 64  # 64B 签名数据
    crc32: int = 0                 # 4B CRC32


# ── Heartbeat data ─────────────────────────────────────────────
@dataclass
class HeartbeatData:
    work_status: int = 1                   # 1B 工作状态
    first_register: int = 0                # 1B 首次注册标识
    physical_addr_len: int = 0             # 1B 物理地址长度
    physical_addr: str = ""                # 物理地址 (BCD)
    ext_type: int = 0                      # 1B 扩展数据类型
    ext_length: int = 0                    # 2B 扩展数据长度
    ext_data: bytes = b""                  # 扩展数据


# ── Broadcast start data ───────────────────────────────────────
@dataclass
class BroadcastStartData:
    ebm_id: str = ""                       # 15B消息编码
    broadcast_type: int = 5                # 1B 播发类型 (默认5)
    event_level: int = 0                   # 1B 事件级别
    event_type: str = "11111"              # 5B 事件类型 (ASCII, 默认"11111"=0x31*5)
    volume: int = 0                        # 1B 音量
    start_time: int = 0                    # 4B 开始时间
    end_time: int = 0                      # 4B 结束时间
    aux_data_list: list[bytes] = field(default_factory=list)  # 辅助数据


# ── Broadcast stop data ────────────────────────────────────────
@dataclass
class BroadcastStopData:
    ebm_id: str = ""                       # 15B消息编码


# ── Auth request data ──────────────────────────────────────────
@dataclass
class AuthRequestData:
    source_code: str = ""                  # 10B 源地址编码
    auth_type: int = 0                     # 1B 认证类型
    username: str = ""                     # 用户名
    password: str = ""                     # 密码
    physical_code: str = ""                # 物理地址编码


# ── Auth response data ─────────────────────────────────────────
@dataclass
class AuthResponseData:
    result_code: int = 0                   # 1B 结果码
    result_desc: str = ""                  # 结果描述


# ── General response data ──────────────────────────────────────
@dataclass
class GeneralResponseData:
    result_code: int = 0                   # 1B 结果码
    result_desc_length: int = 0            # 2B 描述长度
    result_desc: str = ""                  # 结果描述
    timestamp: int = 0                     # 4B 时间戳


# ── IP Phone header (9 bytes, no magic/crc) ────────────────────
@dataclass
class IPPhoneHeader:
    head: int = 0x49                       # 1B 报头标识
    version: int = 0                       # 2B 版本号
    protocol_type: int = 0                 # 1B 协议类型
    platform_type: int = 0                 # 1B 平台类型
    data_length: int = 0                   # 4B 数据长度


# ── IP Phone data ──────────────────────────────────────────────
@dataclass
class IPPhoneData:
    ebm_id: str = ""                       # 15B 消息编码 (BCD hex)
    source_logic: str = ""                 # 9B 源逻辑地址 (BCD hex, ebm_id前9字节重叠)
    power_switch: int = 0                  # 1B 设备状态 (1=开播 2=停播)
    ebm_class: int = 0                     # 1B 终端类别
    ebm_type: str = ""                     # 5B 终端类型 (ASCII)
    ebm_level: int = 0                     # 1B 终端级别
    start_time: int = 0                    # 4B 开始时间
    end_time: int = 0                      # 4B 结束时间
    volume: int = 0                        # 1B 音量
    resource_code_type: int = 0            # 1B 资源编码类型
    resource_code_number: int = 0          # 1B 资源编码个数
    resource_code_length: int = 0          # 1B 单个资源编码长度
    resource_codes: list[str] = field(default_factory=list)  # 资源编码列表 (BCD hex)


# ── IP Phone response (no header, no CRC) ──────────────────────
@dataclass
class IPPhoneResponse:
    back_code: int = 0                     # 1B 应答码
    back_data_len: int = 0                 # 1B 应答数据长度
    back_data: bytes = b""                 # 应答数据
