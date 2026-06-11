"""IPDS protocol constants and enumerations."""

from enum import IntEnum


# ── Packet header ──────────────────────────────────────────────
PACKET_MAGIC = 0xFEFD          # 包头标记
PROTOCOL_VERSION = 0x0200      # 协议版本 V2.0
IP_PHONE_HEAD = 0x49           # IP话筒报头标识

# Header layout (12 bytes):
# 2B magic + 2B version + 4B session_id + 1B packet_type + 1B sign_flag + 2B packet_length
HEADER_SIZE = 12


# ── Business types ─────────────────────────────────────────────
class BusinessType(IntEnum):
    START = 0x01               # 开始播发
    STOP = 0x02                # 停止播发
    HEARTBEAT = 0x10           # 心跳
    STATUS_QUERY = 0x11        # 终端状态查询
    PARAM_SET = 0x12           # 终端参数设置
    FAULT_RECOVER = 0x13       # 终端故障与恢复
    PLAYBACK_RESULT = 0x15     # 终端上报播发结果
    CERT_AUTH = 0x17           # 证书授权
    TIME_SYNC = 0x18           # 时间同步
    PLAYBACK_QUERY = 0x20      # 播发记录查询
    AUTH = 0x30                # 身份认证


# ── Packet types ───────────────────────────────────────────────
class PacketType(IntEnum):
    REQUEST = 1                # 请求包
    RESPONSE = 2               # 应答包


# ── Error codes ────────────────────────────────────────────────
class ErrorCode(IntEnum):
    SUCCESS = 0                # 成功
    CRC_ERROR = 15             # CRC校验错误
    AUTH_FAIL = 51             # 认证失败
    UNKNOWN_CMD = 10           # 未知命令
    PARSE_ERROR = 13           # 解析错误


# ── Work status ────────────────────────────────────────────────
class WorkStatus(IntEnum):
    IDLE = 1                   # 空闲
    WORKING = 2                # 工作中
    FAULT = 3                  # 故障


# ── BCD field sizes ────────────────────────────────────────────
SOURCE_CODE_BYTES = 9          # 数据源对象编码: 9B = 18位BCD
TARGET_CODE_BYTES = 9          # 数据目标对象编码: 9B = 18位BCD
TARGET_COUNT_BYTES = 2         # 数据目标对象数量: 2B
DATA_LENGTH_BYTES = 2          # 业务数据长度: 2B
