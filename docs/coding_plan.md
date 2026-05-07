# IPDS 测试服务 — 详细编码计划

> 版本：V1.0 | 日期：2026-04-23

---

## Phase 1：项目骨架 + 基础工具（预计 4-6 小时）

### 1.1 创建项目目录结构
```
ipds_server/
├── main.py
├── config.py
├── protocol/
│   ├── __init__.py
│   ├── constants.py
│   ├── models.py
│   ├── codec.py
│   ├── packet.py
│   ├── heartbeat.py
│   ├── broadcast.py
│   ├── auth.py
│   └── ip_phone.py
├── server/
│   ├── __init__.py
│   ├── tcp_server.py
│   ├── connection.py
│   └── dispatcher.py
├── web/
│   ├── __init__.py
│   ├── api.py
│   └── static/
│       └── index.html
├── utils/
│   ├── __init__.py
│   ├── bcd.py
│   ├── crc32.py
│   └── time_util.py
├── requirements.txt
└── README.md
```

### 1.2 `requirements.txt`
```
fastapi>=0.100.0
uvicorn>=0.23.0
jinja2>=3.1.0
```

### 1.3 `config.py` — 配置管理
- 定义 `ServerConfig` dataclass
- 字段：`tcp_host`, `tcp_port`(默认8800), `web_host`, `web_port`(默认8080)
- 字段：`auth_username`, `auth_password`（默认 admin/admin123）
- 字段：`heartbeat_timeout`(默认60秒), `heartbeat_interval`(默认30秒)
- 字段：`source_object_code`（平台资源编码，可配置）
- 提供 `load_config()` 从环境变量/默认值加载

### 1.4 `utils/bcd.py` — BCD 编解码
- `encode_bcd(digits: str) -> bytes` — 18位数字→9字节压缩BCD
- `decode_bcd(data: bytes, length: int) -> str` — 压缩BCD→数字字符串
- 容错：非法字符返回 None 并记录日志

### 1.5 `utils/crc32.py` — CRC32 计算
- `calc_crc32(data: bytes) -> int` — 计算 CRC32（binascii.crc32）
- 返回 4 字节大端整数

### 1.6 `utils/time_util.py` — 时间工具
- `now_utc() -> int` — 当前 UTC 时间戳（4字节）
- `utc_to_str(ts: int) -> str` — 时间戳→可读字符串
- `str_to_utc(s: str) -> int` — 可读字符串→时间戳

### 1.7 `protocol/constants.py` — 常量定义
- 包头标记：`PACKET_MAGIC = 0xFEFD`
- 协议版本：`PROTOCOL_VERSION = 0x0200`
- 业务类型枚举：`BusinessType`（HEARTBEAT=0x10, START=0x01, STOP=0x02, AUTH=0x30）
- IP话筒报头：`IP_PHONE_HEAD = 0x49`
- 数据包类型枚举：`PacketType`（REQUEST=1, RESPONSE=2）
- 错误码枚举：`ErrorCode`（SUCCESS=0, CRC_ERROR=15, AUTH_FAIL=51...）
- 工作状态枚举：`WorkStatus`（IDLE=1, WORKING=2, FAULT=3）

### 1.8 `protocol/models.py` — 数据模型（dataclass）
- `PacketHeader`：magic, version, session_id, packet_type, sign_flag, total_length
- `PacketBody`：source_code, target_count, target_codes[], business_type, data_length, data
- `VerifyData`：sig_info_length, sig_time, cert_no, signature(64B), crc32
- `HeartbeatData`：work_status, first_register, physical_addr_len, physical_addr, ext_type, ext_length, ext_data
- `BroadcastStartData`：ebm_id, broadcast_type, event_level, event_type, volume, start_time, end_time, aux_data_list[]
- `BroadcastStopData`：ebm_id
- `AuthRequestData`：source_code, auth_type, username, password, physical_code
- `AuthResponseData`：result_code, result_desc
- `GeneralResponseData`：result_code, result_desc_length, result_desc, timestamp
- `IPPhoneHeader`：head, version, protocol_type, platform_type, data_length
- `IPPhoneData`：ebm_id, power_switch, ebm_class, ebm_type, ebm_level, start_time, end_time, volume, resource_code_type, resource_code_number, resource_code_length, resource_codes[], rds_freq, ...（完整字段）
- `IPPhoneResponse`：back_code, back_data_len, back_data
- `ParseResult`：success, data, error, raw_bytes

### 1.9 `protocol/codec.py` — 通用编解码驱动函数
- `pack_header(hdr: PacketHeader) -> bytes`
- `unpack_header(data: bytes) -> ParseResult[PacketHeader]`
- `pack_body(body: PacketBody) -> bytes`
- `unpack_body(data: bytes) -> ParseResult[PacketBody]`
- `pack_verify(vd: VerifyData) -> bytes`
- `unpack_verify(data: bytes) -> ParseResult[VerifyData]`
- 所有 unpack 函数统一返回 `ParseResult`，异常捕获+日志

### 1.10 `protocol/packet.py` — 完整数据包组装/解析
- `build_packet(header, body, verify_data) -> bytes` — 组装完整包
- `parse_packet(raw: bytes) -> ParseResult` — 解析完整包（含CRC校验）
- 处理粘包/半包：维护 read buffer，按 total_length 切分

### 1.11 `main.py` — 入口
- 加载配置
- 初始化日志（彩色控制台输出）
- 启动 TCP Server + Web Server（asyncio.gather）

---

## Phase 2：TCP 长连接服务（预计 3-4 小时）

### 2.1 `server/connection.py` — 单连接会话
- `Connection` 类：
  - 属性：`reader`, `writer`, `remote_addr`, `connect_time`, `last_heartbeat`, `session_id_counter`, `physical_addr`, `auth_status`, `read_buffer`
  - 方法：`send_packet(bytes)` — 发送完整数据包
  - 方法：`next_session_id() -> int` — 生成递增会话ID
  - 方法：`is_alive() -> bool` — 心跳超时判断
  - 方法：`close()` — 关闭连接

### 2.2 `server/tcp_server.py` — TCP 服务
- `TCPServer` 类：
  - 属性：`config`, `connections: dict[str, Connection]`（key=physical_addr）
  - 方法：`start()` — asyncio.start_server
  - 方法：`handle_client(reader, writer)` — 客户端连接处理
    - 循环读取 → 处理粘包 → 分发到 dispatcher
  - 方法：`get_connection(addr) -> Connection | None`
  - 方法：`list_connections() -> list[dict]` — 返回连接列表（供Web查询）
  - 方法：`cleanup_dead_connections()` — 清理超时连接
  - 后台任务：定时清理（每30秒）

### 2.3 `server/dispatcher.py` — 消息分发器
- `Dispatcher` 类：
  - 注册业务处理器：`register(business_type, handler)`
  - `dispatch(connection, packet) -> None` — 按业务类型路由到对应 handler
  - 未知类型：记录日志，回复一般应答（错误码=10）
  - 解析失败：记录日志，回复一般应答（错误码=13）

---

## Phase 3：心跳模块（预计 3-4 小时）

### 3.1 `protocol/heartbeat.py` — 心跳编解码
- `parse_heartbeat_data(raw: bytes) -> ParseResult[HeartbeatData]`
- `build_heartbeat_response(session_id, timestamp) -> bytes`
  - 使用一般应答格式：result_code=0 + timestamp

### 3.2 心跳处理逻辑（集成到 dispatcher）
- 收到 `0x10` → 解析心跳数据 → 控制台打印：
  - 终端物理地址
  - 工作状态（空闲/工作/故障）
  - 首次注册标识
  - 扩展数据（原始hex + 尝试JSON解析）
- 更新 `connection.last_heartbeat`
- 自动回复心跳响应（含授时时间戳）

### 3.3 心跳超时检测
- 在 `cleanup_dead_connections()` 中检查
- 超过 `heartbeat_timeout` 无心跳 → 标记离线 → 控制台告警

---

## Phase 4：开播/停播模块（预计 4-5 小时）

### 4.1 `protocol/broadcast.py` — 开播/停播编解码
- `parse_broadcast_start(raw: bytes) -> ParseResult[BroadcastStartData]`
- `build_broadcast_start(session_id, source_code, target_code, data) -> bytes`
- `parse_broadcast_stop(raw: bytes) -> ParseResult[BroadcastStopData]`
- `build_broadcast_stop(session_id, source_code, target_code, ebm_id) -> bytes`
- `parse_general_response(raw: bytes) -> ParseResult[GeneralResponseData]`

### 4.2 Web API 接口（`web/api.py`）
- `POST /api/broadcast/start`
  - 请求体 JSON：`ebm_id`, `broadcast_type`, `event_level`, `volume`, `start_time`, `end_time`, `aux_data`(可选)
  - 校验参数 → 组装开播包 → 通过连接发送 → 返回发送结果
- `POST /api/broadcast/stop`
  - 请求体 JSON：`ebm_id`
  - 组装停播包 → 发送 → 返回结果
- `POST /api/broadcast/start/{physical_addr}` — 指定终端发送
- `POST /api/broadcast/stop/{physical_addr}` — 指定终端发送

### 4.3 开播/停播应答处理
- 收到终端回包（`0x01`/`0x02` 应答）→ 解析一般应答 → 控制台打印结果

---

## Phase 5：身份认证模块（预计 2-3 小时）

### 5.1 `protocol/auth.py` — 认证编解码
- `parse_auth_request(raw: bytes) -> ParseResult[AuthRequestData]`
- `build_auth_response(session_id, success, desc) -> bytes`

### 5.2 认证处理逻辑
- 收到 `0x30` 请求 → 解析用户名密码 → 与 config 中预设值比对
- 成功：回复 result_code=0
- 失败：回复 result_code=51（用户名密码错误）
- 更新 `connection.auth_status`
- 控制台打印认证事件

---

## Phase 6：IP话筒模块（预计 3-4 小时）

### 6.1 `protocol/ip_phone.py` — IP话筒编解码
- `parse_ip_phone_packet(raw: bytes) -> ParseResult` — 识别 0x49 报头
  - 解析 IPPhoneHeader
  - 解析 IPPhoneData（完整字段）
- `build_ip_phone_response(back_code, back_data) -> bytes`
  - 无报头、无校验，仅 BackCode + BackData_Len + BackData

### 6.2 IP话筒处理逻辑
- 在 dispatcher 中增加协议类型判断：
  - 先检查首字节是否为 `0x49` → 走 IP话筒解析
  - 否则走标准应急广播包解析
- 收到开播上报 → 控制台打印完整信息 → 回复响应
- 收到停播上报 → 同上

### 6.3 Web 接口扩展
- `POST /api/ip_phone/respond` — 手动发送IP话筒响应（测试用）

---

## Phase 7：Web 控制台（预计 3-4 小时）

### 7.1 `web/api.py` — 补充 API
- `GET /api/connections` — 列出所有在线终端
- `GET /api/connections/{addr}` — 查看终端详情
- `GET /api/logs` — 获取最近日志（内存缓存最近200条）
- `GET /api/stats` — 服务统计（连接数、收发包计数）

### 7.2 `web/static/index.html` — 前端页面
- 单页应用（纯HTML+JS，无框架依赖）
- 模块：
  - **连接面板**：在线终端列表（物理地址、状态、最后心跳时间）
  - **控制操作**：
    - 选择终端 → 发送开播（表单：消息编码、类型、级别、音量、时间）
    - 选择终端 → 发送停播（表单：消息编码）
  - **日志面板**：实时滚动日志（WebSocket 或轮询）
  - **统计面板**：收发包计数、错误计数

---

## Phase 8：文档 + 收尾（预计 2 小时）

### 8.1 `README.md`
- 项目简介
- 快速开始（安装、运行）
- 配置说明
- API 文档
- 目录结构说明

### 8.2 代码审查
- 检查所有异常处理路径
- 检查日志输出完整性
- 检查跨平台兼容性（路径分隔符、换行符）

---

## 编码顺序（任务清单）

按以下顺序逐个文件编写，每个文件完成后自测：

```
[ ] 1.  requirements.txt
[ ] 2.  config.py
[ ] 3.  utils/__init__.py
[ ] 4.  utils/bcd.py
[ ] 5.  utils/crc32.py
[ ] 6.  utils/time_util.py
[ ] 7.  protocol/__init__.py
[ ] 8.  protocol/constants.py
[ ] 9.  protocol/models.py
[ ] 10. protocol/codec.py
[ ] 11. protocol/packet.py
[ ] 12. server/__init__.py
[ ] 13. server/connection.py
[ ] 14. server/tcp_server.py
[ ] 15. server/dispatcher.py
[ ] 16. protocol/heartbeat.py
[ ] 17. protocol/broadcast.py
[ ] 18. protocol/auth.py
[ ] 19. protocol/ip_phone.py
[ ] 20. web/__init__.py
[ ] 21. web/api.py
[ ] 22. web/static/index.html
[ ] 23. main.py
[ ] 24. README.md
```

---

## 测试策略

| 阶段 | 测试方式 |
|------|----------|
| Phase 1 | 单元测试：BCD编解码、CRC32、时间转换、packet组装/解析 |
| Phase 2 | 用 `nc` 或 Python 脚本模拟终端连接，验证连接管理 |
| Phase 3 | 发送模拟心跳包，验证解析+回包+超时检测 |
| Phase 4 | Web 界面发送开播/停播，验证终端收到（需真实终端或模拟器） |
| Phase 5 | 模拟认证请求，验证通过/失败两种路径 |
| Phase 6 | 模拟IP话筒上报，验证解析+响应 |
| Phase 7 | 浏览器访问 Web 界面，验证各功能 |

---

*共 24 个文件，8 个 Phase，预计 24-32 小时工作量。*
