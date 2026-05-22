# IPDS 测试服务

应急广播协议（IPDS）TCP 长连接测试服务器。支持心跳、开播/停播、身份认证、IP 话筒等完整协议栈。

## 快速开始

### 安装依赖

```bash
cd ipds_server
pip install -r requirements.txt
```

### 运行服务

```bash
python main.py
```

服务启动后：
- **TCP 监听**：`0.0.0.0:53610`
- **Web 控制台**：`http://localhost:8080`

### 配置说明

通过环境变量覆盖默认配置：

| 环境变量 | 默认值 | 说明 |
|----------|--------|------|
| `IPDS_TCP_HOST` | `0.0.0.0` | TCP 监听地址 |
| `IPDS_TCP_PORT` | `53610` | TCP 监听端口 |
| `IPDS_WEB_HOST` | `0.0.0.0` | Web 监听地址 |
| `IPDS_WEB_PORT` | `8080` | Web 监听端口 |
| `IPDS_AUTH_USERNAME` | `admin` | 认证用户名 |
| `IPDS_AUTH_PASSWORD` | `admin123` | 认证密码 |
| `IPDS_HEARTBEAT_TIMEOUT` | `60` | 心跳超时（秒） |
| `IPDS_HEARTBEAT_INTERVAL` | `30` | 心跳间隔（秒） |
| `IPDS_SOURCE_CODE` | `PLATFORM000000001` | 平台资源编码 |
| `IPDS_CLEANUP_INTERVAL` | `30` | 死连接清理间隔（秒） |

示例：
```bash
IPDS_TCP_PORT=9999 IPDS_AUTH_PASSWORD=secret python main.py
```

## API 文档

### REST API

| 方法 | 路径 | 说明 |
|------|------|------|
| `GET` | `/api/connections` | 列出所有在线终端 |
| `GET` | `/api/connections/{addr}` | 查看终端详情 |
| `POST` | `/api/broadcast/start` | 向所有终端发送开播 |
| `POST` | `/api/broadcast/start/{addr}` | 向指定终端发送开播 |
| `POST` | `/api/broadcast/stop` | 向所有终端发送停播 |
| `POST` | `/api/broadcast/stop/{addr}` | 向指定终端发送停播 |
| `GET` | `/api/logs` | 获取最近日志 |
| `GET` | `/api/stats` | 服务统计 |

### 开播请求体

```json
{
  "ebm_id": "MSG20260424001",
  "broadcast_type": 5,
  "event_level": 2,
  "event_type": "11111",
  "volume": 80,
  "start_time": "2026-04-24 12:00:00",
  "end_time": "2026-04-24 13:00:00",
  "aux_data": "01020304"
}
```

### 停播请求体

```json
{
  "ebm_id": "MSG20260424001"
}
```

## 目录结构

```
ipds_server/
├── main.py                  # 入口：启动 TCP + Web 服务
├── config.py                # 配置管理（环境变量 + 默认值）
├── requirements.txt         # Python 依赖
├── README.md                # 本文档
│
├── protocol/                # 协议层
│   ├── __init__.py
│   ├── constants.py         # 常量定义（魔术字、业务类型、错误码）
│   ├── models.py            # 数据模型（dataclass）
│   ├── codec.py             # 通用编解码驱动
│   ├── packet.py            # 完整数据包组装/解析 + 粘包处理
│   ├── heartbeat.py         # 心跳编解码
│   ├── broadcast.py         # 开播/停播编解码
│   ├── auth.py              # 身份认证编解码
│   └── ip_phone.py          # IP 话筒编解码
│
├── server/                  # 服务层
│   ├── __init__.py
│   ├── connection.py        # 单连接会话管理
│   ├── tcp_server.py        # TCP 长连接服务
│   └── dispatcher.py        # 消息分发器
│
├── web/                     # Web 层
│   ├── __init__.py
│   ├── api.py               # FastAPI 路由
│   └── static/
│       └── index.html       # Web 控制台（纯 HTML+JS）
│
└── utils/                   # 工具层
    ├── __init__.py
    ├── bcd.py               # BCD 编解码
    ├── crc32.py             # CRC32 计算
    └── time_util.py         # 时间转换
```

## 协议支持

| 业务类型 | 代码 | 说明 |
|----------|------|------|
| 心跳 | `0x10` | 终端定期上报状态，服务端回复授时 |
| 开播 | `0x01` | 平台下发开播指令 |
| 停播 | `0x02` | 平台下发停播指令 |
| 身份认证 | `0x30` | 终端认证请求 |
| IP 话筒 | `0x49` | IP 话筒终端上报（独立协议） |

## 测试策略

| 阶段 | 测试方式 |
|------|----------|
| Phase 1 | 单元测试：BCD 编解码、CRC32、时间转换、packet 组装/解析 |
| Phase 2 | 用 Python 脚本模拟终端连接，验证连接管理 |
| Phase 3 | 发送模拟心跳包，验证解析 + 回包 + 超时检测 |
| Phase 4 | Web 界面发送开播/停播，验证终端收到 |
| Phase 5 | 模拟认证请求，验证通过/失败两种路径 |
| Phase 6 | 模拟 IP 话筒上报，验证解析 + 响应 |
| Phase 7 | 浏览器访问 Web 界面，验证各功能 |

## 技术栈

- **Python 3.12+**
- **FastAPI** — Web 框架
- **Uvicorn** — ASGI 服务器
- **asyncio** — 异步 TCP 服务
- **纯标准库** — 协议编解码（struct、binascii）
