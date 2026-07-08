"""IPDS Web API — FastAPI endpoints."""

import glob
import logging
import os
import struct
import time
from collections import deque
from typing import Any, Optional

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel

from config import get_config_snapshot, save_config
from protocol.broadcast import (
    BroadcastStartData,
    build_broadcast_start,
    build_broadcast_stop,
    parse_general_response,
)
from utils.time_util import now_utc, str_to_utc

logger = logging.getLogger(__name__)


# ── Request models ─────────────────────────────────────────────

class BroadcastStartRequest(BaseModel):
    ebm_id: str = ""
    broadcast_type: int = 5
    event_level: int = 1
    event_type: str = "11111"
    volume: int = 50
    start_time: Optional[str] = None  # "YYYY-MM-DD HH:MM:SS" or null for now
    end_time: Optional[str] = None
    stream_url: Optional[str] = None  # 流地址 (rtsp:// / http:// 等)
    aux_data: Optional[str] = None  # hex string (额外辅助数据)
    sign_flag: int = 0               # 0=不签名, 1=签名


class BroadcastStopRequest(BaseModel):
    ebm_id: str = ""
    sign_flag: int = 0


class ConfigUpdateRequest(BaseModel):
    updates: dict[str, Any]


def _build_stream_aux_data(stream_url: str, audio_codec: str) -> bytes:
    """构造音频流辅助数据块，放入 aux_data_list。

    结构：
      辅助数据数量(1B) + 辅助数据类型(1B: 2=音频) + 辅助数据长度(2B) + 内容
    内容：
      01(传输协议=RTSP) + 编码(1B: 02=MPEG1-LII / 01=MP3) + 00 00(PID)
      + 00*9(预留) + stream_url(ASCII)
    """
    url_bytes = stream_url.encode("ascii")
    codec_byte = 0x02 if audio_codec == "MPEG1-LII" else 0x01
    # 内容: 协议(1) + 编码(1) + PID(2) + 预留(9) + URL
    content = bytearray()
    content.append(0x01)              # 传输协议: RTSP
    content.append(codec_byte)        # 音频编码: MPEG1-LII=0x02 / MP3=0x01
    content.extend(b"\x00\x00")       # 音频PID
    content.extend(b"\x00" * 9)       # 预留9字节
    content.extend(url_bytes)         # 流地址

    # 完整辅助数据块: 数量(1) + 类型(1) + 长度(2) + 内容
    block = bytearray()
    block.append(0x01)                                # 辅助数据数量 = 1
    block.append(0x02)                                # 辅助数据类型 = 2 (音频)
    block.extend(struct.pack(">H", len(content)))     # 辅助数据长度
    block.extend(content)
    return bytes(block)


# ── EBM ID sequence state ──────────────────────────────────────

_ebm_seq_counter: int = 0          # 当日顺序码
_ebm_seq_date: str = ""            # 上次生成时的日期 (YYYYMMDD)


def _build_source_object_code(target_code: str) -> str:
    """根据终端目标编码构造源对象编码 (18位)。

    Fallback: 直接使用 target_code (18位逻辑地址)。
    """
    if len(target_code) == 18:
        return target_code
    return target_code.ljust(18, "0")[:18]


def _generate_ebm_id(platform_id: str = "000000000000000001") -> str:
    """Generate a 30-digit EBM ID (Emergency Broadcast Message ID).

    编码规则 (共30位):
      应急广播平台ID (18位) + 日期 (8位, YYYYMMDD) + 顺序码 (4位)

    顺序码从 0001 开始，同一日内递增，日期变更时重置。
    """
    global _ebm_seq_counter, _ebm_seq_date

    today = time.strftime("%Y%m%d")

    # 日期变更时重置顺序码
    if today != _ebm_seq_date:
        _ebm_seq_date = today
        _ebm_seq_counter = 0

    _ebm_seq_counter += 1

    # 平台ID(18位) + 日期(8位) + 顺序码(4位) = 30位
    platform = platform_id[:18].ljust(18, "0")
    seq = f"{_ebm_seq_counter:04d}"
    return platform + today + seq


# ── App factory ────────────────────────────────────────────────

def create_app(tcp_server, dispatcher, config) -> FastAPI:
    """Create FastAPI app with all routes."""

    app = FastAPI(title="IPDS Test Server", version="1.0.0")

    # ── API routes ─────────────────────────────────────────────

    @app.get("/api/connections")
    async def list_connections():
        """List all active terminal connections."""
        return tcp_server.list_connections()

    @app.get("/api/connections/{addr}")
    async def get_connection(addr: str):
        """Get details of a specific connection."""
        conn = tcp_server.get_connection(addr)
        if not conn:
            raise HTTPException(status_code=404, detail="Connection not found")
        return conn.to_dict()

    @app.post("/api/broadcast/start")
    async def broadcast_start(req: BroadcastStartRequest):
        """Send broadcast start to all connected terminals."""
        if not tcp_server.connections:
            raise HTTPException(status_code=400, detail="No active connections")

        ebm_id = req.ebm_id or _generate_ebm_id(config.source_object_code)
        start_ts = str_to_utc(req.start_time) if req.start_time else now_utc()
        end_ts = str_to_utc(req.end_time) if req.end_time else (now_utc() + 3600)

        # 构造 aux_data_list：先放 stream_url 辅助数据，再放额外 hex 辅助数据
        aux_data_list = []
        if req.stream_url:
            aux_data_list.append(_build_stream_aux_data(req.stream_url, config.dexin_audio_codec))
        if req.aux_data:
            aux_data_list.append(bytes.fromhex(req.aux_data))

        data = BroadcastStartData(
            ebm_id=ebm_id,
            broadcast_type=req.broadcast_type,
            event_level=req.event_level,
            event_type=req.event_type,
            volume=req.volume,
            start_time=start_ts,
            end_time=end_ts,
            aux_data_list=aux_data_list,
        )

        results = []
        for key, conn in tcp_server.connections.items():
            target_code = conn.physical_addr or key
            source_code = _build_source_object_code(target_code)
            packet = build_broadcast_start(
                session_id=conn.next_session_id(),
                source_code=source_code,
                target_code=target_code,
                data=data,
                sign_flag=req.sign_flag,
                sm2_private_key=config.sm2_private_key,
            )
            await conn.send_packet(packet)
            results.append({"addr": key, "status": "sent"})

        return {"sent": len(results), "ebm_id": ebm_id, "results": results}

    @app.post("/api/broadcast/start/{physical_addr}")
    async def broadcast_start_to(physical_addr: str, req: BroadcastStartRequest):
        conn = tcp_server.get_connection(physical_addr)
        if not conn:
            raise HTTPException(status_code=404, detail=f"Connection not found: {physical_addr}")

        ebm_id = req.ebm_id or _generate_ebm_id(config.source_object_code)
        start_ts = str_to_utc(req.start_time) if req.start_time else now_utc()
        end_ts = str_to_utc(req.end_time) if req.end_time else (now_utc() + 3600)

        aux_data_list = []
        if req.stream_url:
            aux_data_list.append(_build_stream_aux_data(req.stream_url, config.dexin_audio_codec))
        if req.aux_data:
            aux_data_list.append(bytes.fromhex(req.aux_data))

        data = BroadcastStartData(
            ebm_id=ebm_id,
            broadcast_type=req.broadcast_type,
            event_level=req.event_level,
            event_type=req.event_type,
            volume=req.volume,
            start_time=start_ts,
            end_time=end_ts,
            aux_data_list=aux_data_list,
        )

        source_code = _build_source_object_code(physical_addr)
        packet = build_broadcast_start(
            session_id=conn.next_session_id(),
            source_code=source_code,
            target_code=physical_addr,
            data=data,
            sign_flag=req.sign_flag,
            sm2_private_key=config.sm2_private_key,
        )
        await conn.send_packet(packet)
        return {"status": "sent", "addr": physical_addr, "ebm_id": ebm_id}

    @app.post("/api/broadcast/stop")
    async def broadcast_stop(req: BroadcastStopRequest):
        """Send broadcast stop to all connected terminals."""
        if not tcp_server.connections:
            raise HTTPException(status_code=400, detail="No active connections")

        ebm_id = req.ebm_id or _generate_ebm_id(config.source_object_code)
        results = []
        for key, conn in tcp_server.connections.items():
            target_code = conn.physical_addr or key
            source_code = _build_source_object_code(target_code)
            packet = build_broadcast_stop(
                session_id=conn.next_session_id(),
                source_code=source_code,
                target_code=target_code,
                ebm_id=ebm_id,
                sign_flag=req.sign_flag,
                sm2_private_key=config.sm2_private_key,
            )
            await conn.send_packet(packet)
            results.append({"addr": key, "status": "sent", "ebm_id": ebm_id})

        return {"sent": len(results), "ebm_id": ebm_id, "results": results}

    @app.post("/api/broadcast/stop/{physical_addr}")
    async def broadcast_stop_to(physical_addr: str, req: BroadcastStopRequest):
        conn = tcp_server.get_connection(physical_addr)
        if not conn:
            raise HTTPException(status_code=404, detail=f"Connection not found: {physical_addr}")

        ebm_id = req.ebm_id or _generate_ebm_id(config.source_object_code)
        source_code = _build_source_object_code(physical_addr)
        packet = build_broadcast_stop(
            session_id=conn.next_session_id(),
            source_code=source_code,
            target_code=physical_addr,
            ebm_id=ebm_id,
            sign_flag=req.sign_flag,
            sm2_private_key=config.sm2_private_key,
        )
        await conn.send_packet(packet)
        return {"status": "sent", "addr": physical_addr, "ebm_id": ebm_id}

    @app.get("/api/logs")
    async def get_logs(limit: int = 50):
        """Get recent log entries."""
        return dispatcher.get_logs(limit)

    @app.get("/api/packets")
    async def get_packets(limit: int = 50):
        """Get recent parsed packet details for web visualization."""
        return dispatcher.get_packet_details(limit)

    @app.get("/api/stats")
    async def get_stats():
        """Get server statistics."""
        return tcp_server.get_stats()

    @app.get("/api/config")
    async def get_config():
        """Return current config values with metadata for Web UI."""
        return get_config_snapshot()

    @app.post("/api/config")
    async def update_config(req: ConfigUpdateRequest):
        """Write config updates to config.json. Requires manual restart to take effect."""
        ok, msg = save_config(req.updates)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
        return {"ok": True, "msg": msg}

    @app.get("/api/serverlogs")
    async def get_server_logs(lines: int = 1000):
        """Return the last N lines of the most recent server log file."""
        lines = max(100, min(lines, 1000))
        module_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        log_dir = os.path.join(module_dir, "logs")
        log_files = sorted(glob.glob(os.path.join(log_dir, "ipds_*.log")), key=os.path.getmtime)
        if not log_files:
            return {"file": "", "lines": [], "total": 0}
        latest = log_files[-1]
        try:
            with open(latest, "r", encoding="utf-8", errors="replace") as fh:
                tail = deque(fh, maxlen=lines)
        except OSError as exc:
            logger.warning("Failed to read log file %s: %s", latest, exc)
            return {"file": os.path.basename(latest), "lines": [], "total": 0}
        return {
            "file": os.path.basename(latest),
            "lines": list(tail),
            "total": len(tail),
        }

    # ── Static files ───────────────────────────────────────────

    import os
    static_dir = os.path.join(os.path.dirname(__file__), "static")
    if os.path.exists(static_dir):
        app.mount("/static", StaticFiles(directory=static_dir), name="static")

    @app.get("/")
    async def index():
        """Serve the web console."""
        index_path = os.path.join(static_dir, "index.html")
        if os.path.exists(index_path):
            return FileResponse(index_path)
        return HTMLResponse("<h1>IPDS Server</h1><p>Web console not yet deployed.</p>")

    return app
