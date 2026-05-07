"""IPDS Web API — FastAPI endpoints."""

import logging
import time
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel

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
    broadcast_type: int = 1
    event_level: int = 1
    event_type: int = 1
    volume: int = 50
    start_time: Optional[str] = None  # "YYYY-MM-DD HH:MM:SS" or null for now
    end_time: Optional[str] = None
    aux_data: Optional[str] = None  # hex string


class BroadcastStopRequest(BaseModel):
    ebm_id: str = ""


def _generate_ebm_id() -> str:
    """Generate a production EBM ID: YYYYMMDDHHmmssSSS (17 digits) + random 3 digits = 20 chars."""
    import random
    t = time.strftime("%Y%m%d%H%M%S")
    ms = f"{int(time.time() * 1000) % 1000:03d}"
    rand3 = f"{random.randint(0, 999):03d}"
    return t + ms + rand3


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

        ebm_id = req.ebm_id or _generate_ebm_id()
        start_ts = str_to_utc(req.start_time) if req.start_time else now_utc()
        end_ts = str_to_utc(req.end_time) if req.end_time else (now_utc() + 3600)

        data = BroadcastStartData(
            ebm_id=ebm_id,
            broadcast_type=req.broadcast_type,
            event_level=req.event_level,
            event_type=req.event_type,
            volume=req.volume,
            start_time=start_ts,
            end_time=end_ts,
            aux_data_list=[bytes.fromhex(req.aux_data)] if req.aux_data else [],
        )

        results = []
        for key, conn in tcp_server.connections.items():
            packet = build_broadcast_start(
                session_id=conn.next_session_id(),
                source_code=config.source_object_code,
                target_code=conn.physical_addr or key,
                data=data,
            )
            await conn.send_packet(packet)
            results.append({"addr": key, "status": "sent"})

        return {"sent": len(results), "ebm_id": ebm_id, "results": results}

    @app.post("/api/broadcast/start/{physical_addr}")
    async def broadcast_start_to(physical_addr: str, req: BroadcastStartRequest):
        """Send broadcast start to a specific terminal."""
        conn = tcp_server.get_connection(physical_addr)
        if not conn:
            raise HTTPException(status_code=404, detail=f"Connection not found: {physical_addr}")

        ebm_id = req.ebm_id or _generate_ebm_id()
        start_ts = str_to_utc(req.start_time) if req.start_time else now_utc()
        end_ts = str_to_utc(req.end_time) if req.end_time else (now_utc() + 3600)

        data = BroadcastStartData(
            ebm_id=ebm_id,
            broadcast_type=req.broadcast_type,
            event_level=req.event_level,
            event_type=req.event_type,
            volume=req.volume,
            start_time=start_ts,
            end_time=end_ts,
            aux_data_list=[bytes.fromhex(req.aux_data)] if req.aux_data else [],
        )

        packet = build_broadcast_start(
            session_id=conn.next_session_id(),
            source_code=config.source_object_code,
            target_code=physical_addr,
            data=data,
        )
        await conn.send_packet(packet)
        return {"status": "sent", "addr": physical_addr, "ebm_id": ebm_id}

    @app.post("/api/broadcast/stop")
    async def broadcast_stop(req: BroadcastStopRequest):
        """Send broadcast stop to all connected terminals."""
        if not tcp_server.connections:
            raise HTTPException(status_code=400, detail="No active connections")

        ebm_id = req.ebm_id or _generate_ebm_id()
        results = []
        for key, conn in tcp_server.connections.items():
            packet = build_broadcast_stop(
                session_id=conn.next_session_id(),
                source_code=config.source_object_code,
                target_code=conn.physical_addr or key,
                ebm_id=ebm_id,
            )
            await conn.send_packet(packet)
            results.append({"addr": key, "status": "sent", "ebm_id": ebm_id})

        return {"sent": len(results), "ebm_id": ebm_id, "results": results}

    @app.post("/api/broadcast/stop/{physical_addr}")
    async def broadcast_stop_to(physical_addr: str, req: BroadcastStopRequest):
        """Send broadcast stop to a specific terminal."""
        conn = tcp_server.get_connection(physical_addr)
        if not conn:
            raise HTTPException(status_code=404, detail=f"Connection not found: {physical_addr}")

        ebm_id = req.ebm_id or _generate_ebm_id()
        packet = build_broadcast_stop(
            session_id=conn.next_session_id(),
            source_code=config.source_object_code,
            target_code=physical_addr,
            ebm_id=ebm_id,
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
