"""IPDS Test Server — main entry point."""

import asyncio
import logging
import sys

import uvicorn

from config import load_config
from server.tcp_server import TCPServer
from server.dispatcher import Dispatcher
from web.api import create_app
from protocol.constants import BusinessType, WorkStatus, ErrorCode
from protocol.heartbeat import parse_heartbeat_data, build_heartbeat_response, build_time_sync_packet
from protocol.models import HeartbeatData
from protocol.auth import parse_auth_request, build_auth_response
from protocol.ip_phone import parse_ip_phone_packet, build_ip_phone_response
from server.mqtt_client import MqttClient
from server.mqtt_handler import MqttHandler

# ── Logging setup ──────────────────────────────────────────────

class ColorFormatter(logging.Formatter):
    """Colored console output for different log levels."""

    COLORS = {
        logging.DEBUG: "\033[36m",     # cyan
        logging.INFO: "\033[32m",      # green
        logging.WARNING: "\033[33m",   # yellow
        logging.ERROR: "\033[31m",     # red
        logging.CRITICAL: "\033[35m",  # magenta
    }
    RESET = "\033[0m"

    def format(self, record):
        color = self.COLORS.get(record.levelno, "")
        record.levelname = f"{color}{record.levelname}{self.RESET}"
        return super().format(record)


def setup_logging(level: int = logging.DEBUG):
    """Configure colored console logging."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        ColorFormatter(
            fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%H:%M:%S",
        )
    )
    root = logging.getLogger()
    root.setLevel(level)
    root.addHandler(handler)


# ── DUP parameter parsing from heartbeat ext_data ──────────────

from protocol.dup_params import parse_dup_params


# ── Business handlers ──────────────────────────────────────────

async def handle_heartbeat(conn, packet_data):
    """Handle heartbeat packets (Phase 3)."""
    logger = logging.getLogger("ipds.handler")
    body = packet_data.get("body")

    # Parse heartbeat data
    hb_result = parse_heartbeat_data(body.data)
    if not hb_result.success:
        logger.warning(f"[{conn.remote_addr}] Heartbeat parse error: {hb_result.error}")
        return

    hb: HeartbeatData = hb_result.data

    # PhyAddr = MAC from heartbeat body, LogicAddr = SourceLogic from packet header
    if hb.physical_addr:
        conn.physical_addr = hb.physical_addr
    if body.source_code:
        conn.logic_addr = body.source_code
    conn.work_status = hb.work_status

    # Log heartbeat details (DEBUG only — web shows them)
    status_name = WorkStatus(hb.work_status).name if hb.work_status in (1, 2, 3) else f"unknown({hb.work_status})"
    logger.debug(
        f"[{conn.physical_addr or conn.remote_addr}] Heartbeat | "
        f"status={status_name} | first_register={'Y' if hb.first_register else 'N'} | "
        f"physical={hb.physical_addr} | logic={body.source_code}"
    )

    if hb.ext_data:
        if hb.ext_type == 2:
            count = parse_dup_params(hb.ext_data, conn.params)
            if count > 0:
                if "adBackMode" in conn.params:
                    conn.back_mode = conn.params["adBackMode"]
                if "adNetworkMode" in conn.params:
                    conn.network_mode = conn.params["adNetworkMode"]
                logger.debug(f"  DUP params parsed: {count} items")
        elif hb.ext_type == 1:
            try:
                import json
                j = json.loads(hb.ext_data.decode("utf-8"))
                conn.params.update(j)
                if "adBackMode" in j:
                    conn.back_mode = j["adBackMode"]
                if "adNetworkMode" in j:
                    conn.network_mode = j["adNetworkMode"]
                logger.debug(f"  JSON ext_data parsed: {len(j)} keys")
            except Exception as e:
                logger.debug(f"  JSON ext_data parse error: {e}")

    # Send heartbeat response with timestamp
    cfg = conn._config
    target_code = conn.logic_addr or body.source_code or ""
    response = build_heartbeat_response(
        conn.next_session_id(),
        source_code=cfg.source_object_code,
        target_code=target_code,
        timing_offset=cfg.timing_offset,
    )
    await conn.send_packet(response)

    # Periodic time sync (every N heartbeats, reference: GxDevice.cs:1149)
    count = conn.tick_heartbeat_count()
    if count % cfg.time_sync_interval == 0:
        time_sync = build_time_sync_packet(
            conn.next_session_id(),
            source_code=cfg.source_object_code,
            target_code=target_code,
            timing_offset=cfg.timing_offset,
        )
        await conn.send_packet(time_sync)
        logger.debug(f"[{conn.physical_addr or conn.remote_addr}] Time sync (0x18) sent, heartbeat #{count}")


async def handle_broadcast_start(conn, packet_data):
    """Handle broadcast start (Phase 4)."""
    logger = logging.getLogger("ipds.handler")
    logger.info(f"[{conn.physical_addr or conn.remote_addr}] 📡 Broadcast START received")
    # TODO: Phase 4


async def handle_broadcast_stop(conn, packet_data):
    """Handle broadcast stop (Phase 4)."""
    logger = logging.getLogger("ipds.handler")
    logger.info(f"[{conn.physical_addr or conn.remote_addr}] 📡 Broadcast STOP received")
    # TODO: Phase 4


async def handle_auth(conn, packet_data):
    """Handle authentication requests (Phase 5)."""
    logger = logging.getLogger("ipds.handler")
    body = packet_data.get("body")

    # Parse auth request
    auth_result = parse_auth_request(body.data)
    if not auth_result.success:
        logger.warning(f"[{conn.remote_addr}] Auth parse error: {auth_result.error}")
        response = build_auth_response(conn.next_session_id(), False, "认证请求解析失败")
        await conn.send_packet(response)
        return

    auth: AuthRequestData = auth_result.data
    logger.info(
        f"[{conn.remote_addr}] 🔐 Auth request | "
        f"用户={auth.username} | 物理码={auth.physical_code}"
    )

    # Verify credentials against config
    if auth.username == config.auth_username and auth.password == config.auth_password:
        conn.auth_status = True
        logger.info(f"[{conn.physical_addr or conn.remote_addr}] ✅ Auth SUCCESS")
        response = build_auth_response(conn.next_session_id(), True, "认证成功")
    else:
        conn.auth_status = False
        logger.warning(f"[{conn.physical_addr or conn.remote_addr}] ❌ Auth FAILED")
        response = build_auth_response(conn.next_session_id(), False, "用户名或密码错误")

    await conn.send_packet(response)


# ── Main ───────────────────────────────────────────────────────

async def _terminal_report_loop(mqtt_handler, interval: int = 60):
    """Periodically publish terminal status list to platform via MQTT."""
    await asyncio.sleep(10)
    while True:
        try:
            await mqtt_handler.publish_terminal_list()
        except asyncio.CancelledError:
            break
        except Exception as e:
            logging.getLogger("ipds").exception(f"Terminal report loop error: {e}")
        await asyncio.sleep(interval)


async def main():
    config = load_config()
    setup_logging(logging.getLevelNamesMapping().get(config.log_level.upper(), logging.DEBUG))

    logger = logging.getLogger("ipds")
    logger.info("=" * 50)
    logger.info("IPDS Test Server starting...")
    logger.info(f"  TCP:  {config.tcp_host}:{config.tcp_port}")
    logger.info(f"  Web:  {config.web_host}:{config.web_port}")
    logger.info(f"  Auth: {config.auth_username}/***")
    logger.info(f"  HB timeout: {config.heartbeat_timeout}s")
    logger.info("=" * 50)

    # Create dispatcher
    dispatcher = Dispatcher(config)

    # Create and start TCP server
    tcp_server = TCPServer(config, dispatcher)
    await tcp_server.start()

    # Create and start MQTT client
    mqtt_client = MqttClient(config)
    mqtt_handler = MqttHandler(config, mqtt_client, dispatcher, tcp_server)
    mqtt_client.on_message = mqtt_handler.handle_message
    dispatcher.mqtt_handler = mqtt_handler
    mqtt_client.start()

    # Register handlers (handle_ip_phone is a closure that captures mqtt_handler)
    async def handle_ip_phone(conn, ip_phone_data):
        ip_data = ip_phone_data.get("data")
        if not ip_data:
            logger.warning(f"[{conn.remote_addr}] IP Phone parse error: no data")
            return

        # ── 00-suffix logic address fix (ref: GxDevice.cs:1165-1205) ──
        logic_addr = ip_data.source_logic
        if logic_addr and logic_addr != "0" * len(logic_addr) and logic_addr[-2:] == "00":
            cfg_fix = config.ip_mic_00_modify
            if cfg_fix and cfg_fix != "00":
                logic_addr = logic_addr[:-2] + cfg_fix
            else:
                phy_addr = conn.physical_addr or ""
                if phy_addr and len(logic_addr) >= 16:
                    area_prefix = logic_addr[:16]
                    found = tcp_server.find_logic_addr_by_phy_addr(phy_addr, area_prefix)
                    if found:
                        logic_addr = found
            if logic_addr[-2:] == "00":
                logic_addr = logic_addr[:-2] + "01"

            if logic_addr != ip_data.source_logic:
                logger.info(
                    f"[{conn.physical_addr}] 0x49 logic fix: "
                    f"{ip_data.source_logic} → {logic_addr}"
                )
                ip_data.source_logic = logic_addr

        # ── Physical address fix (ref: GxDevice.cs:1207-1213) ──
        if not conn.physical_addr and ip_data.source_logic:
            for c in tcp_server.connections.values():
                if c.logic_addr == ip_data.source_logic and c.physical_addr:
                    conn.physical_addr = c.physical_addr
                    logger.info(f"[0x49] PhyAddr fix: {conn.physical_addr}")
                    break

        logger.info(
            f"[{conn.physical_addr or conn.remote_addr}] 0x49 | "
            f"powerSwitch={ip_data.power_switch} | volume={ip_data.volume} | "
            f"ebm_class={ip_data.ebm_class} | ebm_level={ip_data.ebm_level} | "
            f"resource_codes={ip_data.resource_codes}"
        )

        if ip_data.power_switch in (0x01, 0x02):
            await mqtt_handler.handle_ip_phone_live(conn, ip_data)
        else:
            from protocol.ip_phone import build_ip_phone_response
            response = build_ip_phone_response(back_code=0, back_data=b"OK")
            await conn.send_packet(response)

    dispatcher.register(BusinessType.HEARTBEAT, handle_heartbeat)
    dispatcher.register(BusinessType.START, handle_broadcast_start)
    dispatcher.register(BusinessType.STOP, handle_broadcast_stop)
    dispatcher.register(BusinessType.AUTH, handle_auth)
    dispatcher.register("ip_phone", handle_ip_phone)

    logger.info(f"  MQTT: {config.mqtt_host}:{config.mqtt_port} user={config.mqtt_username}")

    # Periodic terminal status reporting (every 60 seconds)
    report_task = asyncio.create_task(_terminal_report_loop(mqtt_handler, interval=60))

    # Create and start Web server
    web_app = create_app(tcp_server, dispatcher, config)
    web_config = uvicorn.Config(
        web_app,
        host=config.web_host,
        port=config.web_port,
        log_level="info",
        access_log=False,
    )
    web_server = uvicorn.Server(web_config)
    web_task = asyncio.create_task(web_server.serve())

    logger.info("Server running — waiting for connections...")
    logger.info(f"Web console: http://{config.web_host}:{config.web_port}")
    try:
        while True:
            await asyncio.sleep(1)
    except (KeyboardInterrupt, asyncio.CancelledError):
        logger.info("Shutting down...")
    finally:
        report_task.cancel()
        web_task.cancel()
        try:
            await report_task
        except asyncio.CancelledError:
            pass
        try:
            await web_task
        except asyncio.CancelledError:
            pass
        mqtt_client.stop()
        await tcp_server.stop()
        logger.info("Server stopped.")


if __name__ == "__main__":
    asyncio.run(main())
