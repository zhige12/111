"""IPDS Test Server — main entry point."""

import asyncio
import logging
import os
import struct
import sys
import uuid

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
from protocol.ip_phone_dexin import find_subtype, build_dexin_response
from protocol.status_query import parse_status_query_response, parse_status_query_request
from server.mqtt_client import MqttClient
from server.mqtt_handler import MqttHandler
from utils import easydarwin
from utils import ffmpeg_bridge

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
        original = record.levelname
        color = self.COLORS.get(record.levelno, "")
        record.levelname = f"{color}{original}{self.RESET}"
        result = super().format(record)
        record.levelname = original          # restore so other handlers see plain text
        return result


def setup_logging(level: int = logging.DEBUG, log_dir: str = "logs"):
    """Configure coloured console logging **and** daily file logging.

    Console handler uses ANSI colours with ``HH:MM:SS`` timestamps.
    File handler writes plain text with full ``YYYY-MM-DD HH:MM:SS`` timestamps.

    File naming: ``ipds_YYYYMMDD_HHMMSS.log``
    A new file is created at every process start.  Restarting on the same day
    therefore produces a second file with a different timestamp suffix (rather
    than appending to the existing one).
    """
    from datetime import datetime
    import os as _os

    root = logging.getLogger()
    root.setLevel(level)

    # --- Console handler (coloured) ---------------------------------
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(
        ColorFormatter(
            fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%H:%M:%S",
        )
    )
    root.addHandler(console)

    # --- File handler (plain text, per-start) -----------------------
    log_path = _os.path.abspath(log_dir)
    _os.makedirs(log_path, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = _os.path.join(log_path, f"ipds_{stamp}.log")
    file_handler = logging.FileHandler(filename, encoding="utf-8")
    file_handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )
    root.addHandler(file_handler)


# ── DUP parameter parsing from heartbeat ext_data ──────────────

from protocol.dup_params import parse_dup_params


# ── Business handlers ──────────────────────────────────────────

async def handle_heartbeat(conn, packet_data):
    """Handle heartbeat packets (Phase 3)."""
    logger = logging.getLogger("ipds.handler")
    body = packet_data.get("body")
    header = packet_data.get("header")

    # RESPONSE packets (terminal ACK to our heartbeat RES) — mark heartbeat only, do not re-reply.
    # Without this guard, every terminal ACK would trigger another RES from us (duplicate SND).
    if header.packet_type == 2:
        return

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
    first_reg_name = "Y" if hb.first_register == 1 else "N"
    logger.debug(
        f"[{conn.physical_addr or conn.remote_addr}] Heartbeat | "
        f"status={status_name} | first_register={first_reg_name}({hb.first_register}) | "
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

    # Time sync trigger: periodic (every N heartbeats) OR first register.
    # 终端通电后第一次心跳 first_register=1, 后续=2 (spec 2.5.3.1).
    # 首次注册时立即同步, 确保新上线设备第一时间校正时间,
    # 避免后续 0x49 开播因时间未校正而被终端拒绝播放.
    # 同时用 _time_synced 兜底, 防止终端固件 first_register 异常.
    count = conn.tick_heartbeat_count()
    is_first_register = (hb.first_register == 1)
    is_first_seen = not conn._time_synced
    need_sync = (count % cfg.time_sync_interval == 0) or is_first_register or is_first_seen
    if need_sync:
        time_sync = build_time_sync_packet(
            conn.next_session_id(),
            source_code=cfg.source_object_code,
            target_code=target_code,
            timing_offset=cfg.timing_offset,
        )
        await conn.send_packet(time_sync)
        conn._time_synced = True
        if is_first_register or is_first_seen:
            logger.info(
                f"[{conn.physical_addr or conn.remote_addr}] "
                f"First heartbeat (first_register={hb.first_register}), "
                f"time sync (0x18) sent immediately (heartbeat #{count})"
            )
        else:
            logger.debug(
                f"[{conn.physical_addr or conn.remote_addr}] "
                f"Time sync (0x18) sent, heartbeat #{count}"
            )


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


async def handle_playback_result(conn, packet_data):
    """Handle terminal playback result report (0x15).

    Log-only — no response packet is sent back to the terminal.
    Reference: DeviceFactory.cs case 0x15
    """
    logger = logging.getLogger("ipds.handler")
    body = packet_data.get("body")
    data_hex = body.data.hex() if body.data else ""
    logger.info(
        f"[{conn.physical_addr or conn.remote_addr}] 0x15 Playback result | "
        f"source={body.source_code} | data_len={body.data_length}"
    )
    logger.debug(f"  0x15 raw data: {data_hex}")


async def handle_auth(conn, packet_data):
    """Handle authentication requests.

    Reference: GxDevice.cs lines 1061-1093
    After auth success: update conn physical_addr/logic_addr and register in tcp_server.
    """
    logger = logging.getLogger("ipds.handler")
    body = packet_data.get("body")
    header = packet_data.get("header")

    # RESPONSE packets are terminal ACKs to our auth RES — data area is just
    # ResCode/DescLen/timestamp, not a real auth request. Skip to avoid parse errors.
    if header.packet_type == 2:
        return

    auth_result = parse_auth_request(body.data)
    if not auth_result.success:
        logger.warning(f"[{conn.remote_addr}] Auth parse error: {auth_result.error}")
        return

    auth: AuthRequestData = auth_result.data

    auth_type_names = {1: "用户名密码", 2: "数字证书", 3: "生物特征"}
    auth_type_name = auth_type_names.get(auth.auth_type, f"未知({auth.auth_type})")
    logger.info(
        f"[{conn.remote_addr}] Auth request | "
        f"方式={auth_type_name} | 用户={auth.username} | 物理码={auth.physical_code}"
    )

    # Update connection info from auth request
    if auth.physical_code:
        conn.physical_addr = auth.physical_code
    if auth.source_code:
        conn.logic_addr = auth.source_code

    # Verify: auth_type=1 checks username/password; auth_type=2/3 always pass
    cfg = conn._config
    success = False
    if auth.auth_type == 1:
        if auth.username == cfg.auth_username and auth.password == cfg.auth_password:
            success = True
    elif auth.auth_type in (2, 3):
        success = True

    conn.auth_status = success

    target_code = auth.source_code or ""
    response = build_auth_response(
        conn.next_session_id(),
        success=success,
        source_code=cfg.source_object_code,
        target_code=target_code,
        timing_offset=cfg.timing_offset,
    )
    await conn.send_packet(response)

    if success:
        logger.info(f"[{conn.physical_addr or conn.remote_addr}] Auth SUCCESS")
    else:
        logger.warning(f"[{conn.physical_addr or conn.remote_addr}] Auth FAILED")


async def handle_status_query(conn, packet_data):
    """Handle terminal status query (0x11) — both request and response.

    REQUEST (pkt_type=1, IPDS→terminal): parsed and logged.
    RESPONSE (pkt_type=2, terminal→IPDS): parsed and stored in conn.params.
    """
    logger = logging.getLogger("ipds.handler")
    body = packet_data.get("body")
    header = packet_data.get("header")

    if header.packet_type == 1:
        req_result = parse_status_query_request(body.data)
        if req_result.success:
            ids = req_result.data
            logger.info(
                f"[{conn.physical_addr or conn.remote_addr}] Status query REQUEST: "
                f"{len(ids)} params: {[f'0x{p:04x}' for p in ids]}"
            )
        else:
            logger.warning(f"[{conn.physical_addr or conn.remote_addr}] Status query request parse error: {req_result.error}")
        return

    result = parse_status_query_response(body.data)
    if not result.success:
        logger.warning(f"[{conn.physical_addr or conn.remote_addr}] Status query response parse error: {result.error}")
        return

    data = result.data
    params = data.get("params", {})
    if params:
        for pid, val in params.items():
            conn.params[f"0x{pid:04x}"] = val.hex() if isinstance(val, (bytes, bytearray)) else str(val)
        logger.info(f"[{conn.physical_addr or conn.remote_addr}] Status query response: {len(params)} params")
    else:
        logger.debug(f"[{conn.physical_addr or conn.remote_addr}] Status query response: no params")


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
    setup_logging(
        logging.getLevelNamesMapping().get(config.log_level.upper(), logging.DEBUG),
        log_dir=config.log_dir,
    )

    logger = logging.getLogger("ipds")
    logger.info("=" * 50)
    logger.info("IPDS Test Server starting...")
    logger.info(f"  TCP:  {config.tcp_host}:{config.tcp_port}")
    logger.info(f"  Web:  {config.web_host}:{config.web_port}")
    logger.info(f"  Auth: {config.auth_username}/***")
    logger.info(f"  HB timeout: {config.outline_offset}s")
    logger.info(f"  Vendor: {config.vendor} | Push: {config.default_push_mode} | Area: {config.platform_area_code[:6]}")
    logger.info(f"  Log dir: {os.path.abspath(config.log_dir)}")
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

    async def _dexin_pull_and_push(api_url, push_host, push_port, urlnum, conn, channel_format) -> bool:
        """执行 EasyDarwin 拉转推 + ffmpeg 转封装, 同步等待就绪后返回.

        严格模式: 所有步骤成功才返回 True, 任一失败返回 False.
        调用方在严格模式下根据返回值决定是否降级处理.

        流程:
            1. 等待 EasyDarwin 上 /designated_{fmt}{N} 推流建立 (0.5s 间隔)
            2. EasyDarwin 拉转推到中间路径 /ts_{fmt}{N} (透传, 仍是 MPEG-TS/48k)
            3. 启动 ffmpeg 子进程: 拉 /ts_{fmt}{N}, 剥离 MPEG-TS 封装 (-c:a copy),
               推到最终路径 /{fmt}{N} (裸 MP3 ES 流, 保留原 48kHz 采样率)
            4. 等待 ffmpeg 推流在 /{fmt}{N} 注册成功 (0.5s 间隔, 10s 超时)

        方案说明:
            dexin IP 话筒固件强制输出 MPEG-TS 封装, 但终端硬件解码器只认
            裸 MP3 ES 流. 用 ffmpeg -c:a copy 剥离 TS 封装, 不做转码/重采样,
            CPU <1%, 音质无损, 编码参数与 dexin 原厂完全一致 (Layer 3 + 48kHz + 128kbps).

        Saves:
            conn._dexin_stream_id    — EasyDarwin 拉转推 ID (用于 stream_stop)
            conn._dexin_ffmpeg_proc  — ffmpeg 子进程 (用于停播时清理)

        Returns:
            True 表示 /{fmt}{N} 已就绪可拉流, False 表示任一步骤失败.
        """
        phy_addr = conn.physical_addr or conn.remote_addr
        src = f"rtsp://{push_host}:{push_port}/designated_{channel_format}{urlnum}"
        ts_path = f"ts_{channel_format}{urlnum}"        # EasyDarwin 中间路径
        ts_url = f"rtsp://{push_host}:{push_port}/{ts_path}"
        auto_path = f"{channel_format}{urlnum}"          # ffmpeg 最终推流路径 (auto/ch)
        auto_url = f"rtsp://{push_host}:{push_port}/{auto_path}"
        path_kw = f"designated_{channel_format}{urlnum}"

        # ── 1. 等 dexin 推流就绪 (0.5s 间隔, 总 ~10 分钟) ────────
        pusher_ok = await easydarwin.check_pusher(api_url, path_kw, interval=0.5)
        if not pusher_ok:
            logger.warning(
                f"[{phy_addr}] EasyDarwin pusher timeout: {path_kw}"
            )
            return False

        # ── 2. EasyDarwin 拉转推到中间路径 /ts_auto{N} ───────────
        stream_id = await easydarwin.stream_start(api_url, src, ts_path)
        if stream_id:
            conn._dexin_stream_id = stream_id
            logger.info(
                f"[{phy_addr}] EasyDarwin pull-and-push ready: "
                f"{src} -> {ts_path} (id={stream_id})"
            )
        else:
            if stream_id == "":
                logger.info(
                    f"[{phy_addr}] EasyDarwin path {ts_path} already exists, "
                    f"pull-and-push skipped (no new id)"
                )
            else:
                logger.warning(
                    f"[{phy_addr}] EasyDarwin stream_start failed: "
                    f"{src} -> {ts_path}"
                )
                # 拉转推失败不阻塞 ffmpeg — /ts_auto{N} 可能已经存在

        # ── 3. 启动 ffmpeg 转码: /ts_auto{N} -> /auto{N} ─────────
        proc = await ffmpeg_bridge.start_transcode(ts_url, auto_url)
        if proc is None:
            logger.error(
                f"[{phy_addr}] ffmpeg transcode failed to start: "
                f"{ts_url} -> {auto_url}"
            )
            return False
        conn._dexin_ffmpeg_proc = proc

        # ── 4. 等待 ffmpeg 推流在 /auto{N} 注册成功 ─────────────
        # ffmpeg 从启动到第一个 RTSP 包推出有 ~0.5-1s 延迟
        # 用 check_pusher 查询 EasyDarwin 上的推流列表, 直到出现 auto{N}
        ready = await easydarwin.check_pusher(
            api_url, auto_path,
            max_retries=20,   # 20 × 0.5s = 10s 超时
            interval=0.5,
        )
        if not ready:
            logger.error(
                f"[{phy_addr}] ffmpeg 推流 {auto_path} 10 秒内未在 EasyDarwin 注册, "
                f"严格模式: 视为失败"
            )
            return False

        logger.info(
            f"[{phy_addr}] ffmpeg transcode ready: {ts_path} -> {auto_path} "
            f"(pid={proc.pid}, 终端可拉 {auto_url})"
        )
        return True

    async def _self_adapter_relay_with_ffmpeg(
        api_url, push_host, push_port, phy_addr, guid, conn, ip_data,
    ) -> tuple[str, bool]:
        """自研适配器场景的 ffmpeg 转封装 (vendor=dexin 时启用).

        当系统配置了 dexin 厂家时, dexin 终端硬件解码器不识别自研适配器
        推流的封装格式, 需要 ffmpeg 转封装到 /relay/{mac}/{uuid} 路径,
        让所有终端统一拉这个路径.

        流程:
            1. 等待 EasyDarwin 上 /{mac}/{uuid} 推流建立 (自研适配器推流)
            2. 启动 ffmpeg: 从 /{mac}/{uuid} 拉流, -c:a copy 转封装,
               推到 /relay/{mac}/{uuid}
            3. 等待 /relay/{mac}/{uuid} 推流注册成功

        Returns:
            (relay_url, ok) — relay_url 是转封装后的 URL, ok 表示是否就绪.
            ok=False 时仍返回 relay_url (调用方决定是否降级使用原始 URL).
        """
        original_path = f"{phy_addr}/{guid}"
        relay_path = f"relay/{phy_addr}/{guid}"
        original_url = f"rtsp://{push_host}:{push_port}/{original_path}"
        relay_url = f"rtsp://{push_host}:{push_port}/{relay_path}"
        phy_display = conn.physical_addr or conn.remote_addr

        # ── 1. 等自研适配器推流就绪 ────────────────────────────
        pusher_ok = await easydarwin.check_pusher(api_url, original_path, interval=0.5)
        if not pusher_ok:
            logger.warning(f"[{phy_display}] self-adapter pusher timeout: {original_path}")
            return relay_url, False

        # ── 2. 启动 ffmpeg 转封装: /mac/uuid -> /relay/mac/uuid ──
        proc = await ffmpeg_bridge.start_transcode(original_url, relay_url)
        if proc is None:
            logger.error(
                f"[{phy_display}] self-adapter ffmpeg failed to start: "
                f"{original_url} -> {relay_url}"
            )
            return relay_url, False
        conn._self_ffmpeg_proc = proc

        # ── 3. 等 /relay/mac/uuid 推流注册成功 ─────────────────
        ready = await easydarwin.check_pusher(
            api_url, relay_path,
            max_retries=20,   # 20 × 0.5s = 10s 超时
            interval=0.5,
        )
        if not ready:
            logger.error(
                f"[{phy_display}] self-adapter ffmpeg 推流 {relay_path} "
                f"10 秒内未在 EasyDarwin 注册"
            )
            return relay_url, False

        logger.info(
            f"[{phy_display}] self-adapter ffmpeg relay ready: "
            f"{original_path} -> {relay_path} (pid={proc.pid})"
        )

        # 后台监控 ffmpeg 生命周期 (仅日志告警)
        asyncio.create_task(
            ffmpeg_bridge.watch_transcode(proc, tag=phy_display)
        )
        return relay_url, True

    async def handle_ip_phone_live_dexin(conn, ip_phone_data, cmd_data: bytes):
        """Handle dexin 0x49 live broadcast — reply via 0x49 instead of 0x00.

        Dexin adapters expect the RTSP URL inside a 0x49 response frame
        (语种1辅助数据#1, type=0xF2 terminal-info block), not via the
        plain 0x00 binary response that standard adapters use.

        MQTT publishing to the platform is delegated to the shared
        ``mqtt_handler.handle_ip_phone_live`` (which skips its own
        0x00 response when *send_response=False*).
        """
        ip_data = ip_phone_data.get("data")

        # ── determine push host/port (common to start & stop) ──
        is_lan = conn.remote_ip.startswith("172.") or conn.remote_ip.startswith("192.168.31")
        if is_lan:
            push_host = config.rtsp_push_host
            push_port = config.rtsp_push_port
        else:
            push_host = config.rtsp_push_host_out
            push_port = config.rtsp_push_port_out

        # 1) build dexin 0x49 response
        STREAM_PID = config.dexin_stream_pid
        URLNUM = config.dexin_channel_number
        if ip_data.power_switch == 0x01:
            response_cmd = build_dexin_response(
                cmd_data, push_host, push_port,
                stream_pid=STREAM_PID, urlnum=URLNUM, tail_word=0x0001,
                push_mode=config.dexin_push_mode,
                channel_format=config.dexin_channel_format,
            )
        elif ip_data.power_switch == 0x02:
            response_cmd = build_dexin_response(
                cmd_data, "", 0,
                stream_pid=STREAM_PID, urlnum=URLNUM, tail_word=0x0001,
                push_mode=config.dexin_push_mode,
                channel_format=config.dexin_channel_format,
            )
        else:
            return

        # ──────────────────────────────────────────────────────
        # 开播流程 (非阻塞时序):
        #   1. 立即回 0x49 (让话筒切换通道开始推流)
        #   2. 后台启动一个 task: 跑 ffmpeg 转封装 + 等就绪后上报 MQTT
        # 这样 0x49 响应和事件循环不被阻塞, 其他话筒/连接正常处理
        # ──────────────────────────────────────────────────────
        if ip_data.power_switch == 0x01:
            # 取消可能残留的旧 pull task
            if conn._dexin_pull_task and not conn._dexin_pull_task.done():
                conn._dexin_pull_task.cancel()
                conn._dexin_pull_task = None

            # 先杀残留的 ffmpeg 进程 (上次停播未清理干净的兜底)
            if conn._dexin_ffmpeg_proc:
                await ffmpeg_bridge.stop_transcode(conn._dexin_ffmpeg_proc)
                conn._dexin_ffmpeg_proc = None

        # ── 2) 立即回 0x49 (无论开播/停播, 让话筒第一时间收到响应) ──
        hdr = bytearray([0x49, 0x02, 0x00, 0x04, 0x01])
        hdr.extend(struct.pack(">I", len(response_cmd)))
        response = bytes(hdr) + response_cmd
        await conn.send_packet(response)
        logger.info(
            f"[{conn.physical_addr or conn.remote_addr}] 0x49 dexin "
            f"{'start' if ip_data.power_switch == 0x01 else 'stop'}: "
            f"replied via 0x49 ({len(response)}B)"
        )

        # ── 开播: 后台 task 异步执行 ffmpeg + MQTT 上报 ──────────
        if ip_data.power_switch == 0x01:
            # 2.5) store push URL for dexin 0x00 frame response
            conn._dexin_push_url = (
                f"distribution:RTSP,"
                f"rtsp://{push_host}:{push_port}/designated_{config.dexin_channel_format}{URLNUM},"
                f"{STREAM_PID}"
            )

            # 后台 task: 等 ffmpeg 转封装就绪后再上报 MQTT (不阻塞当前协程)
            async def _delayed_mqtt_after_ffmpeg():
                """后台执行: ffmpeg 转封装 -> 就绪后上报 MQTT 给平台.

                如果 ffmpeg 失败/超时, 仍降级上报 MQTT (终端可能 404).
                """
                rtsp_mqtt = f"rtsp://{push_host}:{push_port}/{config.dexin_channel_format}{URLNUM}"
                if config.easydarwin_api_url:
                    try:
                        ok = await asyncio.wait_for(
                            _dexin_pull_and_push(
                                config.easydarwin_api_url,
                                push_host, push_port, URLNUM,
                                conn,
                                channel_format=config.dexin_channel_format,
                            ),
                            timeout=15.0,
                        )
                        if not ok:
                            logger.error(
                                f"[{conn.physical_addr or conn.remote_addr}] "
                                f"ffmpeg 转封装未成功, 降级: 仍上报 MQTT (终端可能 404)"
                            )
                    except asyncio.TimeoutError:
                        logger.error(
                            f"[{conn.physical_addr or conn.remote_addr}] "
                            f"ffmpeg 转封装 15 秒超时, 降级: 仍上报 MQTT (终端可能 404)"
                        )
                    # 后台监控 ffmpeg 生命周期 (仅日志告警)
                    if conn._dexin_ffmpeg_proc:
                        asyncio.create_task(
                            ffmpeg_bridge.watch_transcode(
                                conn._dexin_ffmpeg_proc,
                                tag=conn.physical_addr or conn.remote_addr,
                            )
                        )
                # 上报 MQTT (无论 ffmpeg 是否就绪)
                await mqtt_handler.handle_ip_phone_live(
                    conn, ip_data, send_response=False, rtsp_url=rtsp_mqtt,
                )

            conn._dexin_pull_task = asyncio.create_task(_delayed_mqtt_after_ffmpeg())

        elif ip_data.power_switch == 0x02:
            # ── 停播: 杀 ffmpeg + 清理 EasyDarwin ──
            # 先杀 ffmpeg 子进程 (避免推流端先关导致 ffmpeg 卡住)
            if conn._dexin_ffmpeg_proc:
                await ffmpeg_bridge.stop_transcode(conn._dexin_ffmpeg_proc)
                conn._dexin_ffmpeg_proc = None
            # 再停 EasyDarwin 拉转推
            if config.easydarwin_api_url and conn._dexin_stream_id:
                await easydarwin.stream_stop(
                    config.easydarwin_api_url, conn._dexin_stream_id
                )
                conn._dexin_stream_id = ""

            # MQTT to platform (停播: 空URL)
            await mqtt_handler.handle_ip_phone_live(conn, ip_data, send_response=False,
                                                    rtsp_url="")

        # 4) tag web log as dexin and mark connection
        conn._is_dexin = True
        tcp_server.dispatcher.mark_last_ip_phone_dexin()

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

        # ── Logic address registration for area-matching ────────
        if ip_data.source_logic and not conn.logic_addr:
            conn.logic_addr = ip_data.source_logic
            tcp_server.register_physical_addr(conn, ip_data.source_logic)

        logger.info(
            f"[{conn.physical_addr or conn.remote_addr}] 0x49 | "
            f"powerSwitch={ip_data.power_switch} | volume={ip_data.volume} | "
            f"ebm_class={ip_data.ebm_class} | ebm_level={ip_data.ebm_level} | "
            f"resource_codes={ip_data.resource_codes}"
        )

        # ── Vendor / Dexin detection ────────────────────────────
        # Walk the raw cmd_data to the "保留数据长度(自定义)" field.
        # If subType == 0x0005 this is a dexin local-broadcast
        # request and must be answered with a 0x49 frame (not 0x00).
        raw_hex = ip_phone_data.get("_raw_hex", "")
        if raw_hex and ip_data.power_switch in (0x01, 0x02):
            vendor = config.vendor.strip().lower()
            if vendor == "dexin":
                try:
                    raw = bytes.fromhex(raw_hex)
                    cmd = raw[9:]         # strip 9B 0x49 header
                    rc_end = 35 + ip_data.resource_code_number * ip_data.resource_code_length
                    result = find_subtype(cmd, rc_end)
                    if result and result[1] == 0x0005:
                        await handle_ip_phone_live_dexin(conn, ip_phone_data, cmd)
                        return
                    logger.debug(
                        f"[0x49] vendor=dexin but subType={result[1] if result else 'N/A':#06x} "
                        f"(expected 0x0005); falling through to standard handler"
                    )
                except Exception as exc:
                    logger.warning(f"[0x49] dexin subType parse error: {exc}")
            elif vendor in ("", "null", "none"):
                pass  # standard protocol only — no vendor extensions
            else:
                logger.debug(f"[0x49] vendor={config.vendor!r} not recognised; skipping dexin path")

        if ip_data.power_switch in (0x01, 0x02):
            # ── vendor=dexin 时, 自研适配器开播走 ffmpeg 转封装 ──
            # dexin 终端硬件解码器不识别自研适配器推流的封装格式,
            # 需要 ffmpeg -c:a copy 转封装到 /relay/{mac}/{uuid},
            # 让所有终端统一拉这个路径.
            # vendor!=dexin 时保持现状, 不启动 ffmpeg (零开销).
            if (ip_data.power_switch == 0x01
                    and config.vendor.strip().lower() == "dexin"
                    and config.easydarwin_api_url):
                phy_addr = conn.physical_addr or ""
                guid = str(uuid.uuid4())

                # 内外网判断 (与 mqtt_handler.handle_ip_phone_live 一致)
                is_lan = conn.remote_ip.startswith("172.") or conn.remote_ip.startswith("192.168.31")
                if is_lan:
                    push_host = config.rtsp_push_host
                    push_port = config.rtsp_push_port
                else:
                    push_host = config.rtsp_push_host_out
                    push_port = config.rtsp_push_port_out

                # 0x49 响应给自研适配器: 用原始 /mac/uuid (适配器推到这里)
                original_url = f"rtsp://{push_host}:{push_port}/{phy_addr}/{guid}"
                back_data = f"distribution:RTSP,{original_url}".encode("ascii")
                from protocol.ip_phone import build_ip_phone_response
                response = build_ip_phone_response(back_code=0, back_data=back_data)
                await conn.send_packet(response)
                logger.info(f"[{phy_addr}] 0x49 start (self+vendor=dexin): replied RTSP => {original_url}")

                # 后台 task: 等 ffmpeg 转封装就绪后再上报 MQTT (不阻塞当前协程)
                async def _delayed_self_mqtt_with_ffmpeg():
                    relay_url, ok = await asyncio.wait_for(
                        _self_adapter_relay_with_ffmpeg(
                            config.easydarwin_api_url,
                            push_host, push_port, phy_addr, guid, conn, ip_data,
                        ),
                        timeout=15.0,
                    )
                    if not ok:
                        logger.error(
                            f"[{phy_addr}] self-adapter ffmpeg 转封装未成功, "
                            f"降级: 上报原始 URL {original_url}"
                        )
                        relay_url = original_url  # 降级用原始 URL
                    # 上报 MQTT (用 relay_url 或降级 URL)
                    await mqtt_handler.handle_ip_phone_live(
                        conn, ip_data, send_response=False, rtsp_url=relay_url,
                    )

                conn._self_pull_task = asyncio.create_task(_delayed_self_mqtt_with_ffmpeg())

            elif ip_data.power_switch == 0x02 and conn._self_ffmpeg_proc:
                # ── 停播: 杀自研适配器的 ffmpeg 进程 ──
                await ffmpeg_bridge.stop_transcode(conn._self_ffmpeg_proc)
                conn._self_ffmpeg_proc = None
                if conn._self_pull_task and not conn._self_pull_task.done():
                    conn._self_pull_task.cancel()
                    conn._self_pull_task = None
                await mqtt_handler.handle_ip_phone_live(conn, ip_data)

            else:
                # 标准路径 (vendor != dexin, 或停播无 ffmpeg)
                await mqtt_handler.handle_ip_phone_live(conn, ip_data)
        else:
            from protocol.ip_phone import build_ip_phone_response
            response = build_ip_phone_response(back_code=0, back_data=b"OK")
            await conn.send_packet(response)

    dispatcher.register(BusinessType.HEARTBEAT, handle_heartbeat)
    dispatcher.register(BusinessType.START, handle_broadcast_start)
    dispatcher.register(BusinessType.STOP, handle_broadcast_stop)
    dispatcher.register(BusinessType.PLAYBACK_RESULT, handle_playback_result)
    dispatcher.register(BusinessType.STATUS_QUERY, handle_status_query)
    dispatcher.register(BusinessType.AUTH, handle_auth)
    dispatcher.register("ip_phone", handle_ip_phone)

    logger.info(f"  MQTT: {config.mqtt_host}:{config.mqtt_port} user={config.mqtt_username}")

    # Startup: report all cached terminals as offline to platform
    await mqtt_handler.publish_term_offline()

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
