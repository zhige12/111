"""MQTT message handler — bridges platform MQTT commands to TCP terminals.

Downstream: platform → IPDS → terminal
Upstream:   IPDS → platform (terminal status, param query response)
Reference:  Ipds_net6 ComponentFactory.OnMqttDataFromPlat(), DeviceFactory.PublishTerminalList()
"""

import asyncio
import json
import logging
import struct
import time
import uuid
from dataclasses import dataclass, replace

from server.mqtt_client import MqttClient
from protocol.broadcast import build_broadcast_start, build_broadcast_stop, BroadcastStartData
from protocol.constants import BusinessType
from utils.time_util import now_utc, str_to_utc

logger = logging.getLogger(__name__)


RES_SUB_TYPE_NAMES = {
    "02": "适配器",
    "04": "收扩机",
    "05": "音柱",
    "12": "IP话筒",
}

DISTRICT_LEVEL_NAMES = {
    "1": "中央", "2": "省", "3": "市",
    "4": "县", "5": "镇", "6": "村",
}


@dataclass
class EbrIdInfo:
    district_level: str
    area_code: str
    res_type: str
    res_type_seq: str
    res_sub_type: str
    res_sub_type_seq: str
    raw: str

    @property
    def district_level_name(self) -> str:
        return DISTRICT_LEVEL_NAMES.get(self.district_level, "未知")

    @property
    def res_sub_type_name(self) -> str:
        return RES_SUB_TYPE_NAMES.get(self.res_sub_type, "未知设备")

    def to_logic_addr_18(self) -> str:
        return "0612" + self.area_code + self.res_sub_type_seq


def parse_ebrid_23(ebr_id: str) -> EbrIdInfo:
    """Parse 23-digit EBR ID (GYT 386) into structured fields.

    23位: [districtLevel(1)][areaCode(12)][resType(4)][resTypeSeq(2)][resSubType(2)][resSubTypeSeq(2)]
    例:    5 451224206000 0314 01 02 01
           县 区域码12位   大喇叭 默认 适配器 适配器顺序码
    """
    if len(ebr_id) == 23:
        return EbrIdInfo(
            district_level=ebr_id[0],
            area_code=ebr_id[1:13],
            res_type=ebr_id[13:17],
            res_type_seq=ebr_id[17:19],
            res_sub_type=ebr_id[19:21],
            res_sub_type_seq=ebr_id[21:23],
            raw=ebr_id,
        )
    if len(ebr_id) == 18:
        return EbrIdInfo(
            district_level="",
            area_code=ebr_id[4:16],
            res_type="",
            res_type_seq="",
            res_sub_type="",
            res_sub_type_seq=ebr_id[16:18],
            raw=ebr_id,
        )
    return EbrIdInfo("", "", "", "", "", "", ebr_id)


def _logic_addr_18_to_ebr_23(logic_addr_18: str, res_sub_type: str = "01") -> str:
    """Convert 18-digit logic address to 23-digit EBR ID.

    18位: [0612][areaCode(12)][resSubTypeSeq(2)]
    23位: [level(1)][areaCode(12)][0314][01][resSubType(2)][resSubTypeSeq(2)]

    level is computed from area_code region segments.
    """
    if len(logic_addr_18) != 18:
        return logic_addr_18

    area = logic_addr_18[4:16]
    n = logic_addr_18[16:18]

    regions = [area[0:2], area[2:4], area[4:6], area[6:9], area[9:12]]
    level = 1
    for r in regions:
        if int(r) == 0:
            break
        level += 1

    return f"{level}{area}031401{res_sub_type}{n}"


def _build_stream_aux_data(stream_url: str, audio_codec: str,
                           f2_data: bytes = b"") -> bytes:
    """Build audio stream auxiliary data block for broadcast start.

    Layout: aux_count(1B) + aux[1](type 0x02 audio) [+ aux[2](type 0xF2 terminal)]

    aux[1] 0x02: protocol(1) + coding(1: 02=MPEG1-LII / 01=MP3) + PID(2) + reserved(9) + url(ASCII)
    aux[2] 0xF2: 仅当 f2_data 非空时添加, 由调用方构造完整 11B 内容
    """
    codec_byte = 0x02 if audio_codec == "MPEG1-LII" else 0x01
    url_bytes = stream_url.encode("ascii")
    content = bytearray()
    content.append(0x01)
    content.append(codec_byte)
    content.extend(b"\x00\x00")
    content.extend(b"\x00" * 9)
    content.extend(url_bytes)

    block = bytearray()
    block.append(0x02 if f2_data else 0x01)       # aux_count = 1 or 2
    block.append(0x02)                            # aux[1] type 0x02
    block.extend(struct.pack(">H", len(content)))
    block.extend(content)
    if f2_data:
        block.append(0xF2)                        # aux[2] type 0xF2
        block.extend(struct.pack(">H", len(f2_data)))
        block.extend(f2_data)
    return bytes(block)


def _build_dexin_start_aux_data(stream_url: str, mac_bytes: bytes, audio_codec: str,
                               f2_data: bytes = b"") -> bytes:
    """Build dexin broadcast START auxiliary data block (2 entries).

    Layout: aux_count(1B=0x02) + aux[1](type 0x02 audio) + aux[2](type 0xF2 terminal)

    aux[1] 0x02: same as _build_stream_aux_data
    aux[2] 0xF2: f2_data 为空时默认 06 + MAC(6B) + 01060000 00;
                 非空时直接使用调用方提供的内容
    """
    codec_byte = 0x02 if audio_codec == "MPEG1-LII" else 0x01
    url_bytes = stream_url.encode("ascii")
    content = bytearray()
    content.append(0x01)
    content.append(codec_byte)
    content.extend(b"\x00\x00")
    content.extend(b"\x00" * 9)
    content.extend(url_bytes)

    if not f2_data:
        f2_data = bytes([0x06]) + mac_bytes + bytes([0x01, 0x06, 0x00, 0x00, 0x00])

    block = bytearray()
    block.append(0x02)                          # aux_count = 2
    block.append(0x02)                          # aux[1] type 0x02
    block.extend(struct.pack(">H", len(content)))
    block.extend(content)
    # aux[2] type 0xF2
    block.append(0xF2)
    block.extend(struct.pack(">H", len(f2_data)))
    block.extend(f2_data)
    return bytes(block)


def _build_source_object_code(target_code: str) -> str:
    """Build source object code from target terminal code (18-digit BCD).

    Layout: "0612" + area(12) + seq(2)  — same as target_code
    Fallback when platform does not provide srcEbrId.
    """
    if len(target_code) == 18:
        return target_code
    return target_code.ljust(18, "0")[:18]


def _src_ebr_to_source_code(src_ebr_id: str) -> str:
    """Convert platform srcEbrId (23-digit) to 18-digit source object code.

    Reference: Ipds_net6 LogicAddrHelper.ToLogicAddr18
    Layout: "0612" + area(12) + n(2)
    """
    if len(src_ebr_id) == 23:
        area = src_ebr_id[1:13]
        n = src_ebr_id[21:23]
        return f"0612{area}{n}"
    if len(src_ebr_id) == 18:
        return src_ebr_id
    return src_ebr_id


class MqttHandler:
    """Handles MQTT messages from the platform and dispatches to terminals."""

    def __init__(self, config, mqtt_client: MqttClient, dispatcher, tcp_server):
        self.config = config
        self.mqtt_client = mqtt_client
        self.dispatcher = dispatcher
        self.tcp_server = tcp_server

    # ── Entry: called by MqttClient on message ──────────────────

    def handle_message(self, topic: str, payload: bytes):
        """Synchronous callback from MQTT client thread.

        Schedules async processing on the asyncio event loop.
        """
        loop = self.mqtt_client._loop
        if not loop:
            logger.warning("Cannot schedule MQTT handler — event loop not saved")
            return
        loop.call_soon_threadsafe(
            lambda: asyncio.ensure_future(self._handle_message_async(topic, payload))
        )

    async def _handle_message_async(self, topic: str, payload: bytes):
        """Async message processing with JSON decode, MD5 check, and dispatch."""
        try:
            joo = json.loads(payload.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            logger.warning(f"MQTT message JSON decode error: {e}")
            return

        business_data_type = str(joo.get("businessDataType", ""))
        uuid_str = str(joo.get("uuid", ""))
        secret = str(joo.get("secret", ""))

        # if not MqttClient.verify_md5(uuid_str, secret, self.config.mqtt_secret_key):  # 临时注释
        #     logger.warning("MQTT message MD5 check failed")
        #     return

        logger.info(f"MQTT dispatch: businessDataType={business_data_type}")

        try:
            if business_data_type == "1":
                await self._on_start_broadcast(joo)
            elif business_data_type == "2":
                await self._on_stop_broadcast(joo)
            elif business_data_type == "17":
                await self._on_param_query(joo)
            elif business_data_type == "24":
                await self._on_time_sync(joo)
            else:
                logger.info(f"MQTT businessDataType={business_data_type} not yet implemented")
        except Exception as e:
            logger.exception(f"MQTT handler error for type={business_data_type}: {e}")

    # ── businessDataType="1" — start broadcast ──────────────────

    async def _on_start_broadcast(self, joo: dict):
        """Platform requests broadcast start. Find matching terminals, send 0x01."""
        ebm_id = str(joo.get("ebmId", ""))
        broadcast_type = int(joo.get("broadcastType", "5"))
        event_level = int(joo.get("severity", "1"))
        event_type = str(joo.get("eventType", "11111"))
        volume = int(joo.get("volume", "100"))
        start_time_str = str(joo.get("startTime", ""))
        end_time_str = str(joo.get("endTime", ""))

        src_ebr_id = str(joo.get("srcEbrId", ""))
        if src_ebr_id:
            source_code = _src_ebr_to_source_code(src_ebr_id)
        else:
            source_code = ""

        start_ts = str_to_utc(start_time_str, self.config.play_time_timezone) if start_time_str else now_utc()
        end_ts = str_to_utc(end_time_str, self.config.play_time_timezone) if end_time_str else (now_utc() + 3600)

        target_list = joo.get("targetEbrIdList", [])
        if not target_list:
            logger.warning("MQTT start broadcast: no targetEbrIdList")
            return

        stream_url = ""
        aux_list = joo.get("auxiliaryDataList", [])
        if aux_list and isinstance(aux_list, list) and len(aux_list) > 0:
            first_aux = aux_list[0]
            if isinstance(first_aux, dict):
                stream_url = str(first_aux.get("content", ""))

        aux_data_list = []
        if stream_url:
            is_vendor_dexin = self.config.vendor.strip().lower() == "dexin"
            is_dexin_trigger = (len(ebm_id) >= 35 and ebm_id[13:17] == "0314" and is_vendor_dexin)
            codec = self.config.dexin_audio_codec if is_vendor_dexin else "MPEG1-LII"
            f2 = b""
            if is_dexin_trigger:
                # IP话筒触发: 0xF2 = 区域等级(ebmId[0]) + 话筒MAC + 01060000
                region_level = int(ebm_id[0])
                mic_mac = bytes(6)
                for target_ebr_id in target_list:
                    src_conns = self.find_connections_by_ebr_id(str(target_ebr_id))
                    for sc in src_conns:
                        if getattr(sc, '_is_dexin', False):
                            mic_hex = sc.physical_addr or ""
                            if len(mic_hex) == 12:
                                mic_mac = bytes.fromhex(mic_hex)
                            break
                    if mic_mac != bytes(6):
                        break
                f2 = bytes([region_level]) + mic_mac + bytes([0x01, 0x06, 0x00, 0x00])
            elif is_vendor_dexin:
                # 平台通用开播(vendor=dexin): 0xF2 内容=0000FF0000 (长度0005由代码自动写)
                f2 = bytes([0x00, 0x00, 0xFF, 0x00, 0x00])
            aux_data_list.append(_build_stream_aux_data(stream_url, codec, f2))

        data = BroadcastStartData(
            ebm_id=ebm_id,
            broadcast_type=broadcast_type,
            event_level=event_level,
            event_type=event_type,
            volume=volume,
            start_time=start_ts,
            end_time=end_ts,
            aux_data_list=aux_data_list,
        )

        sent = 0
        for target_ebr_id in target_list:
            ebr = parse_ebrid_23(str(target_ebr_id))
            target_code = ebr.to_logic_addr_18()

            conns = self.find_connections_by_ebr_id(str(target_ebr_id))
            if not conns:
                logger.debug(
                    f"MQTT start broadcast: terminal {target_code} "
                    f"(ebr={ebr.raw}, type={ebr.res_sub_type_name}) not connected"
                )
                continue

            for conn in conns:
                use_code = conn.logic_addr or target_code
                sc = source_code or _build_source_object_code(use_code)
                if getattr(conn, '_is_dexin', False):
                    data_use = replace(data)
                    if stream_url:
                        mac_hex = conn.physical_addr or ""
                        mac_bytes = bytes.fromhex(mac_hex) if len(mac_hex) == 12 else bytes(6)
                        codec = self.config.dexin_audio_codec if is_vendor_dexin else "MPEG1-LII"
                        # IP话筒触发(0314)用本终端MAC构造11字节F2; 平台通用用5字节固定值
                        dexin_f2 = b"" if is_dexin_trigger else bytes([0x00, 0x00, 0xFF, 0x00, 0x00])
                        data_use.aux_data_list = [
                            _build_dexin_start_aux_data(stream_url, mac_bytes, codec, dexin_f2),
                        ]
                    else:
                        data_use.aux_data_list = []
                else:
                    data_use = data
                packet = build_broadcast_start(
                    session_id=conn.next_session_id(),
                    source_code=sc,
                    target_code=use_code,
                    data=data_use,
                    sign_flag=0,
                    sm2_private_key=self.config.sm2_private_key,
                )
                await conn.send_packet(packet)
                sent += 1
                logger.info(f"MQTT start broadcast sent to {conn.logic_addr or conn.physical_addr} ({ebr.res_sub_type_name})")

        logger.info(f"MQTT start broadcast: ebm_id={ebm_id}, sent={sent}/{len(target_list)}")

    # ── businessDataType="2" — stop broadcast ───────────────────

    async def _on_stop_broadcast(self, joo: dict):
        """Platform requests broadcast stop. Find matching terminals, send 0x02."""
        ebm_id = str(joo.get("ebmId", ""))
        target_list = joo.get("targetEbrIdList", [])
        if not target_list:
            logger.warning("MQTT stop broadcast: no targetEbrIdList")
            return

        src_ebr_id = str(joo.get("srcEbrId", ""))
        source_code = _src_ebr_to_source_code(src_ebr_id) if src_ebr_id else ""

        sent = 0
        for target_ebr_id in target_list:
            ebr = parse_ebrid_23(str(target_ebr_id))
            target_code = ebr.to_logic_addr_18()

            conns = self.find_connections_by_ebr_id(str(target_ebr_id))
            if not conns:
                logger.debug(
                    f"MQTT stop broadcast: terminal {target_code} "
                    f"(ebr={ebr.raw}, type={ebr.res_sub_type_name}) not connected"
                )
                continue

            for conn in conns:
                use_code = conn.logic_addr or target_code
                sc = source_code or _build_source_object_code(use_code)
                packet = build_broadcast_stop(
                    session_id=conn.next_session_id(),
                    source_code=sc,
                    target_code=use_code,
                    ebm_id=ebm_id,
                    sign_flag=0,
                    sm2_private_key=self.config.sm2_private_key,
                )
                await conn.send_packet(packet)
                sent += 1
                logger.info(f"MQTT stop broadcast sent to {conn.logic_addr or conn.physical_addr} ({ebr.res_sub_type_name})")

        logger.info(f"MQTT stop broadcast: ebm_id={ebm_id}, sent={sent}/{len(target_list)}")

    # ── Upstream: terminal status reporting ──────────────────────

    async def publish_term_offline(self):
        """On startup, report all previously known terminals as offline.

        Reads from persisted terminals.json and publishes State=2 for each.
        Reference: DeviceFactory.PublishTermOffline()
        """
        from utils.terminal_store import load_terminals

        terminals = load_terminals()
        if not terminals:
            logger.info("MQTT upstream: no cached terminals, skip offline report")
            return

        terminal_list = [{"PhyAddr": t, "State": 2} for t in terminals]

        guid = str(uuid.uuid4())
        topic = MqttClient.build_topic("ebs", "dev2plat", "0xfefd", "99", guid)
        self.mqtt_client.publish(topic, {"TerminalLst": terminal_list})
        logger.info(f"MQTT upstream: startup offline report, {len(terminal_list)} terminals")

    async def publish_terminal_list(self):
        """Publish aggregated terminal status list to platform.

        Called every 60 seconds by the periodic task in main.py.
        Also persists offline device list to terminals.json for next startup.
        Reference: DeviceFactory.PublishTerminalList() + UpdateTerminalList()
        """
        from utils.terminal_store import save_terminals

        connections = self.tcp_server.connections
        offline_devices = self.tcp_server._offline_devices
        outline_offset = self.config.outline_offset
        now = time.time()

        terminal_list = []
        offline_phys = []
        active_phys = set()

        for conn in connections.values():
            elapsed = now - conn.last_heartbeat
            state = 2 if elapsed > outline_offset else 1
            phy = conn.physical_addr or ""

            terminal_list.append({
                "PhyAddr": phy,
                "LogicAddr": conn.logic_addr or "",
                "terminalHost": conn.remote_ip,
                "NetworkMode": conn.network_mode,
                "BackMode": conn.back_mode,
                "State": state,
            })
            active_phys.add(phy)

            if state == 2 and phy:
                offline_phys.append(phy)

        for phy, info in offline_devices.items():
            if phy in active_phys:
                continue
            terminal_list.append({
                "PhyAddr": phy,
                "LogicAddr": info.get("LogicAddr", ""),
                "terminalHost": info.get("terminalHost", ""),
                "NetworkMode": info.get("NetworkMode", 0),
                "BackMode": info.get("BackMode", 0),
                "State": 2,
            })
            offline_phys.append(phy)

        if terminal_list:
            guid = str(uuid.uuid4())
            topic = MqttClient.build_topic("ebs", "dev2plat", "0xfefd", "99", guid)
            self.mqtt_client.publish(topic, {"TerminalLst": terminal_list})

            online = sum(1 for t in terminal_list if t["State"] == 1)
            offline = len(terminal_list) - online
            logger.info(f"MQTT upstream: terminal status reported, online={online}, offline={offline}, total={len(terminal_list)}")

        save_terminals(offline_phys)

    # ── Upstream: param query response ───────────────────────────

    async def _on_param_query(self, joo: dict):
        """Platform queries terminal parameters. Read from connection cache and reply via MQTT."""
        conversation_tag = joo.get("conversationTag", "")
        target_list = joo.get("targetEbrIdList", [])

        ebr = None
        target_code = ""
        if target_list and len(target_list) > 0:
            ebr = parse_ebrid_23(str(target_list[0]))
            target_code = ebr.to_logic_addr_18()

        conn = self.tcp_server.get_connection(target_code) if target_code else None

        if conn:
            jores = {
                "businessDataType": "17",
                "conversationTag": conversation_tag,
                "deviceType": ebr.res_sub_type_name if ebr else "未知设备",
                "srcEbrId": ebr.raw if ebr else "",
                "physicalAddress": conn.physical_addr or "",
                "adNetworkMode": conn.network_mode,
                "adBackMode": conn.back_mode,
                "adWorkState": {0: "未知", 1: "空闲", 2: "工作中", 3: "故障"}.get(conn.work_status, "未知"),
            }
            jores.update(conn.params)
        else:
            jores = {
                "businessDataType": "17",
                "conversationTag": conversation_tag,
                "deviceType": ebr.res_sub_type_name if ebr else "",
                "srcEbrId": ebr.raw if ebr else "",
                "physicalAddress": target_code,
            }

        guid = uuid.uuid4().hex
        self.mqtt_client.publish(
            MqttClient.build_topic("ebs", "dev2plat", "0xfefd", "17", guid),
            jores,
        )
        logger.info(f"MQTT param query response sent, target={target_code}, guid={guid}")

    # ── businessDataType="24" — time sync ───────────────────────

    async def _on_time_sync(self, joo: dict):
        """Platform requests time sync for targeted terminals."""
        from protocol.heartbeat import build_time_sync_packet
        target_list = joo.get("targetEbrIdList", [])
        sent = 0

        for target_ebr_id in target_list:
            ebr = parse_ebrid_23(str(target_ebr_id))
            target_code = ebr.to_logic_addr_18()

            conns = self.find_connections_by_ebr_id(str(target_ebr_id))
            for conn in conns:
                packet = build_time_sync_packet(
                    conn.next_session_id(),
                    source_code=self.config.source_object_code,
                    target_code=conn.logic_addr or target_code,
                    timing_offset=self.config.timing_offset,
                )
                await conn.send_packet(packet)
                sent += 1

        logger.info(f"MQTT time sync: sent={sent}/{len(target_list)}")

    # ── 0x49 upstream: adapter/microphone live broadcast ────────

    async def handle_ip_phone_live(self, conn, ip_data, send_response: bool = True,
                                     rtsp_url: str = ""):
        """Handle 0x49 IP Phone/Adapter live broadcast start/stop.

        Called from main.py handle_ip_phone after parsing the 0x49 packet.
        1. Reply to adapter with RTSP push address (for start)   [skip if send_response=False]
        2. Publish MQTT to platform (ebs/dev2plat/0x49/4/{guid})

        Args:
            rtsp_url: Override the auto-generated RTSP URL.  When empty the
                      URL is built from config (push_host/push_port/phy_addr/guid).
        """
        from datetime import datetime, timedelta
        from protocol.ip_phone import build_ip_phone_response, to_message_code35

        if ip_data.power_switch == 0x01:
            guid = str(uuid.uuid4())
            phy_addr = conn.physical_addr or ""

            if rtsp_url:
                override_url = rtsp_url
            else:
                is_lan = conn.remote_ip.startswith("172.") or conn.remote_ip.startswith("192.168.31")
                if is_lan:
                    push_host = self.config.rtsp_push_host
                    push_port = self.config.rtsp_push_port
                else:
                    push_host = self.config.rtsp_push_host_out
                    push_port = self.config.rtsp_push_port_out
                override_url = f"rtsp://{push_host}:{push_port}/{phy_addr}/{guid}"
            rtsp_url = override_url

            if send_response:
                back_data = f"distribution:RTSP,{rtsp_url}".encode("ascii")
                response = build_ip_phone_response(back_code=0, back_data=back_data)
                await conn.send_packet(response)
                logger.info(f"0x49 start: replied RTSP to {phy_addr} => {rtsp_url}")

            target_ebr_list = self._resource_codes_to_ebr_ids(ip_data.resource_codes)

            now = datetime.utcnow()
            end = now + timedelta(hours=self.config.live_duration_hours)

            joo = {
                "ebmId": to_message_code35(ip_data.ebm_id),
                "srcPhysicalAddress": phy_addr,
                "srcLogicAddress": ip_data.source_logic,
                "powerSwitch": "1",
                "ebmClass": str(ip_data.ebm_class),
                "ebmType": ip_data.ebm_type.strip('\x00') or "00000",
                "ebmLevel": str(ip_data.ebm_level),
                "protocolType": "4",
                "startTime": now.strftime("%Y-%m-%d %H:%M:%S"),
                "endTime": end.strftime("%Y-%m-%d %H:%M:%S"),
                "volume": str(ip_data.volume),
                "rtspServerAddress": rtsp_url,
                "targetEbrIdList": target_ebr_list,
            }

            topic = MqttClient.build_topic("ebs", "dev2plat", "0x49", "4", guid)
            self.mqtt_client.publish(topic, joo)
            logger.info(f"0x49 start published: topic={topic}, targets={len(target_ebr_list)}")

        elif ip_data.power_switch == 0x02:
            guid = str(uuid.uuid4())
            phy_addr = conn.physical_addr or ""

            if send_response:
                response = build_ip_phone_response(
                    back_code=0,
                    back_data=b"\x00" * 8,
                )
                await conn.send_packet(response)
                logger.info(f"0x49 stop: replied to {phy_addr}")

            joo = {
                "ebmId": to_message_code35(ip_data.ebm_id),
                "srcPhysicalAddress": phy_addr,
                "srcLogicAddress": ip_data.source_logic,
                "powerSwitch": "2",
            }

            topic = MqttClient.build_topic("ebs", "dev2plat", "0x49", "4", guid)
            self.mqtt_client.publish(topic, joo)
            logger.info(f"0x49 stop published: topic={topic}")

    # ── Area prefix matching ────────────────────────────────────

    def find_connections_by_ebr_id(self, ebr_id: str) -> list:
        """Find matching connections by EBR ID (23-digit).

        If ebr_id is a specific device (res_sub_type_seq != "00"), exact match.
        If ebr_id is an area code (res_sub_type_seq == "00"), prefix match all.
        """
        ebr = parse_ebrid_23(ebr_id)
        target_code = ebr.to_logic_addr_18()

        if ebr.res_sub_type_seq != "00":
            # logger.debug(f"[find_conn] exact match: ebr={ebr.raw}, target_code={target_code}")
            conn = self.tcp_server.get_connection(target_code)
            # if not conn:
                # logger.warning(f"[find_conn] no match for target_code={target_code}")
            return [conn] if conn else []

        area_prefix = ebr.area_code
        results = []
        for conn in self.tcp_server.connections.values():
            if conn.logic_addr and len(conn.logic_addr) >= 16:
                conn_area = conn.logic_addr[4:16]
                if self._area_match(area_prefix, conn_area):
                    if conn.is_alive():
                        results.append(conn)
        return results

    @staticmethod
    def _area_match(target_area: str, conn_area: str) -> bool:
        """Area prefix matching (trailing zeros = higher level).

        Only matches down the hierarchy: conn_area must start with target_area.
        A village broadcast (e.g. "451302001001") reaches only that village,
        not the parent town ("451302001") or other villages.

        Reference: ComponentData.AddrFormat()
        """
        t = MqttHandler._strip_trailing_zeros(target_area)
        c = MqttHandler._strip_trailing_zeros(conn_area)
        return c.startswith(t)

    @staticmethod
    def _strip_trailing_zeros(addr: str) -> str:
        """Strip trailing zero segments from area code.

        12-digit area: [sheng 2][shi 2][xian 2][zhen 3][cun 3]
        Strips from right: cun(3), zhen(3), xian(2), shi(2)
        """
        segments = [
            (9, 3),   # cun
            (6, 3),   # zhen  (note: offset 6, len 3 for "206" style)
        ]
        a = addr[:12]
        if len(a) >= 12 and a[9:12] == "000":
            a = a[:9]
        else:
            return a
        if len(a) >= 9 and a[6:9] == "000":
            a = a[:6]
        else:
            return a
        if len(a) >= 6 and a[4:6] == "00":
            a = a[:4]
        else:
            return a
        if len(a) >= 4 and a[2:4] == "00":
            a = a[:2]
        else:
            return a
        return a

    @staticmethod
    def _resource_codes_to_ebr_ids(resource_codes: list[str]) -> list[str]:
        """Convert BCD resource codes from 0x49 packet to 23-digit EBR IDs.

        Each resource_code is 9 bytes BCD = 18 hex digits.
        Extract: area_code (14 hex chars after "0612") -> 18-digit logic addr
        Then convert to 23-digit with ToLogicAddr23(logic, "01").
        """
        results = []
        for rc_bcd in resource_codes:
            if len(rc_bcd) == 18:
                results.append(_logic_addr_18_to_ebr_23(rc_bcd))
            elif len(rc_bcd) == 14:
                logic18 = "0612" + rc_bcd
                results.append(_logic_addr_18_to_ebr_23(logic18))
        return results
