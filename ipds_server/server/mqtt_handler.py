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
from dataclasses import dataclass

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
    "4": "县", "5": "乡", "6": "村",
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


def _build_stream_aux_data(stream_url: str) -> bytes:
    """Build audio stream auxiliary data block for broadcast start.

    Layout: aux_count(1B) + aux_type(1B: 2=audio) + aux_len(2B) + content
    Content: protocol(1) + coding(1) + PID(2) + reserved(9) + url(ASCII)
    """
    url_bytes = stream_url.encode("ascii")
    content = bytearray()
    content.append(0x01)
    content.append(0x02)
    content.extend(b"\x00\x00")
    content.extend(b"\x00" * 9)
    content.extend(url_bytes)

    block = bytearray()
    block.append(0x01)
    block.append(0x02)
    block.extend(struct.pack(">H", len(content)))
    block.extend(content)
    return bytes(block)


def _build_source_object_code(target_code: str) -> str:
    """Build source object code from target terminal code (18-digit BCD).

    Layout: "0612" + regional(13 digits from target) + "01"
    """
    regional = target_code[:13] if len(target_code) >= 13 else target_code.ljust(13, "0")
    return f"0612{regional}01"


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

        start_ts = str_to_utc(start_time_str) if start_time_str else now_utc()
        end_ts = str_to_utc(end_time_str) if end_time_str else (now_utc() + 3600)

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
            aux_data_list.append(_build_stream_aux_data(stream_url))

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
            conn = self.tcp_server.get_connection(target_code)
            if not conn:
                logger.debug(
                    f"MQTT start broadcast: terminal {target_code} "
                    f"(ebr={ebr.raw}, type={ebr.res_sub_type_name}) not connected"
                )
                continue

            source_code = _build_source_object_code(target_code)
            packet = build_broadcast_start(
                session_id=conn.next_session_id(),
                source_code=source_code,
                target_code=target_code,
                data=data,
                sign_flag=0,
                sm2_private_key=self.config.sm2_private_key,
            )
            await conn.send_packet(packet)
            sent += 1
            logger.info(f"MQTT start broadcast sent to {target_code} ({ebr.res_sub_type_name})")

        logger.info(f"MQTT start broadcast: ebm_id={ebm_id}, sent={sent}/{len(target_list)}")

    # ── businessDataType="2" — stop broadcast ───────────────────

    async def _on_stop_broadcast(self, joo: dict):
        """Platform requests broadcast stop. Find matching terminals, send 0x02."""
        ebm_id = str(joo.get("ebmId", ""))
        target_list = joo.get("targetEbrIdList", [])
        if not target_list:
            logger.warning("MQTT stop broadcast: no targetEbrIdList")
            return

        sent = 0
        for target_ebr_id in target_list:
            ebr = parse_ebrid_23(str(target_ebr_id))
            target_code = ebr.to_logic_addr_18()
            conn = self.tcp_server.get_connection(target_code)
            if not conn:
                logger.debug(
                    f"MQTT stop broadcast: terminal {target_code} "
                    f"(ebr={ebr.raw}, type={ebr.res_sub_type_name}) not connected"
                )
                continue

            source_code = _build_source_object_code(target_code)
            packet = build_broadcast_stop(
                session_id=conn.next_session_id(),
                source_code=source_code,
                target_code=target_code,
                ebm_id=ebm_id,
                sign_flag=0,
                sm2_private_key=self.config.sm2_private_key,
            )
            await conn.send_packet(packet)
            sent += 1
            logger.info(f"MQTT stop broadcast sent to {target_code} ({ebr.res_sub_type_name})")

        logger.info(f"MQTT stop broadcast: ebm_id={ebm_id}, sent={sent}/{len(target_list)}")

    # ── Upstream: terminal status reporting ──────────────────────

    async def publish_terminal_list(self):
        """Publish aggregated terminal status list to platform.

        Called every 60 seconds by the periodic task in main.py.
        Reference: DeviceFactory.PublishTerminalList()
        """
        connections = self.tcp_server.connections
        if not connections:
            return

        outline_offset = self.config.heartbeat_timeout
        discard_time = outline_offset * 3
        now = time.time()

        terminal_list = []
        for conn in connections.values():
            elapsed = now - conn.last_heartbeat
            if elapsed > discard_time:
                continue

            state = 2 if elapsed > outline_offset else 1

            terminal_list.append({
                "PhyAddr": conn.physical_addr or "",
                "LogicAddr": conn.logic_addr or "",
                "terminalHost": conn.remote_ip,
                "NetworkMode": conn.network_mode,
                "BackMode": conn.back_mode,
                "State": state,
            })

        if not terminal_list:
            return

        guid = str(uuid.uuid4())
        topic = MqttClient.build_topic("ebs", "dev2plat", "0xfefd", "99", guid)
        self.mqtt_client.publish(topic, {"TerminalLst": terminal_list})

        online = sum(1 for t in terminal_list if t["State"] == 1)
        offline = len(terminal_list) - online
        logger.info(f"MQTT upstream: terminal status reported, online={online}, offline={offline}, total={len(terminal_list)}")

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
        target_list = joo.get("targetEbrIdList", [])
        sent = 0

        for target_ebr_id in target_list:
            ebr = parse_ebrid_23(str(target_ebr_id))
            target_code = ebr.to_logic_addr_18()
            conn = self.tcp_server.get_connection(target_code)
            if not conn:
                continue

            from protocol.heartbeat import build_heartbeat_response

            response = build_heartbeat_response(conn.next_session_id(), business_type=0x18)
            await conn.send_packet(response)
            sent += 1

        logger.info(f"MQTT time sync: sent={sent}/{len(target_list)}")
