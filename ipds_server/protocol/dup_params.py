"""DUP parameter packet parser — extracts terminal parameters from heartbeat ext_data.

Reference: Ipds_net6 ParamExct.ParamPacket / ParamChange

DUP packet layout:
  [4B total_length][paramBody...][4B checksum]

Each param inside paramBody:
  [paramCode 2B (little-endian)][paramLength 1B][paramBody N B]
"""

import logging
import struct

logger = logging.getLogger(__name__)


def parse_dup_params(ext_data: bytes, params: dict) -> int:
    """Parse DUP-encoded parameters from heartbeat extension data.

    Args:
        ext_data: Raw ext_data bytes from heartbeat (TLV entries directly).
        params: Dict to update with parsed parameter key-value pairs.

    Returns:
        Number of parameters parsed.
    """
    if not ext_data:
        return 0

    count = 0
    i = 0

    while i + 3 <= len(ext_data):
        param_code = struct.unpack_from("<H", ext_data, i)[0]
        param_len = ext_data[i + 2]

        if param_len == 0:
            i += 3
            continue

        if i + 3 + param_len > len(ext_data):
            break

        raw = ext_data[i + 3:i + 3 + param_len]
        _apply_param(param_code, raw, params)
        count += 1
        i += 3 + param_len

    return count


def _apply_param(code: int, raw: bytes, params: dict):
    """Apply a single DUP parameter to the params dict.

    Maps param codes to human-readable values matching Ipds_net6 ParamChange.
    """
    try:
        handler = _PARAM_HANDLERS.get(code)
        if handler:
            handler(raw, params)
        else:
            key = f"{code:04X}"
            params[key] = raw.hex(" ")
    except Exception as e:
        logger.debug(f"DUP param 0x{code:04X} parse error: {e}")


# ── Individual param handlers ──────────────────────────────────

def _p0301_fm_freq(raw: bytes, p: dict):
    if len(raw) >= 7:
        p["adFMFrequency"] = str((raw[3] * 256 + raw[2]) * 10)
        p["adFMFrequency_1"] = p["adFMFrequency"]
    if len(raw) >= 10:
        p["adFMFrequency_2"] = str((raw[6] * 256 + raw[5]) * 10)


def _p0302_fm_power(raw: bytes, p: dict):
    if len(raw) >= 3:
        p["adFMPower"] = str(raw[2])
        p["adFMPower_1"] = str(raw[2])
    if len(raw) >= 5:
        p["adFMPower_2"] = str(raw[4])


def _p0303_msg_status(raw: bytes, p: dict):
    level_names = ["省", "市", "县", "镇", "村", "省"]
    severity_names = ["一级", "二级", "三级", "四级"]
    if len(raw) < 1:
        return
    s = raw[0]
    if s == 0:
        p["adMsgStatus"] = "空闲"
        return
    b1 = s >> 4
    b2 = s & 0x0F
    if 1 <= b1 <= 6 and 1 <= b2 <= 4:
        p["adMsgStatus"] = f"{level_names[b1 - 1]},{severity_names[b2 - 1]}"
    else:
        p["adMsgStatus"] = "空闲"


def _p0304_hw_sw_version(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["commonHardwareRev"] = f"{raw[1]:02X}{raw[0]:02X}"
    if len(raw) >= 6:
        p["commonSoftwareRev"] = f"{raw[3]:X}.{raw[2]:02X}"


def _p0305_dtv_mode(raw: bytes, p: dict):
    if len(raw) >= 1:
        p["adDtvMode"] = "DTMB" if raw[0] == 0 else "DVB-C"


def _p0306_dtv_freq(raw: bytes, p: dict):
    if len(raw) >= 4:
        bb = raw[:4][::-1]
        val = bb.hex().lstrip("0")
        p["adDtvFRFrequency"] = str(int(val)) if val else "0"


def _p0307_qam_mode(raw: bytes, p: dict):
    names = ["16QAM", "32QAM", "64QAM", "128QAM", "256QAM"]
    if len(raw) >= 1 and 0 <= raw[0] < len(names):
        p["adQAMMode"] = names[raw[0]]


def _p0308_def_volume(raw: bytes, p: dict):
    if len(raw) >= 1:
        p["adDefVolume"] = str(raw[0])


def _p0309_radio_timeout(raw: bytes, p: dict):
    if len(raw) >= 1:
        p["adRadioTimeout"] = str(raw[0])


def _p0310_signal_quality(raw: bytes, p: dict):
    if len(raw) >= 1:
        p["adSignalQua"] = str(raw[0])


def _p0311_signal_power(raw: bytes, p: dict):
    if len(raw) >= 1:
        p["adSignalPower"] = str(raw[0])


def _p0312_data_back_ip1(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["adDataBackAddrIp"] = f"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}"
        p["adDataBackAddrIp_1"] = p["adDataBackAddrIp"]


def _p0313_data_back_port1(raw: bytes, p: dict):
    if len(raw) >= 2:
        p["adDataBackAddrPort"] = str(raw[1] * 256 + raw[0])
        p["adDataBackAddrPort_1"] = p["adDataBackAddrPort"]


def _p03a2_data_back_ip2(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["adDataBackAddrIp_2"] = f"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}"


def _p03a3_data_back_port2(raw: bytes, p: dict):
    if len(raw) >= 2:
        p["adDataBackAddrPort_2"] = str(raw[1] * 256 + raw[0])


def _p0314_audio_back_ip1(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["adAudioBackAddrIp"] = f"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}"
        p["adAudioBackAddrIp_1"] = p["adAudioBackAddrIp"]


def _p0315_audio_back_port1(raw: bytes, p: dict):
    if len(raw) >= 2:
        p["adAudioBackAddrPort"] = str(raw[1] * 256 + raw[0])
        p["adAudioBackAddrPort_1"] = p["adAudioBackAddrPort"]


def _p03a4_audio_back_ip2(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["adAudioBackAddrIp_2"] = f"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}"


def _p03a5_audio_back_port2(raw: bytes, p: dict):
    if len(raw) >= 2:
        p["adAudioBackAddrPort_2"] = str(raw[1] * 256 + raw[0])


def _p0323_logical_addr(raw: bytes, p: dict):
    p["commonLogicalAddr"] = raw.hex()


def _p0324_phys_addr(raw: bytes, p: dict):
    p["commonPhysAddress"] = raw.hex()


def _p0325_work_state(raw: bytes, p: dict):
    if len(raw) < 1:
        return
    channel_names = {0: "", 1: "IP(TS)", 2: "DTMB", 3: "DVB-C", 4: "IP/4G", 5: "FM1", 6: "FM2"}
    state_names = {0x0: "待机", 0x1: "上级日常广播", 0x2: "上级应急广播", 0x3: "本地插播", 0x4: "本地流程广播"}
    ch = channel_names.get(raw[0] >> 4, "")
    st = state_names.get(raw[0] & 0x0F, "")
    p["adWorkState"] = ch + st if ch else st


def _p0326_terminal_type(raw: bytes, p: dict):
    names = ["未知设备", "适配器", "收扩机", "音柱", "IP话筒"]
    if len(raw) >= 1 and 0 <= raw[0] < len(names):
        p["adTerminalType"] = names[raw[0]]
    else:
        p["adTerminalType"] = "未知设备"


def _p0327_longitude(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["commonLongitude"] = str(struct.unpack_from("<f", raw, 0)[0])


def _p0328_latitude(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["commonLatitude"] = str(struct.unpack_from("<f", raw, 0)[0])


def _p0329_back_mode(raw: bytes, p: dict):
    if len(raw) >= 1:
        if raw[0] == 1:
            p["adBackMode"] = "4G网络"
        elif raw[0] == 2:
            p["adBackMode"] = "有线IP网络"
        else:
            p["adBackMode"] = str(raw[0])


def _p0330_network_mode(raw: bytes, p: dict):
    if len(raw) >= 1:
        if raw[0] == 1:
            p["adNetworkMode"] = "局域网"
        elif raw[0] == 2:
            p["adNetworkMode"] = "跨路由"
        else:
            p["adNetworkMode"] = "其它"


def _p0331_power_220v(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["adDCPowerVol"] = str(struct.unpack_from("<f", raw, 0)[0])
        p["adDCPowerVol_1"] = p["adDCPowerVol"]


def _p0332_power_24v(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["adDCPowerVol_2"] = str(struct.unpack_from("<f", raw, 0)[0])


def _p0333_power_12v(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["adDCPowerVol_3"] = str(struct.unpack_from("<f", raw, 0)[0])


def _p0334_pa_current(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["adPACurrent"] = str(struct.unpack_from("<f", raw, 0)[0])


def _p0335_ip(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["commonIpAddress"] = f"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}"


def _p0336_mask(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["commonMask"] = f"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}"


def _p0337_gateway(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["commonDefaultGateway"] = f"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}"


def _p0338_audio_back_info(raw: bytes, p: dict):
    if len(raw) >= 1:
        p["adAudioBackInfo"] = str(raw[0])


def _p0339_audio_back_protocol(raw: bytes, p: dict):
    names = ["UDP", "TCP", "串口"]
    if len(raw) >= 1 and 1 <= raw[0] <= len(names):
        p["adAudioBackProtocal"] = names[raw[0] - 1]


def _p0340_rec_type(raw: bytes, p: dict):
    names = ["本地话筒", "电话插播", "短信插播", "其它音源", "上级广播"]
    if len(raw) >= 1 and 1 <= raw[0] <= len(names):
        p["adRecType"] = names[raw[0] - 1]
    else:
        p["adRecType"] = "未知"


def _p0341_handshake(raw: bytes, p: dict):
    if len(raw) >= 1:
        if raw[0] == 1:
            p["adHandShake"] = "终端握手请求"
        elif raw[0] == 2:
            p["adHandShake"] = "服务器应答"
        else:
            p["adHandShake"] = str(raw[0])


def _p0342_audio_back_set(raw: bytes, p: dict):
    if len(raw) >= 1:
        p["adAudioBackSet"] = str(raw[0])


def _p0344_status_back(raw: bytes, p: dict):
    if len(raw) >= 1:
        p["adStatusBack"] = str(raw[0])


def _p0349_fault_flag(raw: bytes, p: dict):
    if len(raw) >= 1:
        if raw[0] == 1:
            p["adFaultFlag"] = "发生故障"
        elif raw[0] == 2:
            p["adFaultFlag"] = "故障消除"
        else:
            p["adFaultFlag"] = "未知"


def _p0352_dhcp(raw: bytes, p: dict):
    if len(raw) >= 1:
        p["commonDhcp"] = "否" if raw[0] == 0 else "是"


def _p0353_mac(raw: bytes, p: dict):
    p["commonMac"] = raw.hex()


def _p0354_remote_ip(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["commonRemoteIp"] = f"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}"


def _p0355_remote_port(raw: bytes, p: dict):
    if len(raw) >= 2:
        p["commonRemotePort"] = str(struct.unpack_from("<H", raw, 0)[0])


def _p0356_manager_ip(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["commonManagerIp"] = f"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}"


def _p0060_power_on(raw: bytes, p: dict):
    p["FrameParamIdPowerOn"] = raw.hex(" ")


def _p0061_power_off(raw: bytes, p: dict):
    p["FrameParamIdPowerOff"] = raw.hex(" ")


def _p0201_tx_power(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["FrameParamIdTxRadioPower"] = str(struct.unpack_from("<f", raw, 0)[0])


def _p0211_device_status(raw: bytes, p: dict):
    if len(raw) >= 1:
        p["FrameParamIdDeviceStatus"] = str(raw[0])


def _p0212_protect_status(raw: bytes, p: dict):
    if len(raw) >= 1:
        p["FrameParamIdProtectStatus"] = str(raw[0])


def _p0221_radio_power(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["FrameParamIdRadioPower"] = str(struct.unpack_from("<f", raw, 0)[0])


def _pb003_radio_freq(raw: bytes, p: dict):
    if len(raw) >= 4:
        p["FrameParamIdRadioFreq"] = str(struct.unpack_from("<f", raw, 0)[0])


def _pb021_rds_amplitude(raw: bytes, p: dict):
    p["FrameParamIdRdsAmplitude"] = str(int.from_bytes(raw, "little"))


def _pb026_rds_frames(raw: bytes, p: dict):
    p["FrameParamIdRdsFrames"] = raw.hex(" ")


_PARAM_HANDLERS = {
    0x0301: _p0301_fm_freq,
    0x0302: _p0302_fm_power,
    0x0303: _p0303_msg_status,
    0x0304: _p0304_hw_sw_version,
    0x0305: _p0305_dtv_mode,
    0x0306: _p0306_dtv_freq,
    0x0307: _p0307_qam_mode,
    0x0308: _p0308_def_volume,
    0x0309: _p0309_radio_timeout,
    0x0310: _p0310_signal_quality,
    0x0311: _p0311_signal_power,
    0x0312: _p0312_data_back_ip1,
    0x0313: _p0313_data_back_port1,
    0x03A2: _p03a2_data_back_ip2,
    0x03A3: _p03a3_data_back_port2,
    0x0314: _p0314_audio_back_ip1,
    0x0315: _p0315_audio_back_port1,
    0x03A4: _p03a4_audio_back_ip2,
    0x03A5: _p03a5_audio_back_port2,
    0x0323: _p0323_logical_addr,
    0x0324: _p0324_phys_addr,
    0x0325: _p0325_work_state,
    0x0326: _p0326_terminal_type,
    0x0327: _p0327_longitude,
    0x0328: _p0328_latitude,
    0x0329: _p0329_back_mode,
    0x0330: _p0330_network_mode,
    0x0331: _p0331_power_220v,
    0x0332: _p0332_power_24v,
    0x0333: _p0333_power_12v,
    0x0334: _p0334_pa_current,
    0x0335: _p0335_ip,
    0x0336: _p0336_mask,
    0x0337: _p0337_gateway,
    0x0338: _p0338_audio_back_info,
    0x0339: _p0339_audio_back_protocol,
    0x0340: _p0340_rec_type,
    0x0341: _p0341_handshake,
    0x0342: _p0342_audio_back_set,
    0x0344: _p0344_status_back,
    0x0349: _p0349_fault_flag,
    0x0352: _p0352_dhcp,
    0x0353: _p0353_mac,
    0x0354: _p0354_remote_ip,
    0x0355: _p0355_remote_port,
    0x0356: _p0356_manager_ip,
    0x0060: _p0060_power_on,
    0x0061: _p0061_power_off,
    0x0201: _p0201_tx_power,
    0x0211: _p0211_device_status,
    0x0212: _p0212_protect_status,
    0x0221: _p0221_radio_power,
    0xB003: _pb003_radio_freq,
    0xB021: _pb021_rds_amplitude,
    0xB026: _pb026_rds_frames,
}
