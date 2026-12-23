import re

from loguru import logger

from clients.tcp.commands import (
    CLIENT_TYPE,
    EXT_CMD_CLIENT_STATS,
    MACHINE_CODE,
    PLATFORM_ANDROID_APP,
    SOURCE,
    clientstats_frame,
)
from clients.tcp.session import Session
from device.generated.generate_environment import _derive_carrier
from logs.trace import trace
from service.models.app.device.AppContextModel import AppContext

_DISPLAY_LANGUAGE_MAP = {
    "th": "ไทย",
    "en": "English",
    "pt": "português",
    "id": "Indonesia",
    "in": "Indonesia",
    "vi": "Tiếng Việt",
    "zh": "中文",
}

_CELLULAR_TYPE_MAP = {
    "NR": "NETWORK_TYPE_NR",
    "NR_NSA": "NETWORK_TYPE_NR",
    "LTE": "NETWORK_TYPE_LTE",
    "LTE_CA": "NETWORK_TYPE_LTE",
    "HSPAP": "NETWORK_TYPE_HSPAP",
    "HSPA": "NETWORK_TYPE_HSPA",
    "HSDPA": "NETWORK_TYPE_HSDPA",
    "HSUPA": "NETWORK_TYPE_HSUPA",
    "UMTS": "NETWORK_TYPE_UMTS",
    "EDGE": "NETWORK_TYPE_EDGE",
    "GPRS": "NETWORK_TYPE_GPRS",
    "CDMA": "NETWORK_TYPE_CDMA",
    "1XRTT": "NETWORK_TYPE_1xRTT",
    "EHRPD": "NETWORK_TYPE_EHRPD",
    "EVDO_0": "NETWORK_TYPE_EVDO_0",
    "EVDO_A": "NETWORK_TYPE_EVDO_A",
    "EVDO_B": "NETWORK_TYPE_EVDO_B",
    "IDEN": "NETWORK_TYPE_IDEN",
}


def _clientstats_display_language(ac: AppContext) -> str:
    """对齐 TH 3.86.40 h.b() -> libdeviceinfo.common.v2.e.b (Locale.getDefault().getDisplayLanguage())。"""
    f337 = str(ac.fingerprint.field_337 or "")
    matched = re.search(r"config:\s*([a-z]{2})-r[A-Z]{2}", f337)
    if matched:
        iso_lang = matched.group(1).lower()
        if iso_lang in _DISPLAY_LANGUAGE_MAP:
            return _DISPLAY_LANGUAGE_MAP[iso_lang]
    return _DISPLAY_LANGUAGE_MAP.get(ac.region.lang.lower(), ac.region.lang)


def _clientstats_network_fields(ac: AppContext) -> tuple[str, str]:
    """对齐 TH 3.86.40 h.b() 00e2-017d：WiFi 下 network_type='1' 且 cellular_type='NETWORK_TYPE_UNKNOWN'。"""
    try:
        perm98 = int(ac.fingerprint.field_98 or "0")
    except ValueError:
        perm98 = 0
    if ac.fingerprint.field_54 == "wlan0" or (perm98 & 4):
        return "1", "NETWORK_TYPE_UNKNOWN"
    if perm98 & 8:
        net_subtype = str(ac.fingerprint.field_46 or "").upper()
        return "2", _CELLULAR_TYPE_MAP.get(net_subtype, "NETWORK_TYPE_UNKNOWN")
    return "0", "NETWORK_TYPE_UNKNOWN"


def _clientstats_location_fields(ac: AppContext) -> tuple[float, float, int]:
    """对齐 TH 3.86.40 h.b() 003c-00a2 及 report field_97/field_98 权限位掩码。"""
    try:
        perm97 = int(ac.fingerprint.field_97 or "0")
    except ValueError:
        perm97 = 0
    if not (perm97 & 16):  # ACCESS_FINE_LOCATION 未授予
        return 0.0, 0.0, 0
    try:
        perm98 = int(ac.fingerprint.field_98 or "0")
    except ValueError:
        perm98 = 0
    return 0.0, 0.0, (2 if (perm98 & 2) else 1)


def build_clientstats_device_info(ac: AppContext) -> dict:
    """按 TH 3.86.40 ClientStats.toProtobuf() 补齐 DeviceInfo 全字段，并与 report 保持自洽。"""
    env = ac.environment
    network_type, cellular_type = _clientstats_network_fields(ac)
    latitude, longitude, location_setting = _clientstats_location_fields(ac)
    carrier = env.user_network.carrier
    if carrier is None:
        carrier = _derive_carrier(ac.region.code, ac.fingerprint.field_27, env.identity.android_id)
    user_agent = (
        f"Brand/{env.hardware.brand.lower().replace(' ', '_')} "
        f"Model/{env.hardware.model.lower().replace(' ', '_')} "
        f"OSVer/{env.rom.android_api} "
        f"Manufacturer/{env.hardware.manufacturer}"
    )
    pn_token_bytes = (ac.server.pn_token or "").encode("utf-8")
    return {
        "device_id_b64": ac.cookie.SPC_DID,
        "machine_code": ac.server.machine_code or MACHINE_CODE,
        "appversion": ac.region.app_version,
        "pn_token": pn_token_bytes,
        "user_agent": user_agent,
        "is_rooted": False,
        "fingerprint_b64": ac.fingerprint_b64,
        "is_fingerprint_tempered": False,
        "fingerprint_before_temper": b"",
        "latitude": latitude,
        "longitude": longitude,
        "location_setting": location_setting,
        "platform": PLATFORM_ANDROID_APP,
        "source": SOURCE,
        "system_version": f"android {env.rom.android_version}",
        "language": _clientstats_display_language(ac),
        "app_version_name": ac.region.app_version_name,
        "device_model": env.hardware.model,
        "device_brand": env.hardware.brand,
        "network_type": network_type,
        "cellular_type": cellular_type,
        "rn_version": int(ac.region.rn_bundle_version),
        "client_type": CLIENT_TYPE,
        "app_package_name": ac.region.package_name,
        "is_using_vpn": bool(env.user_network.vpn_active),
        "carrier": carrier,
        "sdk_token": ac.server.risk_token,
        "region": ac.region.country,
        "pn_target": ac.server.pn_target,
    }


def clientstats(ac: AppContext, request_id: str) -> dict:
    if not ac.server.risk_token:
        raise ValueError("ClientStats缺少report返回的riskToken")
    device = build_clientstats_device_info(ac)
    logger.info(
        "[ClientStats] 构造DeviceInfo：复用SPC_DID、fingerprint及riskToken，已有client_id={}，pn_token_len={}，carrier={}",
        bool(ac.cookie.SPC_CLIENTID),
        len(device["pn_token"]),
        device["carrier"],
    )
    packet = clientstats_frame(device, ac.cookie.SPC_CLIENTID, request_id, country=ac.region.country)
    session = Session(host=ac.region.tcp_host, port=ac.region.tcp_port,
                      timeout=ac.transport.tcp_timeout, proxy=ac.transport.tcp_proxy,
                      interface=ac.transport.tcp_interface, dns_mode=ac.transport.tcp_dns_mode,
                      send_sni=ac.transport.tcp_send_sni, dns_proxy=ac.transport.http_proxy)
    ac.collect.clientstats_count += 1
    logger.info("[ClientStats] TCP/TLS {}:{}，service_id=2，cmd={}，帧={}B，出口={}，网卡={}，DNS={}，SNI={}",
                ac.region.tcp_host, ac.region.tcp_port, EXT_CMD_CLIENT_STATS, len(packet),
                "代理" if ac.transport.tcp_proxy else "直连", ac.transport.tcp_interface or "系统默认",
                "代理解析" if ac.transport.tcp_proxy else (
                    "doh(HTTP代理)" if ac.transport.tcp_dns_mode == 'doh' and ac.transport.http_proxy
                    else ac.transport.tcp_dns_mode),
                "开启" if ac.transport.tcp_send_sni else "关闭（仍验证证书域名）")
    try:
        response = session.command(
            packet, request_id, EXT_CMD_CLIENT_STATS, retry=True, allow_extended=True,
        )
    finally:
        session.close()
    trace(f"[ClientStats] response: errcode={response['errcode']} "
          f"message={response.get('message')} fields={repr(response.get('fields'))[:8000]}")
    logger.info("[ClientStats] 收到匹配的协议响应，errcode={}", response["errcode"])
    return response
