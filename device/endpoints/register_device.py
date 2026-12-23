import uuid

from loguru import logger

from clients.tcp.commands import (
    CMD_REGISTER_DEVICE,
    parse_register_device,
    register_device_frame,
)
from clients.tcp.session import Session
from logs.trace import trace
from service.models.app.device.AppContextModel import AppContext


def register_device(
    ac: AppContext,
    request_id: str | None = None,
    *,
    pn_token: str | None = None,
) -> dict:
    """发送 RegisterDevice (cmd=158)，对应 TH 3.86.40 未登录态下推送 Token 绑定到设备。"""
    token = ac.server.pn_token if pn_token is None else pn_token
    if not token:
        raise ValueError("RegisterDevice 缺少 FCM pn_token")
    rid = request_id or str(uuid.uuid4())
    machine_code = ac.server.machine_code or "android_gcm"
    device = {
        "device_id_b64": ac.cookie.SPC_DID,
        "appversion": ac.region.app_version,
        "machine_code": machine_code,
        "pn_token": token,
    }
    packet = register_device_frame(
        device,
        rid,
        country=ac.region.country,
        app_version=ac.region.app_version,
        machine_code=machine_code,
        pn_token=token,
    )
    session = Session(
        host=ac.region.tcp_host,
        port=ac.region.tcp_port,
        timeout=ac.transport.tcp_timeout,
        proxy=ac.transport.tcp_proxy,
        interface=ac.transport.tcp_interface,
        dns_mode=ac.transport.tcp_dns_mode,
        send_sni=ac.transport.tcp_send_sni,
        dns_proxy=ac.transport.http_proxy,
    )
    logger.info(
        "[RegisterDevice] TCP/TLS {}:{}，cmd={}，machine_code={}，pn_token_len={}，帧={}B",
        ac.region.tcp_host,
        ac.region.tcp_port,
        CMD_REGISTER_DEVICE,
        machine_code,
        len(token),
        len(packet),
    )
    try:
        response = session.command(
            packet,
            rid,
            CMD_REGISTER_DEVICE,
            retry=True,
        )
    finally:
        session.close()
    parsed = parse_register_device(response.get("fields") or {})
    trace(
        f"[RegisterDevice] response: errcode={response['errcode']} "
        f"message={response.get('message')} parsed={parsed!r}"
    )
    logger.info("[RegisterDevice] 收到响应，errcode={}", response["errcode"])
    return response
