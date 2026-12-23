from loguru import logger

from account.context import device_info, tcp_session
from account.errors import RegistrationError
from clients.tcp.commands import (
    CMD_SET_USER_INFO,
    parse_set_user_info,
    set_user_info_frame,
)
from clients.tcp.frame import request_id
from logs.trace import trace
from service.models.app.account.RegistrationContextModel import RegistrationContext


def set_user_info(context: RegistrationContext, *, pn_token: str | None = None) -> dict:
    """发送 SetUserInfo (cmd=67)，对应 TH 3.86.40 登录后把 FCM pn_token 绑到当前账号。"""
    ac = context.app
    site = ac.region
    token = ac.server.pn_token if pn_token is None else pn_token
    if not token:
        raise ValueError("SetUserInfo 缺少 FCM pn_token")
    identifier = request_id()
    machine_code = ac.server.machine_code or "android_gcm"
    packet = set_user_info_frame(
        device_info(context),
        identifier,
        country=site.country,
        lang=site.lang,
        app_version=site.app_version,
        machine_code=machine_code,
        pn_token=token,
        pn_target=ac.server.pn_target,
    )
    logger.info(
        "[set_user_info] TCP {}:{}，cmd={}，复用会话，pn_token_len={}，帧={}B",
        site.tcp_host,
        site.tcp_port,
        CMD_SET_USER_INFO,
        len(token),
        len(packet),
    )
    response = tcp_session(context).command(packet, identifier, CMD_SET_USER_INFO, retry=True)
    parsed = parse_set_user_info(response.get("fields") or {})
    trace(f"[set_user_info] response: errcode={response['errcode']} parsed={parsed!r}")
    if response["errcode"] != 0:
        raise RegistrationError("set_user_info", "推送绑定被拒绝", {"errcode": response["errcode"]})
    ac.server.pn_token = token
    ac.server.pn_registered_user = True
    context.account.steps["set_user_info"] = {"ok": True, "errcode": 0}
    logger.success("[set_user_info] 已完成账号级 FCM pn_token 绑定")
    return parsed
