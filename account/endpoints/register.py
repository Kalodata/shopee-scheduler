from loguru import logger

from account.context import device_info, tcp_session
from account.errors import RegistrationError
from algorithm.app.account.password import password_digest
from clients.tcp.commands import CMD_REGISTER, parse_register, register_frame
from clients.tcp.frame import request_id
from clients.tcp.session import ConnectionLost
from logs.trace import trace
from service.models.app.account.RegistrationContextModel import RegistrationContext

# Register 帧的 platform 字段决定规则引擎放不放行（TW 实测）：
#   0/2/4 =       → errcode 25「此註冊方式暫時無法使用」
#   1/3 =         → errcode 132「force bind phone not found」
#   5/6/7 =       → errcode 0，建号成功且不绑手机（2026-12-10 实测）
#   8 及以上 =    → errcode 1（请求不合法）
# 只有 TW 需要覆盖，其他地区不传，保持默认 4。
PLATFORM_BY_REGION = {"tw": 5}


def register(context: RegistrationContext):
    identifier = request_id()
    site = context.app.region
    platform = PLATFORM_BY_REGION.get(site.code)
    packet = register_frame(device_info(context), context.email, password_digest(context.password),
                            context.otp.email_otp_token, identifier, country=site.country, lang=site.lang,
                            platform=platform)
    logger.info("[register] TCP {}:{}，cmd=12，提交邮箱注册，platform={}，帧={}B",
                site.tcp_host, site.tcp_port,
                platform if platform is not None else "默认", len(packet))
    try:
        response = tcp_session(context).command(packet, identifier, CMD_REGISTER, retry=False)
    except ConnectionLost:
        context.account.registration_uncertain = True
        raise
    trace(f"[register] response: errcode={response['errcode']} {repr(response)[:8000]}")
    if response["errcode"] != 0:
        raise RegistrationError("register", "注册被拒绝", {"errcode": response["errcode"]})
    context.account.registered = True
    data = parse_register(response["fields"])
    context.account.userid = data["userid"]
    context.account.username = data["username"]
    if context.account.userid is None or not context.account.username:
        raise RegistrationError("register", "注册成功但响应缺少账号信息")
    context.account.steps["register"] = {"ok": True, "errcode": 0}
    logger.success("[register] 账号已创建，userid={}，username={}", data["userid"], data["username"])
    return data
