from loguru import logger

from account.context import device_info, tcp_session
from account.errors import RegistrationError
from algorithm.app.account.password import password_digest
from clients.tcp.commands import CMD_LOGIN, login_frame, parse_login
from clients.tcp.frame import request_id
from logs.trace import trace
from service.models.app.account.RegistrationContextModel import RegistrationContext


def login(context: RegistrationContext):
    identifier = request_id()
    site = context.app.region
    packet = login_frame(device_info(context), context.email, password_digest(context.password),
                         context.account.username, identifier, country=site.country, lang=site.lang)
    logger.info("[login] TCP {}:{}，cmd=13，复用注册连接，帧={}B", site.tcp_host, site.tcp_port, len(packet))
    response = tcp_session(context).command(packet, identifier, CMD_LOGIN, retry=True)
    trace(f"[login] response: errcode={response['errcode']} {repr(response)[:8000]}")
    if response["errcode"] != 0:
        raise RegistrationError("login", "登录被拒绝", {"errcode": response["errcode"]})
    data = parse_login(response["fields"])
    if not data["token"]:
        raise RegistrationError("login", "响应缺少session token")
    context.account.session_token = data["token"]
    cookie = context.app.cookie
    cookie.userid = str(context.account.userid)
    cookie.username = context.account.username
    cookie.shopid = "0"
    cookie.shopee_token = data["token"]
    context.account.steps["login"] = {"ok": True, "errcode": 0}
    logger.success("[login] 登录成功，已回填账号会话Cookie")
    return data
