import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from loguru import logger

from account.captcha import solve_captcha
from account.context import check_context
from account.errors import RegistrationError
from account.response import apply_cookies, parse_response, record_step
from account.endpoints.check_email import check_email
from account.endpoints.init_email import init_email
from account.endpoints.send_email import send_email
from account.endpoints.verify_email import verify_email
from account.endpoints.register import register
from account.endpoints.login import login
from account.endpoints.refresh import refresh
from account.endpoints.login_methods import login_methods
from account.endpoints.login_nonce import login_nonce
from account.endpoints.check_terms import check_terms
from account.endpoints.accept_terms import accept_terms
from account.endpoints.enable_quick_login import enable_quick_login
from account.endpoints.homepage_info import visit_homepage_info
from account.endpoints.set_user_info import set_user_info
from account.mail.receive import read_mail_baseline, receive_code
from account.persistence import save_account
from clients.proxy import ipipgo_transport
from clients.retry import retry_call
from clients.tcp.commands import parse_clientstats
from device.endpoints.clientstats import clientstats
from device.main import load_context
from device.region_context import prepare_device_context
from service.models.app.account.RegistrationContextModel import RegistrationContext
from service.models.app.account.RegistrationOptionsModel import RegistrationOptions
from service.models.app.device.AppContextModel import TransportSettings


def _notify_email_consumed(context: RegistrationContext) -> None:
    cb = getattr(context, "_on_email_consumed", None)
    if callable(cb):
        context._on_email_consumed = None
        cb(context.email)


def register_account(context: RegistrationContext, output_dir: Path | None = None):
    """执行注册链路；output_dir 为空时不写本地存档，注册结果由调用方落库。"""
    prepare_device_context(context.app)
    check_context(context)
    logger.info("[account] 开始注册：region={}，email={}", context.app.region.code, context.email)
    try:
        check_email_response = retry_call("check_email", lambda: check_email(context))
        apply_cookies(context, check_email_response)
        check_email_data = parse_response("check_email", check_email_response)
        if check_email_data.get("exist") is not False:
            # 服务端确认该邮箱已注册或被占用：永久标记已消耗，防止死循环重抽
            _notify_email_consumed(context)
            raise RegistrationError("check_email", "邮箱已注册或存在性未知")
        record_step(context, "check_email", check_email_response)

        init_email_response = retry_call("init_email", lambda: init_email(context))
        apply_cookies(context, init_email_response)
        init_email_data = parse_response("init_email", init_email_response)
        context.otp.initialized = True
        context.otp.need_captcha = bool(init_email_data.get("need_captcha"))
        context.otp.app_key = init_email_data.get("captcha_app_key") or "User.APP"
        context.otp.scene = init_email_data.get("captcha_scene") or "signup_email"
        record_step(context, "init_email", init_email_response)

        if context.otp.need_captcha and not context.options.manual_code:
            # 邮件查询不依赖验证码签名；子线程只返回基线，由主线程回填 OTP 状态。
            with ThreadPoolExecutor(max_workers=1, thread_name_prefix="mail-baseline") as executor:
                baseline_future = executor.submit(copy_context().run, read_mail_baseline, context)
                solve_captcha(context)
                context.otp.mail_baseline = baseline_future.result()
        elif context.otp.need_captcha:
            solve_captcha(context)
        elif not context.options.manual_code:
            context.otp.mail_baseline = read_mail_baseline(context)

        send_email_response = retry_call("send_email", lambda: send_email(context))
        # send_email 已收到服务端响应：无论后续 OTP/注册是否完成，该邮箱均不再无损回收
        _notify_email_consumed(context)
        apply_cookies(context, send_email_response)
        parse_response("send_email", send_email_response)
        record_step(context, "send_email", send_email_response)

        receive_code(context)
        retry_call("verify_email", lambda: verify_email(context))
        register(context)
        try:
            retry_call("login", lambda: login(context))
        except Exception as error:
            context.account.steps["login"] = {"ok": False, "error": str(error)}
            logger.error("[login] 账号已创建，登录未完成：{}", error)
            return context

        sync_stats = (
            context.options.sync_clientstats_after_login
            if context.options.sync_clientstats_after_login is not None
            else True
        )
        if sync_stats and context.app.server.risk_token:
            try:
                cs_rid = str(uuid.uuid4())
                cs_resp = retry_call(
                    "clientstats_login", lambda: clientstats(context.app, cs_rid))
                if cs_resp["errcode"]:
                    raise RuntimeError(
                        f"登录后ClientStats失败：{cs_resp['errcode']} {cs_resp.get('message')}")
                cs_data = parse_clientstats(cs_resp["fields"])
                if cs_data.get("client_id"):
                    context.app.cookie.SPC_CLIENTID = cs_data["client_id"]
                context.account.steps["clientstats_login"] = {"ok": True, "errcode": 0}
                logger.success("[clientstats_login] 登录后已重发 ClientStats（User Login Success）")
            except Exception as error:
                context.account.steps["clientstats_login"] = {"ok": False, "error": str(error)}
                logger.error("[clientstats_login] 登录后重发 ClientStats 未完成：{}", error)

        sync_push = (
            context.options.register_push_token
            if context.options.register_push_token is not None
            else True
        )
        if sync_push and context.app.server.pn_token and not context.app.server.pn_registered_user:
            try:
                retry_call("set_user_info", lambda: set_user_info(context))
            except Exception as error:
                context.account.steps["set_user_info"] = {"ok": False, "error": str(error)}
                logger.error("[set_user_info] 账号推送绑定未完成：{}", error)

        try:
            refresh_response = retry_call("refresh", lambda: refresh(context))
            apply_cookies(context, refresh_response)
            parse_response("refresh", refresh_response, allow_empty_error=True)
            record_step(context, "refresh", refresh_response)
        except Exception as error:
            context.account.steps["refresh"] = {"ok": False, "error": str(error)}
            logger.error("[refresh] 会话刷新未完成：{}", error)
        try:
            login_methods_response = retry_call("login_methods", lambda: login_methods(context))
            apply_cookies(context, login_methods_response)
            parse_response("login_methods", login_methods_response, allow_empty_error=True)
            record_step(context, "login_methods", login_methods_response)
        except Exception as error:
            context.account.steps["login_methods"] = {"ok": False, "error": str(error)}
            logger.error("[login_methods] 登录方式查询未完成：{}", error)
        try:
            login_nonce_response = retry_call("login_nonce", lambda: login_nonce(context))
            apply_cookies(context, login_nonce_response)
            parse_response("login_nonce", login_nonce_response, allow_empty_error=True)
            record_step(context, "login_nonce", login_nonce_response)
        except Exception as error:
            context.account.steps["login_nonce"] = {"ok": False, "error": str(error)}
            logger.error("[login_nonce] 登录nonce查询未完成：{}", error)
        try:
            terms_response = retry_call("check_terms", lambda: check_terms(context))
            apply_cookies(context, terms_response)
            terms_data = parse_response("check_terms", terms_response, allow_empty_error=True,
                                        allow_missing_terms=True)
            record_step(context, "check_terms", terms_response)
            if terms_data.get("need_tos_consent"):
                accept_terms_response = retry_call("accept_terms", lambda: accept_terms(context))
                apply_cookies(context, accept_terms_response)
                parse_response("accept_terms", accept_terms_response)
                record_step(context, "accept_terms", accept_terms_response)
                terms_response = retry_call("check_terms", lambda: check_terms(context))
                apply_cookies(context, terms_response)
                terms_data = parse_response("check_terms", terms_response, allow_empty_error=True,
                                            allow_missing_terms=True)
                record_step(context, "check_terms", terms_response)
                if terms_data.get("need_tos_consent"):
                    raise ValueError("接受条款后仍要求同意")
        except Exception as error:
            context.account.steps["terms"] = {"ok": False, "error": str(error)}
            logger.error("[terms] 条款确认未完成：{}", error)
        try:
            enable_quick_login_response = retry_call(
                "enable_quick_login", lambda: enable_quick_login(context))
            apply_cookies(context, enable_quick_login_response)
            parse_response("enable_quick_login", enable_quick_login_response, allow_empty_error=True)
            record_step(context, "enable_quick_login", enable_quick_login_response)
        except Exception as error:
            context.account.steps["enable_quick_login"] = {"ok": False, "error": str(error)}
            logger.error("[enable_quick_login] 快速登录未完成：{}", error)
        if context.options.visit_homepage_after_login:
            try:
                visit_homepage_info(
                    context,
                    include_daily_discover=context.options.homepage_daily_discover,
                    solve_challenge=context.options.solve_homepage_captcha,
                    attempts=context.options.captcha_gate_attempts,
                )
            except Exception as error:
                context.account.steps["homepage_info"] = {"ok": False, "error": str(error)}
                logger.error("[homepage_info] 登录后主页访问未完成：{}", error)
        context.account.complete = all(step["ok"] for step in context.account.steps.values())
        logger.info("[account] 注册结束，registered={}，complete={}",
                    context.account.registered, context.account.complete)
        return context
    except Exception as error:
        step = getattr(error, "step", "registration")
        context.account.steps[step] = {"ok": False, "error": str(error)}
        logger.error("[{}] 注册链路中止：{}，账号已创建={}，注册结果未知={}",
                     step, error, context.account.registered, context.account.registration_uncertain)
        raise
    finally:
        context.close()
        if output_dir is not None and (context.account.registered
                                       or context.account.registration_uncertain):
            save_account(context, output_dir)


def main(ac_path, email, password, *, options=None, output_dir=None, region_code="vn"):
    """加载已初始化的地区上下文；地区匹配后执行共用邮箱注册链路。"""
    ac = load_context(Path(ac_path))
    if region_code is not None and ac.region.code != region_code:
        raise ValueError(f"账号入口地区{region_code}与设备上下文地区{ac.region.code}不一致，请使用对应地区的ac文件")
    if options is None:
        transport = (ac.transport.model_copy(deep=True)
                     if (ac.transport.http_proxy or ac.transport.tcp_proxy)
                     else ipipgo_transport(ac.region.code))
        options = RegistrationOptions(transport=transport)
    context = RegistrationContext(app=ac, email=email, password=password, options=options)
    return register_account(context, Path(output_dir or Path(__file__).with_name("registered")))


if __name__ == "__main__":
    REGION = "tw"  # 复用已初始化的对应地区设备；地区不匹配会在请求前报错。
    AC_PATH = Path(__file__).resolve().parents[1] / "device" / (
        "ac.json" if REGION == "id" else f"ac_{REGION}.json")
    EMAIL = "extra.ant.tmzz@hidingpost.net"
    PASSWORD = "AWUT!fiha.@."
    OUTPUT_DIR = Path(__file__).with_name("registered")
    OPTIONS = RegistrationOptions(
        manual_code=True,
        transport=ipipgo_transport(REGION),
        mail_platform="lambda", mail_endpoint="", mail_token="", mail_timeout=120,
    )
    if not EMAIL or not PASSWORD:
        raise ValueError("请填写入口底部的EMAIL和PASSWORD")
    main(AC_PATH, EMAIL, PASSWORD, options=OPTIONS, output_dir=OUTPUT_DIR, region_code=REGION)
