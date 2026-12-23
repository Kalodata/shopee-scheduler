import re

from loguru import logger

from account.mail.platform import make_platform
from service.models.app.account.RegistrationContextModel import RegistrationContext


def mail_platform(context: RegistrationContext):
    if context._mail_platform is None:
        options = context.options
        context._mail_platform = make_platform(
            options.mail_platform, options.mail_endpoint, options.mail_token,
            timeout=options.mail_timeout, proxy=options.transport.http_proxy, **options.mail_options,
        )
    return context._mail_platform


def read_mail_baseline(context: RegistrationContext) -> dict:
    logger.info("[mail] 读取发码前的邮件基线")
    return mail_platform(context).latest(context.email)


def receive_code(context: RegistrationContext):
    if context.options.manual_code:
        logger.info("[mail] 等待手动输入邮箱验证码：{}", context.email)
        code = input("请输入六位邮箱验证码：").strip()
    else:
        logger.info("[mail] 等待本轮新验证码邮件：{}", context.email)
        code = mail_platform(context).wait(context.email, context.otp.mail_baseline)
    if re.fullmatch(r"[0-9]{6}", code) is None:
        raise ValueError("验证码必须是六位数字")
    context.otp.code = code
    context.account.steps["mail"] = {"ok": True}
    logger.success("[mail] 已取得六位验证码")
