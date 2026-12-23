import secrets
import sys
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from pathlib import Path
from urllib.parse import quote

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from loguru import logger

from account.main import register_account
from clients.tls.client import ensure_nofile_limit, scoped_sessions
from device.endpoints.request_config import release_context_lock
from device.main import initialize_device, save_context
from device.generated.generate_app_context import generate_app_context
from service.models.app.account.RegistrationContextModel import RegistrationContext
from service.models.app.account.RegistrationBatchModel import RegistrationBatchResult, RegistrationJob
from service.models.app.account.RegistrationOptionsModel import RegistrationOptions
from service.models.app.device.AppContextModel import AppContext, TransportSettings

LOCAL_PROXY = "http://127.0.0.1:7890"


def local_transport(proxy: str = LOCAL_PROXY) -> TransportSettings:
    """构造本地 HTTP 代理传输配置（默认 http://127.0.0.1:7890）。"""
    return TransportSettings(
        http_proxy=proxy,
        tcp_proxy=proxy,
        tcp_interface="en0",
        tcp_dns_mode="system",
        tcp_send_sni=True,
    )


def _prepare_options(options: RegistrationOptions, mail_code: str) -> RegistrationOptions:
    settings = options.model_copy(deep=True)
    settings.manual_code = False
    settings.mail_endpoint = mail_code.strip()
    settings.mail_token = ""
    settings.mail_options.update(email_param="", token_in="", static_params={})
    return settings


def register_with_device(ac: AppContext, *, email: str, mail_code: str, password: str,
                         options: RegistrationOptions | None = None,
                         output_dir: Path | None = None,
                         context_dir: Path | None = None,
                         pn_token: str | None = None,
                         on_email_consumed: object = None) -> RegistrationContext:
    """用已有设备上下文（设备池）刷新会话并走完整注册与主页验证链路。

    output_dir 为空时不写本地账号存档；context_dir 非空时额外保存完整 AppContext JSON。
    options 为 None 时默认使用本地代理 http://127.0.0.1:7890，并开启登录后访问主页信息与 418 过码。
    """
    if not email.strip() or "@" not in email or not mail_code.strip() or not password:
        raise ValueError("请填写email、完整接码地址mail_code和password")
    if options is None:
        options = RegistrationOptions(
            transport=local_transport(),
            visit_homepage_after_login=True,
        )
    settings = _prepare_options(options, mail_code)
    logger.info("[account] 使用设备上下文注册，email={}，region={}", email, ac.region.code)
    logger.info("[account] ===== 阶段 1/3：初始化设备会话（homepage → config → report → ClientStats → mini_report）=====")
    ac.transport = settings.transport.model_copy(deep=True)
    logger.info("[account] ===== 阶段 2/3：账号注册与登录（check_email → ... → enable_quick_login）=====")
    if settings.visit_homepage_after_login:
        logger.info("[account] ===== 阶段 3/3：访问主页信息并处理 418 验证码（AC_CERT_D）=====")
    context = RegistrationContext(app=ac, email=email.strip(), password=password, options=settings)
    context._on_email_consumed = on_email_consumed
    try:
        with scoped_sessions():
            if pn_token is not None:
                initialize_device(ac, pn_token=pn_token)
            else:
                initialize_device(ac)
            return register_account(context, Path(output_dir) if output_dir is not None else None)
    finally:
        tcp_sess = getattr(context, "_tcp_session", None)
        if tcp_sess is not None:
            try:
                tcp_sess.close()
            except Exception:
                pass
            context._tcp_session = None
        release_context_lock(ac)
        if context_dir is not None and (context.account.registered or context.account.registration_uncertain):
            target_dir = Path(context_dir)
            target_dir.mkdir(parents=True, exist_ok=True)
            ident = str(ac.cookie.userid or ac.cookie.username or context.account.userid or "unknown")
            save_context(ac, target_dir / f"{ac.region.code}_{ident}.json")


def main(*, email: str, mail_code: str, password: str, options: RegistrationOptions | None = None,
         output_dir: Path | None = None, context_dir: Path | None = None,
         region_code: str = "vn", seed: int | None = None,
         pn_token: str | None = None) -> RegistrationContext:
    """生成指定地区的设备上下文，初始化会话后执行邮箱注册与主页验证。"""
    if not email.strip() or "@" not in email or not mail_code.strip() or not password:
        raise ValueError("请填写email、完整接码地址mail_code和password")
    logger.info("[account] 初始化设备并注册，region={}，email={}", region_code, email)
    ac = generate_app_context(region_code=region_code, seed=seed)
    return register_with_device(ac, email=email, mail_code=mail_code, password=password,
                                options=options, output_dir=output_dir, context_dir=context_dir,
                                pn_token=pn_token)


def register_batch(jobs: list[RegistrationJob], *, options: RegistrationOptions,
                   output_dir: Path | None = None, max_workers: int = 3) -> list[RegistrationBatchResult]:
    """有限并发注册；每项新建设备和独占会话，按输入顺序返回结果，单项失败不影响其他项。"""
    if not 1 <= max_workers <= 256:
        raise ValueError("max_workers 必须在 1 到 256 之间")
    ensure_nofile_limit()
    emails = set()
    for job in jobs:
        email = job.email.strip().casefold()
        if "@" not in email or not job.mail_code.strip() or not job.password:
            raise ValueError("每项必须填写 email、完整接码地址 mail_code 和 password")
        if email in emails:
            raise ValueError(f"批量注册不能使用重复邮箱：{job.email}")
        emails.add(email)
    if not jobs:
        return []

    logger.info("[account] 批量注册开始，数量={}，最大并发={}", len(jobs), max_workers)
    results = []
    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="account-register") as executor:
        futures = [executor.submit(
            copy_context().run, main, email=job.email, mail_code=job.mail_code,
            password=job.password, options=options, output_dir=output_dir,
            region_code=job.region_code,
        ) for job in jobs]
        for job, future in zip(jobs, futures):
            try:
                context = future.result()
            except Exception as error:
                message = f"{type(error).__name__}: {error}"
                logger.error("[account] 批量注册单项失败，email={}：{}", job.email, message)
                results.append(RegistrationBatchResult(email=job.email, error=message))
            else:
                results.append(RegistrationBatchResult(email=job.email, context=context))
    completed = sum(result.context is not None and result.context.account.complete for result in results)
    logger.info("[account] 批量注册结束，数量={}，完整完成={}", len(results), completed)
    return results


if __name__ == "__main__":
    REGION = "tw"  # 可选 id / br / tw / th / vn，初始化成功后自动接码并注册、登录。
    EMAIL = ""  # 留空按域名随机生成；填写时按填写的地址注册
    MAIL_DOMAIN = "example.org"
    MAIL_ENDPOINT = ""
    MAIL_TOKEN = ""
    PASSWORD = "Aa123456789@."
    OUTPUT_DIR = Path(__file__).with_name("registered")
    COUNT = 1  # 先单号验证；确认能落号后再改回批量
    MAX_WORKERS = 2  # 批量注册的最大并发数
    OPTIONS = RegistrationOptions(
        transport=local_transport(),
        mail_platform="json", mail_timeout=120,
        visit_homepage_after_login=True,
    )
    if COUNT < 1:
        raise ValueError("COUNT 必须大于等于 1")
    if COUNT > 1 and EMAIL.strip():
        raise ValueError("批量注册时请将 EMAIL 留空，避免重复注册同一邮箱")
    if COUNT == 1:
        EMAIL = EMAIL.strip() or f"{secrets.token_hex(5)}@{MAIL_DOMAIN}"
        MAIL_CODE = f"{MAIL_ENDPOINT}?email={quote(EMAIL, safe='@')}&token={MAIL_TOKEN}"
        main(email=EMAIL, mail_code=MAIL_CODE, password=PASSWORD, options=OPTIONS,
             output_dir=OUTPUT_DIR, region_code=REGION)
    else:
        jobs = []
        for _ in range(COUNT):
            email = f"{secrets.token_hex(5)}@{MAIL_DOMAIN}"
            mail_code = f"{MAIL_ENDPOINT}?email={quote(email, safe='@')}&token={MAIL_TOKEN}"
            jobs.append(RegistrationJob(email=email, mail_code=mail_code,
                                        password=PASSWORD, region_code=REGION))
        register_batch(jobs, options=OPTIONS, output_dir=OUTPUT_DIR, max_workers=MAX_WORKERS)
