from urllib.parse import urlencode

from loguru import logger

from account.errors import RegistrationError
from captcha.flow import solve
from captcha.platforms.regions import build_page_url
from service.models.app.account.RegistrationContextModel import RegistrationContext
from service.models.app.device.AppContextModel import AppContext


def read_challenge_payload(body: dict | None) -> dict:
    """解析 Shopee 418 挑战响应中的动作码、验证类型与 anti_bot_tracking_id。"""
    payload = body if isinstance(body, dict) else {}
    challenge = payload.get("6") or {}
    tracking_id = challenge.get("0") or None if isinstance(challenge, dict) else None
    return {
        "action": payload.get("0"),
        "challenge_type": payload.get("4"),
        "error": payload.get("error"),
        "tracking_id": tracking_id,
    }


def extract_418_challenge(response) -> dict:
    """从 HTTP 响应提取 418 验证挑战；非挑战或无法解析时 tracking_id 为 None。"""
    try:
        body = response.json() if response is not None else {}
    except Exception:
        body = {}
    info = read_challenge_payload(body)
    info["http"] = getattr(response, "status_code", None)
    return info


def build_challenge_url(ac: AppContext, tracking_id: str) -> str:
    """根据设备上下文地区与本次 anti_bot_tracking_id 拼出验证码页面 URL。"""
    if not tracking_id:
        raise ValueError("anti_bot_tracking_id 不能为空")
    url = build_page_url(tracking_id, ac.region.code)
    logger.info("[captcha] 验证码页面 {}…（region={}）", url[:110], ac.region.code)
    return url


def solve_challenge_certificate(
    ac: AppContext,
    tracking_id: str,
    *,
    attempts: int = 3,
    detail: bool = False,
    sign_engine: str = "pure",
) -> dict:
    """调用 captcha 项目过滑块并换取 AC_CERT_D，成功后回填到 ac.cookie.AC_CERT_D。"""
    url = build_challenge_url(ac, tracking_id)
    result = {"ok": False, "x": None, "stage": "generate", "error": "未执行"}
    for attempt in range(1, attempts + 1):
        logger.info("[captcha] 过验证码，第{}/{}次", attempt, attempts)
        try:
            result = solve(
                url,
                proxy=ac.transport.http_proxy or "",
                cookies={k: v for k, v in ac.cookie.model_dump().items() if v},
                sign_engine=sign_engine,
                exchange_certificate_after_verify=True,
                detail=detail,
            )
        except Exception as error:
            message = f"{type(error).__name__}: {error}"
            logger.warning("[captcha] 第{}次异常：{}", attempt, message)
            result = {"ok": False, "x": None, "stage": "generate", "error": message}
            continue
        if result.get("ok") and result.get("x"):
            break
        logger.warning(
            "[captcha] 第{}次未通过：stage={}，error={}",
            attempt,
            result.get("stage"),
            result.get("error"),
        )
        if result.get("stage") == "verify":
            # verify 已提交；同一 tracking_id 之后不会再过，换 id 才有意义。
            break
    if result.get("ok") and result.get("x"):
        token = result["x"]
        ac.cookie.AC_CERT_D = token
        logger.success("[captcha] 已取得 AC_CERT_D，长度={}，已回填 Cookie", len(token))
    return result


def handle_418_captcha(
    context: RegistrationContext,
    response,
    *,
    step: str = "homepage_info",
    attempts: int | None = None,
) -> dict:
    """识别业务接口 418 挑战并接入 captcha 项目过码，回填 AC_CERT_D。"""
    info = extract_418_challenge(response)
    tracking_id = info.get("tracking_id")
    if info.get("http") != 418:
        return {"triggered": False, "ok": True, **info}
    if not tracking_id:
        context.account.steps[f"{step}_captcha"] = {
            "ok": False,
            "http": 418,
            "action": info.get("action"),
            "error": info.get("error"),
        }
        return {"triggered": True, "ok": False, "error": "418响应未包含tracking_id", **info}

    retry_limit = attempts or context.options.captcha_gate_attempts
    res = solve_challenge_certificate(context.app, tracking_id, attempts=retry_limit)
    ok = bool(res.get("ok") and res.get("x"))
    context.account.steps[f"{step}_captcha"] = {
        "ok": ok,
        "http": 418,
        "stage": res.get("stage"),
        "error": res.get("error"),
        "cert_len": len(getattr(context.app.cookie, "AC_CERT_D", "") or ""),
    }
    return {"triggered": True, **res, "action": info.get("action"), "tracking_id": tracking_id}


def solve_captcha(context: RegistrationContext):
    query = urlencode({"__mobile__": "1", "app_key": context.otp.app_key, "scene": context.otp.scene})
    url = f"https://{context.app.region.web_host}/verify/captcha/popup?{query}"
    for attempt in range(1, context.options.captcha_attempts + 1):
        logger.info("[captcha] 人机验证，第{}/{}次", attempt, context.options.captcha_attempts)
        result = solve(url, proxy=context.options.transport.http_proxy,
                       cookies=context.app.cookie.model_dump(), sign_engine="pure",
                       exchange_certificate_after_verify=False)
        if result.get("ok") and result.get("x"):
            context.otp.captcha_signature = result["x"]
            context.account.steps["captcha"] = {"ok": True}
            logger.success("[captcha] 已取得captcha_signature")
            return
        logger.warning("[captcha] 未通过：stage={}，error={}", result.get("stage"), result.get("error"))
    raise RegistrationError("captcha", "人机验证未通过")
