"""登录后主页信息访问接口：个人主页账户信息 + 首页发现信息流，支持 418 挑战自动接 captcha 过码。"""
import hashlib
import json
import uuid

from loguru import logger

from account.captcha import extract_418_challenge, handle_418_captcha
from account.errors import RegistrationError
from account.response import apply_cookies, parse_response, record_step
from algorithm.app.signature.core import sign
from clients.tls.client import request
from device.apps.registry import AF_AC_CLI_ID_387, resolve_release_for_region
from device.endpoints.request_config import resolve_context_tls_kwargs
from device.environment.layout import build_signature_runtime
from device.pdp import compute_if_none_match
from device.signature_stats import record_signature_response, update_signature_stats
from logs.trace import trace, trace_response
from service.models.app.account.RegistrationContextModel import RegistrationContext
from service.models.app.signature.SignRequestModel import SignRequest

_TH_38640_AF_CLI_ID = AF_AC_CLI_ID_387


def _build_app_headers(
    context: RegistrationContext,
    url: str,
    step_name: str,
    *,
    body_text: str = "",
    include_csrf: bool = False,
) -> tuple[dict[str, str], dict[str, str]]:
    ac = context.app
    runtime = build_signature_runtime(ac.environment.session)
    update_signature_stats(ac, step_name, runtime.seconds)
    req_id = f"{uuid.uuid4()}.{max(1, int(ac.collect.signature_count))}"
    ac.headers.client_request_id = req_id
    etag_src = body_text or (url.split("?", 1)[1] if "?" in url else "")
    etag = compute_if_none_match(etag_src) if etag_src else ("55b03-" + hashlib.md5(b"no-cache").hexdigest())
    headers = {key: value for key, value in ac.headers.model_dump(by_alias=True).items() if value}
    headers.update({
        "host": ac.region.mall_host,
        "referer": f"https://{ac.region.mall_host}/",
        "accept": "application/json",
        "accept-encoding": "gzip",
        "user-agent": (
            f"Android app Shopee appver={ac.region.app_version} app_type=1 "
            f"platform=native_android os_ver={ac.environment.rom.android_api}"
        ),
        "x-api-source": "rn",
        "x-shopee-language": ac.region.lang,
        "x-shopee-client-timezone": ac.headers.client_timezone,
        "client-request-id": req_id,
        "if-none-match-": etag,
        "shopee_http_dns_mode": "1",
        "cache-control": "no-cache, no-store",
    })
    af_ac_cli_id = resolve_release_for_region(ac.region).af_ac_cli_id
    if af_ac_cli_id:
        headers["af-ac-cli-id"] = af_ac_cli_id
    if body_text:
        headers["content-type"] = "application/json; charset=utf-8"
    if include_csrf and ac.headers.x_csrftoken:
        headers["x-csrftoken"] = ac.headers.x_csrftoken
    headers.update(sign(SignRequest(
        url=url,
        body=body_text,
        device=ac.algorithm,
        runtime=runtime,
        request_config=ac.server.request_config,
    )))
    cookies = {key: value for key, value in ac.cookie.model_dump().items() if value}
    return headers, cookies


def get_account_info(context: RegistrationContext):
    """访问个人主页基础信息（/api/v4/account/basic/get_account_info）。"""
    ac = context.app
    url = f"https://{ac.region.mall_host}/api/v4/account/basic/get_account_info"
    headers, cookies = _build_app_headers(context, url, "get_account_info")
    logger.info("[account_info] GET {}，签名计数={}", url, ac.algorithm.request_count_7)
    trace(f"[account_info] GET {url}")
    response = request(
        "GET",
        url,
        headers=headers,
        cookies=cookies,
        proxy=context.options.transport.http_proxy or None,
        timeout=context.options.transport.http_timeout[1],
        **resolve_context_tls_kwargs(ac, fallback_transport=context.options.transport),
    )
    record_signature_response(ac, "get_account_info")
    trace_response("get_account_info", response.status_code, url, getattr(response, "text", ""), success_limit=800)
    return response


def get_daily_discover(context: RegistrationContext, *, offset: int = 0, limit: int = 20):
    """访问首页每日发现主页信息流（/api/v4/homepage/get_daily_discover，对齐 HAR Entry 1056）。"""
    ac = context.app
    url = f"https://{ac.region.mall_host}/api/v4/homepage/get_daily_discover"
    try:
        perm98 = int(ac.fingerprint.field_98 or "0")
    except ValueError:
        perm98 = 0
    net_label = "wifi" if ((ac.fingerprint.field_54 == "wlan0") or bool(perm98 & 4)) else "cellular"
    payload = {
        "bundle": "daily_discover_main",
        "limit": limit,
        "experiment_toggle": False,
        "treatment_group": "",
        "longitude": "",
        "latitude": "",
        "city": "",
        "district": "",
        "division_info_list": "[]",
        "tms_session_id": ac.environment.session.session_uuid,
        "need_dynamic_translation": True,
        "offset": offset,
        "layout_track_id": "",
        "friend_visible": 0,
        "network": net_label,
        "user_real_time_behaviours": [],
        "view_session_id": str(ac.environment.session.collect_ms),
        "has_migoo_btb": False,
    }
    raw = json.dumps(payload, separators=(",", ":"))
    headers, cookies = _build_app_headers(
        context, url, "get_daily_discover", body_text=raw, include_csrf=True,
    )
    logger.info("[daily_discover] POST {}，签名计数={}", url, ac.algorithm.request_count_7)
    trace(f"[daily_discover] POST {url}")
    response = request(
        "POST",
        url,
        headers=headers,
        cookies=cookies,
        data=raw,
        proxy=context.options.transport.http_proxy or None,
        timeout=context.options.transport.http_timeout[1],
        **resolve_context_tls_kwargs(ac, fallback_transport=context.options.transport),
    )
    record_signature_response(ac, "get_daily_discover")
    trace_response("get_daily_discover", response.status_code, url, getattr(response, "text", ""), success_limit=800)
    return response


def _execute_with_captcha(
    context: RegistrationContext,
    step: str,
    sender,
    *,
    solve_challenge: bool,
    attempts: int | None,
    allow_empty_error: bool = True,
) -> tuple[dict, dict]:
    response = sender()
    apply_cookies(context, response)
    captcha_state = {"triggered": False, "solved": False}
    if getattr(response, "status_code", None) == 418:
        challenge = extract_418_challenge(response)
        captcha_state["triggered"] = True
        captcha_state["action"] = challenge.get("action")
        if solve_challenge and challenge.get("tracking_id"):
            logger.info("[{}] 命中 418 挑战，接入 captcha 过码获取 AC_CERT_D", step)
            gate = handle_418_captcha(context, response, step=step, attempts=attempts)
            captcha_state["solved"] = bool(gate.get("ok") and gate.get("x"))
            if captcha_state["solved"]:
                response = sender()
                apply_cookies(context, response)
            else:
                raise RegistrationError(step, "主页信息触发418验证且过码失败", {
                    "http": 418,
                    "stage": gate.get("stage"),
                    "error": gate.get("error"),
                })
        else:
            raise RegistrationError(step, "主页信息触发418风控拦截", {
                "http": 418,
                "action": challenge.get("action"),
                "error": challenge.get("error"),
            })
    data = parse_response(step, response, allow_empty_error=allow_empty_error)
    record_step(context, step, response)
    return data, captcha_state


def visit_homepage_info(
    context: RegistrationContext,
    *,
    include_daily_discover: bool = True,
    solve_challenge: bool = True,
    attempts: int | None = None,
) -> dict:
    """登录后访问主页信息（account_info + 可选 daily_discover），若出 418 验证则接入 captcha 过码并重试。"""
    account_data, account_captcha = _execute_with_captcha(
        context,
        "account_info",
        lambda: get_account_info(context),
        solve_challenge=solve_challenge,
        attempts=attempts,
        allow_empty_error=True,
    )
    ac_cert_d = getattr(context.app.cookie, "AC_CERT_D", "") or ""
    result = {
        "account_info": account_data,
        "account_captcha": account_captcha,
        "daily_discover": None,
        "discover_captcha": {"triggered": False, "solved": False},
        "ac_cert_d_len": len(ac_cert_d),
    }
    if include_daily_discover:
        discover_data, discover_captcha = _execute_with_captcha(
            context,
            "daily_discover",
            lambda: get_daily_discover(context),
            solve_challenge=solve_challenge,
            attempts=attempts,
            allow_empty_error=True,
        )
        result["daily_discover"] = discover_data
        result["discover_captcha"] = discover_captcha
        ac_cert_d = getattr(context.app.cookie, "AC_CERT_D", "") or ""
        result["ac_cert_d_len"] = len(ac_cert_d)
    context.account.steps["homepage_info"] = {
        "ok": True,
        "captcha_triggered": account_captcha["triggered"] or result["discover_captcha"]["triggered"],
        "captcha_solved": account_captcha["solved"] or result["discover_captcha"]["solved"],
        "ac_cert_d": bool(ac_cert_d),
    }
    logger.success(
        "[homepage_info] 主页信息访问完成：account_info=ok，daily_discover={}，AC_CERT_D长度={}",
        include_daily_discover,
        result["ac_cert_d_len"],
    )
    return result
