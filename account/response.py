from http.cookies import SimpleCookie

from account.errors import RegistrationError
from device.endpoints.request_config import sync_request_config
from logs.trace import trace_response
from service.models.app.account.RegistrationContextModel import RegistrationContext


def apply_cookies(context: RegistrationContext, response) -> None:
    sync_request_config(context.app, response)
    pending: dict[str, str] = {}
    for value in response.headers.get_all("Set-Cookie", []):
        jar = SimpleCookie()
        jar.load(value)
        for name, cookie in jar.items():
            # Shopee /api/v4/client/refresh 会同时下发 Domain=.shopee.co.th 的有效 SPC_DH
            # 与 Domain=mall.shopee.co.th; Max-Age=0 的清旧指令；忽略删旧指令避免把刚拿到的值清空。
            max_age = str(cookie.get("max-age") or "").strip()
            if max_age in ("0", "-1") or (not cookie.value and name in pending):
                continue
            pending[name] = cookie.value
    for name, value in pending.items():
        setattr(context.app.cookie, name, value)
    context.app.headers.x_csrftoken = context.app.cookie.csrftoken


def parse_response(step: str, response, *, allow_empty_error=False,
                   allow_missing_terms=False) -> dict:
    """解析并校验响应，返回 data；不修改 context。"""
    trace_response(step, getattr(response, "status_code", "?"),
                   getattr(response, "url", ""), getattr(response, "text", ""))
    try:
        payload = response.json()
    except ValueError as error:
        raise RegistrationError(step, "响应不是JSON", {"http": response.status_code}) from error
    if (allow_missing_terms and response.status_code == 404 and isinstance(payload, dict)
            and payload.get("error") == "error_not_found"):
        return {"need_tos_consent": False, "available": False}
    valid_error = (0, None) if allow_empty_error else (0,)
    if not isinstance(payload, dict) or response.status_code != 200 or payload.get("error") not in valid_error:
        raise RegistrationError(step, "接口返回失败", {
            "http": response.status_code,
            "error": payload.get("error") if isinstance(payload, dict) else None,
        })
    data = payload.get("data") or {}
    if not isinstance(data, dict):
        raise RegistrationError(step, "响应data不是对象")
    return data


def record_step(context: RegistrationContext, step: str, response) -> None:
    context.account.steps[step] = {"ok": True, "http": response.status_code}


def response_data(context: RegistrationContext, response, step: str, *, allow_empty_error=False,
                  allow_missing_terms=False) -> dict:
    """verify_email 尚未迁移：解析后同步 Cookie 和步骤状态。"""
    apply_cookies(context, response)
    data = parse_response(step, response, allow_empty_error=allow_empty_error,
                          allow_missing_terms=allow_missing_terms)
    if allow_missing_terms and response.status_code == 404:
        context.account.steps[step] = {"ok": True, "http": 404, "available": False}
    else:
        record_step(context, step, response)
    return data
