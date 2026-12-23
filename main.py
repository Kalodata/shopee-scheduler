"""验证码统一入口。

默认走线上验证码接口 (/api/v1/shopee/captcha/solve)，统一维护题库与模型；
如需本地调试旧版模型，可设置环境变量 USE_ONLINE_CAPTCHA=0。
"""

import os
from urllib.parse import parse_qs, urlparse

import requests

USE_ONLINE_CAPTCHA = os.environ.get("USE_ONLINE_CAPTCHA", "1") == "1"
CAPTCHA_API_URL = os.environ.get(
    "CAPTCHA_API_URL",
    "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/captcha/solve",
)
CAPTCHA_API_TOKEN = os.environ.get("CAPTCHA_API_TOKEN", "Bearer shopee&10086")
CAPTCHA_IP_MODE = os.environ.get("CAPTCHA_IP_MODE", "random")

_HOST_COUNTRY_MAP = {
    "shopee.co.id": "ID",
    "shopee.co.th": "TH",
    "shopee.vn": "VN",
    "shopee.com.br": "BR",
    "shopee.com.my": "MY",
    "shopee.ph": "PH",
    "shopee.sg": "SG",
    "shopee.tw": "TW",
    "shopee.com.mx": "MX",
}


def _infer_country(host: str) -> str:
    h = (host or "").lower().split(":", 1)[0]
    for domain, cc in _HOST_COUNTRY_MAP.items():
        if h == domain or h.endswith("." + domain):
            return cc
    return "ID"


def _solve_captcha_online(
    page_url: str,
    proxy: str = "",
    cookies: dict | None = None,
    max_retry: int = 5,
    **kwargs,
):
    parsed = urlparse(page_url)
    qs = parse_qs(parsed.query)
    tracking_id = (qs.get("anti_bot_tracking_id") or [""])[0]
    if not tracking_id:
        return None

    country = (kwargs.get("country") or _infer_country(parsed.netloc)).upper()
    app_key = (qs.get("app_key") or [kwargs.get("app_key") or "Cart.PC"])[0]
    scene = (qs.get("scene") or [kwargs.get("scene") or "crawler_item"])[0]

    payload = {
        "country": country,
        "cookies": cookies if isinstance(cookies, dict) else {},
        "ip_mode": kwargs.get("ip_mode") or CAPTCHA_IP_MODE,
        "anti_bot_tracking_id": tracking_id,
        "app_key": app_key,
        "scene": scene,
        "max_retry": max_retry,
    }
    if proxy:
        payload["proxy"] = proxy

    try:
        resp = requests.post(
            CAPTCHA_API_URL,
            headers={
                "accept": "application/json",
                "Authorization": CAPTCHA_API_TOKEN,
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=90,
        )
        resp.raise_for_status()
        body = resp.json()
    except Exception:
        return None

    data = body.get("data") or {}
    if body.get("code") == 200 and isinstance(data, dict):
        updated_cks = data.get("cookies")
        if isinstance(cookies, dict) and isinstance(updated_cks, dict) and updated_cks:
            cookies.update({k: v for k, v in updated_cks.items() if k and v is not None})
        ac = data.get("AC_CERT_D")
        if isinstance(ac, str) and ac:
            if isinstance(cookies, dict):
                cookies["AC_CERT_D"] = ac
            return ac
    if isinstance(data, dict) and isinstance(data.get("captcha_type"), int):
        return int(data["captcha_type"])
    return None


def solve_captcha(page_url: str, proxy: str = "", cookies: dict | None = None, max_retry: int = 5, **kwargs):
    if USE_ONLINE_CAPTCHA:
        return _solve_captcha_online(page_url, proxy=proxy, cookies=cookies, max_retry=max_retry, **kwargs)
    from captcha.solve import solve_captcha as _local_solve_captcha
    return _local_solve_captcha(page_url, proxy=proxy, cookies=cookies, max_retry=max_retry, **kwargs)


def run(*args, **kwargs):
    from captcha.solve import run as _local_run
    return _local_run(*args, **kwargs)
