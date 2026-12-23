"""get_config：弹窗或没有 anti_bot_tracking_id 时，先取本次 tracking_id。"""
import json
import os
import secrets

from curl_cffi.requests import Response, Session

from captcha.steps.page import CaptchaPage
from captcha.utils.http import send, sign_headers
from captcha.utils.signers import Signer

URL_PATH = "/api/v4/anti_fraud/captcha/get_config"
# 已知 bundle 名称；允许名称不代表全部协议数据已经验证兼容。
# 相同 SDK 10420 也可能更换 config_type 和运动算法；运动算法按 generate.args 选择，
# config_type/a0/SAP 需要分别核对。环境变量只放行名称，不更新这些资源。
COMPATIBLE_BUNDLES = frozenset({
    "bundle.5a2382fb.js",   # SDK 10420，protocol/data 的基准
    "bundle.aabe2701.js",   # SDK 10420；当前 PC 已观察到五参数曲线
    "bundle.69831830.js",   # PC 路径也已实测；配置 SHA291ba7 对应独立 PC 编码表
    "bundle.870e141.js",    # H5/Mobile 新版 bundle；配置 SHA b8c0af79
})
_REQUEST_ID_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def _platform_name(page: CaptchaPage) -> str:
    return "pc" if page.mode == "web" else "mobile"


def _allowed_bundles() -> frozenset[str]:
    override = os.environ.get("SHOPEE_CAPTCHA_BUNDLE", "").strip()
    if override:
        name = override if override.startswith("bundle.") else f"bundle.{override}"
        return COMPATIBLE_BUNDLES | {name}
    return COMPATIBLE_BUNDLES


def build_body(page: CaptchaPage) -> str:
    request_id = "".join(secrets.choice(_REQUEST_ID_CHARS) for _ in range(32))
    payload = {
        "app_key": page.app_key,
        "scene": page.scene,
        "platform": _platform_name(page),
        "request_id": request_id,
    }
    if _platform_name(page) == "pc":
        payload["captcha_id"] = ""
    return json.dumps(payload, separators=(",", ":"))


def build_headers(signer: Signer, url: str, body: str) -> dict[str, str]:
    headers = {"accept": "application/json", "content-type": "application/json"}
    headers.update(sign_headers(signer, url, "POST", body))
    return headers


def get_config(session: Session, signer: Signer, page: CaptchaPage) -> Response:
    url = page.origin + URL_PATH
    body = build_body(page)
    return send(session, "POST", url, headers=build_headers(signer, url, body), data=body)


def read_tracking_id(response: Response, page: CaptchaPage) -> str:
    if response.status_code != 200:
        raise RuntimeError(f"get_config HTTP {response.status_code}")
    result = response.json()
    if result.get("error") not in (0, None):
        raise RuntimeError("get_config error=" + str(result["error"]))
    bundle_url = result.get("bundle_url", "")
    if bundle_url:
        actual = bundle_url.rstrip("/").rsplit("/", 1)[-1]
        allowed = _allowed_bundles()
        if actual not in allowed:
            raise RuntimeError(
                f"{_platform_name(page)} SDK bundle 未在兼容列表：actual={actual} "
                f"expected_one_of={sorted(allowed)}，"
                f"临时放行：SHOPEE_CAPTCHA_BUNDLE={actual}；"
                f"放行前需核对 config_type、a0、运动算法和 SAP；"
                f"sdkVersion 同为 10420 不保证全部兼容"
            )
    tracking_id = result.get("tracking_id")
    if not isinstance(tracking_id, str) or not tracking_id:
        raise RuntimeError("get_config 没有返回 tracking_id")
    return tracking_id
