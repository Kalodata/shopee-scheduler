"""generate：获取并解密本次验证码。"""
import json

from curl_cffi.requests import Response, Session

from captcha.platforms.model import PlatformProfile
from captcha.steps.page import CaptchaPage
from captcha.utils.crypto_transport import decrypt_text, encrypt_text
from captcha.utils.http import risk_headers, send, sign_headers
from captcha.utils.signers import Signer

URL_PATH = "/api/v4/anti_fraud/captcha/generate"


def build_body(page: CaptchaPage, tracking_id: str, config_type: bytes) -> str:
    plain = {
        "app_key": page.app_key,
        "scene": page.scene,
        "image_version": 0,
        "captcha_extra_info": {"tracking_id": tracking_id},
        "config_type": config_type.decode("ascii"),
    }
    text = json.dumps(plain, separators=(",", ":"))
    return json.dumps({"encrypted_data": encrypt_text(text)}, separators=(",", ":"))


def build_headers(signer: Signer, url: str, body: str) -> dict[str, str]:
    headers = {"accept": "application/json", "content-type": "application/json"}
    headers.update(risk_headers())
    headers.update(sign_headers(signer, url, "POST", body))
    return headers


def generate(session: Session, signer: Signer, page: CaptchaPage, platform: PlatformProfile,
             tracking_id: str, *, config_type: bytes | None = None) -> Response:
    url = page.origin + URL_PATH
    if config_type is None:
        config_type = platform.config_type_path.read_bytes()
    body = build_body(page, tracking_id, config_type)
    return send(session, "POST", url, headers=build_headers(signer, url, body), data=body)


def read_captcha(response: Response, tracking_id: str) -> dict:
    if response.status_code != 200:
        raise RuntimeError(f"generate HTTP {response.status_code}")
    raw = response.json()
    if raw.get("error"):
        raise RuntimeError("generate error=" + str(raw["error"]))
    decoded = json.loads(decrypt_text(raw["encrypted_data"]))
    if decoded.get("error") not in (0, None):
        raise RuntimeError("generate 内层 error=" + str(decoded["error"]))
    captcha = decoded["data"]
    # 与响应里显示用的 tracking_id 分开，提交时复用同一次 get_config 的值。
    captcha["request_tracking_id"] = tracking_id
    return captcha
