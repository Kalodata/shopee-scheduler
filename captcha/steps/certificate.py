"""verify_signature：验证通过后换取凭证。"""
import json

from curl_cffi.requests import Response, Session

from captcha.steps.page import CaptchaPage
from captcha.utils.http import send, sign_headers
from captcha.utils.signers import Signer

URL_PATH = "/api/v4/anti_fraud/anti_crawler/verify_signature"


def build_body(page: CaptchaPage, captcha_signature: str, tracking_id: str) -> str:
    data = {
        "app_key": page.app_key,
        "captcha_signature": captcha_signature,
        "mfr_captcha_token": "",
        "scene": page.scene,
        "tracking_id": tracking_id,
    }
    return json.dumps(data, separators=(",", ":"))


def exchange_certificate(session: Session, signer: Signer, page: CaptchaPage,
                         captcha_signature: str,
                         tracking_id: str | None = None) -> Response:
    tracking_id = tracking_id or page.tracking_id
    url = page.origin + URL_PATH
    body = build_body(page, captcha_signature, tracking_id)
    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "X-API-SOURCE": "pc",
        "X-Requested-With": "XMLHttpRequest",
    }
    headers.update(sign_headers(signer, url, "POST", body))
    return send(session, "POST", url, headers=headers, data=body)


def read_certificate_token(response: Response) -> str | None:
    if response.status_code != 200:
        return None
    token = response.json().get("x")
    return token if token else None
