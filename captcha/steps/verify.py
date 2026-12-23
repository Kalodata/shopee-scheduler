"""verify_v2：构建 security_data 并提交；响应解析与请求发送分开。"""
import json
import secrets
from dataclasses import dataclass

from curl_cffi.requests import Response, Session

from captcha.protocol.a0 import Session as A0Session
from captcha.protocol.a0 import build as build_a0
from captcha.protocol.envelope import build as build_envelope
from captcha.protocol.revisions import select_revision
from captcha.protocol.pc_current import get_spec
from captcha.steps.page import CaptchaPage
from captcha.utils.crypto_transport import decrypt_text
from captcha.utils.http import risk_headers, send, sign_headers
from captcha.utils.signers import Signer

URL_PATH = "/api/v4/anti_fraud/captcha/verify_v2"
_KEY_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789"


@dataclass(frozen=True)
class VerifySubmission:
    """一次 verify 提交的请求体、响应解密 key 和诊断字段。"""

    body: str
    decrypt_key: str
    details: dict


def build_events(keyframes: list) -> list[dict]:
    """纯 HTTP 流程没有浏览器原始事件，沿用已验证版本的合成观测。"""
    events = []
    for index in range(len(keyframes)):
        event_type = "mousemove"
        if index == 0:
            event_type = "mousedown"
        elif index == len(keyframes) - 1:
            event_type = "mouseup"
        events.append({"type": event_type, "isTrusted": True})
    return events


def build_submission(page: CaptchaPage, captcha_id: str, captcha_type: int, keyframes: list,
                     base_ts: int | None = None, profile=None, config_type: bytes | None = None,
                     base_lead_ms: int = 7000,
                     tracking_id: str | None = None, drag_drop=None) -> VerifySubmission:
    if tracking_id is None:
        tracking_id = page.tracking_id
    if not tracking_id:
        raise ValueError("提交缺少 tracking_id；请使用 get_config 返回的值")
    if base_ts is None:
        base_ts = keyframes[0][2] - base_lead_ms
    if config_type is None:
        raise ValueError("config_type 不能为空")
    revision = select_revision(config_type, page.mode)
    if revision.pc_spec is not None:
        tid_suffix = get_spec(revision.name)['suffixes']['TrackingId']
    elif revision.name == "h5_870e141":
        tid_suffix = "go"
    elif page.mode == "h5":
        tid_suffix = "yq"
    else:
        tid_suffix = "el"

    appear_time = drag_drop.appear_timestamp if drag_drop is not None else keyframes[0][2]-1000
    end_time = drag_drop.verify_timestamp if drag_drop is not None else keyframes[-1][2]
    collection_times = [appear_time // 1000 * 1000, -(-end_time // 1000) * 1000]
    observed_events=build_events(keyframes)
    if drag_drop is not None:
        # 原生26个拖动关键帧之外，收集器另见hover/移开/移到按钮/按钮按下。
        observed_events=[{'type':'mousemove','isTrusted':True}]+observed_events+[
            {'type':'mousemove','isTrusted':True},{'type':'mousemove','isTrusted':True},
            {'type':'mousedown','isTrusted':True}]
    session = A0Session(
        url=page.url,
        tid=tracking_id + tid_suffix,
        cid=captcha_id,
        keyframes=keyframes,
        captcha_type=captcha_type,
        base_ts=base_ts,
        observed_mouse_events=observed_events,
        environment_counts=None if revision.pc_spec is not None else {"window": 168, "isolated_window": 146},
        collection_timestamps=collection_times,
        client_mode=page.mode,
        protocol_revision=revision.name,
        drag_drop=drag_drop,
    )
    a0 = build_a0(session, strict=False, profile=profile)

    aes_key = "".join(secrets.choice(_KEY_CHARS) for _ in range(16))
    random_string = "".join(secrets.choice(_KEY_CHARS) for _ in range(secrets.randbelow(5) + 8))
    envelope = build_envelope(a0, config_type, aes_key, random_string)
    body = json.dumps({"security_data": envelope["security_data"]}, separators=(",", ":"))
    details = {
        "a0_hex": a0.hex(),
        "a0_len": len(a0),
        "security_data_len": len(envelope["security_data"]),
        "base_ts": base_ts,
        "protocol_revision": revision.name,
        "device": None if profile is None else {
            "platform": profile.platform_name,
            "ua": profile.ua,
            "screen": [profile.screen_width, profile.screen_height],
            "timezone": profile.timezone,
        },
        "observations": {
            "time_origin": "default(builder: base-2500ms)",
            "observed_mouse_events": "synthetic(type11 drag/hover/verify)" if drag_drop is not None else "synthetic(from keyframes)",
            "environment_counts": "current PC SDK baseline" if revision.pc_spec is not None else "default(168/146)",
            "collection_timestamps": "derived(from keyframes)",
            "fps_samples": "synthetic(histogram in builder)",
        },
    }
    return VerifySubmission(body=body, decrypt_key=envelope["decrypt_key"], details=details)


def send_verify(session: Session, signer: Signer, page: CaptchaPage, body: str) -> Response:
    """只发送 verify，返回原始响应；结果解析见 read_verify_result。"""
    url = page.origin + URL_PATH
    headers = {"accept": "application/json", "content-type": "application/json"}
    headers.update(risk_headers())
    headers.update(sign_headers(signer, url, "POST", body))
    return send(session, "POST", url, headers=headers, data=body, raise_for_status=False)


def read_verify_result(response: Response, captcha_id: str, decrypt_key: str) -> dict:
    """解析 verify 原始响应：HTTP、明文、错误码和 captcha_signature。"""
    result = {
        "http": response.status_code,
        "raw": response.text,
        "ok": False,
        "error": None,
        "captcha_signature": None,
    }
    if response.status_code != 200:
        result["error"] = "HTTP " + str(response.status_code)
        return result
    outer = response.json()
    if outer.get("error") not in (0, None):
        result["error"] = outer["error"]
        return result

    for value in outer.values():
        if isinstance(value, str) and value.startswith("U2FsdGVkX1"):
            decoded = json.loads(decrypt_text(value, decrypt_key))
            result["decrypted"] = decoded
            data = decoded.get("data") or {}
            result["error"] = decoded.get("error_code")
            result["ok"] = (
                decoded.get("error_code") == 0
                and data.get("captcha_id") == captcha_id
                and bool(data.get("captcha_signature"))
            )
            if result["ok"]:
                result["captcha_signature"] = data["captcha_signature"]
            break
    if "decrypted" not in result:
        result["error"] = "verify 响应没有可解密的数据"
    return result
