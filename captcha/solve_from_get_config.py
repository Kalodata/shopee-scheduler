#!/usr/bin/env python3
"""独立流程：get_config 信息 -> generate -> 识别 -> verify_v2 -> 换证。

与 flow.solve 的区别：
  * 入口不是带 anti_bot_tracking_id 的页面 URL，而是 get_config 信息
    （GET_CONFIG_INFO 或现场调用 get_config 取 tracking_id）；
  * HTTP 传输使用 live 页面的 riskToken + cookie + sign_buyer SAP 签名
    （仓库内置的固定 SZ_FINGERPRINT 已过期，会返回 31600029）；
  * 协议/识别/轨迹/换证仍复用 captcha 项目模块。

运行前：VirtualBrowser 打开 shopee.vn 的 /verify/email 页面（留存有效 token）。
    python solve_from_get_config.py
"""
import json
import os
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, r"E:\dp\shopee_dp")
sys.path.insert(0, r"E:\dp\ruyitrace")

from login_builder import CDP  # noqa: E402

# ===== 配置 =====
ORIGIN = "https://shopee.vn"
APP_KEY = "Fraud.PC"
SCENE = "email_otp_fraud_ivs_login"
PROXY = "http://127.0.0.1:7897"
CDP_PORT = 9555
CDP_TARGET = "/verify/email"
SZ_SDK_VERSION = "1.12.47"

# 给一个 get_config 的信息：填 {"tracking_id": "...", "bundle_url": "..."} 可跳过 get_config；
# None = 现场调用 get_config。
GET_CONFIG_INFO = None
# 也可手工指定，不走 live 页面：
MANUAL_TOKEN = ""
MANUAL_COOKIES = {}
MANUAL_UA = ""
MANUAL_SAPID = ""

CONFIG_TYPE_PATH = HERE / "protocol" / "data" / "config_type_current.bin"
OUT_DIR = HERE / "out"
# None = 自动：只有 crawler 场景（Search.PC/Cart.PC + crawler_item）才走 verify_signature 换证；
# IVS/email 场景的凭证就是 verify_v2 返回的 captcha_signature。
EXCHANGE_CERT = None
# ================

from curl_cffi import requests as creq  # noqa: E402
from sign_buyer import generate_sec  # noqa: E402
from captcha import config  # noqa: E402
from captcha.flow import (prepare_profile, build_keyframes, build_dragdrop_state,
                          wait_for_keyframes)  # noqa: E402
from captcha.platforms import select_platform  # noqa: E402
from captcha.protocol.revisions import select_revision  # noqa: E402
from captcha.recognize import recognize, locate_piece  # noqa: E402
from captcha.steps.certificate import build_body as cert_body, read_certificate_token  # noqa: E402
from captcha.steps.generate import build_body as gen_body, read_captcha  # noqa: E402
from captcha.steps.page import CaptchaPage  # noqa: E402
from captcha.steps.verify import build_submission, read_verify_result  # noqa: E402
from captcha.utils.crypto_transport import encrypt_text  # noqa: E402


def live_identity() -> dict:
    if MANUAL_TOKEN:
        return {"token": MANUAL_TOKEN, "cookies": dict(MANUAL_COOKIES),
                "ua": MANUAL_UA or "Mozilla/5.0", "sapid": MANUAL_SAPID}
    cdp = CDP(port=CDP_PORT, target_url_part=CDP_TARGET)
    try:
        expr = """JSON.stringify({token:(localStorage.getItem('shopee_webUnique_ccd')||
          sessionStorage.getItem('shopee_webUnique_ccd')||'').replace(/^"|"$/g,''),
          cookie:document.cookie, ua:navigator.userAgent})"""
        live = json.loads(cdp.cmd("Runtime.evaluate", {"expression": expr, "returnByValue": True})["result"]["value"])
    finally:
        cdp.close()
    cookies = dict(p.split("=", 1) for p in live["cookie"].split("; ") if "=" in p)
    return {"token": live["token"], "cookies": cookies, "ua": live["ua"],
            "sapid": cookies.get("_sapid", "")}


def headers(ident: dict, path: str) -> dict:
    ri, sec = generate_sec(ts=int(time.time()), hostname=ORIGIN.split("//")[-1],
                           sapid=ident["sapid"], sz_token=ident["token"],
                           language="zh-CN", ip="103.151.172.36")
    return {
        "accept": "application/json", "content-type": "application/json",
        "x-sap-ri": ri, "x-sap-sec": sec,
        "x-sz-sdk-version": SZ_SDK_VERSION,
        "af-ac-enc-dat": os.urandom(8).hex(),
        "af-ac-enc-sz-token": ident["token"],
        "user-agent": ident["ua"], "origin": ORIGIN, "referer": ORIGIN + "/verify/email",
        "x-api-source": "pc", "x-requested-with": "XMLHttpRequest",
        "x-shopee-language": "en",
        "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty",
    }


def post(session, path, body, ident, timeout=30):
    return session.post(ORIGIN + path, data=body, headers=headers(ident, path),
                        timeout=timeout, proxies=session.proxies or None)


def fetch_get_config(session, ident) -> dict:
    request_id = "".join(secrets.choice(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(32))
    body = json.dumps({"app_key": APP_KEY, "scene": SCENE, "platform": "pc",
                       "request_id": request_id, "captcha_id": ""}, separators=(",", ":"))
    response = post(session, "/api/v4/anti_fraud/captcha/get_config", body, ident)
    payload = response.json()
    if payload.get("error") not in (0, None):
        raise RuntimeError(f"get_config rejected: {payload}")
    return payload


def main() -> dict:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    ident = live_identity()
    if not ident["token"] or not ident["sapid"]:
        raise SystemExit("no live riskToken / _sapid")

    session = creq.Session(impersonate="chrome136")
    session.cookies.update(ident["cookies"])
    if PROXY:
        session.proxies = {"http": PROXY, "https": PROXY}
    base_ts = int(time.time() * 1000)

    # 1) get_config 信息
    info = GET_CONFIG_INFO or fetch_get_config(session, ident)
    tracking_id = info.get("tracking_id")
    if not tracking_id:
        raise SystemExit(f"get_config info has no tracking_id: {info}")
    print("[1/5] get_config tracking_id:", tracking_id[:40], "... len", len(tracking_id))

    page_url = (f"{ORIGIN}/verify/captcha?anti_bot_tracking_id={quote(tracking_id, safe='')}"
                f"&app_key={APP_KEY}&scene={SCENE}&client_id=1&redirect_type=2")
    page = CaptchaPage(url=page_url, origin=ORIGIN, app_key=APP_KEY, scene=SCENE,
                       mode="web", tracking_id=tracking_id, is_popup=False)
    platform = select_platform(page)
    config_type = CONFIG_TYPE_PATH.read_bytes()
    profile = prepare_profile(platform, page)
    revision = select_revision(config_type, page.mode)
    print("[1/5] bundle/revision:", info.get("bundle_url", "").rsplit("/", 1)[-1], revision.name)

    # 2) generate
    plain = {"app_key": APP_KEY, "scene": SCENE, "image_version": 0,
             "captcha_extra_info": {"tracking_id": tracking_id},
             "config_type": config_type.decode("ascii")}
    gen_text = json.dumps(plain, separators=(",", ":"))
    gen_request = json.dumps({"encrypted_data": encrypt_text(gen_text)}, separators=(",", ":"))
    gen_response = post(session, "/api/v4/anti_fraud/captcha/generate", gen_request, ident)
    captcha = read_captcha(gen_response, tracking_id)
    captcha_type = captcha["captcha_type"]
    args = (captcha.get("captcha_body") or {}).get("args") or []
    print(f"[2/5] generate type={captcha_type} captcha_id={str(captcha['captcha_id'])[:32]}... args={args}")

    # 3) 识别 + 轨迹
    appear_ts = int(time.time() * 1000)
    target = distance = None
    if captcha_type == 11:
        target = locate_piece(captcha)
        if target is None:
            raise RuntimeError("type11 识别失败")
    else:
        distance = recognize(captcha, captcha_type)
        if distance is None:
            raise RuntimeError(f"type{captcha_type} 识别失败")
    print("[3/5] recognize:", {"distance": distance, "target": None if target is None else target.model_dump()})

    drag_drop = None
    if target is not None:
        keyframes, drag_drop = build_dragdrop_state(target, profile, revision.name, appear_ts)
        wait_for_keyframes(keyframes, end_timestamp=drag_drop.verify_timestamp)
    else:
        keyframes = build_keyframes(distance, profile, page.mode, protocol_revision=revision.name)
        wait_for_keyframes(keyframes)

    # 4) verify_v2
    submission = build_submission(
        page, captcha["captcha_id"], captcha_type, keyframes, base_ts,
        profile=profile, config_type=config_type, base_lead_ms=config.BASE_LEAD_MS,
        tracking_id=tracking_id, **(dict(drag_drop=drag_drop) if drag_drop else {}))
    verify_response = post(session, "/api/v4/anti_fraud/captcha/verify_v2", submission.body, ident)
    verification = read_verify_result(verify_response, captcha["captcha_id"], submission.decrypt_key)
    print(f"[4/5] verify http={verification['http']} ok={verification['ok']} "
          f"error={verification['error']} signature_len={len(verification['captcha_signature'] or '')}")
    if not verification["ok"]:
        result = {"ok": False, "stage": "verify", "verify": {
            k: verification.get(k) for k in ("http", "error", "ok", "raw")},
            "captcha_type": captcha_type, "tracking_id": tracking_id}
        (OUT_DIR / "solve_result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        return result

    # 5) 凭证：crawler 场景换 verify_signature -> x；IVS/email 场景 captcha_signature 即凭证
    signature = verification["captcha_signature"]
    should_exchange = (SCENE == "crawler_item") if EXCHANGE_CERT is None else bool(EXCHANGE_CERT)
    certificate = {"skipped": not should_exchange}
    token = None
    if should_exchange:
        cert_request = cert_body(page, signature, tracking_id)
        cert_response = post(session, "/api/v4/anti_fraud/anti_crawler/verify_signature", cert_request, ident)
        token = read_certificate_token(cert_response)
        certificate = {"http": cert_response.status_code, "raw": cert_response.text[:2000], "x_len": len(token or "")}
        print(f"[5/5] verify_signature http={cert_response.status_code} x_len={len(token or '')} "
              f"raw={cert_response.text[:200]}")
        if not token:
            print("[5/5] 换证未返回 x；回退为 captcha_signature 作为凭证")
    else:
        print("[5/5] IVS/email 场景：凭证 = captcha_signature")

    credential = token or signature
    result = {
        "ok": True,
        "credential_kind": "verify_signature.x" if token else "captcha_signature",
        "x": credential,
        "captcha_signature": signature,
        "captcha_type": captcha_type,
        "captcha_id": captcha["captcha_id"],
        "tracking_id": tracking_id,
        "distance": distance,
        "verify": {k: verification.get(k) for k in ("http", "error", "ok")},
        "certificate": certificate,
    }
    (OUT_DIR / "solve_result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    if credential:
        (OUT_DIR / "credential.txt").write_text(credential, encoding="utf-8")
    if token:
        (OUT_DIR / "AC_CERT_D.txt").write_text(token, encoding="utf-8")
    return result


if __name__ == "__main__":
    result = main()
    summary = {k: result.get(k) for k in ("ok", "stage", "error", "captcha_type", "captcha_id", "distance")}
    summary["x_len"] = len(result.get("x") or "")
    summary["x_head"] = (result.get("x") or "")[:40]
    print(json.dumps(summary, ensure_ascii=False, default=str)[:800])
    print("saved:", OUT_DIR / "solve_result.json")
