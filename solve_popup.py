# -*- coding: utf-8 -*-
"""PC 注册弹窗验证码：get_config → generate → 识别/轨迹 → verify_v2。

不修改原有文件，复用 generate / verify_v2 / traj_gen / recognize 等模块。
弹窗 URL 不带 anti_bot_tracking_id，需要先调 get_config 获取 tracking_id，
再把这个 tracking_id 贯穿 generate 和 verify 链路。

用法：
    python solve_popup.py

    或在其他脚本中：
    from solve_popup import solve_popup_captcha
    sig = solve_popup_captcha(popup_url, proxy=PROXY, cookies=COOKIES)
"""
import json
import pathlib
import secrets
import sys
import time
from urllib.parse import urlparse, parse_qs

_HERE = pathlib.Path(__file__).resolve().parent
_ROOT = _HERE.parent
for _p in (str(_ROOT), str(_HERE)):
    if _p in sys.path:
        sys.path.remove(_p)
    sys.path.insert(0, _p)

import requests as _req
from generate import (
    cryptojs_encrypt, decrypt_cryptojs, PASSPHRASE, CONFIG_TYPE,
    SAP_URL, SAP_HEADERS, _SZ_SDK_VERSION, _DEFAULT_SZ_FINGERPRINT,
)
from traj_gen import gen_traj, to_a0_keyframes
from recognize import load_model, recognize_captcha
import distance
from utils import base64_to_image

IMG_DIR = _HERE / "img"
_model = None


def _get_model():
    global _model
    if _model is None:
        _model = load_model(str(_HERE / "captcha" / "models" / "type5" / "model.pt"))
    return _model


def _make_session():
    try:
        import warnings
        warnings.filterwarnings("ignore")
        from curl_cffi import requests as creq
        return creq.Session()
    except ImportError:
        import urllib3
        urllib3.disable_warnings()
        return _req.Session()


def _session_kw() -> dict:
    try:
        from curl_cffi.requests import Session  # noqa: F401
        return dict(verify=False, impersonate="chrome")
    except ImportError:
        return dict(verify=False)


def _gen_sap(sign_url, method="GET", body="string"):
    resp = _req.post(SAP_URL, headers=SAP_HEADERS,
                     json={"url": sign_url, "method": method, "body": body}, timeout=10)
    d = resp.json()["data"]
    return {"x-sap-ri": d["x-sap-ri"], "x-sap-sec": d["x-sap-sec"]}


def _parse_popup_url(page_url: str):
    parsed = urlparse(page_url)
    q = parse_qs(parsed.query)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    app_key = (q.get("app_key") or [""])[0]
    scene = (q.get("scene") or [""])[0]
    if not app_key or not scene:
        raise ValueError("URL 必须包含 app_key 和 scene")
    tracking_id = (q.get("anti_bot_tracking_id") or [""])[0]
    return origin, app_key, scene, tracking_id


# ━━━ 1) get_config：获取 tracking_id ━━━

def get_config(origin, app_key, scene, session=None, proxy="", signer=None):
    url = f"{origin}/api/v4/anti_fraud/captcha/get_config"
    request_id = "".join(
        secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        for _ in range(32)
    )
    suffix = app_key.rsplit(".", 1)[-1].upper()
    platform = "pc" if suffix == "PC" else "mobile"
    payload = {
        "app_key": app_key, "scene": scene,
        "platform": platform, "request_id": request_id,
    }
    if platform == "pc":
        payload["captcha_id"] = ""

    body = json.dumps(payload, separators=(",", ":"))
    headers = {"accept": "application/json", "content-type": "application/json"}
    if signer is not None:
        headers.update(signer.sign(url, "POST", body))
    else:
        headers.update(_gen_sap(url, method="POST", body=body))

    proxies = {"https": proxy, "http": proxy} if proxy else None
    kw = _session_kw()
    if session is None:
        session = _req
    resp = session.post(url, headers=headers, data=body, proxies=proxies, **kw)
    result = resp.json()
    if result.get("error") not in (0, None):
        raise RuntimeError(f"get_config error={result['error']}")
    bundle_url = result.get("bundle_url", "")
    if bundle_url and not bundle_url.endswith(f"/{platform}/bundle.5a2382fb.js"):
        raise RuntimeError(f"{platform} SDK 版本已变化，需要更新 protocol/data")
    tracking_id = result.get("tracking_id")
    if not isinstance(tracking_id, str) or not tracking_id:
        raise RuntimeError("get_config 没有返回 tracking_id")
    return tracking_id


# ━━━ 2) generate：用 get_config 拿到的 tracking_id 构造请求 ━━━

def _popup_generate(page_url, tracking_id, session, proxy="", signer=None):
    origin, app_key, scene, _ = _parse_popup_url(page_url)
    plain = {
        "app_key": app_key,
        "scene": scene,
        "image_version": 0,
        "captcha_extra_info": {"tracking_id": tracking_id},
        "config_type": CONFIG_TYPE,
    }
    enc = cryptojs_encrypt(json.dumps(plain, separators=(",", ":")))
    body = json.dumps({"encrypted_data": enc}, separators=(",", ":"))

    target_url = f"{origin}/api/v4/anti_fraud/captcha/generate"
    headers = {"accept": "application/json", "content-type": "application/json"}
    if signer is not None:
        headers.update(signer.sign(target_url, "POST", body))
    else:
        headers.update(_gen_sap(target_url, method="POST", body=body))

    proxies = {"https": proxy, "http": proxy} if proxy else None
    kw = _session_kw()
    resp = session.post(target_url, headers=headers, data=body, proxies=proxies, **kw)

    raw_text = resp.text
    out = json.loads(raw_text)
    if out.get("error"):
        raise RuntimeError(f"generate error={out['error']}: {out}")
    data = json.loads(decrypt_cryptojs(out["encrypted_data"], PASSPHRASE))
    if data.get("error") not in (0, None):
        raise RuntimeError(f"generate 内层 error={data.get('error')}: {data}")
    return data["data"], raw_text


# ━━━ 3) verify：用 verify_new 的 build_submission 构建 a0，E:\verify 的 SAP 发请求 ━━━

# ━━━ verify_new 的 a0 + PureSigner ━━━

_VERIFY_NEW_DIR = pathlib.Path("E:/verify_new")
_PURE_SIGNER_DIR = pathlib.Path("E:/verify(1)/verify")
_vn_loaded = False
_vn_build_submission = None
_vn_decrypt_text = None
_PureSigner = None


def _load_verify_new():
    """按需加载 verify_new 的 build_submission 和 PureSigner。"""
    global _vn_loaded, _vn_build_submission, _vn_decrypt_text, _PureSigner
    if _vn_loaded:
        return
    vn = str(_VERIFY_NEW_DIR)
    ps = str(_PURE_SIGNER_DIR)
    if vn not in sys.path:
        sys.path.insert(0, vn)
    if ps not in sys.path:
        sys.path.insert(0, ps)
    from submit_captcha import build_submission, decrypt_text
    from pure_signer import PureSigner
    _vn_build_submission = build_submission
    _vn_decrypt_text = decrypt_text
    _PureSigner = PureSigner
    _vn_loaded = True


def _popup_verify(page_url, tracking_id, signer, session, captcha_id, keyframes,
                  proxy="", base_ts=None, captcha_type=5):
    """用 verify_new 的 a0 + PureSigner 签名提交 verify_v2。"""
    _load_verify_new()
    origin, _, _, _ = _parse_popup_url(page_url)
    target_url = f"{origin}/api/v4/anti_fraud/captcha/verify_v2"
    proxies = {"https": proxy, "http": proxy} if proxy else None

    config_type = (_HERE / "core" / "data" / "config_type_current.bin").read_bytes()
    body, resp_key, details = _vn_build_submission(
        page_url, captcha_id, captcha_type, keyframes, base_ts,
        config_type=config_type, tracking_id=tracking_id)

    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "x-sz-sdk-version": "1.12.45",
        "af-ac-enc-dat": secrets.token_hex(8),
        "af-ac-enc-sz-token": _DEFAULT_SZ_FINGERPRINT,
    }
    headers.update(signer.sign(target_url, "POST", body))

    kw = _session_kw()
    vr = session.post(target_url, headers=headers, data=body, proxies=proxies, **kw)

    result = {"ok": False, "error": None, "http": vr.status_code, "raw": vr.text}
    if vr.status_code != 200:
        result["error"] = f"HTTP {vr.status_code}"
        return result

    outer = vr.json()
    if outer.get("error") not in (0, None):
        result["error"] = outer["error"]
        return result

    for value in outer.values():
        if isinstance(value, str) and value.startswith("U2FsdGVkX1"):
            decoded = json.loads(_vn_decrypt_text(value, resp_key))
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
    return result


# ━━━ 主流程 ━━━

def solve_popup_captcha(page_url: str, proxy: str = "", max_retry: int = 3,
                        cookies: dict = None) -> str | None:
    """PC 弹窗验证码全流程，返回 captcha_signature；失败返回 None。

    与 main.py 的 solve_captcha 区别：
    - 不需要 URL 中带 anti_bot_tracking_id
    - 自动调 get_config 获取 tracking_id
    - 成功后直接返回 captcha_signature（PC 弹窗不走换证）
    """
    origin, app_key, scene, url_tracking = _parse_popup_url(page_url)

    for attempt in range(1, max_retry + 1):
        print(f"\n{'='*50}")
        print(f"  第 {attempt}/{max_retry} 次尝试")
        print(f"{'='*50}")

        _load_verify_new()
        from protocol.a0_env import get_profile
        profile = get_profile(False)
        signer = _PureSigner(origin)

        sess = _make_session()
        sess.headers["User-Agent"] = profile.ua
        sess.headers["Accept-Language"] = profile.accept_language
        if cookies:
            hostname = urlparse(page_url).hostname
            for k, v in cookies.items():
                sess.cookies.set(k, v, domain=f".{hostname}")
        proxies = {"https": proxy, "http": proxy} if proxy else None

        # ── 1) get_config（如果 URL 没有 tracking_id）──
        tracking_id = url_tracking
        if not tracking_id:
            print("\n══ get_config ══")
            try:
                tracking_id = get_config(origin, app_key, scene,
                                         session=sess, proxy=proxy,
                                         signer=signer)
                print(f"  tracking_id={tracking_id[:30]}...")
            except Exception as e:
                print(f"  get_config 失败: {e}")
                continue

        # ── 2) generate ──
        print("\n══ generate ══")
        base_ts = int(time.time() * 1000)
        try:
            data, raw_resp = _popup_generate(page_url, tracking_id,
                                             session=sess, proxy=proxy,
                                             signer=signer)
        except RuntimeError as e:
            print(f"  generate 失败: {e}")
            continue
        except Exception as e:
            print(f"  generate 失败: {e}")
            continue

        captcha_id = data.get("captcha_id")
        ctype = int(data.get("captcha_type", 0))
        print(f"  captcha_id={captcha_id}  type={ctype}")

        if ctype not in (5, 10):
            print(f"  当前只处理 type==5/10，跳过 type={ctype}")
            return None

        body = data.get("captcha_body") or {}
        IMG_DIR.mkdir(exist_ok=True)
        for key, fname in (("bg_img", "bg.png"), ("puzzle_img", "puzzle.png")):
            b64 = body.get(key)
            if b64:
                base64_to_image(b64, str(IMG_DIR / fname))

        # ── 3) 查距离 ──
        print("\n══ 查距离 ══")
        bg_b64 = body.get("bg_img")
        if not bg_b64:
            print("  无 bg_img")
            continue

        if ctype == 5:
            prediction = recognize_captcha(_get_model(), data)
            if prediction is None:
                print("  模型推算失败，换图重试")
                continue
            dist = int(round(prediction["handle_distance"]))
            print(f"  [type5 模型] distance={dist}")
        else:
            dist = distance.get_distance(bg_b64, ctype)
            if dist is None:
                print("  未命中，换图重试")
                continue
            dist = int(round(dist))
            print(f"  [type{ctype} phash] distance={dist}")

        if dist < 0:
            print("  距离为负，换图重试")
            continue

        # ── 4) 生成轨迹 ──
        print("\n══ 生成轨迹 ══")
        pts = gen_traj(dist)
        ts_ms = int(time.time() * 1000)
        kf = to_a0_keyframes(pts, x0=484, y0=419, base_ts=ts_ms)
        print(f"  {len(kf)} 点  时长 {kf[-1][2] - kf[0][2]}ms")

        # ── 5) verify_v2 ──
        print("\n══ verify_v2 ══")
        res = _popup_verify(
            page_url=page_url,
            tracking_id=tracking_id,
            signer=signer,
            session=sess,
            captcha_id=captcha_id,
            keyframes=kf,
            proxy=proxy,
            base_ts=base_ts,
            captcha_type=ctype,
        )

        if res.get("decrypted"):
            print(f"  解密: {json.dumps(res['decrypted'])}")

        if not res.get("ok"):
            print(f"  verify 未通过: {res.get('error')}")
            continue

        dec = res.get("decrypted")
        sig = (dec.get("data") or {}).get("captcha_signature") if isinstance(dec, dict) else None
        if not sig:
            print("  无 captcha_signature")
            continue

        print(f"\n  成功! captcha_signature 长度={len(sig)}")
        return sig

    print(f"\n{max_retry} 次尝试均失败")
    return None


# ━━━ 直接运行 ━━━

if __name__ == "__main__":
    POPUP_URL = "https://shopee.co.id/verify/captcha/popup?app_key=User.PC&scene=signup_event"
    PROXY = "http://127.0.0.1:7897"
    COOKIES = {}

    result = solve_popup_captcha(POPUP_URL, proxy=PROXY, cookies=COOKIES)
    if result:
        print(f"\ncaptcha_signature: {result}")
    else:
        print("\n验证失败")
