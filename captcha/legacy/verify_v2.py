# -*- coding: utf-8 -*-
"""Shopee verify_v2 提交 —— 结构化 a0 builder（bundle 5a2382fb / SDK 10420）。

a0 不再用"真实模板 + 手写各 tag 覆盖"，而是按序列化器模型逐记录生成：
  core/a0_structured_5a2382fb.py —— 结构表 + 环境表 + 会话现算
envelope：core/envelope.py —— header(36B) + config_type + randomStr + RSA(128) + AES payload

纯 HTTP 业务流测不到浏览器侧的 5 项原始观测（time_origin / 原始鼠标事件 /
主窗口与隔离窗口键数 / 两次 Date 采集时刻 / 10 个原始 RAF）。它们支持两种来源：
  1) 调用方传入实测值 → 按 strict=True 构建；
  2) 未传 → 用本文件的文档化默认值（strict=False），结果里 observations
     逐项标注来源，不会把默认值伪装成实测值。
"""
import base64
import hashlib
import json
import secrets
import time
from urllib.parse import urlparse, parse_qs

import requests as _req

from .core.a0_structured_5a2382fb import Session as A0Session, build as build_a0
from .core import envelope as E

DEFAULT_BASE_LEAD_MS = 7000
DEFAULT_ENV_COUNTS = {"window": 168, "isolated_window": 146}

SAP_URL = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/sign/sap"
SAP_HEADERS = {"accept": "*/*", "Authorization": "Bearer c9dd75e90df94919a91a5a6bf712c8c1", "Content-Type": "application/json"}

# 设备指纹（对齐真实浏览器请求）—— verify_v2 需携带，缺失会被风控拒绝。
_SZ_SDK_VERSION = "1.12.46"
_DEFAULT_SZ_FINGERPRINT = (
    "0PIReKSfLBhpUK081qovWw==|"
    "aulbUPuJ+H7Iim57q5rDc+fxuV+qjzbGyxJbE7xjjxmi74HNUhw7aUggBBMSqPgVBKtDqrnqnvF3EfU=|"
    "5v/267N/QNuZNnEh|08|3"
)


def _origin_of(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def _gen_sap(sign_url, method="GET", body="string"):
    resp = _req.post(SAP_URL, headers=SAP_HEADERS, json={"url": sign_url, "method": method, "body": body}, timeout=10)
    try:
        d = resp.json()["data"]
    except (ValueError, KeyError):
        raise RuntimeError(f"sap签名返回异常: status={resp.status_code} body={resp.text[:200]}")
    return {"x-sap-ri": d["x-sap-ri"], "x-sap-sec": d["x-sap-sec"]}


def _session_kw() -> dict:
    try:
        from curl_cffi.requests import Session  # noqa: F401
        return dict(verify=False, impersonate="chrome")
    except ImportError:
        return dict(verify=False)


def _decrypt(data_b64: str, passphrase: str):
    raw = base64.b64decode(data_b64 + "=" * (-len(data_b64) % 4))
    if raw[:8] != b"Salted__":
        return None
    salt, ct = raw[8:16], raw[16:]
    from Crypto.Cipher import AES
    d, prev = b"", b""
    while len(d) < 48:
        prev = hashlib.md5(prev + passphrase.encode() + salt).digest()
        d += prev
    pt = AES.new(d[:32], AES.MODE_CBC, d[32:48]).decrypt(ct)
    pad = pt[-1]
    return pt[:-pad] if 1 <= pad <= 16 and pt.endswith(bytes([pad]) * pad) else pt


def _synth_events(keyframes) -> list:
    """业务流不派发真实事件；按本次轨迹点合成同构事件序列（供 07ed 受信任计数）。"""
    n = len(keyframes)
    return [{"type": "mousedown" if i == 0 else ("mouseup" if i == n - 1 else "mousemove"),
             "isTrusted": True} for i in range(n)]


def _resolve_observations(keyframes, *, time_origin, observed_mouse_events,
                          environment_counts, collection_timestamps, fps_samples):
    """返回 (观测 dict, 来源标注)。未传入的项用文档化默认值并标 synthetic。"""
    t_start, t_end = keyframes[0][2], keyframes[-1][2]
    obs, source = {}, {}

    if time_origin is not None:
        obs["time_origin"], source["time_origin"] = time_origin, "provided"
    else:
        source["time_origin"] = "default(builder: base-2500ms)"

    if observed_mouse_events is not None:
        obs["observed_mouse_events"], source["observed_mouse_events"] = observed_mouse_events, "provided"
    else:
        obs["observed_mouse_events"] = _synth_events(keyframes)
        source["observed_mouse_events"] = "synthetic(from keyframes)"

    if environment_counts is not None:
        obs["environment_counts"], source["environment_counts"] = environment_counts, "provided"
    else:
        obs["environment_counts"] = dict(DEFAULT_ENV_COUNTS)
        source["environment_counts"] = "default(168/146)"

    if collection_timestamps is not None:
        obs["collection_timestamps"], source["collection_timestamps"] = collection_timestamps, "provided"
    else:
        # 两次环境采集时刻：captcha 出现时刻向下取整秒、mouseup 向上取整秒。
        # 与两份框架验收产物逐毫秒吻合（Date.toString 只到秒）。
        cs = t_start - 1000
        obs["collection_timestamps"] = [cs // 1000 * 1000, -(-t_end // 1000) * 1000]
        source["collection_timestamps"] = "derived(from keyframes)"

    if fps_samples is not None:
        obs["fps_samples"], source["fps_samples"] = fps_samples, "provided"
    else:
        obs["fps_samples"] = None
        source["fps_samples"] = "synthetic(histogram in builder)"

    return obs, source


def verify(
    page_url: str,
    session,
    captcha_id: str,
    keyframes: list,
    captcha_body: dict = None,
    proxy: str = "",
    *,
    base_ts: int = None,
    refresh_num: int = 0,
    nonce: int = None,
    captcha_type: int = 10,
    sz_fingerprint: str = None,
    time_origin=None,
    observed_mouse_events=None,
    environment_counts=None,
    collection_timestamps=None,
    fps_samples=None,
) -> dict:
    """提交 verify_v2。

    参数:
        page_url:    完整页面 URL（含 anti_bot_tracking_id）
        session:     与 generate 共享的 Session（带 cookie）
        captcha_id:  generate 返回的 captcha_id
        keyframes:   轨迹列表 [(x, y, ts_ms, flag), ...]，ts 为绝对毫秒
        captcha_body: 保留参数，结构化 builder 不再使用
        base_ts:     SDK base 时间戳（页面/SDK 初始化时刻），未传按轨迹回推
        refresh_num: 验证码刷新次数
        nonce:       0831/0812 的 uint32 随机数，未传现随机
        time_origin / observed_mouse_events / environment_counts /
        collection_timestamps / fps_samples:
                     浏览器侧原始观测，传了即按 strict=True 构建；缺则用默认值
    """
    origin = _origin_of(page_url)
    target_url = f"{origin}/api/v4/anti_fraud/captcha/verify_v2"
    proxies = {"https": proxy, "http": proxy} if proxy else None

    q = parse_qs(urlparse(page_url).query)
    # SDK 写 03fe 时给 tracking_id 追加固定 2 字节 "el"（10/10 份验收 a0 实测；
    # 03f6 的 captcha_id 同理带 "kq"，由 builder 负责）。URL 里不带这两个字符。
    tid_plain = q["anti_bot_tracking_id"][0]
    tid = tid_plain + "el"

    obs, obs_source = _resolve_observations(
        keyframes,
        time_origin=time_origin,
        observed_mouse_events=observed_mouse_events,
        environment_counts=environment_counts,
        collection_timestamps=collection_timestamps,
        fps_samples=fps_samples,
    )
    strict = all(v == "provided" for v in obs_source.values())

    if base_ts is None:
        base_ts = keyframes[0][2] - DEFAULT_BASE_LEAD_MS

    sess = A0Session(
        url=page_url, tid=tid, cid=captcha_id, keyframes=keyframes,
        base_ts=base_ts, refresh_num=refresh_num,
        captcha_type=captcha_type,
        time_origin=time_origin,
        observed_mouse_events=obs["observed_mouse_events"],
        environment_counts=obs["environment_counts"],
        collection_timestamps=obs["collection_timestamps"],
        fps_samples=obs["fps_samples"],
    )
    a0 = build_a0(sess, nonce=nonce, strict=strict)

    # envelope
    _cs = "abcdefghijklmnopqrstuvwxyz0123456789"
    aes_key = "".join(secrets.choice(_cs) for _ in range(16))
    random_str = "".join(secrets.choice(_cs) for _ in range(secrets.randbelow(5) + 8))
    import pathlib as _pl
    _cfg_path = _pl.Path(__file__).resolve().parent / "core" / "data" / "config_type_current.bin"
    config_type = _cfg_path.read_bytes()
    out = E.build(a0, config_type, aes_key, random_str)
    sd = out["security_data"]
    resp_key = out["decrypt_key"]

    # POST
    vbody = json.dumps({"security_data": sd}, separators=(",", ":"))
    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "x-sz-sdk-version": _SZ_SDK_VERSION,
        "af-ac-enc-dat": secrets.token_hex(8),
        "af-ac-enc-sz-token": sz_fingerprint or _DEFAULT_SZ_FINGERPRINT,
    }
    headers.update(_gen_sap(target_url, method="POST", body=vbody))

    kw = _session_kw()
    vr = session.post(target_url, headers=headers, data=vbody, proxies=proxies, **kw)
    # print(f"\n  [verify_v2 原始响应] {vr.text}")

    result = {"ok": False, "error": None, "http": vr.status_code,
              "security_data_len": len(sd), "resp_key": resp_key, "raw": vr.text,
              "a0_hex": a0.hex(), "a0_len": len(a0),
              "strict": strict, "base_ts": base_ts,
              "observations": obs_source,
              "time_origin_used": sess.time_origin}

    if vr.status_code != 200:
        result["error"] = f"HTTP {vr.status_code}"
        result["raw"] = vr.text[:300]
        return result

    vj = vr.json()
    if vj.get("error") not in (0, None):
        result["error"] = vj["error"]
        result["raw"] = vj
        return result

    for k, v in vj.items():
        if isinstance(v, str) and v.startswith("U2FsdGVkX1"):
            pt = _decrypt(v, resp_key)
            if not pt:
                continue
            try:
                dec = json.loads(pt)
                result["decrypted"] = dec
                result["ok"] = dec.get("error_code") in (0, None)
                if not result["ok"]:
                    result["error"] = dec.get("error_code")
            except Exception:
                result["decrypted"] = pt.decode("utf-8", "replace")

    return result
