# -*- coding: utf-8 -*-
"""验证码统一入口（type 5/10/11）。

优先走 captcha.flow.solve（shopee_base_service 方案：识别 + 轨迹 + PC698/a0 明文 + verify + 换证）。
type10 可切换先查 Redis phash 图库（旧方案），未命中自动回退 flow。

type11 每次结果（成功/失败）都会把 verify 原始响应 + 解密明文
追加到 JSONL：E:\verify\captcha\type11_verify_log.jsonl

对外：
    from captcha.solve import solve_captcha
    result = solve_captcha(page_url, proxy="", cookies={...})

返回：AC_CERT_D/凭证(str) / 不支持的题型(int) / 失败None。
"""
import json
import pathlib
import time
from datetime import datetime
from urllib.parse import urlparse, parse_qs

from loguru import logger

# ====== 开关 ======
USE_REDIS_TYPE10 = False  # True=type10 用 Redis phash 图库+旧verify_v2(未命中换图重试), False=flow内置题库

# type11 原始响应采集
TYPE11_LOG = pathlib.Path(__file__).resolve().parent / "type11_verify_log.jsonl"

_JSONL_KEYS = ("ok", "error", "stage", "mode", "captcha_id", "tracking_id",
               "position", "recognition", "distance", "captcha_signature", "verify")


def _make_session():
    try:
        import warnings
        warnings.filterwarnings("ignore")
        from curl_cffi import requests as creq
        return creq.Session()
    except ImportError:
        import requests
        import urllib3
        urllib3.disable_warnings()
        return requests.Session()


def _session_kw() -> dict:
    try:
        from curl_cffi.requests import Session  # noqa: F401
        return dict(verify=False, impersonate="chrome")
    except ImportError:
        return dict(verify=False)


def _bind_cookies(sess, page_url, cookies):
    if not cookies:
        return
    host = urlparse(page_url).hostname
    for k, v in cookies.items():
        sess.cookies.set(k, v, domain=f".{host}")


def _exchange_cert(page_url, sess, signature, proxy):
    """captcha_signature -> AC_CERT_D（旧 verify_signature 换证）"""
    from .legacy.verify_signature import verify_signature
    proxies = {"https": proxy, "http": proxy} if proxy else None
    q = parse_qs(urlparse(page_url).query)
    origin = f"{urlparse(page_url).scheme}://{urlparse(page_url).netloc}"
    info = verify_signature(
        sess, origin,
        q.get("app_key", [""])[0], q.get("scene", [""])[0],
        q["anti_bot_tracking_id"][0], signature,
        proxies=proxies, session_kw=_session_kw(),
    )
    raw = info.get("raw", "{}")
    try:
        return json.loads(raw).get("x") if isinstance(raw, str) else raw.get("x")
    except Exception:
        return None


def _log_type11(result: dict, attempt: int):
    """把 type11 的 verify 原始响应和解密明文写入 JSONL。"""
    entry = {"ts": datetime.now().isoformat(timespec="milliseconds"), "attempt": attempt}
    verify = result.get("verify") or {}
    entry["http"] = verify.get("http")
    entry["ok"] = result.get("ok")
    entry["error"] = result.get("error") or verify.get("error")
    entry["stage"] = result.get("stage")
    entry["mode"] = result.get("mode")
    entry["captcha_id"] = result.get("captcha_id")
    entry["tracking_id"] = result.get("tracking_id")
    entry["position"] = result.get("position")
    entry["recognition"] = result.get("recognition")
    entry["raw"] = verify.get("raw")
    entry["decrypted"] = verify.get("decrypted")
    entry["certificate"] = result.get("certificate")
    try:
        with TYPE11_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
    except Exception as e:
        logger.warning(f"[验证码-type11] 写采集日志失败: {e}")


def _solve_flow(page_url, proxy, cookies, ctype, attempt, max_retry):
    """统一走 captcha.flow.solve。返回凭证(str)/'expired'/'fatal'/'retry'/int"""
    from .flow import solve as flow_solve
    try:
        result = flow_solve(page_url, proxy=proxy, cookies=cookies, detail=True)
    except RuntimeError as e:
        if "31500000" in str(e):
            logger.warning(f"[验证码-type{ctype}] URL已过期 [{attempt}/{max_retry}]")
            return "expired"
        logger.warning(f"[验证码-type{ctype}] flow异常: {e} [{attempt}/{max_retry}]")
        return "retry"
    except Exception as e:
        logger.warning(f"[验证码-type{ctype}] flow异常: {e} [{attempt}/{max_retry}]")
        return "retry"

    actual_type = result.get("captcha_type") or ctype
    # type11 原始响应采集已停用
    # if actual_type == 11:
    #     _log_type11(result, attempt)

    if result.get("ok") and result.get("x"):
        logger.success(f"[验证码-type{actual_type}] 通过 ✓ [{attempt}/{max_retry}]")
        return result["x"]

    stage = result.get("stage", "")
    error = result.get("error", "未知")
    logger.warning(f"[验证码-type{actual_type}] 未通过: {error} stage={stage} [{attempt}/{max_retry}]")
    if stage == "recognize":
        from captcha.miss_monitor import notify_active_miss
        notify_active_miss(
            captcha_type=actual_type,
            reason=str(error),
            stage=stage,
            page_url=page_url,
            proxy=proxy,
        )
    if stage == "type":
        return actual_type
    if stage in ("verify", "certificate"):
        return "fatal"
    return "retry"


def _generate_type(page_url, proxy, cookies):
    """取本次验证码题型（走旧 generate）。返回 (ctype, data, session)。"""
    from .legacy.generate import fetch_generate
    sess = _make_session()
    _bind_cookies(sess, page_url, cookies)
    try:
        data, _ = fetch_generate(page_url, session=sess, proxy=proxy)
    except RuntimeError as e:
        if "31500000" in str(e):
            return "expired", None, sess
        return "retry", None, sess
    except Exception:
        return "retry", None, sess
    return int(data.get("captcha_type", 0)), data, sess


def _solve_redis_type10(page_url, proxy, cookies, attempt, max_retry):
    """type10 走 Redis phash 图库 + 旧 verify_v2。返回 signature/'miss'/'retry'/'expired'/int"""
    from .legacy import distance
    from .legacy.traj_gen import gen_traj, to_a0_keyframes
    from .legacy.verify_v2 import verify

    base_ts = int(time.time() * 1000)
    ctype, data, sess = _generate_type(page_url, proxy, cookies)
    if ctype in ("expired", "retry"):
        return ctype
    if ctype != 10:
        return ctype

    body = data.get("captcha_body") or {}
    bg_b64 = body.get("bg_img")
    if not bg_b64:
        return "retry"

    dist = distance.get_distance(bg_b64, ctype)
    if dist is None:
        logger.warning(f"[验证码-type10-redis] phash未命中 [{attempt}/{max_retry}]")
        from captcha.miss_monitor import notify_active_miss
        notify_active_miss(
            captcha_type=ctype,
            reason="phash未命中",
            stage="recognize",
            page_url=page_url,
            proxy=proxy,
        )
        return "miss"
    dist = int(round(dist))
    if dist < 0:
        return "retry"

    pts = gen_traj(dist)
    ts_ms = int(time.time() * 1000)
    kf = to_a0_keyframes(pts, x0=484, y0=419, base_ts=ts_ms)

    try:
        res = verify(
            page_url=page_url, session=sess, captcha_id=data.get("captcha_id"),
            keyframes=kf, captcha_body=body, proxy=proxy,
            base_ts=base_ts, captcha_type=10,
        )
    except Exception as e:
        logger.warning(f"[验证码-type10-redis] verify异常: {e} [{attempt}/{max_retry}]")
        return "retry"

    if not res.get("ok"):
        logger.warning(f"[验证码-type10-redis] verify未通过: {res.get('error')} [{attempt}/{max_retry}]")
        return "retry"

    dec = res.get("decrypted")
    sig = (dec.get("data") or {}).get("captcha_signature") if isinstance(dec, dict) else None
    if not sig:
        return "retry"

    # verify 拿到的是 captcha_signature，必须换证才得到 AC_CERT_D
    ac_cert_d = _exchange_cert(page_url, sess, sig, proxy)
    if ac_cert_d:
        logger.success(f"[验证码-type10-redis] verify+换证通过 ✓ AC_CERT_D长度={len(ac_cert_d)} [{attempt}/{max_retry}]")
        return ac_cert_d
    logger.warning(f"[验证码-type10-redis] 换证失败 [{attempt}/{max_retry}]")
    return "retry"


def solve_captcha(page_url: str, proxy: str = "", max_retry: int = 3,
                  cookies: dict = None) -> str | int | None:
    """统一验证码入口。返回凭证(str) / 不支持的题型(int) / 失败(None)。"""
    for attempt in range(1, max_retry + 1):
        if USE_REDIS_TYPE10:
            r = _solve_redis_type10(page_url, proxy, cookies, attempt, max_retry)
            if r in ("expired", "fatal"):
                return None
            if r == "miss":
                # 图库未命中：换图重试（与原采集逻辑一致）
                continue
            if r == "retry":
                continue
            if isinstance(r, int):
                # 非 type10（如5/11）交给 flow 处理
                r = _solve_flow(page_url, proxy, cookies, r, attempt, max_retry)
        else:
            r = _solve_flow(page_url, proxy, cookies, 0, attempt, max_retry)

        if r == "expired":
            return None
        if r == "fatal":
            return None
        if r == "retry":
            continue
        if isinstance(r, int):
            return r
        if isinstance(r, str) and r:
            return r

    logger.error(f"[验证码] {max_retry}次尝试均失败")
    return None


def run(page_url: str, proxy: str = "", _retry=0, cookie: dict = {}):
    """兼容旧调用。"""
    ac_cert_d = solve_captcha(page_url, proxy=proxy)
    if ac_cert_d and cookie:
        cookie["AC_CERT_D"] = ac_cert_d
    return ac_cert_d
