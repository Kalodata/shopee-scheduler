"""
rcmd_items_collector_algo_ID_online_cap.py — Shopee rcmd_items 直连采集脚本（ID 站，本地算法签名 + 本地 VPN 出口）

与原版 rcmd_items_collector_algo_ID.py 的区别：
  1. 不走任何后端采集服务（不调用线上 ALB / 本地 8000 /rcmd_items），直接在进程内调用 buyer_sign.generate_sec 签名
  2. 直接通过 curl_cffi (firefox135 指纹) 请求 Shopee 买家端 /api/v4/shop/rcmd_items
  3. 默认走本地 VPN 出口（VPN_PROXY="" 时走系统路由/TUN；也可填 "http://127.0.0.1:7897"），过验证码同走本地出口
  4. 拿到正常商品数据后，按与 seller.py 完全一致的 payload 结构直传线上 S3 上传接口
  5. 日志文件独立按秒命名：logs/ID_direct_YYYY-MM-DD_HH-mm-ss.log
"""

import atexit
import base64
import json
import os
import random
import secrets
import signal
import sys
import threading
import time
import traceback
from pathlib import Path
from urllib.parse import unquote, urlparse

import httpx
import requests
from curl_cffi import requests as cffi_requests
from loguru import logger
from redis.exceptions import RedisError
from requests.adapters import HTTPAdapter
from retry import retry

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

_VERIFY_ROOT = Path(__file__).resolve().parents[3]
if str(_VERIFY_ROOT) not in sys.path:
    sys.path.insert(0, str(_VERIFY_ROOT))

from account_pool_app import AccountPool, BANNED_KEY, rds
from captcha.miss_monitor import captcha_miss_scope
from buyer_sign_2_65_40 import (
    NonptchaSyncSession,
    XSap26540Signer,
    generate_af_ac_enc_dat,
    infer_locale_from_host,
    mobile_device_for,
    mobile_profile_for_account,
    session_from_headers_and_cookies,
)

# ====== 日志配置：线上(APP_ENV=prod)默认仅输出到 stdout/journald；本地调试默认写文件 ======
_default_save_log = "0" if os.environ.get("APP_ENV", "").lower() == "prod" else "1"
SAVE_LOG = os.environ.get("SAVE_LOG", _default_save_log) == "1"
if SAVE_LOG:
    LOG_DIR = Path(__file__).resolve().parent / "logs"
    LOG_DIR.mkdir(exist_ok=True)
    logger.add(
        str(LOG_DIR / "ID_online_cap_{time:YYYY-MM-DD_HH-mm-ss}.log"),
        level=os.environ.get("LOG_LEVEL", "DEBUG"),
        rotation="100 MB",
        retention="3 days",
        compression="gz",
        encoding="utf-8",
        enqueue=True,
        backtrace=True,
        diagnose=False,
    )

# ====== 按国家分池 ======
CC_LIST = ("TH", "ID", "VN")
ACCOUNT_LIMIT = 5000          # 每账号每小时调用上限

RCMD_POOL = {cc: f"shopee:rcmd_cookie:{cc}_direct" for cc in CC_LIST}

POOLS = {
    cc: AccountPool(f"rcmd_{cc.lower()}_direct", account_key=RCMD_POOL[cc], limit=ACCOUNT_LIMIT)
    for cc in CC_LIST
}

for _cc, _p in POOLS.items():
    _p.lock_key = f"shopee:rcmd_lock:{_cc}_direct"
    _p.count_prefix = f"shopee:rcmd_count:{_cc}_direct:"
    _p.sleep_prefix = f"shopee:rcmd_sleep:{_cc}_direct:"
    _p.captcha_ts_prefix = f"shopee:rcmd_captcha_ts:{_cc}_direct:"

# ====== 国家过滤配置 ======
INCLUDE_CC = {"ID"}
EXCLUDE_CC = set()


def _active_cc():
    active = set(CC_LIST)
    if INCLUDE_CC is not None:
        active &= set(INCLUDE_CC)
    active -= EXCLUDE_CC
    return tuple(sorted(active))


# ====== 线上验证码处理接口 ======
CAPTCHA_API_URL = os.environ.get(
    "CAPTCHA_API_URL",
    "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/captcha/solve",
)
CAPTCHA_API_TOKEN = os.environ.get("CAPTCHA_API_TOKEN", "Bearer shopee&10086")
CAPTCHA_IP_MODE = os.environ.get("CAPTCHA_IP_MODE", "random")


def _solve_captcha_online(cc: str, tracking_id: str, cookies: dict, max_retry: int = 5) -> str | int | None:
    """调用线上 /api/v1/shopee/captcha/solve 过码并同步返回 cookies 与 AC_CERT_D。"""
    payload = {
        "country": cc.upper(),
        "cookies": cookies,
        "ip_mode": CAPTCHA_IP_MODE,
        "anti_bot_tracking_id": tracking_id,
        "app_key": "Cart.PC",
        "scene": "crawler_item",
        "max_retry": max_retry,
    }
    try:
        resp = _get_s3_session().post(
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
    except Exception as exc:
        logger.warning(f"[{cc}] 线上过码接口请求异常: {exc}")
        return None

    data = body.get("data") or {}
    if body.get("code") == 200 and isinstance(data, dict):
        ac = data.get("AC_CERT_D")
        updated_cks = data.get("cookies")
        if isinstance(updated_cks, dict) and updated_cks:
            cookies.update({k: v for k, v in updated_cks.items() if k and v is not None})
        if isinstance(ac, str) and ac:
            cookies["AC_CERT_D"] = ac
            return ac
    if isinstance(data, dict) and isinstance(data.get("captcha_type"), int):
        return int(data["captcha_type"])
    return None


# ====== 本地直连 / 代理验证码 / 线上 S3 上传配置 ======
# 发送 rcmd_items 请求默认走本机出口 IP（proxies=None）；如需强制走本地代理端口可填 "http://127.0.0.1:7897"
VPN_PROXY = os.environ.get("VPN_PROXY", "").strip()
USE_CAP_PROXY = False         # True=处理验证码走代理 IP（captcha.proxy.new_proxy_url）

ONLINE_UPLOAD_S3_URL = (
    "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com"
    "/api/v1/shopee/web/affiliate/upload_shopee_product_details"
)
API_TOKEN = "Bearer shopee&10086"

BUYER_DOMAIN_MAP = {
    "ID": "shopee.co.id",
    "TH": "shopee.co.th",
    "VN": "shopee.vn",
    "MY": "shopee.com.my",
    "BR": "shopee.com.br",
    "PH": "shopee.ph",
    "SG": "shopee.sg",
    "TW": "shopee.tw",
    "MX": "shopee.com.mx",
}

CAPTCHA_DOMAIN = {
    "ID": "shopee.co.id",
    "TH": "shopee.co.th",
    "VN": "shopee.vn",
}

PAGE_LIMIT = 50          # 每页商品数
SORT_TYPE = 1            # 排序类型
MAX_PAGES = 200          # 单店最多翻页数（安全上限）
IMPERSONATE = "chrome131_android"
_BUYER_LANG_MAP = {
    "ID": ("id-ID,id;q=0.9", "id"),
    "TH": ("th-TH,th;q=0.9", "th"),
    "VN": ("vi-VN,vi;q=0.9", "vi"),
    "MY": ("ms-MY,ms;q=0.9", "ms"),
    "PH": ("en-PH,en;q=0.9", "en"),
    "SG": ("en-SG,en;q=0.9", "en"),
    "TW": ("zh-TW,zh;q=0.9", "zh-Hant"),
    "BR": ("pt-BR,pt;q=0.9", "pt-BR"),
    "MX": ("es-MX,es;q=0.9", "es-MX"),
}
_DEFAULT_BUYER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
)
_BUYER_SIGNER_TTL = 1800
_BUYER_SIGNER_MAX = 512
_BUYER_SESSION_MAX_REQS = 50
_UPSTREAM_SESSION_TTL = 1800
_UPSTREAM_SESSION_MAX = 256
DEFAULT_SZ_TOKEN = (
    "sbOXGSRqxtab5rER4HCEhg==|ijBauXJKEDoyy+7NySaJ1Ul/jb5XAFfM63MokH8VRDmhgYXUztuSJF+11oiZbC0O92QR79cgg/OdaRucmic=|ShxeBdPkGRGOG8BT|08|3"
)

# ====== Redis 任务键（本脚本隔离处理中与超时键，避免退出回收冲突） ======
TASK_SET   = {cc: f"shopee:pt_tasks:{cc}"             for cc in CC_LIST}
PROC_SET   = {cc: f"shopee:pt_processing_direct:{cc}" for cc in CC_LIST}
TMOUT_KEY  = {cc: f"shopee:pt_timeout_direct:{cc}"    for cc in CC_LIST}
DONE_SHOPS = {cc: f"shopee:pt_done_shops:{cc}"        for cc in CC_LIST}
ITEM_COUNT = {cc: f"shopee:pt_item_count:{cc}"        for cc in CC_LIST}

TASK_TIMEOUT = 1800
CAPTCHA_RETRY = 3
MAX_CAP_ROUNDS = 1
SIGN_FAIL_MAX = 2
DEFAULT_CONCURRENT = int(os.environ.get("RCMD_CONCURRENT", "2"))
CLEAR_LOCKS_ON_START = os.environ.get("CLEAR_LOCKS", "1") == "1"

FEISHU = "https://open.feishu.cn/open-apis/bot/v2/hook/6dc9f41a-6d36-4c35-b87f-0b14db07a875"


def _proxy_with_session():
    """处理验证码出口代理：USE_CAP_PROXY=True 时从 captcha.proxy 获取 sticky 代理，否则走本机出口。"""
    if USE_CAP_PROXY:
        from captcha.proxy import new_proxy_url

        return new_proxy_url()
    return VPN_PROXY


def _build_captcha_url(ac_cert_d, domain):
    return (
        f"https://{domain}/verify/captcha?"
        f"anti_bot_tracking_id={ac_cert_d}"
        f"&app_key=Cart.PC&client_id=1"
        f"&next=https%3A%2F%2F{domain}%2Fverify%2Ftraffic%3F%3Fclient_id%3D"
        f"%26next%3Dhttps%253A%252F%252F{domain}%252Fm%252Fbelanja-instant"
        f"%26redirect_type%3D2%26should_replace_history%3Dtrue"
        f"&redirect_type=2&scene=crawler_item&should_replace_history=true"
    )


# ====== 飞书告警 ======
_alert_last = {}
_alert_lock = threading.Lock()
ALERT_COOLDOWN = 500


def _feishu(msg, key=None, cooldown=ALERT_COOLDOWN):
    key = key or msg
    now = time.time()
    with _alert_lock:
        last = _alert_last.get(key, 0)
        if now - last < cooldown:
            return
        _alert_last[key] = now
    try:
        httpx.post(
            FEISHU,
            json={
                "msg_type": "text",
                "content": {
                    "text": f'<at user_id="ou_ae4ab09893560016dd58ee3ffbedf5b5">Rolins</at>\n{msg}'
                },
            },
            timeout=10,
        )
    except Exception:
        pass


# ====== 任务 SET 操作 ======

def _claim(cc):
    shop = rds.spop(TASK_SET[cc])
    if shop:
        rds.sadd(PROC_SET[cc], shop)
        rds.hset(TMOUT_KEY[cc], shop, int(time.time()))
    return shop


def _ack(shop, cc):
    rds.srem(PROC_SET[cc], shop)
    rds.hdel(TMOUT_KEY[cc], shop)
    rds.sadd(DONE_SHOPS[cc], shop)


def _nack(shop, cc):
    rds.srem(PROC_SET[cc], shop)
    rds.hdel(TMOUT_KEY[cc], shop)
    rds.sadd(TASK_SET[cc], shop)


def _recover():
    now = int(time.time())
    for cc in _active_cc():
        for shop, ts in rds.hgetall(TMOUT_KEY[cc]).items():
            if now - int(ts) > TASK_TIMEOUT:
                rds.srem(PROC_SET[cc], shop)
                rds.hdel(TMOUT_KEY[cc], shop)
                rds.sadd(TASK_SET[cc], shop)
                logger.warning(f"[回收] {cc} 店铺 {shop} 超时，放回任务 SET")


def _return_all():
    for cc in _active_cc():
        shops = list(rds.smembers(PROC_SET[cc]))
        if shops:
            rds.srem(PROC_SET[cc], *shops)
            rds.hdel(TMOUT_KEY[cc], *shops)
            rds.sadd(TASK_SET[cc], *shops)
            logger.info(f"[回收] {cc} 放回 {len(shops)} 个处理中店铺")


def _task_total():
    return sum(rds.scard(TASK_SET[cc]) for cc in _active_cc())


def _done_count():
    return sum(rds.scard(DONE_SHOPS[cc]) for cc in _active_cc())


def _item_count():
    return sum(int(rds.get(ITEM_COUNT[cc]) or 0) for cc in _active_cc())


# ====== 线程连接池 / 账号冷却 / 进程持有锁跟踪 ======

REQUEST_GAP = float(os.environ.get("REQUEST_GAP", "0"))
_thread_local = threading.local()
_acc_ts_lock = threading.Lock()
_acc_last_ts: dict[str, float] = {}
_held_lock = threading.Lock()
_held_phones: dict[str, set[str]] = {cc: set() for cc in CC_LIST}
_signer_lock = threading.Lock()
_BUYER_SIGNER_CACHE: dict[tuple[str, str, str], tuple[XSap26540Signer, float]] = {}
_BUYER_NONPTCHA_CACHE: dict[tuple[str, str, str], NonptchaSyncSession] = {}
_account_locks_guard = threading.Lock()
_ACCOUNT_LOCKS: dict[tuple[str, str], threading.Lock] = {}
_upstream_sess_lock = threading.Lock()
_UPSTREAM_SESSIONS: dict[tuple[str, str, str], tuple[cffi_requests.Session, float]] = {}


def _get_s3_session() -> requests.Session:
    """S3 上传连接池（关闭 trust_env 绕开本地代理，直连阿里云 ALB）。"""
    sess = getattr(_thread_local, "s3_session", None)
    if sess is None:
        sess = requests.Session()
        sess.trust_env = False
        adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16)
        sess.mount("http://", adapter)
        sess.mount("https://", adapter)
        _thread_local.s3_session = sess
    return sess


def _detect_local_exit_ip() -> str:
    """启动时探测当前本地 VPN 出口 IP，便于核对日志。"""
    proxies = {"http": VPN_PROXY, "https": VPN_PROXY} if VPN_PROXY else None
    try:
        r = cffi_requests.get("http://ip-api.com/json", proxies=proxies, timeout=8)
        if r.status_code == 200:
            data = r.json()
            return f"{data.get('query', '')} ({data.get('countryCode', '')})"
    except Exception:
        pass
    return "未知"


def _wait_account_gap(phone: str, stop: threading.Event | None = None) -> None:
    if REQUEST_GAP <= 0 or not phone:
        return
    with _acc_ts_lock:
        last = _acc_last_ts.get(phone, 0.0)
        wait_sec = REQUEST_GAP - (time.monotonic() - last)
    if wait_sec > 0:
        if stop:
            stop.wait(wait_sec)
        else:
            time.sleep(wait_sec)


def _mark_account_ts(phone: str) -> None:
    if REQUEST_GAP > 0 and phone:
        with _acc_ts_lock:
            _acc_last_ts[phone] = time.monotonic()


def _track_lock(cc: str, phone: str) -> None:
    if phone:
        with _held_lock:
            _held_phones[cc].add(phone)


def _untrack_lock(cc: str, phone: str) -> None:
    if phone:
        with _held_lock:
            _held_phones[cc].discard(phone)


def _release_held_locks() -> None:
    with _held_lock:
        snapshot = {cc: list(phones) for cc, phones in _held_phones.items() if phones}
        for phones in _held_phones.values():
            phones.clear()
    for cc, phones in snapshot.items():
        try:
            rds.srem(POOLS[cc].lock_key, *phones)
            logger.info(f"[{POOLS[cc].pool_name}] 已释放本进程持有的 {len(phones)} 个账号锁")
        except Exception:
            pass


def _extract_account_id(cookies: dict | None) -> str:
    if not cookies:
        return ""
    for key in ("userid", "SPC_U"):
        val = str(cookies.get(key) or "").strip()
        if val and val not in ("0", "-"):
            return val
    return ""


def _get_account_lock(country: str, account_id: str) -> threading.Lock:
    key = (country.upper(), account_id)
    with _account_locks_guard:
        lock = _ACCOUNT_LOCKS.get(key)
        if lock is None:
            if len(_ACCOUNT_LOCKS) >= 2048:
                idle_keys = [k for k, lk in _ACCOUNT_LOCKS.items() if not lk.locked()]
                for k in idle_keys[: len(idle_keys) // 2 + 1]:
                    _ACCOUNT_LOCKS.pop(k, None)
            lock = threading.Lock()
            _ACCOUNT_LOCKS[key] = lock
        return lock


def _build_buyer_headers(
    domain: str,
    referer: str,
    cookies: dict,
    country: str | None = None,
) -> dict[str, str]:
    sz_token = unquote(cookies.get("shopee_webUnique_ccd") or cookies.get("af-ac-enc-sz-token") or "") or DEFAULT_SZ_TOKEN
    sapid = str(cookies.get("_sapid") or "")
    dev = mobile_device_for(sapid, ua_major=131)
    cc = (country or infer_locale_from_host(domain)).upper()
    accept_lang, shopee_lang = _BUYER_LANG_MAP.get(cc, ("en-US,en;q=0.9", "en"))
    headers = {
        "accept": "application/json, text/plain, */*",
        "accept-language": accept_lang,
        "af-ac-enc-dat": generate_af_ac_enc_dat(),
        "af-ac-enc-sz-token": sz_token,
        "content-type": "application/json",
        "origin": f"https://{domain}",
        "priority": "u=1, i",
        "referer": referer,
        "sec-ch-ua": dev["sec_ch_ua"],
        "sec-ch-ua-mobile": dev["sec_ch_ua_mobile"],
        "sec-ch-ua-platform": dev["sec_ch_ua_platform"],
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": dev["ua"],
        "x-api-source": "rweb",
        "x-csrftoken": cookies.get("csrftoken", ""),
        "x-requested-with": "XMLHttpRequest",
        "x-shopee-language": shopee_lang,
        "x-sz-sdk-version": "1.12.47",
    }
    if cookies.get("d-nonptcha-sync"):
        headers["d-nonptcha-sync"] = cookies["d-nonptcha-sync"]
    return headers


def _sign_buyer_headers(
    country: str,
    url: str,
    method: str,
    body: str,
    referer: str,
    cookies: dict,
    headers: dict[str, str],
) -> XSap26540Signer:
    """按账号会话复用移动端 SAP 2.65.40-r 与 NonptchaSyncSession（50 次轮换保留 _sapid）。"""
    now = time.time()
    orig_sapid = str(cookies.get("_sapid") or "").strip()
    acct = _extract_account_id(cookies)
    cache_acct = acct or f"anon:{orig_sapid[:16]}"
    sz_key = headers.get("af-ac-enc-sz-token", "")[:24]
    cache_key = (country.upper(), cache_acct, sz_key)

    with _signer_lock:
        cached = _BUYER_SIGNER_CACHE.get(cache_key)
        signer = cached[0] if cached and now < cached[1] else None
        if signer is not None and getattr(signer, "t9_21", getattr(signer, "t9_31", 0)) >= _BUYER_SESSION_MAX_REQS:
            _BUYER_SIGNER_CACHE.pop(cache_key, None)
            _BUYER_NONPTCHA_CACHE.pop(cache_key, None)
            signer = None
        if signer is None:
            if len(_BUYER_SIGNER_CACHE) >= _BUYER_SIGNER_MAX:
                expired = [k for k, (_, exp) in _BUYER_SIGNER_CACHE.items() if exp <= now]
                for k in expired:
                    _BUYER_SIGNER_CACHE.pop(k, None)
                    _BUYER_NONPTCHA_CACHE.pop(k, None)
                if len(_BUYER_SIGNER_CACHE) >= _BUYER_SIGNER_MAX:
                    evicted_k = next(iter(_BUYER_SIGNER_CACHE))
                    _BUYER_SIGNER_CACHE.pop(evicted_k, None)
                    _BUYER_NONPTCHA_CACHE.pop(evicted_k, None)
            host = urlparse(referer).netloc or BUYER_DOMAIN_MAP.get(country.upper(), "shopee.co.id")
            mob_prof = mobile_profile_for_account(
                sapid=orig_sapid,
                headers=headers,
                domain=host,
                ua_major=131,
            )
            signer = session_from_headers_and_cookies(
                headers=headers,
                cookies=cookies,
                page_url=referer,
                profile=mob_prof,
            )
        _BUYER_SIGNER_CACHE[cache_key] = (signer, now + _BUYER_SIGNER_TTL)
        cookies.setdefault("_sapid", signer.sapid)

        np_sess = _BUYER_NONPTCHA_CACHE.get(cache_key)
        if np_sess is None or int(np_sess.time_origin_ms) != int(signer.page_perf_origin_ms):
            np_sess = NonptchaSyncSession(
                time_origin_ms=int(signer.page_perf_origin_ms),
                simulate_pointer=True,
            )
            _BUYER_NONPTCHA_CACHE[cache_key] = np_sess
        np_hdrs = np_sess.build_headers(
            url,
            now_ms=int(now * 1000),
            viewport_w=signer.profile.inner_width,
            viewport_h=signer.profile.inner_height,
        )
        headers["af-ac-enc-dat"] = np_hdrs["af-ac-enc-dat"]
        if not cookies.get("d-nonptcha-sync"):
            if "d-nonptcha-sync" in np_hdrs:
                headers["d-nonptcha-sync"] = np_hdrs["d-nonptcha-sync"]
            else:
                headers.pop("d-nonptcha-sync", None)

        sap_headers = signer.sign(url, method=method.upper(), body=body, page_url=referer)
        headers["x-sap-ri"] = sap_headers["x-sap-ri"]
        headers["x-sap-sec"] = sap_headers["x-sap-sec"]
        return signer


def _acquire_cffi_session(country: str, account_id: str, proxy_key: str, proxies: dict | None):
    if not account_id:
        return cffi_requests.Session(impersonate=IMPERSONATE, proxies=proxies, timeout=20), None
    now = time.time()
    cc = country.upper()
    cache_key = (cc, account_id, proxy_key)
    stale: list[cffi_requests.Session] = []
    with _upstream_sess_lock:
        for k in list(_UPSTREAM_SESSIONS):
            sess, exp = _UPSTREAM_SESSIONS[k]
            if exp <= now or (k[0] == cc and k[1] == account_id and k != cache_key):
                _UPSTREAM_SESSIONS.pop(k, None)
                stale.append(sess)
        cached = _UPSTREAM_SESSIONS.get(cache_key)
        if cached and now < cached[1]:
            sess = cached[0]
            _UPSTREAM_SESSIONS[cache_key] = (sess, now + _UPSTREAM_SESSION_TTL)
        else:
            while len(_UPSTREAM_SESSIONS) >= _UPSTREAM_SESSION_MAX:
                oldest_k = next(iter(_UPSTREAM_SESSIONS))
                old_sess, _ = _UPSTREAM_SESSIONS.pop(oldest_k)
                stale.append(old_sess)
            sess = cffi_requests.Session(impersonate=IMPERSONATE, proxies=proxies, timeout=20)
            _UPSTREAM_SESSIONS[cache_key] = (sess, now + _UPSTREAM_SESSION_TTL)
    for s in stale:
        try:
            s.close()
        except Exception:
            pass
    return sess, cache_key


def _evict_cffi_session(cache_key: tuple[str, str, str] | None) -> None:
    if not cache_key:
        return
    with _upstream_sess_lock:
        popped = _UPSTREAM_SESSIONS.pop(cache_key, None)
    if popped:
        try:
            popped[0].close()
        except Exception:
            pass


@retry(tries=2, delay=1)
def _request(shop_id, offset, cookies, cc, phone="", stop=None):
    """
    本地进程直接签名（SAP 2.64.102-r + NonptchaSyncSession）并请求 Shopee /api/v4/shop/rcmd_items（走本地 VPN 出口）。
    返回 (shopee_resp, item_cards_len, total, proxy_tag)
    """
    _wait_account_gap(phone, stop)

    country = cc.upper()
    domain = BUYER_DOMAIN_MAP.get(country)
    if not domain:
        raise ValueError(f"不支持的国家代码: {country}")

    shop_id_int = int(shop_id)
    url = f"https://{domain}/api/v4/shop/rcmd_items"

    body_dict = {
        "bundle": "shop_page_category_tab_main",
        "shop_id": shop_id_int,
        "limit": PAGE_LIMIT,
        "offset": offset,
        "upstream": "pdp",
        "sort_type": SORT_TYPE,
    }
    body = json.dumps(body_dict, separators=(",", ":"), ensure_ascii=False)

    page_num = offset // PAGE_LIMIT if PAGE_LIMIT > 0 else 0
    if page_num == 0:
        referer = f"https://{domain}/shop/{shop_id_int}"
    else:
        referer = f"https://{domain}/shop/{shop_id_int}?page={page_num}&sortBy=pop&tab=0"

    proxies = {"http": VPN_PROXY, "https": VPN_PROXY} if VPN_PROXY else None
    proxy_key = VPN_PROXY or "local"
    acct = _extract_account_id(cookies)

    def _run_once():
        headers = _build_buyer_headers(domain, referer, cookies, country=country)
        signer = _sign_buyer_headers(country, url, "POST", body, referer, cookies, headers)
        client, sess_key = _acquire_cffi_session(country, acct, proxy_key, proxies)
        try:
            resp = client.post(
                url,
                headers=headers,
                cookies=cookies,
                data=body,
            )
            _mark_account_ts(phone)
            resp_cookies = {
                k: v for k, v in resp.cookies.get_dict().items()
                if k and v is not None
            }
            if resp_cookies:
                cookies.update(resp_cookies)
            resp_hdrs = {str(k): str(v) for k, v in resp.headers.items()}
            with _signer_lock:
                signer.record_response(resp_hdrs, url=url)
            if resp.status_code >= 400:
                _evict_cffi_session(sess_key)
                raise RuntimeError(f"Shopee上游返回 HTTP {resp.status_code}: {resp.text[:300]}")
            return resp.json()
        except Exception:
            _evict_cffi_session(sess_key)
            raise
        finally:
            if sess_key is None:
                try:
                    client.close()
                except Exception:
                    pass

    if acct:
        with _get_account_lock(country, acct):
            shopee_resp = _run_once()
    else:
        shopee_resp = _run_once()

    inner = shopee_resp.get("data") if isinstance(shopee_resp.get("data"), dict) else {}
    item_cards = (
        (inner.get("centralize_item_card") or {}).get("item_cards")
        or inner.get("items")
        or shopee_resp.get("items")
        or []
    )
    total = inner.get("total", 0)
    proxy_tag = f" vpn={VPN_PROXY}" if VPN_PROXY else " vpn=local"
    return shopee_resp, len(item_cards), total, proxy_tag


def _build_s3_payload(cc: str, shop_id: str, shopee_resp: dict, total: int) -> dict:
    """严格对齐 seller.py get_rcmd_items 上传到 S3 的数据结构。"""
    shop_id_val = int(shop_id) if str(shop_id).isdigit() else shop_id
    return {
        "req": {
            "countryCode": cc.upper(),
            "instanceId": f"{shop_id_val}.{int(time.time() * 1000)}",
        },
        "resp": {
            "code": 200,
            "data": {
                "items": shopee_resp,
                "total": total,
                "shop_id": shop_id_val,
                "is_complete": False,
            },
            "message": "success",
        },
    }


@retry(tries=3, delay=1)
def _upload_s3_online(cc: str, shop_id: str, shopee_resp: dict, total: int) -> bool:
    """调用线上 upload_shopee_product_details 接口上传（source='rcmd_items'）。"""
    payload = _build_s3_payload(cc, shop_id, shopee_resp, total)
    resp = _get_s3_session().post(
        ONLINE_UPLOAD_S3_URL,
        headers={
            "accept": "application/json",
            "Authorization": API_TOKEN,
            "Content-Type": "application/json",
        },
        params={"country": cc.upper(), "source": "rcmd_items"},
        json=payload,
        timeout=20,
    )
    resp.raise_for_status()
    body = resp.json()
    if body.get("code") != 200:
        raise RuntimeError(f"线上S3上传接口业务失败: {body.get('message')}")
    return bool((body.get("data") or {}).get("s3_uploaded", True))


# ====== 采集单个店铺 ======

def _persist_account(pool, phone, acc):
    if not phone:
        return
    try:
        if not rds.sismember(BANNED_KEY, phone):
            rds.hset(pool.account_key, phone, json.dumps(acc, ensure_ascii=False))
    except Exception:
        logger.error(f"回写账号 {phone} 失败: {traceback.format_exc()}")


def _collect(shop_id, acc, cc, stop):
    pool = POOLS[cc]
    phone = acc.get("phone", "")
    cookies = acc["cookies"]
    saved_cookies = dict(cookies)
    _track_lock(cc, phone)
    logger.info(f"采集店铺 {shop_id}，账号 {phone}，国家 {cc}")

    sign_fails = 0
    service_errs = 0
    empty_fails = 0
    offset = 0
    pages = 0
    collected = 0
    total = 0
    cap_rounds = 0
    holding_account = True

    def _swap_account(reason_status: str, acc_obj=None):
        nonlocal acc, phone, cookies, saved_cookies, holding_account, sign_fails, empty_fails
        old_phone = phone
        if old_phone and holding_account:
            if reason_status != "banned" and not (reason_status == "captcha" and acc_obj is not None):
                if cookies != saved_cookies:
                    _persist_account(pool, old_phone, acc)
            pool.put_cookie(old_phone, reason_status, acc_obj)
            _untrack_lock(cc, old_phone)
            holding_account = False
            phone = ""
        new_acc = pool.try_get_cookie()
        if not new_acc:
            return False
        acc, phone, cookies = new_acc, new_acc["phone"], new_acc["cookies"]
        saved_cookies = dict(cookies)
        holding_account = True
        sign_fails = 0
        empty_fails = 0
        _track_lock(cc, phone)
        logger.info(f"换号继续采店铺 {shop_id}，新账号 {phone}，国家 {cc}")
        return True

    proxy_tag = ""
    try:
        while pages < MAX_PAGES and not stop.is_set():
            if pool.get_count(phone) >= pool.LIMIT:
                logger.info(f"账号 {phone} 达到上限，换号继续采店铺 {shop_id}")
                if not _swap_account("limit"):
                    logger.warning(f"无可用 {cc} 账号，店铺 {shop_id} 稍后重采")
                    return "retry"
                continue

            try:
                pool.incr_count(phone)
                res, item_cards_len, api_total, proxy_tag = _request(
                    shop_id, offset, cookies, cc, phone=phone, stop=stop
                )
            except Exception:
                logger.error(f"请求异常: {traceback.format_exc()}")
                return "retry"

            if not res or not isinstance(res, dict):
                empty_fails += 1
                if empty_fails >= 3:
                    logger.warning(f"账号 {phone} 连续返回空/非dict {empty_fails} 次，店铺 {shop_id} 放回重采")
                    return "retry"
                time.sleep(2)
                continue
            empty_fails = 0

            # 1) 验证码：type==5/10/11 由 solve_captcha 处理
            if res.get("6"):
                tracking_id = res["6"].get("0", "")
                captcha_domain = CAPTCHA_DOMAIN.get(cc, "shopee.co.id")
                solved = False

                for cap_i in range(CAPTCHA_RETRY):
                    if not tracking_id:
                        break
                    logger.debug(f"tracking_id=...{tracking_id[-16:]}")
                    cap_url = _build_captcha_url(tracking_id, captcha_domain)
                    cap_proxy_host = f"online:{CAPTCHA_IP_MODE}"
                    logger.info(
                        f"账号 {phone} 店铺 {shop_id} 触发验证码{proxy_tag}，走线上过码(ip_mode={CAPTCHA_IP_MODE}) [{cap_i+1}/{CAPTCHA_RETRY}]"
                    )
                    with captcha_miss_scope(
                        cc,
                        phone=phone,
                        target=f"shop={shop_id}",
                        proxy=cap_proxy_host,
                        source=Path(__file__).name,
                        notify_fn=_feishu,
                    ):
                        cap_result = _solve_captcha_online(cc, tracking_id, cookies, max_retry=5)

                    if isinstance(cap_result, str):
                        acc["cookies"]["AC_CERT_D"] = cap_result
                        cookies = acc["cookies"]
                        rds.hset(pool.account_key, phone, json.dumps(acc, ensure_ascii=False))
                        logger.success(f"账号 {phone} 验证码通过（type5/10/11），AC_CERT_D 已更新到 Redis")
                        solved = True
                        break

                    if isinstance(cap_result, int):
                        logger.warning(
                            f"账号 {phone} 验证码类型 type={cap_result}，非 type5/10/11，"
                            f"用 rcmd_items 自身刷新验证码 [{cap_i+1}/{CAPTCHA_RETRY}]"
                        )
                        try:
                            pool.incr_count(phone)
                            res_p, _, _, _ = _request(
                                shop_id, offset, cookies, cc, phone=phone, stop=stop
                            )
                        except Exception:
                            logger.warning(f"账号 {phone} rcmd_items 刷新请求异常，重试")
                            continue
                        if isinstance(res_p, dict) and res_p.get("6"):
                            new_tid = res_p["6"].get("0", "")
                            if new_tid:
                                tracking_id = new_tid
                                logger.info(f"账号 {phone} 已用 rcmd_items 换到新验证码 tracking_id=...{new_tid[-12:]}")
                                continue
                        solved = True
                        break

                    logger.warning(
                        f"账号 {phone} 验证码解题失败(识别/轨迹/verify未通过)，"
                        f"重新请求刷新验证码 [{cap_i+1}/{CAPTCHA_RETRY}]"
                    )
                    try:
                        pool.incr_count(phone)
                        res2, _, _, _ = _request(
                            shop_id, offset, cookies, cc, phone=phone, stop=stop
                        )
                    except Exception:
                        continue
                    if isinstance(res2, dict) and res2.get("6"):
                        tracking_id = res2["6"].get("0", "") or tracking_id
                    else:
                        solved = True
                        break
                    continue

                if solved:
                    cap_rounds = 0
                    continue

                cap_rounds += 1
                if cap_rounds >= MAX_CAP_ROUNDS or pool.get_count(phone) >= pool.LIMIT:
                    logger.warning(
                        f"账号 {phone} 验证码连续 {cap_rounds} 轮未通过"
                        f"（{pool.get_count(phone)}/{pool.LIMIT}），换号"
                    )
                    if not _swap_account("captcha", acc):
                        logger.warning(f"无可用 {cc} 账号，店铺 {shop_id} 稍后重采")
                        return "retry"
                    cap_rounds = 0
                else:
                    logger.warning(
                        f"账号 {phone} 验证码 {CAPTCHA_RETRY} 次未通过，"
                        f"未达阈值({pool.get_count(phone)}/{pool.LIMIT})，不换号，稍后重试"
                    )
                continue

            # 2) 封号
            encoded = res.get("1")
            if encoded:
                try:
                    pad = len(encoded) % 4
                    decoded = base64.b64decode(encoded + "=" * (4 - pad) if pad else encoded).decode()
                    if json.loads(decoded).get("7") == "msg_ac_error_unknown_issue_1":
                        logger.error(f"账号 {phone} 被封!")
                        swapped = _swap_account("banned", acc)
                        try:
                            if rds.hlen(RCMD_POOL[cc]) == 0:
                                _feishu(
                                    f"【重大故障】{cc} 号池账号已全部被封禁（剩余 0 个）！",
                                    key=f"pool_empty:{cc}",
                                    cooldown=1800,
                                )
                        except Exception:
                            pass
                        if not swapped:
                            return "retry"
                        continue
                except Exception:
                    pass

            # 3) 签名被拒：连续多次 → 该号休眠（sign_fail 4小时）并换号
            if "90309999" in str(res):
                sign_fails += 1
                logger.warning(
                    f"账号 {phone} 店铺 {shop_id} 签名被拒 [{sign_fails}/{SIGN_FAIL_MAX}] "
                    f"action={res.get('0')} err_page={res.get('9')}{proxy_tag}"
                )
                if sign_fails >= SIGN_FAIL_MAX:
                    logger.warning(f"账号 {phone} 签名异常 {sign_fails} 次，休眠并换号")
                    if not _swap_account("sign_fail"):
                        logger.warning(f"无可用 {cc} 账号，店铺 {shop_id} 稍后重采")
                        return "retry"
                    sign_fails = 0
                continue

            # 4) 授权过期
            if res.get("error_code") == "user_is_unauthorizedUser is unauthorized.":
                _feishu("账号参数过期，任务终止！", key="unauthorized")
                stop.set()
                return "fatal"

            # 5) 其它错误
            if res.get("error"):
                ec, em = res["error"], res.get("error_msg", "")
                if ec == 10005 or "401" in str(em):
                    return "retry"
                service_errs += 1
                logger.warning(f"账号 {phone} 店铺 {shop_id} 接口 error={ec} msg={em} [{service_errs}/3]{proxy_tag}")
                if str(ec) == "1000000" and service_errs >= 3:
                    logger.error(f"账号 {phone} 店铺 {shop_id} 连续 {service_errs} 次 error={ec}({em})，从任务中踢出")
                    return "drop"
                if service_errs >= 5:
                    logger.warning(f"账号 {phone} 店铺 {shop_id} 连续接口异常 {service_errs} 次，放回队列重采")
                    return "retry"
                stop.wait(2)
                continue

            # 6) 正常数据：直传线上 S3（包结构与 seller.py 完全一致），按 no_more 控制翻页
            inner = res.get("data") or {}
            no_more = inner.get("no_more", True)
            total = inner.get("total") or api_total

            if item_cards_len > 0:
                try:
                    s3_uploaded = _upload_s3_online(cc, shop_id, res, total)
                except Exception as exc:
                    logger.warning(f"账号 {phone} 店铺 {shop_id} 第{pages+1}页 offset={offset} 线上S3上传异常: {exc}")
                    return "retry"
                if s3_uploaded:
                    rds.incrby(ITEM_COUNT[cc], item_cards_len)
                    collected += item_cards_len
                    logger.success(
                        f"账号 {phone} 店铺 {shop_id} 第{pages+1}页 offset={offset} 获取{item_cards_len}条 "
                        f"累计{collected}/{total} S3已上传{proxy_tag}"
                    )
                else:
                    logger.warning(f"账号 {phone} 店铺 {shop_id} 第{pages+1}页 offset={offset} S3上传失败{proxy_tag}，重试")
                    return "retry"
            else:
                logger.info(
                    f"账号 {phone} 店铺 {shop_id} 第{pages+1}页 offset={offset} 无商品数据 "
                    f"(total={total} no_more={no_more} keys={list(inner.keys())}){proxy_tag}"
                )

            if no_more:
                logger.info(f"账号 {phone} 店铺 {shop_id} 采集完成，共 {collected} 条")
                return "done"

            offset += PAGE_LIMIT
            pages += 1
            sign_fails = 0
            service_errs = 0

        if pages >= MAX_PAGES:
            logger.warning(f"店铺 {shop_id} 超过 {MAX_PAGES} 页，强制完成")
            return "done"
        return "retry"
    finally:
        if holding_account and phone:
            if cookies != saved_cookies:
                _persist_account(pool, phone, acc)
            pool.put_cookie(phone, "ok")
            _untrack_lock(cc, phone)


# ====== 主循环 ======

class Collector:
    def __init__(self, concurrent=DEFAULT_CONCURRENT):
        self.concurrent = concurrent
        self._stop = threading.Event()
        self._done = 0
        self._lock = threading.Lock()
        self._round_errors = 0

        signal.signal(signal.SIGINT, self._shutdown)
        signal.signal(signal.SIGTERM, self._shutdown)

    def _shutdown(self, *_):
        self._stop.set()
        _return_all()
        _release_held_locks()
        logger.info("安全退出")

    def run(self):
        active = _active_cc()
        if CLEAR_LOCKS_ON_START:
            for cc in active:
                POOLS[cc].clear_locks()
        exit_ip = _detect_local_exit_ip()
        logger.info(
            f"rcmd_items 本地算法直连版启动，并发: {self.concurrent}，活跃国家: {active}，"
            f"VPN_PROXY={VPN_PROXY or '系统路由'}，探测出口IP={exit_ip}"
        )
        if INCLUDE_CC:
            logger.info(f"  INCLUDE_CC = {INCLUDE_CC}")
        if EXCLUDE_CC:
            logger.info(f"  EXCLUDE_CC = {EXCLUDE_CC}")
        for cc in active:
            logger.info(f"  {cc}: {TASK_SET[cc]}")
        logger.info(
            f"待采集店铺: {_task_total()}，已完成店铺: {_done_count()}，"
            f"已上传商品: {_item_count()}"
        )
        atexit.register(_release_held_locks)

        while not self._stop.is_set():
            try:
                _recover()

                if _task_total() == 0 and sum(rds.scard(PROC_SET[cc]) for cc in active) == 0:
                    logger.info("任务 SET 已空，全部完成")
                    break

                threads = [
                    threading.Thread(target=self._worker, args=(i + 1,), daemon=True)
                    for i in range(self.concurrent)
                ]
                for t in threads:
                    t.start()

                while any(t.is_alive() for t in threads) and not self._stop.is_set():
                    self._stop.wait(30)
                    if not self._stop.is_set():
                        _recover()

                for t in threads:
                    t.join(timeout=5)
                self._round_errors = 0
                logger.info(
                    f"调度轮次结束，本次完成: {self._done}，历史已完成店铺: {_done_count()}，"
                    f"已上传商品: {_item_count()}"
                )
                if _task_total() == 0 and sum(rds.scard(PROC_SET[cc]) for cc in active) == 0:
                    break
            except Exception:
                self._round_errors += 1
                logger.error(traceback.format_exc())
                try:
                    _return_all()
                except Exception:
                    pass
                _release_held_locks()
                if self._round_errors >= 5:
                    _feishu("【重大故障】rcmd_items 调度连续异常 5 次，进程退出", key="loop_fatal")
                    logger.error("调度连续异常 5 次，退出")
                    break
                self._stop.wait(5)

        if self._stop.is_set():
            _return_all()
            _release_held_locks()
        logger.info(f"最终统计 —— 采集店铺: {_done_count()}，上传商品: {_item_count()}")

    def _worker(self, wid):
        active = _active_cc()
        fail_streak = 0
        while not self._stop.is_set():
            cc_with_tasks = [cc for cc in active if rds.scard(TASK_SET[cc]) > 0]
            if not cc_with_tasks:
                if sum(rds.scard(PROC_SET[cc]) for cc in active) == 0 and _task_total() == 0:
                    break
                self._stop.wait(5)
                continue

            cc = random.choice(cc_with_tasks)
            pool = POOLS[cc]
            acc = pool.get_cookie(timeout=60, stop_event=self._stop)
            if not acc:
                if self._stop.is_set():
                    break
                try:
                    pool_left = rds.hlen(RCMD_POOL[cc])
                except Exception:
                    pool_left = -1
                if pool_left == 0:
                    logger.error(f"[线程{wid}] {cc} 号池已无任何账号（可能全部被封），等待补充...")
                    _feishu(
                        f"【重大故障】{cc} 号池账号已全部被封禁/耗尽（剩余 0 个），采集已停滞！",
                        key=f"pool_empty:{cc}",
                        cooldown=1800,
                    )
                else:
                    logger.warning(
                        f"[线程{wid}] 暂无可用 {cc} 账号（剩余 {pool_left} 个均在限流/冷却中），等待 15s 后继续尝试"
                    )
                self._stop.wait(15)
                continue
            phone = acc["phone"]
            _track_lock(cc, phone)

            shop = _claim(cc)
            if not shop:
                pool.put_cookie(phone, "ok")
                _untrack_lock(cc, phone)
                if sum(rds.scard(PROC_SET[cc]) for cc in active) == 0 and _task_total() == 0:
                    break
                self._stop.wait(1)
                continue

            logger.info(f"[线程{wid}] {cc} {phone} -> {shop}")
            try:
                r = _collect(shop, acc, cc, self._stop)
                if r == "fatal":
                    _nack(shop, cc)
                    break
                elif r == "drop":
                    rds.srem(PROC_SET[cc], shop)
                    rds.hdel(TMOUT_KEY[cc], shop)
                    fail_streak = 0
                    logger.warning(f"[线程{wid}] 店铺 {shop} 已踢出任务队列")
                elif r == "done":
                    _ack(shop, cc)
                    fail_streak = 0
                    with self._lock:
                        self._done += 1
                    logger.info(
                        f"[线程{wid}] 店铺 {shop} 完成，本次累计: {self._done}，"
                        f"历史店铺: {_done_count()}，已上传商品: {_item_count()}"
                    )
                else:
                    _nack(shop, cc)
                    fail_streak += 1
                    backoff = min(30.0, 1.5 * (2 ** min(fail_streak - 1, 4)))
                    logger.warning(f"[线程{wid}] 店铺 {shop} 回退重采，退避 {backoff:.1f}s")
                    self._stop.wait(backoff)
            except (
                requests.exceptions.RequestException,
                httpx.HTTPError,
                RedisError,
                TimeoutError,
                ConnectionError,
            ) as exc:
                logger.warning(f"[线程{wid}] 店铺 {shop}({cc}) 瞬时网络/Redis异常，忽略告警并重采: {exc}")
                try:
                    _nack(shop, cc)
                except Exception:
                    pass
                fail_streak += 1
                self._stop.wait(min(30.0, 1.5 * (2 ** min(fail_streak - 1, 4))))
            except Exception:
                tb = traceback.format_exc()
                logger.error(tb)
                try:
                    _nack(shop, cc)
                except Exception:
                    pass
                fail_streak += 1
                self._stop.wait(min(30.0, 1.5 * (2 ** min(fail_streak - 1, 4))))


if __name__ == "__main__":
    _conc = os.environ.get("RCMD_CONCURRENT", "").strip()
    Collector(concurrent=int(_conc)).run() if _conc else Collector().run()
