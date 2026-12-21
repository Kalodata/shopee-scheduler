import atexit
import base64
import json
import os
import random
import signal
import sys
import threading
import time
import traceback
from pathlib import Path

import httpx
import requests
from loguru import logger
from requests.adapters import HTTPAdapter
from retry import retry
import redis

_VERIFY_ROOT = Path(__file__).resolve().parents[3]
if str(_VERIFY_ROOT) not in sys.path:
    sys.path.insert(0, str(_VERIFY_ROOT))
from main import solve_captcha
from captcha.miss_monitor import captcha_miss_scope

_CUR_DIR = str(Path(__file__).resolve().parent)
if _CUR_DIR not in sys.path:
    sys.path.insert(0, _CUR_DIR)
from _log_helper import (
    AcctRateTracker,
    brief_resp,
    decode_field1_reason,
    format_rate_tag,
    init_file_logger,
)

init_file_logger("KALOCLIP", Path(__file__).resolve().parent)
_RATE_TRACKER = AcctRateTracker()

# ====== 国家-域名映射 ======
DOMAIN_TO_COUNTRY = {
    "shopee.co.id": "ID",
    "seller.shopee.co.id": "ID",
    "shopee.co.th": "TH",
    "seller.shopee.co.th": "TH",
    "shopee.vn": "VN",
    "banhang.shopee.vn": "VN",
}
COUNTRY_TO_DOMAIN = {}
for _d, _c in DOMAIN_TO_COUNTRY.items():
    if _c not in COUNTRY_TO_DOMAIN:
        COUNTRY_TO_DOMAIN[_c] = _d

# ====== Redis ======
REMOTE_HOST = "r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com"
REMOTE_PORT = 6379
REMOTE_DB = 0
REMOTE_PASSWORD = "r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^"
server_redis = redis.Redis(host=REMOTE_HOST, port=REMOTE_PORT, db=REMOTE_DB, password=REMOTE_PASSWORD,
                           decode_responses=True)

# ====== 账号池（按国家分池 + 一号一绑定IP模式）======
# 注册落库写入：shopee:daily_cookies:{CC}（与 shopee:proxy:userid_bind:{CC} 联动）
def account_key(cc): return f"shopee:daily_cookies:{cc.upper()}"
def lock_key(cc): return f"shopee:daily_lock:{cc.upper()}"
def count_key(cc, phone): return f"shopee:daily_count:{cc.upper()}:{phone}"
def sleep_key(cc, phone): return f"shopee:daily_sleep:{cc.upper()}:{phone}"
def banned_key(cc): return f"shopee:daily_banned:{cc.upper()}"
def bind_hash_key(cc): return f"shopee:proxy:userid_bind:{cc.upper()}"


BAND_ACCOUNT_KEY = "shopee:available_cookies_band"
ACCOUNT_LIMIT = 800
ACCOUNT_COOL_SECONDS = 3600
ACCOUNT_SLEEP_SECONDS = 5 * 3600
USE_PROXY = os.environ.get("USE_PROXY", "1") == "1"  # True=服务端使用账号注册/绑定IP代理（use_proxy=true）
ONLY_BOUND_IP_ACCOUNTS = os.environ.get("ONLY_BOUND_IP", "1") == "1"  # True=仅启动使用已绑定IP的账号

# ====== 验证码 ======
CAPTCHA_RETRY = 3
CAPTCHA_DOMAIN = {"ID": "shopee.co.id", "TH": "shopee.co.th", "VN": "shopee.vn"}


def _build_captcha_url(ac_cert_d, domain):
    return (
        f"https://{domain}/verify/captcha?"
        f"anti_bot_tracking_id={ac_cert_d}"
        f"&app_key=Cart.PC&client_id=1"
        f"&next=https%3A%2F%2F{domain}%2Fverify%2Ftraffic%3F%3Fclient_id%3D"
        f"%26next%3Dhttps%253A%252F%252F{domain}%252Fm%252Fbelanja-instant"
        f"&redirect_type=2&scene=crawler_item&should_replace_history=true"
    )


# ====== 可靠队列 keys（日更店铺专用） ======
TASK_TIMEOUT = 600


def queue_key(cc): return f"shopee:shop_queue_daily_{cc}"
def processing_key(cc): return f"shopee:shop_queue_daily_{cc}:processing"
def timeout_key(cc): return f"shopee:shop_queue_daily_{cc}:timeout"


# ====== 飞书 ======
FEISHU_WEBHOOK = "https://open.feishu.cn/open-apis/bot/v2/hook/6dc9f41a-6d36-4c35-b87f-0b14db07a875"


def notify_feishu(msg: str):
    try:
        httpx.post(FEISHU_WEBHOOK, json={
            "msg_type": "text",
            "content": {"text": f"<at user_id=\"ou_ae4ab09893560016dd58ee3ffbedf5b5\">Rolins</at>\n{msg}"}
        }, timeout=10)
    except Exception as e:
        logger.error(f"飞书通知发送失败: {e}")


# ====== S3上传告警 ======
s3_fail_times = []
s3_fail_lock = threading.Lock()
S3_FAIL_WINDOW = 60
S3_FAIL_THRESHOLD = 10


def record_s3_failure():
    now = time.time()
    with s3_fail_lock:
        s3_fail_times.append(now)
        s3_fail_times[:] = [t for t in s3_fail_times if now - t <= S3_FAIL_WINDOW]
        if len(s3_fail_times) >= S3_FAIL_THRESHOLD:
            logger.error(f"S3上传在{S3_FAIL_WINDOW}秒内失败{len(s3_fail_times)}次")
            s3_fail_times.clear()
            notify_feishu(f"[日更店铺] S3上传异常：{S3_FAIL_WINDOW}秒内失败达到{S3_FAIL_THRESHOLD}次，请检查！")


# ====== 账号池操作（绑定 IP 校验与按国家隔离） ======

_thread_local = threading.local()
_SESSION_IDLE_REBUILD_SEC = 50.0
_held_locks_guard = threading.Lock()
_held_locks: dict[str, set[str]] = {}


def _track_lock(cc: str, phone: str) -> None:
    if not phone:
        return
    with _held_locks_guard:
        _held_locks.setdefault(cc.upper(), set()).add(phone)


def _untrack_lock(cc: str, phone: str) -> None:
    if not phone:
        return
    with _held_locks_guard:
        phones = _held_locks.get(cc.upper())
        if phones:
            phones.discard(phone)


def _release_process_locks(country_code: str | None = None) -> None:
    target_cc = country_code.upper() if country_code else None
    with _held_locks_guard:
        if target_cc:
            phones = list(_held_locks.pop(target_cc, set()))
            snapshot = {target_cc: phones} if phones else {}
        else:
            snapshot = {cc: list(phones) for cc, phones in _held_locks.items() if phones}
            _held_locks.clear()
    for cc, phones in snapshot.items():
        try:
            server_redis.srem(lock_key(cc), *phones)
            logger.info(f"[{cc}][退出解锁] 已释放本进程持有的 {len(phones)} 个账号锁")
        except Exception:
            pass


def _get_session() -> requests.Session:
    """每线程复用 HTTP Keep-Alive 连接池，空闲超过 50s 自动重建以防 ALB 60s 断连。"""
    now = time.monotonic()
    sess = getattr(_thread_local, "session", None)
    last_used = getattr(_thread_local, "last_used", 0.0)
    if sess is not None and (now - last_used) > _SESSION_IDLE_REBUILD_SEC:
        try:
            sess.close()
        except Exception:
            pass
        sess = None
    if sess is None:
        sess = requests.Session()
        sess.trust_env = False
        adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16)
        sess.mount("http://", adapter)
        sess.mount("https://", adapter)
        _thread_local.session = sess
    _thread_local.last_used = now
    return sess


def _is_account_bound(acc: dict, cc: str, bind_map: dict[str, str] | None = None) -> tuple[bool, str]:
    """检查账号是否已绑定注册/固定 IP，返回 (is_bound, bound_desc)。"""
    cookies = acc.get("cookies") or {}
    uid = str(cookies.get("userid") or cookies.get("SPC_U") or acc.get("phone") or "").strip()
    member = (acc.get("proxy_member") or "").strip()
    if not member and uid:
        member = (
            bind_map.get(uid, "") if bind_map is not None
            else (server_redis.hget(bind_hash_key(cc), uid) or "")
        ).strip()
    if member:
        return True, member
    proxy_url = (acc.get("proxy_url") or "").strip()
    if proxy_url:
        return True, proxy_url.split("@")[-1]
    return False, ""


def _resolve_acc_proxy_url(acc: dict) -> str:
    """优先使用账号自身绑定的完整 proxy_url，防止服务端按数字 userid 查到错位池 IP；缺失时交由服务端查找。"""
    proxy_url = (acc.get("proxy_url") or "").strip()
    if proxy_url:
        return proxy_url
    return ""


def _proxy_with_session(acc: dict | None = None) -> str:
    """过验证码时优先复用账号绑定同出口 proxy_url，未配置则走直连。"""
    return ((acc or {}).get("proxy_url") or "").strip()


def prepare_bound_accounts(cc: str) -> None:
    """启动时检查账号池：开启 ONLY_BOUND_IP_ACCOUNTS 时屏蔽未绑定 IP 账号，确保仅以绑定 IP 账号启动。"""
    cc = cc.upper()
    raw_map = server_redis.hgetall(account_key(cc))
    bind_map = server_redis.hgetall(bind_hash_key(cc))
    bound_cnt = 0
    unbound_phones = []
    unverified_phones = []
    for phone, val in raw_map.items():
        try:
            obj = json.loads(val)
        except Exception:
            continue
        obj.setdefault("phone", phone)
        ok, _ = _is_account_bound(obj, cc, bind_map)
        if ok:
            if obj.get("verifyed", True) is False:
                unverified_phones.append(phone)
            else:
                bound_cnt += 1
        else:
            unbound_phones.append(phone)
            if ONLY_BOUND_IP_ACCOUNTS:
                server_redis.set(sleep_key(cc, phone), 1, ex=3600)
    extra = []
    if unbound_phones:
        extra.append(f"已屏蔽未绑定 {len(unbound_phones)} 个: {unbound_phones[:5]}")
    if unverified_phones:
        extra.append(f"待过码(verifyed=False) {len(unverified_phones)} 个: {unverified_phones[:5]}")
    logger.info(
        f"[{cc}] 日更绑定IP账号就绪({account_key(cc)}): {bound_cnt}/{len(raw_map)} 个"
        + (f"（{'；'.join(extra)}）" if extra else "")
    )


def get_available_cookie(country_code):
    cc = country_code.upper()
    data = server_redis.hgetall(account_key(cc))
    bind_map = server_redis.hgetall(bind_hash_key(cc)) if ONLY_BOUND_IP_ACCOUNTS else None
    candidates = []
    for hash_key, value in data.items():
        try:
            obj = json.loads(value)
        except Exception:
            continue
        if not obj.get("phone"):
            obj["phone"] = hash_key
        phone = obj["phone"]
        if not obj.get("cookies") or obj.get("verifyed", True) is False:
            continue
        domain = obj.get("domain", "")
        if domain and DOMAIN_TO_COUNTRY.get(domain) not in (None, cc):
            continue
        if ONLY_BOUND_IP_ACCOUNTS and not _is_account_bound(obj, cc, bind_map)[0]:
            continue
        cnt = server_redis.get(count_key(cc, phone))
        if cnt and int(cnt) >= ACCOUNT_LIMIT:
            continue
        if server_redis.exists(sleep_key(cc, phone)):
            continue
        candidates.append(obj)

    if not candidates:
        return None

    random.shuffle(candidates)
    lk = lock_key(cc)
    for obj in candidates:
        phone = obj["phone"]
        if server_redis.sadd(lk, phone):
            _track_lock(cc, phone)
            return obj

    return None


def release_cookie(phone, cc):
    if not phone:
        return
    server_redis.srem(lock_key(cc), phone)
    _untrack_lock(cc, phone)


def cooldown_cookie(phone, cc):
    server_redis.srem(lock_key(cc), phone)
    _untrack_lock(cc, phone)
    ttl = server_redis.ttl(count_key(cc, phone))
    logger.warning(f"[{cc}] 账号 {phone} 达到{ACCOUNT_LIMIT}次上限，剩余冷却 {ttl} 秒")


def sleep_cookie(phone, cc):
    server_redis.set(sleep_key(cc, phone), 1, ex=ACCOUNT_SLEEP_SECONDS)
    server_redis.srem(lock_key(cc), phone)
    _untrack_lock(cc, phone)
    logger.warning(f"[{cc}] 账号 {phone} 连续签名失败，休眠 {ACCOUNT_SLEEP_SECONDS // 3600} 小时")


def incr_cookie_count(phone, cc):
    ck = count_key(cc, phone)
    count = server_redis.incr(ck)
    if count == 1:
        server_redis.expire(ck, ACCOUNT_COOL_SECONDS)
    return count


def get_cookie_count(phone, cc):
    val = server_redis.get(count_key(cc, phone))
    return int(val) if val else 0


def ban_cookie(phone, account_obj, cc):
    server_redis.sadd(banned_key(cc), phone)
    server_redis.hdel(account_key(cc), phone)
    server_redis.hset(BAND_ACCOUNT_KEY, phone, json.dumps(account_obj, ensure_ascii=False))
    server_redis.srem(lock_key(cc), phone)
    _untrack_lock(cc, phone)
    logger.error(f"[{cc}] 账号 {phone} 已被封禁，移入封号列表")


def mark_captcha(phone, account_obj, cc):
    account_obj['verifyed'] = False
    server_redis.hset(account_key(cc), phone, json.dumps(account_obj, ensure_ascii=False))
    server_redis.srem(lock_key(cc), phone)
    _untrack_lock(cc, phone)
    logger.warning(f"[{cc}] 账号 {phone} 触发验证码，标记verifyed=False")


_no_account_notified = {}
_no_account_lock = threading.Lock()


def acquire_cookie_wait(country_code, stop_event: threading.Event | None = None, max_wait: float | None = 180.0):
    cc = country_code.upper()
    start = time.monotonic()
    while True:
        if stop_event is not None and stop_event.is_set():
            return None
        obj = get_available_cookie(cc)
        if obj:
            with _no_account_lock:
                _no_account_notified.pop(cc, None)
            logger.info(
                f"[{threading.current_thread().name}] 获取到账号: {obj.get('phone')} "
                f"(domain={obj.get('domain')} ip={obj.get('register_ip') or obj.get('proxy_member') or '自定义'})"
            )
            return obj
        if max_wait is not None and (time.monotonic() - start) >= max_wait:
            logger.warning(f"[{threading.current_thread().name}] 等待 {int(max_wait)}s 仍无可用账号(国家={cc})，放弃等待")
            return None
        logger.warning(f"[{threading.current_thread().name}] 无可用账号(国家={cc})，等待5秒...")
        with _no_account_lock:
            last = _no_account_notified.get(cc, 0)
            if time.time() - last > 7200:
                _no_account_notified[cc] = time.time()
                notify_feishu(f"[日更店铺][{cc}] 无可用账号，采集已暂停等待中，请检查账号池 {account_key(cc)}！")
        if stop_event is not None:
            stop_event.wait(5)
        else:
            time.sleep(5)


# ====== 可靠队列操作 ======

def ack_task(cc, shop_id):
    server_redis.lrem(processing_key(cc), 1, shop_id)
    server_redis.hdel(timeout_key(cc), shop_id)


def nack_task(cc, shop_id):
    server_redis.lrem(processing_key(cc), 1, shop_id)
    server_redis.hdel(timeout_key(cc), shop_id)
    server_redis.rpush(queue_key(cc), shop_id)


def recover_timeout_tasks(cc):
    now = int(time.time())
    all_tasks = server_redis.hgetall(timeout_key(cc))
    recovered = 0
    for shop_id, ts in all_tasks.items():
        if now - int(ts) > TASK_TIMEOUT:
            server_redis.lrem(processing_key(cc), 1, shop_id)
            server_redis.hdel(timeout_key(cc), shop_id)
            server_redis.rpush(queue_key(cc), shop_id)
            recovered += 1
    orphans = server_redis.lrange(processing_key(cc), 0, -1)
    timeout_set = set(all_tasks.keys())
    for shop_id in orphans:
        if shop_id not in timeout_set:
            server_redis.lrem(processing_key(cc), 1, shop_id)
            server_redis.rpush(queue_key(cc), shop_id)
            recovered += 1
    if recovered:
        logger.warning(f"[{cc}][回收] {recovered} 个超时任务已放回主队列")


RETURN_LUA = """
local items = redis.call('LRANGE', KEYS[2], 0, -1)
if #items == 0 then return 0 end
for i = 1, #items do
    redis.call('RPUSH', KEYS[1], items[i])
    redis.call('HDEL', KEYS[3], items[i])
end
redis.call('DEL', KEYS[2])
return #items
"""
_return_script = None


def return_all_processing(cc):
    global _return_script
    if _return_script is None:
        _return_script = server_redis.register_script(RETURN_LUA)
    count = _return_script(keys=[queue_key(cc), processing_key(cc), timeout_key(cc)])
    if count:
        logger.warning(f"[{cc}][退出回收] {count} 个处理中任务已放回主队列")


@retry(tries=3,delay=1)
def get_shop_info(country,shop_id):
    headers = {
        "accept": "*/*",
        "Authorization": "Bearer shopee&10086"
    }
    url = 'http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/web/affiliate/get_shop_info'
    params = {
        "country": country.upper(),
        "shop_id": shop_id
    }
    response = _get_session().get(url, headers=headers, params=params, timeout=15)
    if response.status_code == 200:
        return response.json()

    raise Exception(f"获取店铺信息失败，shope_id:{shop_id},country:{country}")


# ====== S3上传 ======

@retry(tries=3, delay=1)
def post_2_s3(countryCode, payload,source):
    headers = {
        "accept": "application/json",
        "Authorization": "Bearer data&shopee_123",
        "Content-Type": "application/json"
    }
    url = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/web/affiliate/upload_shopee_product_details"
    params = {
        "country": countryCode,
        "source": source
    }
    response = _get_session().post(url, headers=headers, params=params, json=payload, timeout=10)
    response.raise_for_status()
    return True


def calc_time(func, *args, **kwargs):
    start = time.time()
    result = func(*args, **kwargs)
    logger.info(f"耗时: {time.time() - start:.3f} 秒")
    return result


# ====== 环境配置 ======
ENV_KEY = "shopee_product:env"

_env_cache = {}
_env_cache_ts = 0


def get_env_config():
    global _env_cache, _env_cache_ts
    now = time.time()
    if _env_cache and now - _env_cache_ts < 300:
        return _env_cache
    data = server_redis.hgetall(ENV_KEY)
    if data:
        for k, v in data.items():
            try:
                _env_cache = json.loads(v)
                _env_cache_ts = now
                return _env_cache
            except Exception:
                continue
    return _env_cache


# ====== 请求 items/list（线上接口签名） ======

@retry(tries=2, delay=1)
def fetch_items_list(countryCode, shop_id, offset, cookies, proxy_url=""):
    """调用线上 items_list 接口（服务端签名 + 注册/绑定IP代理），返回上游 Shopee 原始响应。"""
    API_BASE = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/web/seller"
    params = {
        "shop_id": shop_id,
        "offset": offset,
        "country": countryCode,
        "upload_s3": "false",
        "use_proxy": "true" if USE_PROXY else "false",
    }
    if USE_PROXY and proxy_url:
        params["proxy_url"] = proxy_url
    resp = _get_session().post(
        f"{API_BASE}/items_list",
        params=params,
        headers={"Authorization": "Bearer shopee&10086", "Content-Type": "application/json"},
        json=cookies,
        timeout=45,
    )
    resp.raise_for_status()
    body = resp.json()
    if body.get("code") != 200:
        raise RuntimeError(f"接口业务失败 code={body.get('code')}: {body.get('message')}")
    data = body.get("data") or {}
    updated_cookies = data.get("updated_cookies") or {}
    if updated_cookies and isinstance(cookies, dict):
        cookies.update(updated_cookies)
    return data.get("response", {})


# ====== 业务主类 ======

class ItemListRunner:
    def __init__(self, countryCode="ID", concurrent=1, done_callback=None):
        self.countryCode = countryCode
        self.concurrent = concurrent
        self._stop_event = threading.Event()
        self.times = 0
        self._times_lock = threading.Lock()
        self.count = 0
        self._error_times = []
        self._error_lock = threading.Lock()
        self._last_recover_time = time.time()
        self._was_busy = False
        self._done_callback = done_callback

    def _fetch_one(self):
        item = server_redis.rpoplpush(queue_key(self.countryCode), processing_key(self.countryCode))
        if item:
            server_redis.hset(timeout_key(self.countryCode), item, str(int(time.time())))
        return item

    def _process_one(self, shop_id):
        cc = self.countryCode.upper()
        account_obj = acquire_cookie_wait(cc, stop_event=self._stop_event, max_wait=120.0)
        if not account_obj:
            return 'no_account'
        current_cookie = account_obj["cookies"]
        phone = account_obj.get("phone", "")
        req_proxy_url = _resolve_acc_proxy_url(account_obj)
        holding_account = True

        consecutive_errors = 0
        empty_errors = 0
        api_errors = 0
        err_swaps = 0
        sign_fail_count = 0
        sign_swaps = 0
        offset = 0
        total_collected = 0
        total = None
        next_offset = 0
        max_offset_reached = False
        page_count = 0
        max_pages = 50000
        stalled_pages = 0
        upload_failed = False
        rate_tag = ""

        def _swap_account(reason: str = "ok") -> bool:
            nonlocal account_obj, current_cookie, phone, req_proxy_url, holding_account
            nonlocal consecutive_errors, empty_errors, api_errors, sign_fail_count
            old_phone = phone
            old_obj = account_obj
            if reason == "ok":
                new_obj = get_available_cookie(cc)
                if holding_account and old_phone:
                    release_cookie(old_phone, cc)
                    holding_account = False
                if new_obj is None:
                    new_obj = acquire_cookie_wait(cc, stop_event=self._stop_event, max_wait=60.0)
                if not new_obj:
                    return False
            else:
                if holding_account and old_phone:
                    if reason == "limit":
                        cooldown_cookie(old_phone, cc)
                    elif reason == "captcha":
                        mark_captcha(old_phone, old_obj, cc)
                    elif reason == "banned":
                        ban_cookie(old_phone, old_obj, cc)
                    elif reason == "sleep":
                        sleep_cookie(old_phone, cc)
                    else:
                        release_cookie(old_phone, cc)
                    holding_account = False
                new_obj = acquire_cookie_wait(cc, stop_event=self._stop_event, max_wait=120.0)
                if not new_obj:
                    return False
            account_obj = new_obj
            current_cookie = account_obj["cookies"]
            phone = account_obj.get("phone", "")
            req_proxy_url = _resolve_acc_proxy_url(account_obj)
            holding_account = True
            consecutive_errors = 0
            empty_errors = 0
            api_errors = 0
            sign_fail_count = 0
            return True

        try:
            while not max_offset_reached and page_count < max_pages and not self._stop_event.is_set():
                cur_cnt = get_cookie_count(phone, cc)
                if cur_cnt >= ACCOUNT_LIMIT:
                    logger.info(f"[{cc}] 账号 {phone} 已达上限 cnt={cur_cnt}/{ACCOUNT_LIMIT}，冷却并换号")
                    if not _swap_account("limit"):
                        return 'no_account'
                    continue

                with self._error_lock:
                    now = time.time()
                    self._error_times = [t for t in self._error_times if now - t <= 60]
                    if len(self._error_times) >= 60:
                        logger.error("一分钟内错误超过60次，终止程序")
                        notify_feishu("[日更店铺] items/list一分钟内错误超过60次，程序终止！")
                        self._stop_event.set()
                        break

                try:
                    gap_s = _RATE_TRACKER.tick(cc, phone)
                    used_cnt = incr_cookie_count(phone, cc)
                    t_req = time.monotonic()
                    res_items = fetch_items_list(cc, shop_id, offset, current_cookie, proxy_url=req_proxy_url)
                    cost_ms = int((time.monotonic() - t_req) * 1000)
                    rate_tag = format_rate_tag(used_cnt, ACCOUNT_LIMIT, gap_s, cost_ms)
                    consecutive_errors = 0
                except Exception as e:
                    err_text = str(e)
                    logger.error(f"[{cc}] 账号 {phone} 请求异常 cnt={get_cookie_count(phone, cc)}/{ACCOUNT_LIMIT}: {err_text}")
                    if "timed out" in err_text.lower():
                        logger.warning(f"[{cc}] 店铺 {shop_id} 请求超时，释放账号 {phone} 并将店铺放回队列")
                        return 'retry'
                    consecutive_errors += 1
                    if consecutive_errors >= 3:
                        if err_swaps < 1:
                            err_swaps += 1
                            logger.warning(f"[{cc}] 账号 {phone} 连续{consecutive_errors}次异常，释放并换号继续")
                            if not _swap_account("ok"):
                                return 'no_account'
                            continue
                        logger.error(f"连续{consecutive_errors}次异常且已换号，放回队列")
                        return 'retry'
                    time.sleep(2)
                    continue

                if not res_items or not isinstance(res_items, dict):
                    empty_errors += 1
                    logger.warning(f"[{cc}] 账号 {phone} 返回数据格式异常 [{empty_errors}/3] {rate_tag}: {str(res_items)[:200]}")
                    if empty_errors >= 3:
                        if err_swaps < 1:
                            err_swaps += 1
                            logger.warning(f"[{cc}] 账号 {phone} 连续{empty_errors}次返回空/非dict，释放并换号继续")
                            if not _swap_account("ok"):
                                return 'no_account'
                            continue
                        return 'retry'
                    time.sleep(2)
                    continue
                empty_errors = 0

                if res_items.get('6'):
                    # res_items['6']['0'] 是 anti_bot_tracking_id，仅用于拼验证码 URL，不能覆盖 cookies['AC_CERT_D']
                    tracking_id = (res_items.get('6') or {}).get('0', '')
                    captcha_domain = CAPTCHA_DOMAIN.get(cc, "shopee.co.id")
                    solved = False

                    for cap_i in range(CAPTCHA_RETRY):
                        if not tracking_id or self._stop_event.is_set():
                            break
                        cap_url = _build_captcha_url(tracking_id, captcha_domain)
                        cap_proxy = _proxy_with_session(account_obj)
                        cap_tag = cap_proxy.split("@")[-1] if "@" in cap_proxy else (cap_proxy or "direct")
                        logger.info(f"[{cc}] 账号 {phone} 触发验证码（代理={cap_tag} {rate_tag} {brief_resp(res_items)}），尝试解题 [{cap_i+1}/{CAPTCHA_RETRY}]")
                        try:
                            with captcha_miss_scope(
                                cc,
                                phone=phone,
                                target=f"shop={shop_id}",
                                proxy=cap_tag,
                                source=Path(__file__).name,
                                notify_fn=notify_feishu,
                            ):
                                cap_result = solve_captcha(cap_url, proxy=cap_proxy, cookies=current_cookie, max_retry=5)
                        except Exception as e:
                            logger.warning(f"[{cc}] 账号 {phone} 验证码解题异常 [{cap_i+1}/{CAPTCHA_RETRY}]: {e}")
                            cap_result = None

                        if isinstance(cap_result, str):
                            account_obj['cookies']['AC_CERT_D'] = cap_result
                            current_cookie = account_obj['cookies']
                            server_redis.hset(account_key(cc), phone, json.dumps(account_obj, ensure_ascii=False))
                            logger.success(f"[{cc}] 账号 {phone} 验证码通过，AC_CERT_D已更新，继续采集")
                            solved = True
                            break

                        if isinstance(cap_result, int):
                            logger.warning(f"[{cc}] 账号 {phone} 验证码类型 type={cap_result}，非type5/10/11，重新请求刷新 [{cap_i+1}/{CAPTCHA_RETRY}]")
                        else:
                            logger.warning(f"[{cc}] 账号 {phone} 验证码解题失败，重新请求刷新 [{cap_i+1}/{CAPTCHA_RETRY}]")

                        try:
                            incr_cookie_count(phone, cc)
                            res2 = fetch_items_list(cc, shop_id, offset, current_cookie, proxy_url=req_proxy_url)
                        except Exception:
                            continue
                        if isinstance(res2, dict) and res2.get('6'):
                            new_tid = (res2.get('6') or {}).get('0', '')
                            if new_tid:
                                tracking_id = new_tid
                        elif (
                            isinstance(res2, dict)
                            and res2
                            and not res2.get('error')
                            and not res2.get('error_code')
                            and "90309999" not in str(res2)
                        ):
                            solved = True
                            break
                        continue

                    if solved:
                        continue

                    logger.warning(f"[{cc}] 账号 {phone} 验证码 {CAPTCHA_RETRY} 次都未通过 cnt={get_cookie_count(phone, cc)}/{ACCOUNT_LIMIT}，换号")
                    if not _swap_account("captcha"):
                        return 'no_account'
                    continue

                is_banned, decoded1 = decode_field1_reason(res_items)
                if is_banned:
                    logger.error(f"[{cc}] 账号 {phone} 被封! {rate_tag} decoded={decoded1} {brief_resp(res_items)}")
                    if not _swap_account("banned"):
                        return 'no_account'
                    continue

                if "90309999" in str(res_items):
                    sign_fail_count += 1
                    extra1 = f" decoded1={decoded1}" if decoded1 else ""
                    logger.warning(f"[{cc}] 账号 {phone} 签名/风控被拒(90309999) [{sign_fail_count}/5] {rate_tag} {brief_resp(res_items)}{extra1}")
                    with self._error_lock:
                        self._error_times.append(time.time())
                    if sign_fail_count >= 5:
                        if sign_swaps < 1:
                            sign_swaps += 1
                            if not _swap_account("sleep"):
                                return 'no_account'
                            continue
                        return 'retry'
                    time.sleep(1.5)
                    continue

                if res_items.get('error_code'):
                    if res_items.get('error_code') == "user_is_unauthorizedUser is unauthorized.":
                        logger.error(f"[{cc}] 账号 {phone} 参数过期(user_is_unauthorizedUser) {rate_tag} {brief_resp(res_items)}")
                        notify_feishu(f"[日更店铺] 账号参数过期，任务终止！error_code=user_is_unauthorizedUser")
                        self._stop_event.set()
                        return 'fatal'

                if res_items.get('error'):
                    error_code = res_items.get('error')
                    error_msg = res_items.get('error_msg', '')
                    extra1 = f" decoded1={decoded1}" if decoded1 else ""
                    if error_code == 10005 or '401' in str(error_msg):
                        logger.warning(f"[{cc}] 账号 {phone} 未授权 {rate_tag} {brief_resp(res_items)}{extra1}")
                        return 'retry'

                    api_errors += 1
                    logger.warning(f"[{cc}] 账号 {phone} 请求错误 [{api_errors}/3] {rate_tag} {brief_resp(res_items)}{extra1}")
                    if api_errors >= 3:
                        return 'retry'
                    time.sleep(2)
                    continue
                api_errors = 0

                current_items = res_items.get('items', [])
                current_count = len(current_items)
                total_collected += current_count
                total = res_items.get('total', 0)
                next_offset = res_items.get('next_offset', 0)
                page_count += 1
                sign_fail_count = 0

                logger.info(f"[{cc}] 店铺 {shop_id} 账号 {phone} 第{page_count}页 offset={offset} "
                            f"获取{current_count}条 累计{total_collected}/{total} next={next_offset} {rate_tag}")

                if current_items:
                    post_data = {
                        "req": {
                            "countryCode": self.countryCode,
                            "instanceId": f"{shop_id}.{int(time.time() * 1000)}",
                        },
                        "resp": {
                            'code': 200,
                            'data': {
                                'items': res_items,
                                'total': total,
                                'shop_id': shop_id,
                                'is_complete': False,
                            },
                            "message": "success",
                        }
                    }

                    try:
                        calc_time(post_2_s3, self.countryCode, post_data, "items_list")
                        self.count += 1
                        logger.success(f"店铺 {shop_id} 第{page_count}页数据上传成功")
                    except Exception as e:
                        upload_failed = True
                        logger.error(f"店铺 {shop_id} 第{page_count}页上传S3失败: {e}")
                        record_s3_failure()
                        break

                if total is not None and next_offset >= total:
                    max_offset_reached = True
                    logger.info(f"店铺 {shop_id} 数据已完整采集，共 {total_collected} 条数据")
                    break
                elif not current_items and next_offset <= offset:
                    stalled_pages += 1
                    logger.warning(f"店铺 {shop_id} 返回空页且offset未推进({offset}->{next_offset}) [{stalled_pages}/3]")
                    if stalled_pages >= 3:
                        break
                    time.sleep(1)
                else:
                    stalled_pages = 0
                    offset = next_offset
                    time.sleep(random.uniform(0.3, 0.8))

        finally:
            if holding_account and phone:
                release_cookie(phone, cc)
                holding_account = False
                logger.debug(f"[{cc}][释放账号] {shop_id} {phone} cnt={get_cookie_count(phone, cc)}/{ACCOUNT_LIMIT} pages={page_count} collected={total_collected}")

        if upload_failed:
            logger.warning(f"店铺 {shop_id} S3上传失败，放回队列重试")
            return 'retry'
        if total is not None and next_offset >= total:
            return 'done'
        if max_offset_reached and total and total > 0 and total_collected >= total:
            return 'done'
        if total_collected > 0 and (total is None or total == 0):
            return 'done'
        if page_count >= max_pages:
            return 'done'

        logger.warning(f"店铺 {shop_id} 仅采集 {total_collected}/{total} 条，未达阈值")
        return 'retry'

    def run(self):
        cc = self.countryCode.upper()
        exit_when_done = os.environ.get("KALOCLIP_EXIT_WHEN_DONE", "1") == "1"
        self._no_account_exit = False
        server_redis.delete(lock_key(cc))
        logger.info(
            f"[{cc}] 日更店铺采集启动，并发: {self.concurrent}，"
            f"USE_PROXY={USE_PROXY}，ONLY_BOUND_IP_ACCOUNTS={ONLY_BOUND_IP_ACCOUNTS}，EXIT_WHEN_DONE={exit_when_done}"
        )
        logger.info(f"[{cc}]   account_pool: {account_key(cc)} | bind_key: {bind_hash_key(cc)}")
        logger.info(f"[{cc}]   queue: {queue_key(cc)} | processing: {processing_key(cc)}")
        prepare_bound_accounts(cc)
        recover_timeout_tasks(cc)
        self._last_recover_time = time.time()

        while not self._stop_event.is_set():
            try:
                if time.time() - self._last_recover_time > 30:
                    recover_timeout_tasks(cc)
                    self._last_recover_time = time.time()

                src = server_redis.llen(queue_key(cc))
                if src > 0:
                    self._was_busy = True
                    threads = []
                    for i in range(self.concurrent):
                        t = threading.Thread(target=self._worker_loop, args=(i + 1,), daemon=True)
                        t.start()
                        threads.append(t)
                    for t in threads:
                        t.join()
                    logger.info(f"[{cc}] 本轮完成，累计成功: {self.times}, 队列剩余: {server_redis.llen(queue_key(cc))}")
                    notify_feishu(f"[日更店铺][{cc}] 本轮完成，累计成功: {self.times}, 队列剩余: {server_redis.llen(queue_key(cc))}")
                    if self._no_account_exit and exit_when_done:
                        logger.error(f"[{cc}] 账号池长期无可用账号，退出 {cc} 采集线程")
                        break
                    continue

                recover_timeout_tasks(cc)
                if server_redis.llen(queue_key(cc)) > 0:
                    continue

                remaining = server_redis.llen(processing_key(cc))
                if remaining > 0:
                    logger.info(f"[{cc}] 主队列为空，{remaining} 个任务处于处理中，等待校验/超时回收...")
                    self._stop_event.wait(10)
                else:
                    if self._was_busy:
                        self._was_busy = False
                        if self._done_callback:
                            self._done_callback(cc)
                    if exit_when_done:
                        logger.info(f"[{cc}] 任务队列与处理中集合已全部清空，安全退出")
                        break
                    logger.info(f"[{cc}] 队列为空，60秒后重新检查...")
                    self._stop_event.wait(60)

            except Exception:
                logger.error(traceback.format_exc())
                return_all_processing(cc)
                notify_feishu(f"[日更店铺][{cc}] items/list接口异常！")
                if exit_when_done:
                    break
                self._stop_event.wait(60)

        if self._stop_event.is_set():
            return_all_processing(cc)
        _release_process_locks(cc)

    def _worker_loop(self, worker_id):
        cc = self.countryCode.upper()

        logger.debug(f"[{cc}] 工作线程 {worker_id} 启动")
        while not self._stop_event.is_set():
            shop_id = self._fetch_one()
            if not shop_id:
                break

            logger.info(f"[{cc}][线程{worker_id}] 取到任务 {shop_id}")
            try:
                try:
                    shop_res = get_shop_info(cc, shop_id)
                except Exception as e:
                    shop_res = {}
                    logger.warning(f"[{cc}] 获取店铺信息异常(不阻塞items采集) shop_id={shop_id}: {e}")

                if shop_res.get("data"):
                    shop_data = {
                        "req": {
                            "countryCode": cc,
                            "instanceId": f"{shop_id}.{int(time.time() * 1000)}",
                        },
                        "resp": {
                            'code': 200,
                            'data': {
                                'shopid': shop_id,
                                'data': shop_res.get("data"),
                            },
                            "message": "success",
                        }
                    }
                    try:
                        calc_time(post_2_s3, self.countryCode, shop_data, "shop_info")
                    except Exception as e:
                        logger.warning(f"[{cc}] shop_info 上传 S3 失败(继续采集items) shop_id={shop_id}: {e}")
                else:
                    logger.error(f"获取店铺信息失败：shop_id:{shop_id},cc:{cc}")
                    notify_feishu(f"[日更店铺] 获取店铺信息失败：shop_id:{shop_id},cc:{cc}")

                result = self._process_one(shop_id)

                if result == 'fatal':
                    logger.error(f"[{cc}][线程{worker_id}] 致命错误，终止所有线程")
                    nack_task(cc, shop_id)
                    self._stop_event.set()
                    break

                if result == 'no_account':
                    logger.warning(f"[{cc}][线程{worker_id}] 无可用账号，放回任务 {shop_id} 并退出线程")
                    nack_task(cc, shop_id)
                    self._no_account_exit = True
                    break

                if result == 'done':
                    ack_task(cc, shop_id)
                    with self._times_lock:
                        self.times += 1
                    logger.info(f"[{cc}][线程{worker_id}] 店铺 {shop_id} 完成，累计: {self.times}")
                else:
                    nack_task(cc, shop_id)
            except Exception:
                logger.error(f"[{cc}][线程{worker_id}] 异常: {traceback.format_exc()}")
                nack_task(cc, shop_id)

        logger.debug(f"[{cc}] 工作线程 {worker_id} 退出")


# ====== 主入口 ======

_all_runners = []
_stop_event = threading.Event()


def _graceful_shutdown(signum, frame):
    logger.warning(f"收到退出信号 {signum}，停止所有任务...")
    _stop_event.set()
    for runner in _all_runners:
        runner._stop_event.set()
        return_all_processing(runner.countryCode)
    _release_process_locks()
    logger.info("安全退出完成")


if __name__ == '__main__':
    COUNTRIES = [
        c.strip().upper()
        for c in os.environ.get("KALOCLIP_COUNTRIES", "ID,VN").split(",")
        if c.strip()
    ]

    signal.signal(signal.SIGINT, _graceful_shutdown)
    signal.signal(signal.SIGTERM, _graceful_shutdown)
    atexit.register(_release_process_locks)

    _done_countries = set()
    _done_lock = threading.Lock()

    def _on_country_done(cc):
        with _done_lock:
            _done_countries.add(cc)
            if _done_countries >= set(COUNTRIES):
                summary = "\n".join(f"  {r.countryCode}: {r.times} 个店铺" for r in _all_runners)
                notify_feishu(f"[日更店铺] 所有国家采集完成\n{summary}")
                _done_countries.clear()

    threads = []
    for cc in COUNTRIES:
        runner = ItemListRunner(countryCode=cc, concurrent=1, done_callback=_on_country_done)
        _all_runners.append(runner)
        t = threading.Thread(target=runner.run, name=f"Country-{cc}", daemon=True)
        t.start()
        threads.append(t)
        logger.info(f"已启动 {cc} 采集线程")

    for t in threads:
        t.join()
    logger.info("所有目标国家任务已完成，主进程退出")


