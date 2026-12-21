import base64
import json
import os
import random
import signal
import sys
import atexit
import threading
import time
import traceback
from pathlib import Path

import httpx
import requests
from requests.adapters import HTTPAdapter
from loguru import logger
from retry import retry
import redis

_VERIFY_ROOT = str(Path(__file__).resolve().parents[3])
if _VERIFY_ROOT not in sys.path:
    sys.path.insert(0, _VERIFY_ROOT)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from main import solve_captcha
from captcha.miss_monitor import captcha_miss_scope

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

# ====== 接口地址 ======
ONLINE_API_HOST = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com"
API_HOST = ONLINE_API_HOST
# API_HOST = "http://127.0.0.1:8000"

# ====== Redis ======
REMOTE_HOST = "r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com"
REMOTE_PORT = 6379
REMOTE_DB = 0
REMOTE_PASSWORD = "r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^"
server_redis = redis.Redis(host=REMOTE_HOST, port=REMOTE_PORT, db=REMOTE_DB, password=REMOTE_PASSWORD,
                           decode_responses=True)

# ====== 账号池 / 并发 / 连接池 ======
ACCOUNT_KEY = "shopee:available_cookies_rcmd"
BAND_ACCOUNT_KEY = "shopee:available_cookies_band"
ACCOUNT_LOCK_KEY = "shopee:available_cookies_locked"
ACCOUNT_COUNT_PREFIX = "shopee:cookie_count:"
ACCOUNT_SLEEP_PREFIX = "shopee:cookie_sleep:"
ACCOUNT_BANNED_KEY = "shopee:banned_list"
ACCOUNT_LIMIT = 200
ACCOUNT_COOL_SECONDS = 3600
ACCOUNT_SLEEP_SECONDS = 5 * 3600
CLEAR_LOCKS_ON_START = os.environ.get("CLEAR_LOCKS", "1") == "1"

_thread_local = threading.local()
_held_lock = threading.Lock()
_held_phones: set[str] = set()


def _get_session() -> requests.Session:
    """每线程复用 HTTP Keep-Alive 连接池，避免频繁握手开销。"""
    sess = getattr(_thread_local, "session", None)
    if sess is None:
        sess = requests.Session()
        adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16)
        sess.mount("http://", adapter)
        sess.mount("https://", adapter)
        _thread_local.session = sess
    return sess


def _track_lock(phone: str) -> None:
    if phone:
        with _held_lock:
            _held_phones.add(phone)


def _untrack_lock(phone: str) -> None:
    if phone:
        with _held_lock:
            _held_phones.discard(phone)


def _release_held_locks() -> None:
    """仅释放本进程持有的账号锁，避免多线程/多机同时运行时误删其它实例的锁。"""
    with _held_lock:
        phones = list(_held_phones)
        _held_phones.clear()
    if phones:
        try:
            server_redis.srem(ACCOUNT_LOCK_KEY, *phones)
            logger.info(f"已释放本进程持有的 {len(phones)} 个账号锁")
        except Exception:
            pass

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


# ====== 可靠队列 keys（店铺收录专用，与 test 区分） ======
TASK_TIMEOUT = 600
SHOP_DONE_KEY = "shopee_shop_daily:shop_done"
TASK_REFRESH_INTERVAL = 12 * 3600


# 待办集合(SET，天然去重) / 处理中哈希(HASH shop_id->开始时间戳)
def queue_key(cc): return f"shopee_shop_daily:shop_pending_{cc}"


def processing_key(cc): return f"shopee_shop_daily:shop_processing_{cc}"


# 旧版 list 队列键（用于启动迁移）
def _old_queue_key(cc): return f"shopee_shop_daily:shop_collect_queue_{cc}"


def _old_processing_key(cc): return f"shopee_shop_daily:shop_collect_processing_{cc}"


def _old_timeout_key(cc): return f"shopee_shop_daily:shop_collect_timeout_{cc}"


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
            notify_feishu(f"[店铺收录] S3上传异常：{S3_FAIL_WINDOW}秒内失败达到{S3_FAIL_THRESHOLD}次，请检查！")


# ====== 账号池操作 ======

def get_available_cookie(country_code=None):
    data = server_redis.hgetall(ACCOUNT_KEY)
    banned = server_redis.smembers(ACCOUNT_BANNED_KEY)

    pre_filtered = []
    for phone, value in data.items():
        if phone in banned:
            continue
        try:
            obj = json.loads(value)
        except Exception:
            continue
        if not obj.get("phone"):
            obj["phone"] = phone
        if not obj.get("cookies") or obj.get("verifyed", True) is False:
            continue
        if country_code and DOMAIN_TO_COUNTRY.get(obj.get("domain", "")) != country_code:
            continue
        pre_filtered.append(obj)

    if not pre_filtered:
        return None

    # 批量 pipeline 查询 count / sleep，避免逐账号串行 RTT
    pipe = server_redis.pipeline(transaction=False)
    for obj in pre_filtered:
        p = obj["phone"]
        pipe.get(f"{ACCOUNT_COUNT_PREFIX}{p}")
        pipe.exists(f"{ACCOUNT_SLEEP_PREFIX}{p}")
    results = pipe.execute()

    candidates = []
    for i, obj in enumerate(pre_filtered):
        count = results[i * 2]
        sleeping = results[i * 2 + 1]
        if count and int(count) >= ACCOUNT_LIMIT:
            continue
        if sleeping:
            continue
        candidates.append(obj)

    if not candidates:
        return None

    random.shuffle(candidates)
    for obj in candidates:
        phone = obj.get("phone", "")
        added = server_redis.sadd(ACCOUNT_LOCK_KEY, phone)
        if added:
            _track_lock(phone)
            return obj

    return None


def release_cookie(phone):
    if phone:
        server_redis.srem(ACCOUNT_LOCK_KEY, phone)
        _untrack_lock(phone)


def cooldown_cookie(phone):
    if phone:
        server_redis.srem(ACCOUNT_LOCK_KEY, phone)
        _untrack_lock(phone)
        ttl = server_redis.ttl(f"{ACCOUNT_COUNT_PREFIX}{phone}")
        logger.warning(f"账号 {phone} 达到{ACCOUNT_LIMIT}次上限，剩余冷却 {ttl} 秒")


def sleep_cookie(phone):
    if phone:
        sleep_key = f"{ACCOUNT_SLEEP_PREFIX}{phone}"
        server_redis.set(sleep_key, 1, ex=ACCOUNT_SLEEP_SECONDS)
        server_redis.srem(ACCOUNT_LOCK_KEY, phone)
        _untrack_lock(phone)
        logger.warning(f"账号 {phone} 连续签名失败，休眠 {ACCOUNT_SLEEP_SECONDS // 3600} 小时")


def incr_cookie_count(phone):
    count_key = f"{ACCOUNT_COUNT_PREFIX}{phone}"
    count = server_redis.incr(count_key)
    if count == 1:
        server_redis.expire(count_key, ACCOUNT_COOL_SECONDS)
    return count


def get_cookie_count(phone):
    val = server_redis.get(f"{ACCOUNT_COUNT_PREFIX}{phone}")
    return int(val) if val else 0


def ban_cookie(phone, account_obj):
    server_redis.sadd(ACCOUNT_BANNED_KEY, phone)
    server_redis.hdel(ACCOUNT_KEY, phone)
    server_redis.hset(BAND_ACCOUNT_KEY, phone, json.dumps(account_obj, ensure_ascii=False))
    server_redis.srem(ACCOUNT_LOCK_KEY, phone)
    _untrack_lock(phone)
    logger.error(f"账号 {phone} 已被封禁，移入封号列表")


def mark_captcha(phone, account_obj):
    account_obj['verifyed'] = False
    server_redis.hset(ACCOUNT_KEY, phone, json.dumps(account_obj, ensure_ascii=False))
    server_redis.srem(ACCOUNT_LOCK_KEY, phone)
    _untrack_lock(phone)
    logger.warning(f"账号 {phone} 触发验证码，标记verifyed=False")


_no_account_notified = {}
_no_account_lock = threading.Lock()


def acquire_cookie_wait(country_code=None, stop_event=None):
    while not (stop_event and stop_event.is_set()):
        obj = get_available_cookie(country_code)
        if obj:
            with _no_account_lock:
                _no_account_notified.pop(country_code, None)
            logger.info(
                f"[{threading.current_thread().name}] 获取到账号: {obj.get('phone')} (domain: {obj.get('domain')})")
            return obj
        logger.warning(f"[{threading.current_thread().name}] 无可用账号(国家={country_code})，等待10秒...")
        with _no_account_lock:
            last = _no_account_notified.get(country_code, 0)
            if time.time() - last > 7200:
                _no_account_notified[country_code] = time.time()
                # notify_feishu(f"[店铺收录][{country_code or '全部'}] 无可用账号，采集已暂停等待中，请检查账号池！")
        if stop_event:
            stop_event.wait(10)
        else:
            time.sleep(10)
    return None


# ====== 可靠队列操作（SET 待办 + HASH 处理中，全部原子） ======

# 出队：从待办 SET 取出一个，原子移入处理中 HASH（记录开始时间）
_DEQUEUE_LUA = """
local sid = redis.call('SPOP', KEYS[1])
if not sid then return nil end
redis.call('HSET', KEYS[2], sid, ARGV[1])
return sid
"""

# 入队：仅当不在 done / 待办 / 处理中 时才加入待办 SET（原子，杜绝任何重复）
_PUSH_LUA = """
local sid = ARGV[1]
if redis.call('SISMEMBER', KEYS[3], sid) == 1 then return 0 end
if redis.call('SISMEMBER', KEYS[1], sid) == 1 then return 0 end
if redis.call('HEXISTS', KEYS[2], sid) == 1 then return 0 end
redis.call('SADD', KEYS[1], sid)
return 1
"""

# 超时回收：处理中 HASH 里超过 TTL 的项放回待办 SET（SADD 去重）
# 时间戳缺失/非法按 0 处理，等同孤儿任务，会被回收
_RECOVER_LUA = """
local now = tonumber(ARGV[1])
local ttl = tonumber(ARGV[2])
local map = redis.call('HGETALL', KEYS[2])
local n = 0
for i = 1, #map, 2 do
    local sid = map[i]
    local ts = tonumber(map[i+1]) or 0
    if now - ts > ttl then
        redis.call('SADD', KEYS[1], sid)
        redis.call('HDEL', KEYS[2], sid)
        n = n + 1
    end
end
return n
"""

# 退出回收：把处理中 HASH 全部放回待办 SET
_RETURN_LUA = """
local map = redis.call('HGETALL', KEYS[2])
local n = 0
for i = 1, #map, 2 do
    redis.call('SADD', KEYS[1], map[i])
    n = n + 1
end
redis.call('DEL', KEYS[2])
return n
"""

# 清理待办：去掉已完成(done)或已处理中(processing)的项
_CLEAN_LUA = """
local members = redis.call('SMEMBERS', KEYS[1])
local n = 0
for _, sid in ipairs(members) do
    if redis.call('SISMEMBER', KEYS[3], sid) == 1 or redis.call('HEXISTS', KEYS[2], sid) == 1 then
        redis.call('SREM', KEYS[1], sid)
        n = n + 1
    end
end
return n
"""


def fetch_one(cc):
    """原子取出一个任务并标记处理中；无任务返回 None。"""
    sid = server_redis.eval(_DEQUEUE_LUA, 2, queue_key(cc), processing_key(cc), str(int(time.time())))
    if isinstance(sid, bytes):
        sid = sid.decode()
    return sid


def push_task(cc, shop_id):
    """原子入队；返回 True 表示真正加入，False 表示已在 done/待办/处理中。"""
    return server_redis.eval(_PUSH_LUA, 3,
                             queue_key(cc), processing_key(cc), SHOP_DONE_KEY,
                             str(shop_id)) == 1


def ack_task(cc, shop_id):
    server_redis.hdel(processing_key(cc), shop_id)


def nack_task(cc, shop_id):
    server_redis.eval(
        "redis.call('HDEL', KEYS[2], ARGV[1]) redis.call('SADD', KEYS[1], ARGV[1]) return 1",
        2, queue_key(cc), processing_key(cc), str(shop_id))


def heartbeat(cc, shop_id):
    """刷新处理中任务的开始时间，避免长任务被超时回收误判为重复。"""
    server_redis.hset(processing_key(cc), shop_id, str(int(time.time())))


def recover_timeout_tasks(cc):
    recovered = server_redis.eval(_RECOVER_LUA, 2,
                                  queue_key(cc), processing_key(cc),
                                  str(int(time.time())), str(TASK_TIMEOUT))
    if recovered:
        logger.warning(f"[{cc}][回收] {recovered} 个超时任务已放回待办集合")


def return_all_processing(cc):
    count = server_redis.eval(_RETURN_LUA, 2, queue_key(cc), processing_key(cc))
    if count:
        logger.warning(f"[{cc}][退出回收] {count} 个处理中任务已放回待办集合")


def prepare_queues():
    """启动迁移旧 list 队列到 SET+HASH，并清理待办中的已完成/处理中项。"""
    for cc in ("ID", "TH", "VN"):
        try:
            old_q, old_p, old_t = _old_queue_key(cc), _old_processing_key(cc), _old_timeout_key(cc)
            now = str(int(time.time()))
            if server_redis.type(old_q) == "list":
                for sid in server_redis.lrange(old_q, 0, -1):
                    server_redis.sadd(queue_key(cc), sid)
                server_redis.delete(old_q)
            if server_redis.type(old_p) == "list":
                for sid in server_redis.lrange(old_p, 0, -1):
                    server_redis.hsetnx(processing_key(cc), sid, now)
                server_redis.delete(old_p)
            if server_redis.type(old_t) == "hash":
                for sid, ts in server_redis.hgetall(old_t).items():
                    server_redis.hsetnx(processing_key(cc), sid, ts)
                server_redis.delete(old_t)
            cleaned = server_redis.eval(_CLEAN_LUA, 3,
                                        queue_key(cc), processing_key(cc), SHOP_DONE_KEY)
            if cleaned:
                logger.warning(f"[{cc}][启动清理] 待办集合移除 {cleaned} 个已完成/处理中项")
        except Exception as e:
            logger.error(f"[{cc}][启动迁移] 失败: {e}")


@retry(tries=3, delay=1)
def get_shop_info(country, shop_id):
    headers = {
        "accept": "*/*",
        "Authorization": "Bearer shopee&10086"
    }
    url = f'{ONLINE_API_HOST}/api/v1/shopee/web/affiliate/get_shop_info'
    params = {
        "country": country.upper(),
        "shop_id": shop_id
    }
    response = _get_session().get(url, headers=headers, params=params, timeout=20)
    if response.status_code == 200:
        return response.json()

    raise Exception(f"获取店铺信息失败，shope_id:{shop_id},country:{country}")


# ====== S3上传 ======

@retry(tries=3, delay=1)
def post_2_s3(countryCode, payload, source):
    headers = {
        "accept": "application/json",
        "Authorization": "Bearer shopee&10086",
        "Content-Type": "application/json"
    }
    url = f"{ONLINE_API_HOST}/api/v1/shopee/web/affiliate/upload_shopee_product_details"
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


# ====== 请求 rcmd_items（线上接口签名） ======
API_BASE = f"{API_HOST}/api/v1/shopee/web/seller"
USE_PROXY = True  # True=服务端使用账号绑定代理；False=服务端直连
@retry(tries=2, delay=1)
def fetch_rcmd(countryCode, shop_id, offset, cookies):
    resp = _get_session().post(
        f"{API_BASE}/rcmd_items",
        params={
            "shop_id": shop_id,
            "offset": offset,
            "limit": 50,
            "country": countryCode,
            "sort_type": 1,
            "upload_s3": "false",
            "use_proxy": "true" if USE_PROXY else "false",
        },
        headers={"Authorization": "Bearer shopee&10086", "Content-Type": "application/json"},
        json=cookies,
        timeout=30,
    )
    resp.raise_for_status()
    body = resp.json()
    if body.get("code") != 200:
        raise RuntimeError(f"接口业务失败: {body.get('message')}")
    data = body.get("data") if isinstance(body, dict) else None
    shopee_resp = data.get("response") if isinstance(data, dict) else None
    if not isinstance(shopee_resp, dict):
        raise RuntimeError(f"rcmd_items接口返回缺少response: {str(body)[:300]}")
    return shopee_resp


# ====== 任务拉取 ======

@retry(tries=3, delay=1)
def get_task():
    url = 'https://www.kalodata.com/api/shopee/shop/inclusion/uncollected'
    response = requests.get(
        url,
        params={"limit": "1000"},
        headers={"Authorization": "Bearer shopee&10086"},
        verify=False,
        timeout=300,
    )
    response.raise_for_status()
    data = response.json()
    if not data.get("success"):
        raise Exception(f"任务查询失败: {data.get('message')}")
    return data.get("data", [])


def load_tasks():
    # 启动/每次刷新前：迁移旧 list 队列并清理待办中的已完成/处理中项
    prepare_queues()
    try:
        tasks = get_task()
    except Exception as e:
        logger.error(f"获取任务失败: {e}")
        # notify_feishu(f"[店铺收录] 拉取任务失败: {e}")
        return 0
    if not tasks:
        logger.info("API未返回任务")
        # notify_feishu("[店铺收录] 本次拉取任务为空，无新店铺")
        return 0

    pushed = 0
    skipped = 0
    dup = 0
    country_detail = {}
    api_detail = {}
    for task in tasks:
        shop_id = str(task.get('shopId', ''))
        cc = task.get('countryCode', '')
        if not shop_id or not cc:
            continue
        api_detail[cc] = api_detail.get(cc, 0) + 1
        if server_redis.sismember(SHOP_DONE_KEY, shop_id):
            skipped += 1
            continue
        # 原子入队：已在 待办/处理中 则返回 False（杜绝重复）
        if push_task(cc, shop_id):
            pushed += 1
            country_detail[cc] = country_detail.get(cc, 0) + 1
        else:
            dup += 1

    api_str = "、".join(f"{cc} {n}个" for cc, n in sorted(api_detail.items()))
    detail = "、".join(f"{cc} {n}个" for cc, n in sorted(country_detail.items()))
    logger.info(f"任务加载：API返回 {len(tasks)} 个（{api_str}）")
    logger.info(f"任务加载：推入 {pushed} 个（{detail}），跳过已完成 {skipped} 个，跳过重复 {dup} 个")
    # notify_feishu(f"[店铺收录] 拉取到 {pushed} 个新任务（{detail}），跳过已完成 {skipped} 个，跳过重复 {dup} 个")
    return pushed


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
        return fetch_one(self.countryCode)

    def _process_one(self, shop_id):
        account_obj = acquire_cookie_wait(self.countryCode, stop_event=self._stop_event)
        if not account_obj:
            return 'retry'
        current_cookie = account_obj["cookies"]
        phone = account_obj.get("phone", "")

        consecutive_errors = 0
        sign_fail_count = 0
        service_errs = 0
        offset = 0
        total_collected = 0
        total = 0
        max_offset_reached = False
        page_count = 0
        max_pages = 50000
        upload_failed = False

        def _swap_next(release_fn, pass_obj=False):
            nonlocal account_obj, current_cookie, phone
            old_phone = phone
            if old_phone:
                if pass_obj:
                    release_fn(old_phone, account_obj)
                else:
                    release_fn(old_phone)
                phone = ""
            nxt = acquire_cookie_wait(self.countryCode, stop_event=self._stop_event)
            if not nxt:
                return False
            account_obj = nxt
            current_cookie = account_obj["cookies"]
            phone = account_obj.get("phone", "")
            return True

        try:
            while not max_offset_reached and page_count < max_pages and not self._stop_event.is_set():
                # 心跳：刷新处理中开始时间，防止长任务被超时回收重复入队
                heartbeat(self.countryCode, shop_id)
                if get_cookie_count(phone) >= ACCOUNT_LIMIT:
                    logger.info(f"账号 {phone} 已达{ACCOUNT_LIMIT}次，冷却并换号")
                    if not _swap_next(cooldown_cookie):
                        return 'retry'
                    continue

                with self._error_lock:
                    now = time.time()
                    self._error_times = [t for t in self._error_times if now - t <= 60]
                    if len(self._error_times) >= 60:
                        logger.error("一分钟内错误超过60次，终止程序")
                        notify_feishu("[店铺收录] rcmd_items一分钟内错误超过60次，程序终止！")
                        self._stop_event.set()
                        break

                try:
                    incr_cookie_count(phone)
                    res_items = fetch_rcmd(self.countryCode, shop_id, offset, current_cookie)
                    consecutive_errors = 0
                except Exception:
                    logger.error(f"请求异常: {traceback.format_exc()}")
                    consecutive_errors += 1
                    if consecutive_errors >= 5:
                        logger.error(f"连续{consecutive_errors}次异常，放回队列")
                        notify_feishu(f"[店铺收录] 纯算rcmd_items连续异常{consecutive_errors}次，请检查！")
                        return 'retry'
                    self._stop_event.wait(2)
                    continue

                if not res_items or not isinstance(res_items, dict):
                    logger.warning(f"返回数据格式异常: {res_items}")
                    self._stop_event.wait(2)
                    continue

                # 1) 验证码：res["6"]["0"] 是 tracking_id，只用于拼验证码 URL，绝不能写进 cookies["AC_CERT_D"]
                if res_items.get('6'):
                    tracking_id = res_items['6'].get('0', '')
                    captcha_domain = CAPTCHA_DOMAIN.get(self.countryCode, "shopee.co.id")
                    solved = False

                    for cap_i in range(CAPTCHA_RETRY):
                        if not tracking_id:
                            break
                        cap_url = _build_captcha_url(tracking_id, captcha_domain)
                        logger.info(f"账号 {phone} 触发验证码，尝试解题 [{cap_i+1}/{CAPTCHA_RETRY}]")
                        with captcha_miss_scope(
                            self.countryCode,
                            phone=phone,
                            target=f"shop={shop_id}",
                            source=Path(__file__).name,
                            notify_fn=notify_feishu,
                        ):
                            cap_result = solve_captcha(cap_url, proxy="", cookies=current_cookie, max_retry=5)

                        if isinstance(cap_result, str):
                            account_obj['cookies']['AC_CERT_D'] = cap_result
                            current_cookie = account_obj['cookies']
                            server_redis.hset(ACCOUNT_KEY, phone, json.dumps(account_obj, ensure_ascii=False))
                            logger.success(f"账号 {phone} 验证码通过（type5/10/11），AC_CERT_D已更新，继续采集")
                            solved = True
                            break

                        if isinstance(cap_result, int):
                            logger.warning(
                                f"账号 {phone} 验证码类型 type={cap_result}，非type5/10/11，重新请求刷新 [{cap_i+1}/{CAPTCHA_RETRY}]"
                            )
                        else:
                            logger.warning(f"账号 {phone} 验证码解题失败，重新请求刷新 [{cap_i+1}/{CAPTCHA_RETRY}]")

                        try:
                            incr_cookie_count(phone)
                            res2 = fetch_rcmd(self.countryCode, shop_id, offset, current_cookie)
                        except Exception:
                            continue
                        if isinstance(res2, dict) and res2.get('6'):
                            tracking_id = res2['6'].get('0', '') or tracking_id
                        else:
                            solved = True
                            break

                    if solved:
                        continue

                    logger.warning(f"账号 {phone} 验证码 {CAPTCHA_RETRY} 次都未通过，换号")
                    if not _swap_next(mark_captcha, pass_obj=True):
                        return 'retry'
                    continue

                encoded_data = res_items.get('1')
                if encoded_data:
                    decoded = None
                    try:
                        decoded = base64.b64decode(encoded_data).decode('utf-8')
                    except base64.binascii.Error:
                        try:
                            padding_needed = len(encoded_data) % 4
                            encoded_data_padded = encoded_data + '=' * (4 - padding_needed) if padding_needed else encoded_data
                            decoded = base64.b64decode(encoded_data_padded).decode('utf-8')
                        except Exception as e:
                            logger.debug(f"base64解码失败: {e}")
                    except Exception as e:
                        logger.debug(f"base64解码异常: {e}")

                    if decoded:
                        try:
                            decoded_json = json.loads(decoded)
                            if decoded_json.get('7') == 'msg_ac_error_unknown_issue_1':
                                logger.error(f"账号 {phone} 被封!-->{res_items}")
                                if not _swap_next(ban_cookie, pass_obj=True):
                                    return 'retry'
                                continue
                        except Exception:
                            pass

                if "90309999" in str(res_items):
                    sign_fail_count += 1
                    logger.warning(f"账号 {phone} 签名被拒(90309999) [{sign_fail_count}/5]: {str(res_items)[:200]}")
                    with self._error_lock:
                        self._error_times.append(time.time())
                    if sign_fail_count >= 5:
                        if not _swap_next(sleep_cookie):
                            return 'retry'
                        sign_fail_count = 0
                    continue

                if res_items.get('error_code'):
                    if res_items.get('error_code') == "user_is_unauthorizedUser is unauthorized.":
                        logger.error("账号参数过期(user_is_unauthorizedUser)，终止整个程序")
                        notify_feishu("[店铺收录] 账号参数过期，任务终止！error_code=user_is_unauthorizedUser")
                        self._stop_event.set()
                        return 'fatal'

                if res_items.get('error'):
                    error_code = res_items.get('error')
                    error_msg = res_items.get('error_msg', '')
                    if error_code == 10005 or '401' in str(error_msg):
                        logger.warning(f"未授权: {res_items}")
                        return 'retry'
                    service_errs += 1
                    logger.warning(f"店铺 {shop_id} 请求错误 [{service_errs}/3]: {res_items}")
                    if str(error_code) == "1000000" and service_errs >= 3:
                        logger.error(f"店铺 {shop_id} 连续 {service_errs} 次 error={error_code}({error_msg})，从任务中踢出")
                        return 'drop'
                    if service_errs >= 5:
                        logger.warning(f"店铺 {shop_id} 连续接口异常 {service_errs} 次，放回队列")
                        return 'retry'
                    self._stop_event.wait(2)
                    continue

                # 兼容 Shopee 返回 data.centralize_item_card.item_cards 或 data.items 两种结构
                inner = res_items.get('data') if isinstance(res_items.get('data'), dict) else {}
                item_cards = (
                    (inner.get("centralize_item_card") or {}).get("item_cards")
                    or inner.get("items")
                    or res_items.get("items")
                    or []
                )
                current_count = len(item_cards)
                total_collected += current_count
                total = inner.get('total', 0)
                no_more = inner.get('no_more', True)
                page_count += 1
                sign_fail_count = 0
                service_errs = 0

                logger.info(f"账号 {phone} 店铺 {shop_id} - 第{page_count}页, offset: {offset}, "
                            f"获取 {current_count} 条, 累计 {total_collected} 条, "
                            f"total: {total}, no_more: {no_more}")

                if item_cards:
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
                        calc_time(post_2_s3, self.countryCode, post_data, "rcmd_items")
                        self.count += 1
                        logger.success(f"账号 {phone} 店铺 {shop_id} 第{page_count}页数据上传成功")
                    except Exception as e:
                        upload_failed = True
                        logger.error(f"账号 {phone} 店铺 {shop_id} 第{page_count}页上传S3失败: {e}")
                        record_s3_failure()
                        break

                if no_more:
                    max_offset_reached = True
                    logger.info(f"账号 {phone} 店铺 {shop_id} 数据已完整采集，共 {total_collected} 条数据")
                    break
                else:
                    offset = page_count * 50
                    self._stop_event.wait(random.uniform(0.3, 0.8))

        finally:
            if phone:
                release_cookie(phone)

        if upload_failed:
            logger.warning(f"账号 {phone} 店铺 {shop_id} S3上传失败，放回队列重试")
            return 'retry'
        if max_offset_reached:
            return 'done'
        if page_count >= max_pages:
            return 'done'

        logger.warning(f"店铺 {shop_id} 仅采集 {total_collected}/{total} 条，未达阈值")
        return 'retry'

    def run(self):
        cc = self.countryCode
        logger.info(f"[{cc}] 店铺收录采集启动，并发: {self.concurrent}")
        logger.info(f"[{cc}]   queue: {queue_key(cc)} | processing: {processing_key(cc)}")
        while not self._stop_event.is_set():
            try:
                if time.time() - self._last_recover_time > 60:
                    recover_timeout_tasks(cc)
                    self._last_recover_time = time.time()

                src = server_redis.scard(queue_key(cc))
                if src > 0:
                    self._was_busy = True
                    threads = [
                        threading.Thread(target=self._worker_loop, args=(i + 1,), daemon=True)
                        for i in range(self.concurrent)
                    ]
                    for t in threads:
                        t.start()
                    while any(t.is_alive() for t in threads) and not self._stop_event.is_set():
                        self._stop_event.wait(30)
                        if not self._stop_event.is_set() and time.time() - self._last_recover_time > 60:
                            recover_timeout_tasks(cc)
                            self._last_recover_time = time.time()
                    for t in threads:
                        t.join(timeout=5)
                    logger.info(f"[{cc}] 本轮完成，累计成功: {self.times}, 待办剩余: {server_redis.scard(queue_key(cc))}")
                    continue

                remaining = server_redis.hlen(processing_key(cc))
                if remaining > 0:
                    logger.info(f"[{cc}] 待办为空，{remaining} 个任务在其他机器处理中，等待...")
                    recover_timeout_tasks(cc)
                    self._stop_event.wait(10)
                else:
                    if self._was_busy:
                        self._was_busy = False
                        if self._done_callback:
                            self._done_callback(cc)
                    logger.info(f"[{cc}] 队列为空，60秒后重新检查...")
                    self._stop_event.wait(60)

            except Exception:
                logger.error(traceback.format_exc())
                return_all_processing(cc)
                notify_feishu(f"[店铺收录][{cc}] rcmd_items接口异常！")
                self._stop_event.wait(60)

        return_all_processing(cc)

    def _worker_loop(self, worker_id):
        cc = self.countryCode
        fail_streak = 0

        logger.debug(f"[{cc}] 工作线程 {worker_id} 启动")
        while not self._stop_event.is_set():
            shop_id = self._fetch_one()
            if not shop_id:
                if server_redis.hlen(processing_key(cc)) == 0 and server_redis.scard(queue_key(cc)) == 0:
                    break
                self._stop_event.wait(5)
                continue

            logger.info(f"[{cc}][线程{worker_id}] 取到任务 {shop_id}")
            try:
                shop_res = get_shop_info(cc, shop_id)
                if shop_res.get("data"):
                    shop_data = {
                        "req": {
                            "countryCode": self.countryCode,
                            "instanceId": f"{shop_id}.{int(time.time() * 1000)}",
                        },
                        "resp": {
                            'code': 200,
                            'data': {
                                'shopid': shop_id,
                                'data': shop_res,
                            },
                            "message": "success",
                        }
                    }
                    calc_time(post_2_s3, self.countryCode, shop_data, "shop_data")
                else:
                    logger.error(f"获取店铺信息失败：shop_id{shop_id},cc:{cc}")
                    notify_feishu(f"[店铺收录] 获取店铺信息失败：shop_id:{shop_id},cc:{cc}")

                result = self._process_one(shop_id)

                if result == 'fatal':
                    logger.error(f"[{cc}][线程{worker_id}] 致命错误，终止所有线程")
                    nack_task(cc, shop_id)
                    break

                if result == 'drop':
                    ack_task(cc, shop_id)
                    server_redis.sadd(SHOP_DONE_KEY, shop_id)
                    fail_streak = 0
                    logger.warning(f"[{cc}][线程{worker_id}] 店铺 {shop_id} 已踢出任务队列")
                elif result == 'done':
                    ack_task(cc, shop_id)
                    server_redis.sadd(SHOP_DONE_KEY, shop_id)
                    fail_streak = 0
                    with self._times_lock:
                        self.times += 1
                    logger.info(f"[{cc}][线程{worker_id}] 店铺 {shop_id} 完成，累计: {self.times}")
                else:
                    nack_task(cc, shop_id)
                    fail_streak += 1
                    self._stop_event.wait(min(30.0, 1.5 * (2 ** min(fail_streak - 1, 4))))
            except Exception:
                logger.error(f"[{cc}][线程{worker_id}] 异常: {traceback.format_exc()}")
                nack_task(cc, shop_id)
                fail_streak += 1
                self._stop_event.wait(min(30.0, 1.5 * (2 ** min(fail_streak - 1, 4))))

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
    _release_held_locks()
    logger.info("安全退出完成")


def _task_refresh_loop():
    while not _stop_event.is_set():
        if _stop_event.wait(TASK_REFRESH_INTERVAL):
            break
        try:
            load_tasks()
        except Exception as e:
            logger.error(f"定时拉取任务失败: {e}")


if __name__ == '__main__':
    COUNTRIES = ["ID", "TH", "VN"]
    # COUNTRIES = ["VN"]

    if CLEAR_LOCKS_ON_START:
        server_redis.delete(ACCOUNT_LOCK_KEY)
    signal.signal(signal.SIGINT, _graceful_shutdown)
    signal.signal(signal.SIGTERM, _graceful_shutdown)
    atexit.register(_release_held_locks)

    load_tasks()

    refresh_t = threading.Thread(target=_task_refresh_loop, daemon=True)
    refresh_t.start()

    _done_countries = set()
    _done_lock = threading.Lock()
    _final_notified = [False]


    def _on_country_done(cc):
        with _done_lock:
            _done_countries.add(cc)
            if _done_countries >= set(COUNTRIES) and not _final_notified[0]:
                _final_notified[0] = True
                summary = "\n".join(f"  {r.countryCode}: {r.times} 个店铺" for r in _all_runners)
                notify_feishu(f"[店铺收录] 所有国家采集完成\n{summary}")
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


