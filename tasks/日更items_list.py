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
from loguru import logger
from retry import retry
import redis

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

# ====== Redis ======
REMOTE_HOST = "r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com"
REMOTE_PORT = 6379
REMOTE_DB = 0
REMOTE_PASSWORD = "r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^"
server_redis = redis.Redis(host=REMOTE_HOST, port=REMOTE_PORT, db=REMOTE_DB, password=REMOTE_PASSWORD,
                           decode_responses=True)

# ====== 账号池 ======
ACCOUNT_KEY = "shopee:available_cookies_items_list"
BAND_ACCOUNT_KEY = "shopee:available_cookies_band"
ACCOUNT_LOCK_KEY = "shopee:available_cookies_locked"
ACCOUNT_COUNT_PREFIX = "shopee:cookie_count:"
ACCOUNT_SLEEP_PREFIX = "shopee:cookie_sleep:"
ACCOUNT_BANNED_KEY = "shopee:banned_list"
ACCOUNT_LIMIT = 200
ACCOUNT_COOL_SECONDS = 3600
ACCOUNT_SLEEP_SECONDS = 5 * 3600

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
FEISHU_WEBHOOK = os.getenv(
    "DAILY_ITEMS_FEISHU_WEBHOOK",
    "https://open.feishu.cn/open-apis/bot/v2/hook/0984713d-e296-40c6-96c4-2c90bb4d202f",
)
EXIT_ON_EMPTY = os.getenv("DAILY_EXIT_ON_EMPTY", "1") == "1"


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


# ====== 账号池操作 ======

def get_available_cookie(country_code=None):
    data = server_redis.hgetall(ACCOUNT_KEY)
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
        if country_code and DOMAIN_TO_COUNTRY.get(obj.get("domain", "")) != country_code:
            continue
        count_key = f"{ACCOUNT_COUNT_PREFIX}{phone}"
        count = server_redis.get(count_key)
        if count and int(count) >= ACCOUNT_LIMIT:
            continue
        sleep_key = f"{ACCOUNT_SLEEP_PREFIX}{phone}"
        if server_redis.exists(sleep_key):
            continue
        candidates.append(obj)

    if not candidates:
        return None

    random.shuffle(candidates)
    for obj in candidates:
        phone = obj["phone"]
        added = server_redis.sadd(ACCOUNT_LOCK_KEY, phone)
        if added:
            return obj

    return None


def release_cookie(phone):
    server_redis.srem(ACCOUNT_LOCK_KEY, phone)


def cooldown_cookie(phone):
    server_redis.srem(ACCOUNT_LOCK_KEY, phone)
    ttl = server_redis.ttl(f"{ACCOUNT_COUNT_PREFIX}{phone}")
    logger.warning(f"账号 {phone} 达到{ACCOUNT_LIMIT}次上限，剩余冷却 {ttl} 秒")


def sleep_cookie(phone):
    sleep_key = f"{ACCOUNT_SLEEP_PREFIX}{phone}"
    server_redis.set(sleep_key, 1, ex=ACCOUNT_SLEEP_SECONDS)
    server_redis.srem(ACCOUNT_LOCK_KEY, phone)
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
    logger.error(f"账号 {phone} 已被封禁，移入封号列表")


def mark_captcha(phone, account_obj):
    account_obj['verifyed'] = False
    server_redis.hset(ACCOUNT_KEY, phone, json.dumps(account_obj, ensure_ascii=False))
    server_redis.srem(ACCOUNT_LOCK_KEY, phone)
    logger.warning(f"账号 {phone} 触发验证码，标记verifyed=False")


_no_account_notified = {}
_no_account_lock = threading.Lock()


def acquire_cookie_wait(country_code=None):
    while True:
        obj = get_available_cookie(country_code)
        if obj:
            with _no_account_lock:
                _no_account_notified.pop(country_code, None)
            logger.info(f"[{threading.current_thread().name}] 获取到账号: {obj.get('phone')} (domain: {obj.get('domain')})")
            return obj
        logger.warning(f"[{threading.current_thread().name}] 无可用账号(国家={country_code})，等待10秒...")
        with _no_account_lock:
            last = _no_account_notified.get(country_code, 0)
            if time.time() - last > 7200:
                _no_account_notified[country_code] = time.time()
                notify_feishu(f"[日更店铺][{country_code or '全部'}] 无可用账号，采集已暂停等待中，请检查账号池！")
        time.sleep(10)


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
    response = requests.get(url, headers=headers, params=params)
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
    response = requests.post(url, headers=headers, params=params, json=payload, timeout=10)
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
def fetch_items_list(countryCode, shop_id, offset, cookies):
    """调用线上 items_list 接口（服务端签名），返回上游 Shopee 原始响应。"""
    API_BASE = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/web/seller"
    resp = requests.post(
        f"{API_BASE}/items_list",
        params={"shop_id": shop_id, "offset": offset, "country": countryCode, "upload_s3": False},
        headers={"Authorization": "Bearer shopee&10086", "Content-Type": "application/json"},
        json=cookies,
        timeout=45,
    )
    resp.raise_for_status()
    body = resp.json()
    if body.get("code") != 200:
        raise RuntimeError(f"接口业务失败 code={body.get('code')}: {body.get('message')}")
    return (body.get("data") or {}).get("response", {})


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
        account_obj = acquire_cookie_wait(self.countryCode)
        current_cookie = account_obj["cookies"]
        phone = account_obj.get("phone", "")

        consecutive_errors = 0
        empty_errors = 0
        sign_fail_count = 0
        offset = 0
        total_collected = 0
        total = None
        next_offset = 0
        max_offset_reached = False
        page_count = 0
        max_pages = 50000
        upload_failed = False

        try:
            while not max_offset_reached and page_count < max_pages and not self._stop_event.is_set():
                if get_cookie_count(phone) >= ACCOUNT_LIMIT:
                    logger.info(f"账号 {phone} 已达{ACCOUNT_LIMIT}次，冷却并换号")
                    cooldown_cookie(phone)
                    account_obj = acquire_cookie_wait(self.countryCode)
                    current_cookie = account_obj["cookies"]
                    phone = account_obj.get("phone", "")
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
                    incr_cookie_count(phone)
                    res_items = fetch_items_list(self.countryCode, shop_id, offset, current_cookie)
                    consecutive_errors = 0
                except Exception as e:
                    logger.error(f"请求异常: {traceback.format_exc()}")
                    consecutive_errors += 1
                    if consecutive_errors >= 5:
                        logger.error(f"连续{consecutive_errors}次异常，放回队列")
                        notify_feishu(f"[日更店铺] 纯算items/list连续异常{consecutive_errors}次，请检查！")
                        return 'retry'
                    time.sleep(2)
                    continue

                if not res_items or not isinstance(res_items, dict):
                    empty_errors += 1
                    logger.warning(f"返回数据格式异常 [{empty_errors}/3]: {res_items}")
                    if empty_errors >= 3:
                        return 'retry'
                    time.sleep(2)
                    continue
                empty_errors = 0

                if res_items.get('6'):
                    new_ac_cert_d = res_items.get('6').get('0', '')
                    if new_ac_cert_d:
                        account_obj['cookies']['AC_CERT_D'] = new_ac_cert_d
                        current_cookie = account_obj['cookies']

                    captcha_domain = CAPTCHA_DOMAIN.get(self.countryCode, "shopee.co.id")
                    solved = False

                    for cap_i in range(CAPTCHA_RETRY):
                        ac_d = account_obj['cookies'].get('AC_CERT_D', '')
                        if not ac_d:
                            break
                        cap_url = _build_captcha_url(ac_d, captcha_domain)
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
                            logger.success(f"账号 {phone} 验证码通过，AC_CERT_D已更新，继续采集")
                            solved = True
                            break

                        if isinstance(cap_result, int):
                            logger.warning(f"账号 {phone} 验证码类型 type={cap_result}，非type5/10，重新请求刷新 [{cap_i+1}/{CAPTCHA_RETRY}]")
                            try:
                                incr_cookie_count(phone)
                                res2 = fetch_items_list(self.countryCode, shop_id, offset, current_cookie)
                            except Exception:
                                continue
                            if isinstance(res2, dict) and res2.get('6'):
                                new_ac2 = res2['6'].get('0', '')
                                if new_ac2:
                                    account_obj['cookies']['AC_CERT_D'] = new_ac2
                                    current_cookie = account_obj['cookies']
                            else:
                                solved = True
                                break
                            continue

                        logger.warning(f"账号 {phone} 验证码解题失败，重新请求刷新 [{cap_i+1}/{CAPTCHA_RETRY}]")
                        try:
                            incr_cookie_count(phone)
                            res2 = fetch_items_list(self.countryCode, shop_id, offset, current_cookie)
                        except Exception:
                            continue
                        if isinstance(res2, dict) and res2.get('6'):
                            new_ac2 = res2['6'].get('0', '')
                            if new_ac2:
                                account_obj['cookies']['AC_CERT_D'] = new_ac2
                                current_cookie = account_obj['cookies']
                        else:
                            solved = True
                            break
                        continue

                    if solved:
                        continue

                    mark_captcha(phone, account_obj)
                    logger.warning(f"账号 {phone} 验证码 {CAPTCHA_RETRY} 次都未通过，换号")
                    account_obj = acquire_cookie_wait(self.countryCode)
                    current_cookie = account_obj["cookies"]
                    phone = account_obj.get("phone", "")
                    continue

                encoded_data = res_items.get('1')
                if encoded_data:
                    decoded = None
                    try:
                        decoded = base64.b64decode(encoded_data).decode('utf-8')
                    except base64.binascii.Error:
                        try:
                            padding_needed = len(encoded_data) % 4
                            if padding_needed:
                                encoded_data_padded = encoded_data + '=' * (4 - padding_needed)
                            else:
                                encoded_data_padded = encoded_data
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
                                ban_cookie(phone, account_obj)
                                account_obj = acquire_cookie_wait(self.countryCode)
                                current_cookie = account_obj["cookies"]
                                phone = account_obj.get("phone", "")
                                continue
                        except json.JSONDecodeError:
                            pass
                        except Exception:
                            pass

                if "90309999" in str(res_items):
                    sign_fail_count += 1
                    logger.warning(f"账号 {phone} 签名被拒(90309999) [{sign_fail_count}/5]: {str(res_items)[:200]}")
                    with self._error_lock:
                        self._error_times.append(time.time())
                    if sign_fail_count >= 5:
                        sleep_cookie(phone)
                        account_obj = acquire_cookie_wait(self.countryCode)
                        current_cookie = account_obj["cookies"]
                        phone = account_obj.get("phone", "")
                        sign_fail_count = 0
                    continue

                if res_items.get('error_code'):
                    if res_items.get('error_code') == "user_is_unauthorizedUser is unauthorized.":
                        logger.error(f"账号参数过期(user_is_unauthorizedUser)，终止整个程序")
                        notify_feishu(f"[日更店铺] 账号参数过期，任务终止！error_code=user_is_unauthorizedUser")
                        self._stop_event.set()
                        return 'fatal'

                if res_items.get('error'):
                    error_code = res_items.get('error')
                    error_msg = res_items.get('error_msg', '')
                    if error_code == 10005 or '401' in str(error_msg):
                        logger.warning(f"未授权: {res_items}")
                        return 'retry'

                    logger.warning(f"请求错误: {res_items}")
                    time.sleep(2)
                    continue

                current_items = res_items.get('items', [])
                current_count = len(current_items)
                total_collected += current_count
                total = res_items.get('total', 0)
                next_offset = res_items.get('next_offset', 0)
                page_count += 1
                sign_fail_count = 0

                logger.info(f"店铺 {shop_id} - 第{page_count}页, offset: {offset}, "
                            f"获取 {current_count} 条, 累计 {total_collected} 条, "
                            f"total: {total}, next_offset: {next_offset}")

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
                else:
                    offset = next_offset
                    time.sleep(random.uniform(0.3, 0.8))

        finally:
            release_cookie(phone)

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
        cc = self.countryCode
        server_redis.delete(ACCOUNT_LOCK_KEY)
        logger.info(f"[{cc}] 日更店铺采集启动，并发: {self.concurrent}")
        logger.info(f"[{cc}]   queue: {queue_key(cc)} | processing: {processing_key(cc)}")

        while not self._stop_event.is_set():
            try:
                if time.time() - self._last_recover_time > 60:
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
                    continue

                remaining = server_redis.llen(processing_key(cc))
                if remaining > 0:
                    logger.info(f"[{cc}] 主队列为空，{remaining} 个任务在其他机器处理中，等待...")
                    recover_timeout_tasks(cc)
                    time.sleep(10)
                else:
                    if self._was_busy:
                        self._was_busy = False
                        if self._done_callback:
                            self._done_callback(cc)
                    if EXIT_ON_EMPTY:
                        logger.info(f"[{cc}] 队列与处理中均为空，本地区采集结束并退出")
                        break
                    logger.info(f"[{cc}] 队列为空，60秒后重新检查...")
                    time.sleep(60)

            except Exception as e:
                logger.error(traceback.format_exc())
                return_all_processing(cc)
                notify_feishu(f"[日更店铺][{cc}] items/list接口异常！")
                time.sleep(60)

        return_all_processing(cc)

    def _worker_loop(self, worker_id):
        cc = self.countryCode


        logger.debug(f"[{cc}] 工作线程 {worker_id} 启动")
        while not self._stop_event.is_set():
            shop_id = self._fetch_one()
            if not shop_id:
                break


            logger.info(f"[{cc}][线程{worker_id}] 取到任务 {shop_id}")

            shop_res = get_shop_info(cc,shop_id)
            if shop_res.get("data"):
                shop_data = {
                    "req": {
                        "countryCode": "TH",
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
                calc_time(post_2_s3, self.countryCode, shop_data, "shop_info")
            else:
                logger.error(f"获取店铺信息失败：shop_id:{shop_id},cc:{cc}")
                notify_feishu(f"[日更店铺] 获取店铺信息失败：shop_id:{shop_id},cc:{cc}")

            try:
                result = self._process_one(shop_id)

                if result == 'fatal':
                    logger.error(f"[{cc}][线程{worker_id}] 致命错误，终止所有线程")
                    break

                if result == 'done':
                    ack_task(cc, shop_id)
                    with self._times_lock:
                        self.times += 1
                    logger.info(f"[{cc}][线程{worker_id}] 店铺 {shop_id} 完成，累计: {self.times}")
                else:
                    nack_task(cc, shop_id)
            except Exception as e:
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
    if os.getenv("CLEAR_LOCKS", "0") == "1":
        server_redis.delete(ACCOUNT_LOCK_KEY)
    logger.info("安全退出完成")


if __name__ == '__main__':
    COUNTRIES = ["ID", "TH", "VN"]

    signal.signal(signal.SIGINT, _graceful_shutdown)
    signal.signal(signal.SIGTERM, _graceful_shutdown)
    if os.getenv("CLEAR_LOCKS", "0") == "1":
        atexit.register(lambda: server_redis.delete(ACCOUNT_LOCK_KEY))

    _conc = int(os.getenv("DAILY_CONCURRENT", "1"))

    _done_countries = set()
    _done_lock = threading.Lock()

    def _on_country_done(cc):
        with _done_lock:
            _done_countries.add(cc)
            if _done_countries >= set(COUNTRIES):
                table_rows = [
                    {
                        "country": r.countryCode,
                        "done": str(r.times),
                        "pending": str(server_redis.llen(queue_key(r.countryCode))),
                    }
                    for r in _all_runners
                ]
                try:
                    httpx.post(
                        FEISHU_WEBHOOK,
                        json={
                            "msg_type": "interactive",
                            "card": {
                                "schema": "2.0",
                                "config": {"wide_screen_mode": True},
                                "header": {
                                    "template": "turquoise",
                                    "title": {"tag": "plain_text", "content": "SHOPEE任务统计报告 --- 日更店铺采集完成"},
                                },
                                "body": {
                                    "elements": [
                                        {
                                            "tag": "table",
                                            "page_size": 10,
                                            "row_height": "low",
                                            "header_style": {"text_align": "left", "text_size": "normal", "background_style": "grey", "bold": True},
                                            "columns": [
                                                {"name": "country", "display_name": "Country", "width": "auto", "data_type": "text"},
                                                {"name": "done", "display_name": "本次完成", "width": "auto", "data_type": "text"},
                                                {"name": "pending", "display_name": "队列剩余", "width": "auto", "data_type": "text"},
                                            ],
                                            "rows": table_rows,
                                        }
                                    ]
                                },
                            },
                        },
                        timeout=10,
                    )
                except Exception as exc:
                    logger.error(f"飞书汇总卡片发送失败: {exc}")
                _done_countries.clear()

    threads = []
    for cc in COUNTRIES:
        runner = ItemListRunner(countryCode=cc, concurrent=_conc, done_callback=_on_country_done)
        _all_runners.append(runner)
        t = threading.Thread(target=runner.run, name=f"Country-{cc}", daemon=True)
        t.start()
        threads.append(t)
        logger.info(f"已启动 {cc} 采集线程")

    for t in threads:
        t.join()


