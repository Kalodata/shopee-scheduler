"""
account_pool_app.py — Shopee 通用账号池

每个池子独立配置：
  - account_key: 账号来源的 Redis HASH key（如 shopee:test2）
  - limit:       每小时调用上限（如 50 / 100 / 200）
  - pool_name:   池子名称，用于隔离 Redis 锁、计数器等 key

用法：
  # 方式一：直接创建池子实例
  from account_pool_app import AccountPool
  pool = AccountPool("pt", account_key="shopee:test2", limit=50)
  acc = pool.get_cookie("ID")

  # 方式二：向后兼容（get_item_collector.py 无需改动）
  import account_pool_app as pool
  acc = pool.get_cookie("ID")   # 使用默认池（shopee:test, limit=200）
"""

import json
import random
import threading
import time

import redis
from loguru import logger

# ====== Redis ======
rds = redis.Redis(
    host="r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com",
    port=6379, db=0,
    password="r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^",
    decode_responses=True,
    socket_timeout=15,
    socket_connect_timeout=10,
    retry_on_timeout=True,
)

# ====== 全局共享 Key（所有池子通用）======
BAND_KEY = "shopee:available_cookies_band"
BANNED_KEY = "shopee:banned_list"

# ====== 全局参数 ======
COOL_SEC = 3600
SLEEP_SEC = 4 * 3600
CAPTCHA_RECOVER_SEC = 30 * 60

# ====== 国家配置 ======
_DEFAULT = "shopee.co.id"
COUNTRY_CONFIG = {
    "id.xiapibuy.com": {"country_code": "ID"},
    "th.xiapibuy.com": {"country_code": "TH"},
    "vn.xiapibuy.com": {"country_code": "VN"},
    "shopee.ph": {"country_code": "PH"},
    "shopee.co.th": {"country_code": "TH"},
    "shopee.vn": {"country_code": "VN"},
    "shopee.com.my": {"country_code": "MY"},
    "shopee.sg": {"country_code": "SG"},
    "shopee.co.id": {"country_code": "ID"},
    "shopee.tw": {"country_code": "TW"},
    "xiapi.shopee.cn": {"country_code": "CN"},
    "shopee.com.br": {"country_code": "BR"},
    "shopee.com.mx": {"country_code": "MX"},
    "shopee.com.co": {"country_code": "CO"},
    "shopee.cl": {"country_code": "CL"},
}


def _norm(domain):
    d = str(domain).strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    for p in ("seller.", "banhang.", "www.", "mall."):
        if d.startswith(p):
            d = d[len(p):]
            break
    return d


def get_config(domain):
    return COUNTRY_CONFIG.get(_norm(domain), COUNTRY_CONFIG[_DEFAULT])


def country_of(acc):
    domain = acc.get("domain", "")
    if domain:
        return get_config(domain)["country_code"]
    return ""


# ====== 账号池类 ======

class AccountPool:
    """
    可实例化的账号池。每个实例拥有独立的 account_key、频率上限和 Redis 命名空间。

    参数：
      pool_name   : 池子名称，用于隔离 Redis key（如 "app"、"pt"、"ib"）
      account_key : 账号来源 Redis HASH key（如 "shopee:test2"）
      limit       : 每小时最多调用次数
    """

    def __init__(self, pool_name, account_key="shopee:test", limit=200, cache_ttl=10):
        self.pool_name = pool_name
        self.account_key = account_key
        self.LIMIT = limit

        self.lock_key = f"shopee:{pool_name}_locked"
        self.count_prefix = f"shopee:{pool_name}_count:"
        self.sleep_prefix = f"shopee:{pool_name}_sleep:"
        self.captcha_ts_prefix = f"shopee:{pool_name}_captcha_time:"
        self.total_count_key = f"shopee:{pool_name}_total_count"
        self.fail_count_key = f"shopee:{pool_name}_fail_count"

        self._tag = f"[{pool_name}]"

        self._cache_ttl = cache_ttl
        self._cache_lock = threading.Lock()
        self._cached_data = None
        self._cached_banned = None
        self._cache_ts = 0

    def _try_recover_captcha(self, phone, obj, now):
        ts = rds.get(f"{self.captcha_ts_prefix}{phone}")
        if ts and now - int(ts) >= CAPTCHA_RECOVER_SEC:
            obj["verifyed"] = True
            rds.hset(self.account_key, phone, json.dumps(obj, ensure_ascii=False))
            rds.delete(f"{self.captcha_ts_prefix}{phone}")
            logger.info(f"{self._tag} 账号 {phone} 验证码超时，自动恢复可用")
            return True
        return False

    def _load_cached(self):
        now = time.time()
        if self._cached_data is not None and now - self._cache_ts < self._cache_ttl:
            return self._cached_data, self._cached_banned
        with self._cache_lock:
            if self._cached_data is not None and time.time() - self._cache_ts < self._cache_ttl:
                return self._cached_data, self._cached_banned
            self._cached_data = rds.hgetall(self.account_key)
            self._cached_banned = rds.smembers(BANNED_KEY)
            self._cache_ts = time.time()
            return self._cached_data, self._cached_banned

    def _acquire(self, country_code=None):
        data, banned = self._load_cached()
        now = int(time.time())

        pre_filtered = []
        reasons = {}
        for phone, v in data.items():
            if phone in banned:
                reasons["banned"] = reasons.get("banned", 0) + 1
                continue
            try:
                obj = json.loads(v)
            except Exception:
                continue
            if not obj.get("phone"):
                obj["phone"] = phone
            if not obj.get("cookies"):
                reasons["no_cookies"] = reasons.get("no_cookies", 0) + 1
                continue
            if country_code and country_of(obj) != country_code:
                reasons["country_mismatch"] = reasons.get("country_mismatch", 0) + 1
                continue
            if obj.get("verifyed", True) is False:
                if not self._try_recover_captcha(phone, obj, now):
                    reasons["captcha_unverified"] = reasons.get("captcha_unverified", 0) + 1
                    continue
            pre_filtered.append((phone, obj))

        if not pre_filtered:
            self._last_reject_reasons = reasons
            return None

        pipe = rds.pipeline(transaction=False)
        for _, obj in pre_filtered:
            p = obj["phone"]
            pipe.get(f"{self.count_prefix}{p}")
            pipe.exists(f"{self.sleep_prefix}{p}")
        results = pipe.execute()

        candidates = []
        for i, (phone, obj) in enumerate(pre_filtered):
            count = int(results[i * 2] or 0)
            sleeping = results[i * 2 + 1]
            if count >= self.LIMIT:
                reasons["limit_reached"] = reasons.get("limit_reached", 0) + 1
            elif sleeping:
                reasons["sleeping"] = reasons.get("sleeping", 0) + 1
            else:
                candidates.append(obj)

        if not candidates:
            self._last_reject_reasons = reasons
            return None

        random.shuffle(candidates)
        locked_count = 0
        for obj in candidates:
            phone = obj["phone"]
            # 批量查询只是初筛；领取时原子复核，避免使用其他线程耗尽前的旧次数。
            acquired = rds.eval("""
                if tonumber(redis.call('GET', KEYS[1]) or '0') >= tonumber(ARGV[1]) then
                    return -1
                end
                if redis.call('EXISTS', KEYS[2]) == 1 then
                    return -2
                end
                return redis.call('SADD', KEYS[3], ARGV[2])
            """, 3, f"{self.count_prefix}{phone}",
                f"{self.sleep_prefix}{phone}", self.lock_key, self.LIMIT, phone)
            if acquired == 1:
                self._last_reject_reasons = None
                return obj
            if acquired == -1:
                reasons["limit_reached"] = reasons.get("limit_reached", 0) + 1
            elif acquired == -2:
                reasons["sleeping"] = reasons.get("sleeping", 0) + 1
            else:
                locked_count += 1

        reasons["locked"] = locked_count
        self._last_reject_reasons = reasons
        self._cache_ts = 0
        return None

    def _incr(self, phone):
        key = f"{self.count_prefix}{phone}"
        pipe = rds.pipeline(transaction=False)
        pipe.incr(key)
        pipe.hincrby(self.total_count_key, phone, 1)
        c, _ = pipe.execute()
        if c == 1:
            rds.expire(key, COOL_SEC)
        return c

    # ---- 对外接口 ----

    def get_cookie(self, country_code=None, timeout=300, stop_event=None):
        """获取可用账号，超时返回 None。stop_event 可传入 threading.Event 用于提前中断。"""
        start = time.time()
        while True:
            obj = self._acquire(country_code)
            if obj:
                logger.info(
                    f"{self._tag}[{threading.current_thread().name}] "
                    f"分配账号: {obj.get('phone')} ({country_of(obj)})"
                )
                return obj
            if stop_event and stop_event.is_set():
                return None
            if timeout and time.time() - start > timeout:
                logger.warning(f"{self._tag} 等待可用账号超时({timeout}s)，返回None")
                return None
            reasons = getattr(self, "_last_reject_reasons", None) or {}
            detail = " | ".join(f"{k}={v}" for k, v in reasons.items()) if reasons else "无账号数据"
            logger.warning(
                f"{self._tag}[{threading.current_thread().name}] "
                f"无可用账号(国家:{country_code or '不限'}) 原因: {detail}，10s后重试"
            )
            time.sleep(10)

    def try_get_cookie(self, country_code=None):
        """非阻塞获取可用账号，无可用时返回 None。"""
        obj = self._acquire(country_code)
        if obj:
            logger.info(
                f"{self._tag}[{threading.current_thread().name}] "
                f"分配账号: {obj.get('phone')} ({country_of(obj)})"
            )
        return obj

    def put_cookie(self, phone, status, account_obj=None, ip="", sign_ver="", reason="", collected_cnt=None):
        """
        归还账号并报告状态。
        status: "ok" / "captcha" / "banned" / "sign_fail" / "limit"
        """
        if status == "ok":
            rds.srem(self.lock_key, phone)

        elif status == "captcha":
            if account_obj:
                account_obj["verifyed"] = False
                rds.hset(self.account_key, phone, json.dumps(account_obj, ensure_ascii=False))
                rds.set(f"{self.captcha_ts_prefix}{phone}", int(time.time()), ex=CAPTCHA_RECOVER_SEC + 60)
            rds.srem(self.lock_key, phone)
            logger.warning(f"{self._tag} 账号 {phone} 触发验证码，标记不可用")

        elif status == "banned":
            rds.sadd(BANNED_KEY, phone)
            rds.hdel(self.account_key, phone)
            if account_obj:
                rds.hset(BAND_KEY, phone, json.dumps(account_obj, ensure_ascii=False))
            rds.srem(self.lock_key, phone)
            logger.error(f"{self._tag} 账号 {phone} 已被封禁")

        elif status == "sign_fail":
            cnt = collected_cnt if collected_cnt is not None else self.get_count(phone)
            total_cnt = int(rds.hget(self.total_count_key, phone) or 0)
            fail_cnt = int(rds.hincrby(self.fail_count_key, phone, 1) or 0)
            used_ip = (
                (ip or "").strip()
                or (account_obj or {}).get("proxy_member")
                or (account_obj or {}).get("register_ip")
                or (account_obj or {}).get("proxy_url")
                or "-"
            )
            ver = (
                (sign_ver or "").strip()
                or (account_obj or {}).get("sign_version")
                or (account_obj or {}).get("sap_version")
                or "apihub-remote"
            )
            if self.pool_name.startswith("rcmd"):
                rds.hdel(self.account_key, phone)
                rds.delete(f"{self.sleep_prefix}{phone}")
                rds.srem(self.lock_key, phone)
                logger.warning(
                    f"{self._tag} 账号 {phone} 已从账号池踢出 | 原因={reason or 'sign_fail'} | "
                    f"ip={used_ip} | 签名版本={ver} | 本小时={cnt}/{self.LIMIT} | 累计={total_cnt} | 异常={fail_cnt}"
                )
            elif self.pool_name.startswith("il_"):
                rds.sadd(BANNED_KEY, phone)
                rds.hdel(self.account_key, phone)
                if account_obj:
                    rds.hset(BAND_KEY, phone, json.dumps(account_obj, ensure_ascii=False))
                rds.delete(f"{self.sleep_prefix}{phone}")
                rds.srem(self.lock_key, phone)
                logger.error(
                    f"{self._tag} 账号 {phone} 连续90309999视为封号踢出 | 原因={reason or 'sign_fail'} | "
                    f"ip={used_ip} | 签名版本={ver} | 本小时={cnt}/{self.LIMIT} | 累计={total_cnt} | 异常={fail_cnt}"
                )
            else:
                rds.set(f"{self.sleep_prefix}{phone}", 1, ex=SLEEP_SEC)
                rds.srem(self.lock_key, phone)
                logger.warning(f"{self._tag} 账号 {phone} 签名失败，休眠 {SLEEP_SEC // 3600} 小时 (累计={total_cnt}, 异常={fail_cnt})")

        elif status == "limit":
            rds.srem(self.lock_key, phone)
            ttl = rds.ttl(f"{self.count_prefix}{phone}")
            logger.warning(f"{self._tag} 账号 {phone} 达到{self.LIMIT}次上限，冷却 {ttl} 秒")

    def incr_count(self, phone):
        return self._incr(phone)

    def get_count(self, phone):
        val = rds.get(f"{self.count_prefix}{phone}")
        return int(val) if val else 0

    def clear_locks(self):
        rds.delete(self.lock_key)
        logger.info(f"{self._tag} 账号锁已清空")


# ====== 默认池（向后兼容：import account_pool_app as pool）======
_default = AccountPool("app", account_key="shopee:test", limit=200)

LIMIT = _default.LIMIT
ACCOUNT_KEY = _default.account_key

def get_cookie(country_code=None):
    return _default.get_cookie(country_code)

def try_get_cookie(country_code=None):
    return _default.try_get_cookie(country_code)

def put_cookie(phone, status, account_obj=None, ip="", sign_ver="", reason="", collected_cnt=None):
    return _default.put_cookie(phone, status, account_obj, ip=ip, sign_ver=sign_ver, reason=reason, collected_cnt=collected_cnt)

def incr_count(phone):
    return _default.incr_count(phone)

def get_count(phone):
    return _default.get_count(phone)

def clear_locks():
    return _default.clear_locks()
