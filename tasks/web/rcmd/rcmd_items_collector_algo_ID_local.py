"""
rcmd_items_collector_algo_ID_local.py — Shopee rcmd_items 本地纯IP测试采集脚本（ID 站）

与线上版 rcmd_items_collector_algo_ID.py 的区别：
  1. 签名与采集请求调用本地接口（127.0.0.1:8000），默认 use_proxy=false / USE_CAP_PROXY=False（纯本地 IP）
  2. 本地接口设置 upload_s3=false，拿到正常商品数据后直接调用线上上传 S3 接口
  3. 上传 payload 结构与线上 seller.py (/rcmd_items) 严格一致
  4. 日志文件名按秒区分：logs/ID_local_YYYY-MM-DD_HH-MM-SS.log
"""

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
from requests.adapters import HTTPAdapter
from redis.exceptions import RedisError
from loguru import logger
from retry import retry

_VERIFY_ROOT = Path(__file__).resolve().parents[3]
if str(_VERIFY_ROOT) not in sys.path:
    sys.path.insert(0, str(_VERIFY_ROOT))
from account_pool_app import AccountPool, BANNED_KEY, rds
from captcha.miss_monitor import captcha_miss_scope

# ====== 本地日志（精确到秒，单次运行独立文件，单文件上限 100MB）======
SAVE_LOG = os.environ.get("SAVE_LOG", "1") == "1"
if SAVE_LOG:
    LOG_DIR = Path(__file__).resolve().parent / "logs"
    LOG_DIR.mkdir(exist_ok=True)
    logger.add(
        str(LOG_DIR / "ID_local_{time:YYYY-MM-DD_HH-mm-ss}.log"),
        level="DEBUG",
        rotation="100 MB",
        encoding="utf-8",
        enqueue=True,
        backtrace=True,
        diagnose=False,
    )

# ====== 按国家分池 ======
CC_LIST = ("TH", "ID", "VN")
ACCOUNT_LIMIT = 500          # 每账号每小时调用上限

RCMD_POOL = {cc: f"shopee:rcmd_cookie:{cc}" for cc in CC_LIST}

POOLS = {
    cc: AccountPool(f"rcmd_{cc.lower()}", account_key=RCMD_POOL[cc], limit=ACCOUNT_LIMIT)
    for cc in CC_LIST
}

for _cc, _p in POOLS.items():
    _p.lock_key = f"shopee:rcmd_lock:{_cc}"
    _p.count_prefix = f"shopee:rcmd_count:{_cc}:"
    _p.sleep_prefix = f"shopee:rcmd_sleep:{_cc}:"
    _p.captcha_ts_prefix = f"shopee:rcmd_captcha_ts:{_cc}:"

# ====== 国家过滤配置 ======
INCLUDE_CC = {"ID"}
EXCLUDE_CC = set()


def _active_cc():
    active = set(CC_LIST)
    if INCLUDE_CC is not None:
        active &= set(INCLUDE_CC)
    active -= EXCLUDE_CC
    return tuple(sorted(active))


# ====== 验证码模块（懒加载，避免启动拉 PyTorch）======
_solve_captcha = None


def solve_captcha(*args, **kwargs):
    global _solve_captcha
    if _solve_captcha is None:
        from main import solve_captcha as _sc
        _solve_captcha = _sc
        logger.info("验证码模块已加载")
    return _solve_captcha(*args, **kwargs)


# ====== 接口 ======
LOCAL_API_BASE = "http://127.0.0.1:8000/api/v1/shopee/web/seller"
ONLINE_UPLOAD_S3_URL = (
    "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com"
    "/api/v1/shopee/web/affiliate/upload_shopee_product_details"
)
USE_PROXY = True             # 无注册代理信息时默认也走静态绑定池（False=服务端直连）
USE_SAME_REGISTER_IP = True  # True=优先复用账号保存的 register_ip/proxy_url（与注册同出口IP）
API_TOKEN = "Bearer shopee&10086"

PAGE_LIMIT = 50          # 每页商品数（与接口 limit 对齐）
SORT_TYPE = 1            # 排序类型
MAX_PAGES = 200          # 单店最多翻页数（安全上限）

# ====== Redis 任务键（本任务专用，pt 前缀） ======
TASK_SET   = {cc: f"shopee:pt_tasks:{cc}"      for cc in CC_LIST}   # 待采集店铺 SET（SPOP 取）
PROC_SET   = {cc: f"shopee:pt_processing:{cc}" for cc in CC_LIST}   # 处理中集合（崩溃恢复用）
TMOUT_KEY  = {cc: f"shopee:pt_timeout:{cc}"    for cc in CC_LIST}   # 超时 hash：shop_id -> ts
DONE_SHOPS = {cc: f"shopee:pt_done_shops:{cc}" for cc in CC_LIST}   # 已完成店铺集合
ITEM_COUNT = {cc: f"shopee:pt_item_count:{cc}" for cc in CC_LIST}   # 上传 S3 商品计数器

TASK_TIMEOUT = 1800
CAPTCHA_RETRY = 3
MAX_CAP_ROUNDS = 1      # 同一账号连续几轮验证码失败后换号
SIGN_FAIL_MAX = 2
DEFAULT_CONCURRENT = int(os.environ.get("RCMD_CONCURRENT", "1"))
CLEAR_LOCKS_ON_START = os.environ.get("CLEAR_LOCKS", "1") == "1"

CAPTCHA_DOMAIN = {
    "ID": "shopee.co.id",
    "TH": "shopee.co.th",
    "VN": "shopee.vn",
}

# 纯本地 IP 测试：过验证码同样走本地 IP（""=直连）
USE_CAP_PROXY = False

FEISHU = "https://open.feishu.cn/open-apis/bot/v2/hook/6dc9f41a-6d36-4c35-b87f-0b14db07a875"


def _proxy_with_session():
    """返回验证码代理 URL（空串=直连）。"""
    if not USE_CAP_PROXY:
        return ""
    from captcha.proxy import new_proxy_url
    return new_proxy_url()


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


# ====== 飞书告警（同内容 5 分钟内去重，避免刷屏）======
_alert_last = {}
_alert_lock = threading.Lock()
ALERT_COOLDOWN = 300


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
    """从任务 SET 原子取一个 shop_id（SPOP），并登记处理中/超时。"""
    shop = rds.spop(TASK_SET[cc])
    if shop:
        rds.sadd(PROC_SET[cc], shop)
        rds.hset(TMOUT_KEY[cc], shop, int(time.time()))
    return shop


def _ack(shop, cc):
    """店铺采完：登记已完成 + 释放处理中。"""
    rds.srem(PROC_SET[cc], shop)
    rds.hdel(TMOUT_KEY[cc], shop)
    rds.sadd(DONE_SHOPS[cc], shop)


def _nack(shop, cc):
    """本轮未采完：释放处理中，放回任务 SET 重试。"""
    rds.srem(PROC_SET[cc], shop)
    rds.hdel(TMOUT_KEY[cc], shop)
    rds.sadd(TASK_SET[cc], shop)


def _recover():
    """回收超时未完成的店铺，放回任务 SET。"""
    now = int(time.time())
    for cc in _active_cc():
        for shop, ts in rds.hgetall(TMOUT_KEY[cc]).items():
            if now - int(ts) > TASK_TIMEOUT:
                rds.srem(PROC_SET[cc], shop)
                rds.hdel(TMOUT_KEY[cc], shop)
                rds.sadd(TASK_SET[cc], shop)
                logger.warning(f"[回收] {cc} 店铺 {shop} 超时，放回任务 SET")


def _return_all():
    """退出时把处理中的店铺全部放回任务 SET。"""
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
    """已采集完店铺总数。"""
    return sum(rds.scard(DONE_SHOPS[cc]) for cc in _active_cc())


def _item_count():
    """已上传 S3 的商品总数（不过期，手动删 ITEM_COUNT 键重置）。"""
    return sum(int(rds.get(ITEM_COUNT[cc]) or 0) for cc in _active_cc())


# ====== 线程连接池 / 账号冷却 / 进程持有锁跟踪 ======

REQUEST_GAP = float(os.environ.get("REQUEST_GAP", "0"))  # 单账号最小请求间隔秒数（0 表示不限速）
_thread_local = threading.local()
_acc_ts_lock = threading.Lock()
_acc_last_ts: dict[str, float] = {}
_held_lock = threading.Lock()
_held_phones: dict[str, set[str]] = {cc: set() for cc in CC_LIST}


def _get_session() -> requests.Session:
    """每线程复用直连 HTTP Keep-Alive 连接池，绕开本地系统代理调用 127.0.0.1 与阿里云 ALB。"""
    sess = getattr(_thread_local, "session", None)
    if sess is None:
        sess = requests.Session()
        sess.trust_env = False
        adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16)
        sess.mount("http://", adapter)
        sess.mount("https://", adapter)
        _thread_local.session = sess
    return sess


def _wait_account_gap(phone: str, stop: threading.Event | None = None) -> None:
    """按账号维度执行最小请求间隔，避免换号后也被无谓阻塞。"""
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
    """仅释放本进程持有的账号锁，避免多进程/多机部署时误删其他实例锁。"""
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


# ====== 请求本地 rcmd_items + 线上上传 S3 ======

_EXIT_IP_CACHE: dict[str, tuple[str, float]] = {}
_EXIT_IP_LOCK = threading.Lock()


def _resolve_account_proxy(acc: dict) -> tuple[bool, str, str]:
    """解析账号应当使用的同出口代理配置，返回 (use_proxy, proxy_url, register_ip)。"""
    register_ip = str(acc.get("register_ip") or "").strip()
    acc_proxy_url = str(acc.get("proxy_url") or "").strip()
    proxy_member = str(acc.get("proxy_member") or "").strip()
    if USE_SAME_REGISTER_IP:
        if acc_proxy_url:
            return True, acc_proxy_url, register_ip
        if proxy_member:
            return True, "", register_ip
    return USE_PROXY, "", register_ip


def _check_proxy_exit_match(phone: str, proxy_url: str, register_ip: str) -> None:
    """若账号使用动态/本地网关且记录了 register_ip，校验当前代理出口是否漂移（60s 缓存）。"""
    if not proxy_url or not register_ip or "-ip-" in proxy_url:
        return
    now = time.monotonic()
    with _EXIT_IP_LOCK:
        cached = _EXIT_IP_CACHE.get(proxy_url)
        if cached and now - cached[1] < 60:
            cur_ip = cached[0]
        else:
            cur_ip = ""
            try:
                r = _get_session().get(
                    "http://ip-api.com/json",
                    proxies={"http": proxy_url, "https": proxy_url},
                    timeout=6,
                )
                if r.status_code == 200:
                    cur_ip = str(r.json().get("query") or "").strip()
            except Exception:
                cur_ip = ""
            if cur_ip:
                _EXIT_IP_CACHE[proxy_url] = (cur_ip, now)
    if cur_ip and cur_ip != register_ip:
        logger.warning(f"账号 {phone} 出口IP漂移：注册IP={register_ip} != 当前代理出口IP={cur_ip} ({proxy_url})")


@retry(tries=2, delay=1)
def _request(shop_id, offset, cookies, cc, phone="", stop=None,
             use_proxy=None, proxy_url="", register_ip=""):
    """
    调用本地 FastAPI rcmd_items 接口（upload_s3=false，按账号复用注册同出口 IP）。
    返回 (shopee_resp, item_cards_len, total, proxy_tag)
    """
    _wait_account_gap(phone, stop)
    eff_use_proxy = USE_PROXY if use_proxy is None else bool(use_proxy)
    params = {
        "shop_id": shop_id,
        "offset": offset,
        "limit": PAGE_LIMIT,
        "country": cc,
        "sort_type": SORT_TYPE,
        "upload_s3": "false",
        "use_proxy": "true" if eff_use_proxy else "false",
    }
    if eff_use_proxy and proxy_url:
        params["proxy_url"] = proxy_url
    resp = _get_session().post(
        f"{LOCAL_API_BASE}/rcmd_items",
        params=params,
        headers={"Authorization": API_TOKEN, "Content-Type": "application/json"},
        json=cookies,
        timeout=30,
    )
    _mark_account_ts(phone)
    resp.raise_for_status()
    body = resp.json()

    if body.get("code") != 200:
        raise RuntimeError(f"本地接口业务失败: {body.get('message')}")

    api_data = body.get("data", {})
    shopee_resp = api_data.get("response", {})     # 上游 Shopee 原始响应
    item_cards_len = api_data.get("item_cards_len", 0)
    total = api_data.get("total", 0)
    proxy_ip = api_data.get("proxy_ip") or ""
    proxy_zone = api_data.get("proxy_zone") or ""
    reg_tag = f" reg_ip={register_ip}" if register_ip else ""
    proxy_tag = f" ip={proxy_zone}/{proxy_ip}{reg_tag}" if proxy_ip else f" ip=local_direct{reg_tag}"
    return shopee_resp, item_cards_len, total, proxy_tag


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
    resp = _get_session().post(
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

def _collect(shop_id, acc, cc, stop):
    pool = POOLS[cc]
    phone = acc.get("phone", "")
    cookies = acc["cookies"]
    req_use_proxy, req_proxy_url, register_ip = _resolve_account_proxy(acc)
    _check_proxy_exit_match(phone, req_proxy_url, register_ip)
    _track_lock(cc, phone)
    logger.info(
        f"采集店铺 {shop_id}，账号 {phone}，国家 {cc}，"
        f"use_proxy={req_use_proxy} reg_ip={register_ip or '未记录'}"
    )

    sign_fails = 0
    service_errs = 0
    offset = 0
    pages = 0
    collected = 0
    total = 0
    cap_rounds = 0   # 同一账号连续验证码失败轮数

    def _swap_account(reason_status: str, acc_obj=None):
        nonlocal acc, phone, cookies, req_use_proxy, req_proxy_url, register_ip
        old_phone = phone
        if old_phone:
            pool.put_cookie(old_phone, reason_status, acc_obj)
            _untrack_lock(cc, old_phone)
            phone = ""
        new_acc = pool.try_get_cookie()
        if not new_acc:
            return False
        acc, phone, cookies = new_acc, new_acc["phone"], new_acc["cookies"]
        req_use_proxy, req_proxy_url, register_ip = _resolve_account_proxy(acc)
        _check_proxy_exit_match(phone, req_proxy_url, register_ip)
        _track_lock(cc, phone)
        logger.info(f"换号继续采店铺 {shop_id}，新账号 {phone}，国家 {cc}，reg_ip={register_ip or '未记录'}")
        return True

    proxy_tag = ""
    try:
        while pages < MAX_PAGES and not stop.is_set():
            # 账号达到调用上限 → 换号
            if pool.get_count(phone) >= pool.LIMIT:
                logger.info(f"账号 {phone} 达到上限，换号继续采店铺 {shop_id}")
                if not _swap_account("limit"):
                    logger.warning(f"无可用 {cc} 账号，店铺 {shop_id} 稍后重采")
                    return "retry"
                continue

            try:
                pool.incr_count(phone)
                res, item_cards_len, api_total, proxy_tag = _request(
                    shop_id, offset, cookies, cc, phone=phone, stop=stop,
                    use_proxy=req_use_proxy, proxy_url=req_proxy_url, register_ip=register_ip,
                )
            except Exception:
                logger.error(f"请求异常: {traceback.format_exc()}")
                return "retry"

            if not res or not isinstance(res, dict):
                time.sleep(2)
                continue

            # 1) 验证码：type==5/10/11 由 solve_captcha 处理，其它 type 返回 int
            if res.get("6"):
                tracking_id = res["6"].get("0", "")

                captcha_domain = CAPTCHA_DOMAIN.get(cc, "shopee.co.id")
                solved = False

                for cap_i in range(CAPTCHA_RETRY):
                    if not tracking_id:
                        break
                    logger.debug(f"tracking_id=...{tracking_id[-16:]}")
                    cap_url = _build_captcha_url(tracking_id, captcha_domain)
                    proxy = req_proxy_url if (USE_SAME_REGISTER_IP and req_proxy_url) else _proxy_with_session()
                    logger.info(
                        f"账号 {phone} 店铺 {shop_id} 触发验证码{proxy_tag}，尝试过验证 [{cap_i+1}/{CAPTCHA_RETRY}]"
                    )
                    with captcha_miss_scope(
                        cc,
                        phone=phone,
                        target=f"shop={shop_id}",
                        proxy=proxy,
                        source=Path(__file__).name,
                        notify_fn=_feishu,
                    ):
                        cap_result = solve_captcha(cap_url, proxy=proxy, cookies=cookies, max_retry=5)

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
                                shop_id, offset, cookies, cc, phone=phone, stop=stop,
                                use_proxy=req_use_proxy, proxy_url=req_proxy_url, register_ip=register_ip,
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
                            shop_id, offset, cookies, cc, phone=phone, stop=stop,
                            use_proxy=req_use_proxy, proxy_url=req_proxy_url, register_ip=register_ip,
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

            # 5) 其它错误（如 error=1000000 service_err 连续 3 次直接从任务中踢出）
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

            # 6) 正常数据：线上 S3 上传 + 累计商品、按 no_more 控制翻页
            inner = res.get("data") or {}
            no_more = inner.get("no_more", True)
            total = inner.get("total") or api_total

            if item_cards_len > 0:
                try:
                    s3_uploaded = _upload_s3_online(cc, shop_id, res, total)
                except Exception as exc:
                    logger.warning(
                        f"账号 {phone} 店铺 {shop_id} 第{pages+1}页 offset={offset} 线上S3上传异常{proxy_tag}: {exc}"
                    )
                    s3_uploaded = False

                if s3_uploaded:
                    rds.incrby(ITEM_COUNT[cc], item_cards_len)
                    collected += item_cards_len
                    logger.success(
                        f"账号 {phone} 店铺 {shop_id} 第{pages+1}页 offset={offset} 获取{item_cards_len}条 "
                        f"累计{collected}/{total} 线上S3已上传{proxy_tag}"
                    )
                else:
                    logger.warning(
                        f"账号 {phone} 店铺 {shop_id} 第{pages+1}页 offset={offset} 线上S3上传失败{proxy_tag}，重试"
                    )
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
        if phone:
            try:
                if not rds.sismember(BANNED_KEY, phone):
                    rds.hset(pool.account_key, phone, json.dumps(acc, ensure_ascii=False))
            except Exception:
                logger.error(f"回写账号 {phone} 失败: {traceback.format_exc()}")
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
        logger.info(
            f"rcmd_items(本地纯IP测试) 启动，并发: {self.concurrent}，活跃国家: {active}，"
            f"LOCAL_API={LOCAL_API_BASE}，USE_PROXY={USE_PROXY}，USE_CAP_PROXY={USE_CAP_PROXY}"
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
                    _feishu("【重大故障】rcmd_items(本地测试) 调度连续异常 5 次，进程退出", key="loop_fatal")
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
    Collector().run()
