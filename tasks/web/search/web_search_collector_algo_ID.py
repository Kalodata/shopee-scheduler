"""
web_search_collector_algo_ID.py — Shopee Web Search 采集调度（ID 站）

从 xiapibuy:{cc}_keyword SET 中 SPOP 关键词，调用 FastAPI /seller/search 接口翻页采集
（接口内部负责签名 + 请求 Shopee + 上传 S3，source=search_items_web）。
成功放入 done SET，失败放回原 SET。

账号来源：shopee:search_cookie:{CC}（HASH: phone -> JSON{cookies, phone, domain, email, verifyed}）
"""

import atexit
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

_VERIFY_ROOT = Path(__file__).resolve().parents[3]
if str(_VERIFY_ROOT) not in sys.path:
    sys.path.insert(0, str(_VERIFY_ROOT))

from account_pool_app import AccountPool, rds

# ====== 本地日志（精确到秒，单文件上限 100MB）======
SAVE_LOG = os.environ.get("SAVE_LOG", "1") == "1"
if SAVE_LOG:
    LOG_DIR = Path(__file__).resolve().parent / "logs"
    LOG_DIR.mkdir(exist_ok=True)
    logger.add(
        str(LOG_DIR / "search_ID_{time:YYYY-MM-DD_HH-mm-ss}.log"),
        level="DEBUG",
        rotation="100 MB",
        encoding="utf-8",
        enqueue=True,
        backtrace=True,
        diagnose=False,
    )

# ====== 验证码模块（懒加载，避免启动拉 PyTorch）======
_solve_captcha = None


def solve_captcha(*args, **kwargs):
    global _solve_captcha
    if _solve_captcha is None:
        from main import solve_captcha as _sc

        _solve_captcha = _sc
        logger.info("验证码模块已加载")
    return _solve_captcha(*args, **kwargs)

# ====== 按国家分池 ======
CC_LIST = ("TH", "ID", "VN")
ACCOUNT_LIMIT = 100

# INCLUDE_CC: 只采集这些国家，None 表示不限
# EXCLUDE_CC: 排除这些国家
INCLUDE_CC = {"ID"}
EXCLUDE_CC = set()

SEARCH_POOL = {cc: f"shopee:search_cookie:{cc}" for cc in CC_LIST}
POOLS = {
    cc: AccountPool(f"search_{cc.lower()}", account_key=SEARCH_POOL[cc], limit=ACCOUNT_LIMIT)
    for cc in CC_LIST
}
for _cc, _p in POOLS.items():
    _p.lock_key = f"shopee:search_lock:{_cc}"
    _p.count_prefix = f"shopee:search_count:{_cc}:"
    _p.sleep_prefix = f"shopee:search_sleep:{_cc}:"
    _p.captcha_ts_prefix = f"shopee:search_captcha_ts:{_cc}:"

# ====== 关键词队列 ======
KEYWORD_SET = {cc: f"xiapibuy:{cc.lower()}_keyword" for cc in CC_LIST}
DONE_SET = {cc: f"xiapibuy:{cc.lower()}_keyword_done" for cc in CC_LIST}
PROCESSING_SET = {cc: f"xiapibuy:{cc.lower()}_keyword_processing" for cc in CC_LIST}


def _active_cc():
    active = set(CC_LIST)
    if INCLUDE_CC is not None:
        active &= set(INCLUDE_CC)
    active -= EXCLUDE_CC
    return tuple(sorted(active))

# ====== 接口（线上服务端签名 + 请求 Shopee + 上传 S3） ======
API_BASE = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/web/seller"
# API_BASE = "http://127.0.0.1:8000/api/v1/shopee/web/seller"
API_TOKEN = "Bearer data&shopee_123"
USE_PROXY = os.environ.get("USE_PROXY", "1") == "1"  # True=服务端使用账号绑定静态IP代理（use_proxy=true）
ONLY_BOUND_IP_ACCOUNTS = os.environ.get("ONLY_BOUND_IP", "1") == "1"  # True=仅启动使用已绑定IP的账号
DEFAULT_CONCURRENT = int(os.environ.get("SEARCH_CONCURRENT", "1"))
SIGN_FAIL_MAX = 3
RISK_CIRCUIT_MAX = 3     # 单账号单轮采集短周期触发风控（验证码/90309999）累计上限，超出即熔断换号
MAX_PAGES = 100          # 单关键词最多翻页安全上限

# ====== 域名映射 ======
DOMAIN_TO_COUNTRY = {
    "id.xiapibuy.com": "ID", "th.xiapibuy.com": "TH", "vn.xiapibuy.com": "VN",
    "shopee.co.id": "ID", "shopee.co.th": "TH", "shopee.vn": "VN",
    "shopee.com.my": "MY", "shopee.sg": "SG", "shopee.ph": "PH",
    "shopee.tw": "TW", "shopee.com.br": "BR",
    "seller.shopee.co.id": "ID", "seller.shopee.co.th": "TH",
    "banhang.shopee.vn": "VN", "seller.shopee.vn": "VN",
}
CAPTCHA_DOMAIN = {
    "ID": "shopee.co.id",
    "TH": "shopee.co.th",
    "VN": "shopee.vn",
    "MY": "shopee.com.my",
    "BR": "shopee.com.br",
}

PAGE_SIZE = 60
CAPTCHA_RETRY = 3


def _resolve_country(acc):
    """从账号信息推断国家码及验证码域名。"""
    raw = acc.get("domain", "shopee.co.id")
    cc = (acc.get("country") or DOMAIN_TO_COUNTRY.get(raw, "ID")).upper()
    return cc, CAPTCHA_DOMAIN.get(cc, "shopee.co.id")

# ====== 验证码出口代理 ======
# True 时优先复用账号绑定同出口 proxy_url，其次走 Comonxp 代理（False=直连）
USE_CAP_PROXY = True

# ====== 飞书 ======
FEISHU = "https://open.feishu.cn/open-apis/bot/v2/hook/6dc9f41a-6d36-4c35-b87f-0b14db07a875"


def _feishu(msg):
    try:
        httpx.post(FEISHU, json={"msg_type": "text",
            "content": {"text": f"[web_search] {msg}"}}, timeout=10)
    except Exception:
        pass


def _proxy_with_session(acc=None):
    """返回验证码代理 URL；优先复用账号绑定同出口 proxy_url，其次走 USE_CAP_PROXY（空串=直连）。"""
    acc_proxy = ((acc or {}).get("proxy_url") or "").strip()
    if acc_proxy:
        return acc_proxy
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


_thread_local = threading.local()


def _get_session() -> requests.Session:
    """每线程复用 HTTP Keep-Alive 连接池，关闭 trust_env 绕开本地代理直连线上 ALB。"""
    sess = getattr(_thread_local, "session", None)
    if sess is None:
        sess = requests.Session()
        sess.trust_env = False
        adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16)
        sess.mount("http://", adapter)
        sess.mount("https://", adapter)
        _thread_local.session = sess
    return sess


def _is_account_bound(acc: dict, cc: str, bind_map: dict[str, str] | None = None) -> tuple[bool, str]:
    """检查账号是否已绑定固定 IP，返回 (is_bound, bound_desc)。"""
    cookies = acc.get("cookies") or {}
    uid = str(cookies.get("userid") or cookies.get("SPC_U") or acc.get("phone") or "").strip()
    member = (acc.get("proxy_member") or "").strip()
    if not member and uid:
        member = (
            bind_map.get(uid, "") if bind_map is not None
            else (rds.hget(f"shopee:proxy:userid_bind:{cc.upper()}", uid) or "")
        ).strip()
    if member:
        return True, member
    proxy_url = (acc.get("proxy_url") or "").strip()
    if proxy_url:
        return True, proxy_url.split("@")[-1]
    return False, ""

# ====== 调用 FastAPI 接口（签名 + 请求 + S3 上传一体） ======


@retry(tries=2, delay=1)
def _do_search(keyword, page, cookies, country, upload_s3=True, proxy_url=""):
    """
    调用线上 FastAPI /seller/search 接口，服务端签名请求 Shopee 并直接上传 S3。
    返回 (shopee_resp, items_count, s3_uploaded, total_count, s3_error, proxy_tag)
    """
    params = {
        "keyword": keyword,
        "page": page,
        "country": country,
        "upload_s3": "true" if upload_s3 else "false",
        "use_proxy": "true" if USE_PROXY else "false",
    }
    if USE_PROXY and proxy_url:
        params["proxy_url"] = proxy_url
    resp = _get_session().post(
        f"{API_BASE}/search",
        params=params,
        headers={
            "accept": "*/*",
            "Authorization": API_TOKEN,
            "Content-Type": "application/json",
        },
        json=cookies,
        timeout=45,
    )
    resp.raise_for_status()
    body = resp.json()

    if body.get("code") != 200:
        raise RuntimeError(f"接口业务失败: {body.get('message')}")

    api_data = body.get("data", {})
    updated_cookies = api_data.get("updated_cookies") or {}
    if updated_cookies and isinstance(cookies, dict):
        cookies.update(updated_cookies)
    shopee_resp = api_data.get("response", {})
    items_count = api_data.get("items_count", 0)
    s3_uploaded = api_data.get("s3_uploaded", False)
    s3_error = api_data.get("s3_error")
    total_count = api_data.get("total", 0)
    proxy_ip = api_data.get("proxy_ip") or ""
    proxy_zone = api_data.get("proxy_zone") or ""
    proxy_tag = f" ip={proxy_zone}/{proxy_ip}" if proxy_ip else " use_proxy=false"
    return shopee_resp, items_count, s3_uploaded, total_count, s3_error, proxy_tag


def _prepare_bound_accounts(active):
    """启动时检查账号池：开启 ONLY_BOUND_IP_ACCOUNTS 时屏蔽未绑定 IP 账号，确保仅以绑定 IP 账号启动。"""
    for cc in active:
        pool = POOLS[cc]
        raw_map = rds.hgetall(pool.account_key)
        bind_map = rds.hgetall(f"shopee:proxy:userid_bind:{cc}")
        bound_cnt = 0
        unbound_phones = []
        for phone, val in raw_map.items():
            try:
                acc = json.loads(val)
            except Exception:
                continue
            acc.setdefault("phone", phone)
            ok, _ = _is_account_bound(acc, cc, bind_map)
            if ok:
                bound_cnt += 1
            else:
                unbound_phones.append(phone)
                if ONLY_BOUND_IP_ACCOUNTS:
                    rds.set(f"{pool.sleep_prefix}{phone}", 1, ex=3600)
        logger.info(
            f"[{cc}] 绑定IP账号就绪: {bound_cnt}/{len(raw_map)} 个"
            + (f"（已屏蔽未绑定 {len(unbound_phones)} 个: {unbound_phones[:5]}）" if unbound_phones else "")
        )


def _resolve_acc_proxy_url(acc: dict) -> str:
    """若账号仅含自定义代理且未绑定池成员，透传 proxy_url；已绑池成员则交由服务端读取 userid_bind。"""
    if (acc.get("proxy_member") or "").strip():
        return ""
    return (acc.get("proxy_url") or "").strip()


# ====== 验证码处理 ======

def _handle_captcha(pool, acc, cookies, phone, domain, country, keyword, page, tracking_id=""):
    """尝试过验证码（优先复用账号绑定代理 IP），成功返回 True，失败返回 False"""
    _verify_root = str(Path(__file__).resolve().parents[3])
    if _verify_root not in sys.path:
        sys.path.insert(0, _verify_root)
    from captcha.miss_monitor import FEISHU_AT_TAG, captcha_miss_scope

    req_proxy_url = _resolve_acc_proxy_url(acc)
    for cap_i in range(CAPTCHA_RETRY):
        tid = tracking_id or acc["cookies"].get("AC_CERT_D", "")
        if not tid:
            break
        cap_url = _build_captcha_url(tid, domain)
        proxy = _proxy_with_session(acc)
        cap_tag = proxy.split("@")[-1] if "@" in proxy else (proxy or "local")
        logger.info(f"账号 {phone} 触发验证码（代理={cap_tag}），尝试过验证 [{cap_i+1}/{CAPTCHA_RETRY}]")
        with captcha_miss_scope(
            country,
            phone=phone,
            target=f"kw={keyword}",
            proxy=cap_tag,
            source=Path(__file__).name,
            notify_fn=lambda m: _feishu(f"{FEISHU_AT_TAG}\n{m}"),
        ):
            cap_result = solve_captcha(cap_url, proxy=proxy, cookies=cookies, max_retry=3)

        if isinstance(cap_result, str):
            acc["cookies"]["AC_CERT_D"] = cap_result
            cookies.update(acc["cookies"])
            rds.hset(pool.account_key, phone, json.dumps(acc, ensure_ascii=False))
            logger.success(f"账号 {phone} 验证码通过，AC_CERT_D已更新")
            return True

        if isinstance(cap_result, int):
            logger.warning(f"账号 {phone} 验证码类型 type={cap_result}，非type5/10/11，重新请求 [{cap_i+1}/{CAPTCHA_RETRY}]")
        else:
            logger.warning(f"账号 {phone} 验证码解题失败，重新请求 [{cap_i+1}/{CAPTCHA_RETRY}]")

        try:
            pool.incr_count(phone)
            data2, _, _, _, _, _ = _do_search(
                keyword, page, cookies, country, upload_s3=False, proxy_url=req_proxy_url
            )
        except Exception:
            continue
        if isinstance(data2, dict) and data2.get("6"):
            tracking_id = data2["6"].get("0", "") or tracking_id
            continue
        if isinstance(data2, dict) and data2.get("error") == 90309999:
            continue
        if isinstance(data2, dict) and not data2.get("error"):
            return True

    return False


# ====== 采集单个关键词 ======

def _has_valid_web_cookies(acc: dict) -> tuple[bool, list[str]]:
    """准入校验：拦截缺失 SPC_ST / csrftoken / shopee_webUnique_ccd 的残缺或 App Cookie。"""
    cookies = acc.get("cookies") if isinstance(acc, dict) else None
    if not isinstance(cookies, dict):
        return False, ["cookies"]
    missing = []
    if not str(cookies.get("SPC_ST") or "").strip():
        missing.append("SPC_ST")
    if not str(cookies.get("csrftoken") or "").strip():
        missing.append("csrftoken")
    sz_ccd = str(cookies.get("shopee_webUnique_ccd") or cookies.get("af-ac-enc-sz-token") or "").strip()
    if not sz_ccd:
        missing.append("shopee_webUnique_ccd")
    return len(missing) == 0, missing


def _persist_search_account(pool, phone, acc, saved_cookies):
    """当 cookies 发生更新（_sapid / Set-Cookie / AC_CERT_D）时回写账号池，返回是否已写库。"""
    if not phone or acc.get("cookies") == saved_cookies:
        return False
    try:
        rds.hset(pool.account_key, phone, json.dumps(acc, ensure_ascii=False))
        return True
    except Exception:
        logger.error(f"回写账号 {phone} 失败: {traceback.format_exc()}")
        return False


def _collect_keyword(keyword, acc, cc, stop):
    pool = POOLS[cc]
    phone = acc.get("phone", "")
    cookies = acc["cookies"]
    saved_cookies = dict(cookies)
    req_proxy_url = _resolve_acc_proxy_url(acc)
    domain = CAPTCHA_DOMAIN.get(cc, "shopee.co.id")
    _, bound_desc = _is_account_bound(acc, cc)

    logger.info(f"采集关键词: [{keyword}]，账号 {phone}（绑定={bound_desc or '无'}），域名 {domain}，国家 {cc}")

    page = 1
    total_items = 0
    pages_done = 0
    sign_fails = 0
    risk_hits = 0
    holding_account = True

    def _swap(reason_status: str, acc_obj=None) -> bool:
        nonlocal acc, phone, cookies, saved_cookies, req_proxy_url, holding_account, risk_hits, sign_fails
        if reason_status != "banned" and not (reason_status == "captcha" and acc_obj is not None):
            _persist_search_account(pool, phone, acc, saved_cookies)
        pool.put_cookie(phone, reason_status, acc_obj)
        holding_account = False
        for _ in range(5):
            new = pool.try_get_cookie()
            if not new:
                return False
            new_phone = new.get("phone", "")
            ok_ck, missing_ck = _has_valid_web_cookies(new)
            if not ok_ck:
                logger.warning(f"换号跳过 Web Cookie 残缺账号: {new_phone} 缺失={missing_ck}")
                pool.put_cookie(new_phone, "sign_fail")
                continue
            if ONLY_BOUND_IP_ACCOUNTS:
                ok, _ = _is_account_bound(new, cc)
                if not ok:
                    pool.put_cookie(new_phone, "sign_fail")
                    continue
            acc, phone, cookies = new, new_phone, new["cookies"]
            saved_cookies = dict(cookies)
            req_proxy_url = _resolve_acc_proxy_url(acc)
            risk_hits = 0
            sign_fails = 0
            holding_account = True
            return True
        return False

    try:
        while not stop.is_set() and page <= MAX_PAGES:
            if pool.get_count(phone) >= pool.LIMIT:
                logger.info(f"账号 {phone} 达到上限，换号")
                if not _swap("limit"):
                    logger.warning(f"无可用账号(国家={cc})")
                    return "retry"
                continue

            try:
                pool.incr_count(phone)
                data, items_count, s3_uploaded, api_total, s3_error, proxy_tag = _do_search(
                    keyword, page, cookies, cc, proxy_url=req_proxy_url
                )
            except Exception:
                logger.error(f"请求异常: {traceback.format_exc()}")
                return "retry"

            if not isinstance(data, dict):
                time.sleep(2)
                continue

            # 验证码（直接返回 res["6"]）或 90309999（区分验证码挑战 vs 签名被拒）
            if data.get("6"):
                risk_hits += 1
                if risk_hits >= RISK_CIRCUIT_MAX:
                    logger.warning(f"账号 {phone} [{keyword}] 短周期触发风控 {risk_hits} 次，熔断休眠并换号")
                    if not _swap("sign_fail"):
                        return "retry"
                    continue
                tid = data["6"].get("0", "")
                logger.info(f"账号 {phone} 触发验证码挑战{proxy_tag}")
                solved = _handle_captcha(pool, acc, cookies, phone, domain, cc, keyword, page, tracking_id=tid)
                if solved:
                    sign_fails = 0
                    stop.wait(random.uniform(2.0, 4.0))
                    continue
                logger.warning(f"账号 {phone} 验证码未通过，换号")
                if not _swap("captcha", acc):
                    return "retry"
                continue

            if data.get("error") == 90309999 or "90309999" in json.dumps(data, ensure_ascii=False):
                sign_fails += 1
                risk_hits += 1
                logger.warning(f"账号 {phone} 签名被拒 [{sign_fails}/{SIGN_FAIL_MAX}]{proxy_tag}")
                if sign_fails >= SIGN_FAIL_MAX or risk_hits >= RISK_CIRCUIT_MAX:
                    logger.warning(f"账号 {phone} 签名/风控异常（sign_fails={sign_fails}, risk_hits={risk_hits}），熔断并换号")
                    if not _swap("sign_fail"):
                        return "retry"
                continue

            # 验证码（error_msg 含 captcha）
            if data.get("error") and "captcha" in str(data.get("error_msg", "")).lower():
                risk_hits += 1
                if risk_hits >= RISK_CIRCUIT_MAX:
                    logger.warning(f"账号 {phone} [{keyword}] 短周期触发风控 {risk_hits} 次，熔断休眠并换号")
                    if not _swap("sign_fail"):
                        return "retry"
                    continue
                solved = _handle_captcha(pool, acc, cookies, phone, domain, cc, keyword, page)
                if solved:
                    stop.wait(random.uniform(2.0, 4.0))
                    continue
                logger.warning(f"账号 {phone} 验证码未通过，换号")
                if not _swap("captcha", acc):
                    return "retry"
                continue

            # 其他错误
            if data.get("error"):
                logger.warning(f"搜索错误: error={data.get('error')} msg={data.get('error_msg')}{proxy_tag}")
                time.sleep(2)
                continue

            items = data.get("items") or []
            total_count = api_total or data.get("total_count", 0)
            nomore = data.get("nomore", True)

            sign_fails = 0

            if items:
                if not s3_uploaded:
                    logger.error(f"[{keyword}] 第{page}页 S3上传失败: {s3_error}")
                    return "retry"
                total_items += items_count or len(items)
                pages_done += 1
                logger.success(
                    f"账号 {phone} [{keyword}] 第{page}页 (已采{pages_done}页) "
                    f"获取{len(items)}条 累计{total_items}/{total_count} S3已上传{proxy_tag}"
                )
            else:
                logger.info(
                    f"账号 {phone} [{keyword}] 第{page}页 无商品数据 "
                    f"(total={total_count} nomore={nomore} keys={list(data.keys())}){proxy_tag}"
                )

            # 翻页控制：以 Shopee 返回的 nomore 字段为准
            if nomore:
                logger.info(f"[{keyword}] 采集完成，共 {pages_done} 页 {total_items} 条 (nomore={nomore})")
                return "done"

            page += 1
            time.sleep(random.uniform(0.5, 1.5))

        if page > MAX_PAGES:
            logger.warning(f"[{keyword}] 超过 {MAX_PAGES} 页上限，强制完成")
            return "done"

    finally:
        if holding_account:
            _persist_search_account(pool, phone, acc, saved_cookies)
            pool.put_cookie(phone, "ok")

    return "done"


# ====== 主循环 ======

class Collector:
    def __init__(self, concurrent=1):
        self.concurrent = concurrent
        self._stop = threading.Event()
        self._done = 0
        self._fail = 0
        self._lock = threading.Lock()

        signal.signal(signal.SIGINT, self._shutdown)
        signal.signal(signal.SIGTERM, self._shutdown)

    def _shutdown(self, *_):
        self._stop.set()
        for cc in _active_cc():
            POOLS[cc].clear_locks()
        logger.info("安全退出")

    def run(self):
        active = _active_cc()
        for cc in active:
            POOLS[cc].clear_locks()
        _prepare_bound_accounts(active)
        self._recover_processing(active)
        remaining = sum(rds.scard(KEYWORD_SET[cc]) for cc in active)
        done_count = sum(rds.scard(DONE_SET[cc]) for cc in active)
        logger.info(
            f"Web Search 采集启动，并发: {self.concurrent}，活跃国家: {active}，"
            f"USE_PROXY={USE_PROXY}，ONLY_BOUND_IP_ACCOUNTS={ONLY_BOUND_IP_ACCOUNTS}，"
            f"待采: {remaining}，已完成: {done_count}"
        )
        for cc in active:
            atexit.register(POOLS[cc].clear_locks)

        while not self._stop.is_set():
            try:
                if sum(rds.scard(KEYWORD_SET[cc]) for cc in active) == 0:
                    logger.info(f"所有关键词采集完成，成功: {self._done}，失败: {self._fail}")
                    break

                ts = [threading.Thread(target=self._worker, args=(i + 1,), daemon=True)
                      for i in range(self.concurrent)]
                for t in ts:
                    t.start()
                for t in ts:
                    t.join()

                logger.info(f"本轮完成，成功: {self._done}，失败: {self._fail}")
            except Exception:
                logger.error(traceback.format_exc())
                _feishu("web_search 采集异常！")
                break

        if self._stop.is_set():
            for cc in active:
                POOLS[cc].clear_locks()

    def _recover_processing(self, active):
        """启动时把上次中断的 processing 任务放回主队列。
        多机部署时跳过恢复，避免抢走其他机器正在处理的任务。"""
        for cc in active:
            proc_key = PROCESSING_SET[cc]
            kw_key = KEYWORD_SET[cc]
            if rds.scard(proc_key) == 0:
                continue
            # 只在所有机器都停止时才恢复（通过检查锁集合是否为空判断）
            if rds.scard(POOLS[cc].lock_key) > 0:
                logger.info(f"[{cc}] 检测到其他机器在运行（lock_key 非空），跳过 processing 恢复")
                continue
            members = rds.smembers(proc_key)
            if members:
                for kw in members:
                    rds.sadd(kw_key, kw)
                rds.delete(proc_key)
                logger.warning(f"[{cc}] 恢复 {len(members)} 个中断任务到主队列")

    # 原子操作：从 keyword set 弹出一个并放入 processing set
    _pop_lua = rds.register_script("""
    local kw = redis.call('SPOP', KEYS[1])
    if kw then redis.call('SADD', KEYS[2], kw) end
    return kw
    """)

    def _worker(self, wid):
        active = _active_cc()
        while not self._stop.is_set():
            cc_with_tasks = [cc for cc in active if rds.scard(KEYWORD_SET[cc]) > 0]
            if not cc_with_tasks:
                logger.info(f"[线程{wid}] 关键词队列为空")
                break

            cc = random.choice(cc_with_tasks)
            pool = POOLS[cc]
            acc = pool.get_cookie(timeout=120, stop_event=self._stop)
            if not acc:
                if self._stop.is_set():
                    break
                logger.warning(f"[线程{wid}] 无可用 {cc} 账号，退出本轮")
                break
            phone = acc["phone"]
            ok_ck, missing_ck = _has_valid_web_cookies(acc)
            if not ok_ck:
                logger.warning(f"[线程{wid}] 跳过 Web Cookie 残缺账号: {phone} 缺失={missing_ck}")
                pool.put_cookie(phone, "sign_fail")
                self._stop.wait(1)
                continue
            if ONLY_BOUND_IP_ACCOUNTS and not _is_account_bound(acc, cc)[0]:
                logger.warning(f"[线程{wid}] 跳过未绑定IP账号: {phone}")
                pool.put_cookie(phone, "sign_fail")
                continue

            kw_key = KEYWORD_SET[cc]
            proc_key = PROCESSING_SET[cc]
            done_key = DONE_SET[cc]

            keyword = self._pop_lua(keys=[kw_key, proc_key])
            if not keyword:
                pool.put_cookie(phone, "ok")
                if sum(rds.scard(KEYWORD_SET[c]) for c in active) == 0:
                    break
                time.sleep(1)
                continue

            logger.info(f"[线程{wid}] {cc} 关键词: [{keyword}]，账号: {phone}")
            try:
                result = _collect_keyword(keyword, acc, cc, self._stop)
                if result == "done":
                    rds.sadd(done_key, keyword)
                    with self._lock:
                        self._done += 1
                    logger.info(f"[线程{wid}] [{keyword}]({cc}) 完成 (累计成功: {self._done})")
                else:
                    rds.sadd(kw_key, keyword)
                    with self._lock:
                        self._fail += 1
                    logger.warning(f"[线程{wid}] [{keyword}]({cc}) 失败放回 (累计失败: {self._fail})")
            except Exception:
                logger.error(traceback.format_exc())
                rds.sadd(kw_key, keyword)
            finally:
                rds.srem(proc_key, keyword)

            time.sleep(random.uniform(0.3, 0.8))


if __name__ == "__main__":
    Collector(concurrent=DEFAULT_CONCURRENT).run()
