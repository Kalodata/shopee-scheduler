"""
web_search_collector_algo.py — Xiapibuy Web Search 采集调度

从 xiapibuy:id_keyword SET 中 SPOP 关键词，调用搜索接口翻页采集，
上传 S3（source=search_items_web）。成功放入 done SET，失败放回原 SET。

账号来源：xiapibuy:buy_account_pool (HASH: phone -> JSON{cookies, phone, ...})
"""

import atexit
import json
import random
import secrets
import signal
import sys
import threading
import time
import traceback
import uuid
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

import httpx
import requests
from loguru import logger
from retry import retry

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from main import solve_captcha
from captcha.miss_monitor import FEISHU_AT_TAG, captcha_miss_scope
# from sign.sap_sign import SapSigner  # V8本地模式（需要Python 3.12+）

from account_pool_app import AccountPool, rds

# ====== 账号池 ======
# pool = AccountPool("web_search", account_key="shopee:test", limit=100)
# pool = AccountPool("web_search", account_key="shopee:search_passed", limit=100)
pool = AccountPool("web_search", account_key="xiapibuy:buy_account_pool", limit=100)

# ====== 关键词队列 ======
KEYWORD_KEY = "xiapibuy:id_keyword"
DONE_KEY = "xiapibuy:id_keyword_done"
PROCESSING_KEY = "xiapibuy:id_keyword_processing"

# ====== 签名 (HTTP RPC → sap_server.py) ======
RPC_URL = "http://127.0.0.1:8899/sign"
_rpc_local = threading.local()

# ====== S3 上传 ======
S3_UPLOAD_URL = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/web/affiliate/upload_shopee_product_details"
S3_TOKEN = "Bearer shopee&10086"

# ====== 域名映射 ======
DOMAIN_TO_COUNTRY = {
    "id.xiapibuy.com": "ID", "th.xiapibuy.com": "TH", "vn.xiapibuy.com": "VN",
    "shopee.co.id": "ID", "shopee.co.th": "TH", "shopee.vn": "VN",
    "shopee.com.my": "MY", "shopee.sg": "SG", "shopee.ph": "PH",
    "shopee.tw": "TW", "shopee.com.br": "BR",
    "seller.shopee.co.id": "ID", "seller.shopee.co.th": "TH",
    "banhang.shopee.vn": "VN", "seller.shopee.vn": "VN",
}

PAGE_SIZE = 60
CAPTCHA_RETRY = 3


def _resolve_domain(acc):
    """从账号的 domain 字段推断采集域名和国家码。"""
    raw = acc.get("domain", "id.xiapibuy.com")
    cc = DOMAIN_TO_COUNTRY.get(raw, "ID")
    # xiapibuy 域名直接用，shopee/seller 域名也直接用
    return raw, cc

# ====== 代理 ======
PROXY_USER = "brd-customer-hl_c3e36c6d-zone-sg"
PROXY_PASS = "q7o62ktcgcmp"
PROXY_HOST = "brd.superproxy.io:44445"

# ====== 飞书 ======
FEISHU = "https://open.feishu.cn/open-apis/bot/v2/hook/6dc9f41a-6d36-4c35-b87f-0b14db07a875"


def _feishu(msg):
    try:
        httpx.post(FEISHU, json={"msg_type": "text",
            "content": {"text": f"[web_search] {msg}"}}, timeout=10)
    except Exception:
        pass


def _proxy_with_session():
    sid = random.randint(100000, 9999999)
    # return f"http://{PROXY_USER}-session-{sid}:{PROXY_PASS}@{PROXY_HOST}"
    return ""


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


# ====== 签名 ======

@retry(tries=2, delay=1)
def gen_ri_sec(full_url):
    # 每个采集线程复用自己的 RPC 连接，不在线程间共享 Session。
    if not hasattr(_rpc_local, "session"):
        _rpc_local.session = requests.Session()
    resp = _rpc_local.session.post(RPC_URL, json={"url": full_url}, timeout=60)
    resp.raise_for_status()
    result = resp.json()
    if not result.get("ok"):
        raise RuntimeError(f"sign failed: {result.get('error')}")
    return result["x-sap-ri"], result["x-sap-sec"]


# ====== S3 上传 ======

@retry(tries=3, delay=1)
def post_2_s3(country, payload):
    response = requests.post(
        S3_UPLOAD_URL,
        headers={"accept": "application/json", "Authorization": S3_TOKEN, "Content-Type": "application/json"},
        params={"country": country, "source": "search_items_web"},
        json=payload,
        timeout=10,
    )
    response.raise_for_status()
    body = response.json()
    if body.get("code") != 200 or not body.get("data", {}).get("s3_uploaded"):
        raise RuntimeError(f"S3上传业务失败: {body.get('message')} bucket={body.get('data', {}).get('bucket')}")
    return True


# ====== 构建请求 ======

def build_search_url(domain, keyword, newest, gs_id, ss_id, vs_id):
    extra = quote(json.dumps({
        "global_search_session_id": gs_id,
        "search_session_id": ss_id,
    }, separators=(',', ':')))
    kw = quote(keyword)
    return (
        f"https://{domain}/api/v4/search/search_items?"
        f"by=relevancy&extra_params={extra}"
        f"&keyword={kw}&limit={PAGE_SIZE}&newest={newest}"
        f"&order=desc&page_type=search&scenario=PAGE_GLOBAL_SEARCH"
        f"&source=SRP&version=2&view_session_id={vs_id}"
    )


def build_headers(domain, url, cookies, keyword, page):
    ri, sec = gen_ri_sec(url)
    csrf = cookies.get("csrftoken", "")
    return {
        "accept": "application/json",
        "accept-language": "zh-CN,zh;q=0.9",
        "af-ac-enc-dat": secrets.token_hex(8),
        "af-ac-enc-sz-token": "",
        "content-type": "application/json",
        "priority": "u=1, i",
        "referer": f"https://{domain}/search?keyword={quote(keyword)}&page={page}",
        "sec-ch-ua": '"Chromium";v="146", "Not-A.Brand";v="24", "Google Chrome";v="146"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
        "x-api-source": "pc",
        "x-csrftoken": csrf,
        "x-requested-with": "XMLHttpRequest",
        "x-sap-ri": ri,
        "x-sap-sec": sec,
        "x-shopee-language": "en",
        "x-sz-sdk-version": "1.12.45",
    }


# ====== 单次搜索请求 ======

def _do_search(domain, keyword, newest, cookies, gs_id, ss_id, vs_id, page):
    url = build_search_url(domain, keyword, newest, gs_id, ss_id, vs_id)
    headers = build_headers(domain, url, cookies, keyword, page)
    resp = requests.get(url, headers=headers, cookies=cookies, timeout=20)
    resp.raise_for_status()
    return resp.json()


# ====== 验证码处理 ======

def _handle_captcha(acc, cookies, phone, domain, keyword, newest, gs_id, ss_id, vs_id, page):
    """尝试过验证码，成功返回 True，失败返回 False"""
    for cap_i in range(CAPTCHA_RETRY):
        ac_d = acc["cookies"].get("AC_CERT_D", "")
        if not ac_d:
            break
        cap_url = _build_captcha_url(ac_d, domain)
        # proxy = _proxy_with_session()
        proxy = _proxy_with_session()
        logger.info(f"账号 {phone} 触发验证码，尝试过验证 [{cap_i+1}/{CAPTCHA_RETRY}]")
        cc = DOMAIN_TO_COUNTRY.get(domain, "ID")
        with captcha_miss_scope(
            cc,
            phone=phone,
            target=f"kw={keyword}",
            proxy=proxy,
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
            logger.warning(f"账号 {phone} 验证码类型 type={cap_result}，非type10，重新请求 [{cap_i+1}/{CAPTCHA_RETRY}]")
        else:
            logger.warning(f"账号 {phone} 验证码type10解题失败，重新请求 [{cap_i+1}/{CAPTCHA_RETRY}]")

        try:
            pool.incr_count(phone)
            data2 = _do_search(domain, keyword, newest, cookies, gs_id, ss_id, vs_id, page)
        except Exception:
            continue
        if isinstance(data2, dict) and data2.get("error") == 90309999:
            continue
        if isinstance(data2, dict) and not data2.get("error"):
            return True

    return False


# ====== 采集单个关键词 ======

def _collect_keyword(keyword, acc, stop):
    phone = acc.get("phone", "")
    cookies = acc["cookies"]
    domain, country = _resolve_domain(acc)
    # 锁定本次采集的国家，换号时只换同国家的
    fixed_country = country

    gs_id = f"gs-{uuid.uuid4()}"
    ss_id = f"ss-{uuid.uuid4()}"
    vs_id = str(uuid.uuid4())
    inst_id = str(uuid.uuid4())

    logger.info(f"采集关键词: [{keyword}]，账号 {phone}，域名 {domain}，国家 {country}")

    newest = 0
    total_items = 0
    pages = 0
    sign_fails = 0
    holding_account = True

    try:
        while not stop.is_set():
            if pool.get_count(phone) >= pool.LIMIT:
                logger.info(f"账号 {phone} 达到上限，换号")
                pool.put_cookie(phone, "limit")
                holding_account = False
                new = pool.try_get_cookie(fixed_country)
                if not new:
                    logger.warning(f"无可用账号(国家={fixed_country})")
                    return "retry"
                acc, phone, cookies = new, new["phone"], new["cookies"]
                holding_account = True
                domain, _ = _resolve_domain(acc)
                continue

            try:
                pool.incr_count(phone)
                page = newest // PAGE_SIZE
                data = _do_search(domain, keyword, newest, cookies, gs_id, ss_id, vs_id, page)
            except Exception:
                logger.error(f"请求异常: {traceback.format_exc()}")
                return "retry"

            if not isinstance(data, dict):
                time.sleep(2)
                continue

            # 90309999: 区分验证码挑战 vs 签名被拒
            if data.get("error") == 90309999 or "90309999" in json.dumps(data, ensure_ascii=False):
                if "6" in data:
                    new_ac = data.get("6", {}).get("0", "")
                    if new_ac:
                        acc["cookies"]["AC_CERT_D"] = new_ac
                        cookies["AC_CERT_D"] = new_ac
                    logger.info(f"账号 {phone} 触发验证码挑战 (90309999 + captcha)")
                    solved = _handle_captcha(acc, cookies, phone, domain, keyword, newest, gs_id, ss_id, vs_id, page)
                    if solved:
                        sign_fails = 0
                        continue
                    pool.put_cookie(phone, "captcha", acc)
                    holding_account = False
                    logger.warning(f"账号 {phone} 验证码未通过，换号")
                    new = pool.try_get_cookie(fixed_country)
                    if not new:
                        return "retry"
                    acc, phone, cookies = new, new["phone"], new["cookies"]
                    holding_account = True
                    domain, _ = _resolve_domain(acc)
                    sign_fails = 0
                    continue
                else:
                    sign_fails += 1
                    logger.warning(f"账号 {phone} 签名被拒 [{sign_fails}/5]")
                    if sign_fails >= 3:
                        pool.put_cookie(phone, "sign_fail")
                        holding_account = False
                        new = pool.try_get_cookie(fixed_country)
                        if not new:
                            return "retry"
                        acc, phone, cookies = new, new["phone"], new["cookies"]
                        holding_account = True
                        domain, _ = _resolve_domain(acc)
                        sign_fails = 0
                    continue

            # 验证码（error_msg 含 captcha）
            if data.get("error") and "captcha" in str(data.get("error_msg", "")).lower():
                solved = _handle_captcha(acc, cookies, phone, domain, keyword, newest, gs_id, ss_id, vs_id, page)
                if solved:
                    continue
                pool.put_cookie(phone, "captcha", acc)
                holding_account = False
                logger.warning(f"账号 {phone} 验证码未通过，换号")
                new = pool.try_get_cookie(fixed_country)
                if not new:
                    return "retry"
                acc, phone, cookies = new, new["phone"], new["cookies"]
                holding_account = True
                domain, _ = _resolve_domain(acc)
                continue

            # 其他错误
            if data.get("error"):
                logger.warning(f"搜索错误: error={data.get('error')} msg={data.get('error_msg')}")
                time.sleep(2)
                continue

            items = data.get("items") or []
            total_count = data.get("total_count", 0)
            nomore = data.get("nomore", True)

            sign_fails = 0

            if items:
                payload = {
                    "req": {
                        "countryCode": fixed_country,
                        "instanceId": f"{inst_id}.{int(time.time() * 1000)}",
                    },
                    "resp": {
                        "code": 200,
                        "data": data,
                        "message": "success",
                    },
                }
                try:
                    post_2_s3(fixed_country, payload)
                    total_items += len(items)
                    pages += 1
                    logger.success(
                        f"[{keyword}] 第{pages}页 newest={newest} "
                        f"获取{len(items)}条 累计{total_items}/{total_count} S3已上传"
                    )
                except Exception as e:
                    logger.error(f"[{keyword}] S3上传失败: {e}")
                    return "retry"
            else:
                logger.info(f"[{keyword}] newest={newest} 无搜索结果")

            if nomore or not items:
                logger.info(f"[{keyword}] 采集完成，共 {pages} 页 {total_items} 条")
                return "done"

            newest += PAGE_SIZE
            time.sleep(random.uniform(0.5, 1.5))

    finally:
        if holding_account:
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
        pool.clear_locks()
        logger.info("安全退出")

    def run(self):
        pool.clear_locks()
        self._recover_processing()
        remaining = rds.scard(KEYWORD_KEY)
        done_count = rds.scard(DONE_KEY)
        logger.info(f"Web Search 采集启动，并发: {self.concurrent}，待采: {remaining}，已完成: {done_count}")
        atexit.register(pool.clear_locks)

        while not self._stop.is_set():
            try:
                if rds.scard(KEYWORD_KEY) == 0:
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
            pool.clear_locks()

    def _recover_processing(self):
        """启动时把上次中断的 processing 任务放回主队列。
        多机部署时跳过恢复，避免抢走其他机器正在处理的任务。"""
        if rds.scard(PROCESSING_KEY) == 0:
            return
        # 只在所有机器都停止时才恢复（通过检查锁集合是否为空判断）
        if rds.scard(pool.lock_key) > 0:
            logger.info(f"检测到其他机器在运行（lock_key 非空），跳过 processing 恢复")
            return
        members = rds.smembers(PROCESSING_KEY)
        if members:
            for kw in members:
                rds.sadd(KEYWORD_KEY, kw)
            rds.delete(PROCESSING_KEY)
            logger.warning(f"恢复 {len(members)} 个中断任务到主队列")

    # 原子操作：从 keyword set 弹出一个并放入 processing set
    _pop_lua = rds.register_script("""
    local kw = redis.call('SPOP', KEYS[1])
    if kw then redis.call('SADD', KEYS[2], kw) end
    return kw
    """)

    def _worker(self, wid):
        while not self._stop.is_set():
            keyword = self._pop_lua(keys=[KEYWORD_KEY, PROCESSING_KEY])
            if not keyword:
                logger.info(f"[线程{wid}] 关键词队列为空")
                break

            acc = pool.get_cookie()
            phone = acc["phone"]

            logger.info(f"[线程{wid}] 关键词: [{keyword}]，账号: {phone}")
            try:
                result = _collect_keyword(keyword, acc, self._stop)
                if result == "done":
                    rds.sadd(DONE_KEY, keyword)
                    with self._lock:
                        self._done += 1
                    logger.info(f"[线程{wid}] [{keyword}] 完成 (累计成功: {self._done})")
                else:
                    rds.sadd(KEYWORD_KEY, keyword)
                    with self._lock:
                        self._fail += 1
                    logger.warning(f"[线程{wid}] [{keyword}] 失败放回 (累计失败: {self._fail})")
            except Exception:
                logger.error(traceback.format_exc())
                rds.sadd(KEYWORD_KEY, keyword)
            finally:
                rds.srem(PROCESSING_KEY, keyword)

            time.sleep(random.uniform(0.3, 0.8))


if __name__ == "__main__":
    Collector(concurrent=10).run()
