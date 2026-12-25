"""
collector.py — Shopee items/list 采集器
调用 FastAPI /seller/items_list 接口（接口负责签名+请求Shopee+上传S3）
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
from loguru import logger
from requests.adapters import HTTPAdapter
from retry import retry

_VERIFY_ROOT = Path(__file__).resolve().parents[3]
if str(_VERIFY_ROOT) not in sys.path:
    sys.path.insert(0, str(_VERIFY_ROOT))
from main import solve_captcha
from captcha.miss_monitor import captcha_miss_scope

from account_pool_app import AccountPool, rds, country_of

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

init_file_logger("IL_VN", Path(__file__).resolve().parent)
_RATE_TRACKER = AcctRateTracker()

# ====== 按国家分池 ======
POOLS = {
    "TH": AccountPool("il_th", account_key="shopee:cookies:TH_APP_ITEM_LIST", limit=800),
    # "ID": AccountPool("il_id", account_key="shopee:cookies:ID_APP", limit=2000),
    "ID": AccountPool("il_id", account_key="shopee:cookies:ID_APP_ITEM_LIST", limit=800),
    # "ID": AccountPool("il_id", account_key="shopee:cookies:ID", limit=200),
    "VN": AccountPool("il_vn", account_key="shopee:cookies:VN_APP_ITEM_LIST", limit=800),
    # "VN": AccountPool("il_vn", account_key="shopee:cookies:VN_APP", limit=800),
}
for _cc, _p in POOLS.items():
    _p.lock_key = f"shopee:lock:{_cc}"
    _p.count_prefix = f"shopee:count:{_cc}:"
    _p.sleep_prefix = f"shopee:sleep:{_cc}:"
    _p.captcha_ts_prefix = f"shopee:captcha_ts:{_cc}:"

# ====== FastAPI 接口 ======
API_BASE = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/web/seller"
# API_BASE = "http://127.0.0.1:8000/api/v1/shopee/web/seller"
API_TOKEN = "Bearer shopee&10086"


# ====== 队列 ======
QUEUE = {"TH": "shopee:shop_queue_th", "ID": "shopee:shop_queue", "VN": "shopee:shop_queue_vn"}
PROC  = {"TH": "shopee:shop_processing_th_api", "ID": "shopee:shop_processing_api", "VN": "shopee:shop_processing_vn_api"}
TMOUT = {"TH": "shopee:shop_timeout_th_api", "ID": "shopee:shop_timeout_api", "VN": "shopee:shop_timeout_vn_api"}
CC_LIST = ("TH", "ID", "VN")

# ====== 国家过滤配置 ======
# INCLUDE_CC: 只采集这些国家，None 表示不限（使用 CC_LIST 全部）
# EXCLUDE_CC: 排除这些国家
# 两者可组合：INCLUDE_CC={"TH","ID"}, EXCLUDE_CC={"ID"} → 只跑 TH
INCLUDE_CC = {"VN"}          # e.g. {"TH"} / {"TH", "ID"} / None
EXCLUDE_CC = set()         # e.g. {"VN"} / {"VN", "ID"}

TASK_TIMEOUT = 1800
CAPTCHA_RETRY = 5
SIGN_FAIL_MAX = 2
REQ_FAIL_MAX = 2
EMPTY_FAIL_MAX = 3
USE_PROXY = os.environ.get("USE_PROXY", "1") == "1"  # True=服务端使用账号注册/绑定IP代理（use_proxy=true）
ONLY_BOUND_IP_ACCOUNTS = os.environ.get("ONLY_BOUND_IP", "1") == "1"  # True=仅启动使用已绑定IP的账号

CAPTCHA_DOMAIN = {
    "ID": "shopee.co.id",
    "TH": "shopee.co.th",
    "VN": "shopee.vn",
    "BR": "shopee.com.br",
}

CAPTCHA_PROXY = {
    "http": "http://brd-customer-hl_c3e36c6d-zone-unlimited_datacenter_2:668ztxl17bw8@brd.superproxy.io:44445",
    "https": "https://brd-customer-hl_c3e36c6d-zone-unlimited_datacenter_2:668ztxl17bw8@brd.superproxy.io:44445",
}


# 验证码出口代理开关：True 时使用 Comonxp 代理（不可用则验证码直接失败）
# 需要设置 PROXY_HOST_IP 绕开 Clash fake-IP
USE_CAP_PROXY = True


def _active_cc():
    active = set(CC_LIST)
    if INCLUDE_CC is not None:
        active &= set(INCLUDE_CC)
    active -= EXCLUDE_CC
    return tuple(sorted(active))


def _proxy_with_session(acc=None, cc=None):
    """返回验证码代理 URL；优先复用账号 proxy_url 或 Redis userid_bind 同 IP，其次走 USE_CAP_PROXY。"""
    acc_proxy = ((acc or {}).get("proxy_url") or "").strip()
    if acc_proxy:
        return acc_proxy
    member = ((acc or {}).get("proxy_member") or "").strip()
    cookies = (acc or {}).get("cookies") or {}
    uid = str(cookies.get("userid") or cookies.get("SPC_U") or (acc or {}).get("phone") or "").strip()
    cc_key = str(cc or CC_LIST[0]).upper() if cc or CC_LIST else ""
    if not member and uid and cc_key:
        try:
            member = (rds.hget(f"shopee:proxy:userid_bind:{cc_key}", uid) or "").strip()
        except Exception:
            member = ""
    if member and "|" in member:
        try:
            sys.path.insert(0, r"E:\git\data-api-hub-shopee\src")
            from config_proxy import BRIGHT_DATA_CONFIG, bright_proxies_dict
            zone, ip = member.split("|", 1)
            for k, val in bright_proxies_dict.items():
                if k.lower() == zone.lower() or (val[0].split("-zone-")[-1].lower() == zone.lower()):
                    return f"http://{val[0]}-ip-{ip}:{val[1]}@{BRIGHT_DATA_CONFIG['proxy_address']}"
        except Exception:
            pass
    if not USE_CAP_PROXY:
        return ""
    from captcha.proxy import new_proxy_url
    return new_proxy_url()


_thread_local = threading.local()


def _get_session() -> requests.Session:
    """每线程复用 Keep-Alive 连接池，关闭 trust_env 绕开本地代理直连线上 ALB。"""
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
    """检查账号是否已绑定注册/固定 IP，返回 (is_bound, bound_desc)。"""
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

# ====== 飞书 ======
FEISHU = "https://open.feishu.cn/open-apis/bot/v2/hook/6dc9f41a-6d36-4c35-b87f-0b14db07a875"


def _feishu(msg):
    try:
        httpx.post(FEISHU, json={"msg_type": "text",
            "content": {"text": f"<at user_id=\"ou_ae4ab09893560016dd58ee3ffbedf5b5\">Rolins</at>\n{msg}"}}, timeout=10)
    except Exception:
        pass


# ====== 队列操作 ======

def _fetch(cc):
    item = rds.rpoplpush(QUEUE[cc], PROC[cc])
    if item:
        rds.hset(TMOUT[cc], item, str(int(time.time())))
    return item


def _ack(sid, cc):
    rds.lrem(PROC[cc], 1, sid)
    rds.hdel(TMOUT[cc], sid)


def _nack(sid, cc):
    rds.lrem(PROC[cc], 1, sid)
    rds.hdel(TMOUT[cc], sid)
    rds.rpush(QUEUE[cc], sid)


def _recover():
    now = int(time.time())
    for cc in _active_cc():
        for sid, ts in rds.hgetall(TMOUT[cc]).items():
            if now - int(ts) > TASK_TIMEOUT:
                rds.lrem(PROC[cc], 1, sid)
                rds.hdel(TMOUT[cc], sid)
                rds.rpush(QUEUE[cc], sid)


_lua = "local it=redis.call('LRANGE',KEYS[2],0,-1) if #it==0 then return 0 end for i=1,#it do redis.call('RPUSH',KEYS[1],it[i]) redis.call('HDEL',KEYS[3],it[i]) end redis.call('DEL',KEYS[2]) return #it"
_scripts = {}


def _return_all():
    for cc in _active_cc():
        if cc not in _scripts:
            _scripts[cc] = rds.register_script(_lua)
        n = _scripts[cc](keys=[QUEUE[cc], PROC[cc], TMOUT[cc]])
        if n:
            logger.warning(f"[回收-{cc}] {n} 个任务放回队列")


def _queue_total():
    return sum(rds.llen(QUEUE[cc]) for cc in _active_cc())


# ====== 调用 FastAPI 接口（签名+请求+S3上传一体） ======

@retry(tries=2, delay=1)
def _request(shop_id, offset, cookies, country_code, upload_s3=True, proxy_url=""):
    """
    调用 FastAPI /seller/items_list 接口
    接口内部负责: 本地签名 → 使用注册/绑定IP请求Shopee → 上传S3
    返回 (shopee_response, s3_uploaded, items_count, total, proxy_tag)
    """
    params = {
        "shop_id": shop_id,
        "offset": offset,
        "country": country_code,
        "upload_s3": "true" if upload_s3 else "false",
        "use_proxy": "true" if USE_PROXY else "false",
    }
    if USE_PROXY and proxy_url:
        params["proxy_url"] = proxy_url
    resp = _get_session().post(
        f"{API_BASE}/items_list",
        params=params,
        headers={"Authorization": API_TOKEN, "Content-Type": "application/json"},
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
    shopee_resp = data.get("response", {})
    s3_uploaded = data.get("s3_uploaded", False)
    items_count = data.get("items_count", 0)
    total = data.get("total", 0)
    proxy_ip = data.get("proxy_ip") or ""
    proxy_zone = data.get("proxy_zone") or ""
    proxy_tag = f" ip={proxy_zone}/{proxy_ip}" if proxy_ip else " use_proxy=false"

    return shopee_resp, s3_uploaded, items_count, total, proxy_tag


# ====== 采集单个店铺 ======

def _collect(shop_id, acc, cc, stop):
    pool = POOLS[cc]
    phone = acc.get("phone", "")
    cookies = acc["cookies"]
    req_proxy_url = _resolve_acc_proxy_url(acc)
    proxy_tag = ""
    rate_tag = ""
    init_cnt = pool.get_count(phone)

    logger.info(
        f"采集店铺 {shop_id}({cc})，账号 {phone} cnt={init_cnt}/{pool.LIMIT} "
        f"has_AC={bool(cookies.get('AC_CERT_D'))}（注册IP={acc.get('register_ip') or acc.get('proxy_member') or '池绑定'}）"
    )

    sign_fails = 0
    req_fails = 0
    empty_fails = 0
    err_swaps = 0
    offset = 0
    collected = 0
    total = None
    pages = 0
    holding_account = True

    def _swap_account(reason_status: str, acc_obj=None, ip="", sign_ver="", reason="") -> bool:
        nonlocal acc, phone, cookies, req_proxy_url, sign_fails, req_fails, empty_fails, holding_account
        old_phone = phone
        if old_phone and holding_account:
            if reason_status not in ("banned", "captcha", "sign_fail"):
                rds.hset(pool.account_key, old_phone, json.dumps(acc, ensure_ascii=False))
            pool.put_cookie(old_phone, reason_status, acc_obj or acc, ip=ip, sign_ver=sign_ver, reason=reason)
            holding_account = False
        new = pool.try_get_cookie()
        if not new:
            return False
        acc, phone, cookies = new, new["phone"], new["cookies"]
        req_proxy_url = _resolve_acc_proxy_url(acc)
        holding_account = True
        sign_fails = 0
        req_fails = 0
        empty_fails = 0
        return True

    try:
        while pages < 50 and not stop.is_set():

            cur_cnt = pool.get_count(phone)
            if cur_cnt >= pool.LIMIT:
                # 如果已采集超过50%，允许超额完成当前任务
                if total and collected >= total * 0.5:
                    logger.info(f"店铺 {shop_id}({cc}) 账号 {phone} 达到上限 cnt={cur_cnt}/{pool.LIMIT}，但已采集{collected}/{total}(>{50}%)，继续完成")
                else:
                    logger.warning(f"店铺 {shop_id}({cc}) 账号 {phone} 达到采集上限 cnt={cur_cnt}/{pool.LIMIT}，换号")
                    if not _swap_account("limit"):
                        logger.warning(f"无可用 {cc} 账号，任务放回队列")
                        return "retry"
                    logger.info(f"换号继续店铺 {shop_id}({cc}) -> 新账号 {phone} cnt={pool.get_count(phone)}/{pool.LIMIT}")
                    continue

            gap_s = None
            used_cnt = cur_cnt
            t_req = time.monotonic()
            try:
                gap_s = _RATE_TRACKER.tick(cc, phone)
                used_cnt = pool.incr_count(phone)
                t_req = time.monotonic()
                res, s3_ok, items_count, api_total, proxy_tag = _request(
                    shop_id, offset, cookies, cc, upload_s3=True, proxy_url=req_proxy_url
                )
                cost_ms = int((time.monotonic() - t_req) * 1000)
                rate_tag = format_rate_tag(used_cnt, pool.LIMIT, gap_s, cost_ms)
                req_fails = 0
            except Exception as e:
                cost_ms = int((time.monotonic() - t_req) * 1000)
                rate_tag = format_rate_tag(used_cnt, pool.LIMIT, gap_s, cost_ms)
                req_fails += 1
                err_text = str(e)
                logger.error(f"账号 {phone} 请求异常 [{req_fails}/{REQ_FAIL_MAX}] {rate_tag}: {err_text}")
                if "timed out" in err_text.lower():
                    logger.warning(f"店铺 {shop_id}({cc}) 请求超时，释放账号 {phone} 并将店铺放回队列")
                    return "retry"
                if req_fails >= REQ_FAIL_MAX:
                    if err_swaps < 1:
                        err_swaps += 1
                        logger.warning(f"账号 {phone} 连续请求异常 {req_fails} 次 cnt={used_cnt}/{pool.LIMIT}，释放并尝试换号")
                        if not _swap_account("ok"):
                            logger.warning(f"无可用 {cc} 账号，任务放回队列")
                            return "retry"
                        logger.info(f"换号继续店铺 {shop_id}({cc}) -> 新账号 {phone} cnt={pool.get_count(phone)}/{pool.LIMIT}")
                    else:
                        logger.warning(f"店铺 {shop_id}({cc}) 换号后仍连续请求异常 {req_fails} 次，任务放回队列")
                        return "retry"
                else:
                    time.sleep(1.5)
                continue

            if not res or not isinstance(res, dict):
                empty_fails += 1
                logger.warning(
                    f"账号 {phone} 返回空/非dict [{empty_fails}/{EMPTY_FAIL_MAX}] "
                    f"{rate_tag}{proxy_tag} raw={str(res)[:200]}"
                )
                if empty_fails >= EMPTY_FAIL_MAX:
                    if err_swaps < 1:
                        err_swaps += 1
                        logger.warning(f"账号 {phone} 连续返回空/非dict {empty_fails} 次 cnt={used_cnt}/{pool.LIMIT}，释放并尝试换号")
                        if not _swap_account("ok"):
                            logger.warning(f"无可用 {cc} 账号，任务放回队列")
                            return "retry"
                        logger.info(f"换号继续店铺 {shop_id}({cc}) -> 新账号 {phone} cnt={pool.get_count(phone)}/{pool.LIMIT}")
                    else:
                        logger.warning(f"店铺 {shop_id}({cc}) 换号后仍连续返回空/非dict {empty_fails} 次，任务放回队列")
                        return "retry"
                else:
                    time.sleep(2)
                continue
            empty_fails = 0

            # 验证码：solve_captcha 返回 str=成功, int=类型不匹配(type5/10之外), None=识别/轨迹/verify 未通过
            # res["6"]["0"] 是 anti_bot_tracking_id，只用于拼验证码 URL，不能写进 cookies["AC_CERT_D"]
            if res.get("6"):
                tracking_id = res["6"].get("0", "")

                captcha_domain = CAPTCHA_DOMAIN.get(cc, "shopee.co.id")
                solved = False

                for cap_i in range(CAPTCHA_RETRY):
                    if not tracking_id:
                        break
                    cap_url = _build_captcha_url(tracking_id, captcha_domain)

                    proxy = _proxy_with_session(acc, cc)
                    cap_tag = proxy.split("@")[-1] if "@" in proxy else (proxy or "local")
                    logger.info(f"账号 {phone} 触发验证码（代理={cap_tag} {rate_tag}{proxy_tag} {brief_resp(res)}），尝试过验证 [{cap_i+1}/{CAPTCHA_RETRY}]")
                    with captcha_miss_scope(
                        cc,
                        phone=phone,
                        target=f"shop={shop_id}",
                        proxy=cap_tag,
                        source=Path(__file__).name,
                        notify_fn=_feishu,
                    ):
                        cap_result = solve_captcha(cap_url, proxy=proxy, cookies=cookies, max_retry=5)

                    if isinstance(cap_result, str):
                        acc["cookies"]["AC_CERT_D"] = cap_result
                        cookies = acc["cookies"]
                        rds.hset(pool.account_key, phone, json.dumps(acc, ensure_ascii=False))
                        logger.success(f"账号 {phone} 验证码通过，AC_CERT_D已更新到Redis")
                        solved = True
                        break

                    if isinstance(cap_result, int):
                        logger.warning(
                            f"账号 {phone} 验证码类型 type={cap_result}，非type5/10/11，"
                            f"用 items_list 自身刷新验证码 [{cap_i+1}/{CAPTCHA_RETRY}]"
                        )
                        try:
                            pool.incr_count(phone)
                            res_p, _, _, _, _ = _request(
                                shop_id, offset, cookies, cc, upload_s3=False, proxy_url=req_proxy_url
                            )
                        except Exception:
                            logger.warning(f"账号 {phone} items_list 刷新请求异常，重试")
                            continue
                        if isinstance(res_p, dict) and res_p.get("6"):
                            new_tid = res_p["6"].get("0", "")
                            if new_tid:
                                tracking_id = new_tid
                                logger.info(f"账号 {phone} 已用 items_list 换到新验证码 tracking_id=...{new_tid[-12:]}")
                                continue
                        if isinstance(res_p, dict) and res_p and not res_p.get("6"):
                            # 没有再返回验证码 → 视为已恢复，回到采集
                            solved = True
                            break
                        continue

                    logger.warning(f"账号 {phone} 验证码解题失败(识别/轨迹/verify未通过)，重新请求刷新验证码 [{cap_i+1}/{CAPTCHA_RETRY}]")
                    try:
                        pool.incr_count(phone)
                        res2, _, _, _, _ = _request(
                            shop_id, offset, cookies, cc, upload_s3=False, proxy_url=req_proxy_url
                        )
                    except Exception:
                        continue
                    if isinstance(res2, dict) and res2.get("6"):
                        tracking_id = res2["6"].get("0", "") or tracking_id
                    elif isinstance(res2, dict) and res2:
                        solved = True
                        break
                    continue

                if solved:
                    continue

                logger.warning(f"账号 {phone} 验证码 {CAPTCHA_RETRY} 次都未通过 cnt={pool.get_count(phone)}/{pool.LIMIT}，换号")
                if not _swap_account("captcha", acc):
                    return "retry"
                continue

            # 封号检测
            is_banned, decoded1 = decode_field1_reason(res)
            if is_banned:
                logger.error(f"账号 {phone} 被封! {rate_tag}{proxy_tag} decoded={decoded1} {brief_resp(res)}")
                if not _swap_account("banned", acc):
                    return "retry"
                continue

            # 签名/风控被拒
            if "90309999" in str(res):
                sign_fails += 1
                extra1 = f" decoded1={decoded1}" if decoded1 else ""
                logger.warning(f"账号 {phone} 签名/风控被拒 [{sign_fails}/{SIGN_FAIL_MAX}] {rate_tag}{proxy_tag} {brief_resp(res)}{extra1}")
                if sign_fails >= SIGN_FAIL_MAX:
                    used_ip = proxy_tag.replace(" ip=", "").strip()
                    logger.error(f"账号 {phone} 连续90309999 {sign_fails} 次 cnt={pool.get_count(phone)}/{pool.LIMIT}，视为封号踢出并换号")
                    if not _swap_account("sign_fail", acc, ip=used_ip, sign_ver="2.35.1", reason=f"90309999(sign_fails={sign_fails})"):
                        return "retry"
                continue

            # 授权过期
            if res.get("error_code") == "user_is_unauthorizedUser is unauthorized.":
                logger.error(f"账号 {phone} 授权参数过期 {rate_tag}{proxy_tag} {brief_resp(res)}")
                _feishu("账号参数过期，任务终止！")
                stop.set()
                return "fatal"

            # 其他错误
            if res.get("error"):
                ec, em = res["error"], res.get("error_msg", "")
                extra1 = f" decoded1={decoded1}" if decoded1 else ""
                logger.warning(f"账号 {phone} 接口返回错误 error={ec} msg={em} {rate_tag}{proxy_tag} {brief_resp(res)}{extra1}")
                if ec == 10005 or "401" in str(em):
                    return "retry"
                time.sleep(2)
                continue

            # 正常数据 — 使用 API 返回的统计值
            collected += items_count
            total = api_total
            next_off = res.get("next_offset", 0)
            pages += 1
            sign_fails = 0

            if items_count > 0 and s3_ok:
                logger.success(f"店铺 {shop_id}({cc}) 账号 {phone} 第{pages}页 offset={offset} 获取{items_count}条 累计{collected}/{total} S3已上传 {rate_tag}{proxy_tag}")
            elif items_count > 0 and not s3_ok:
                logger.warning(f"店铺 {shop_id}({cc}) 账号 {phone} 第{pages}页 offset={offset} 获取{items_count}条 S3上传失败 {rate_tag}{proxy_tag}")
                return "retry"
            else:
                logger.info(f"店铺 {shop_id}({cc}) 账号 {phone} 第{pages}页 offset={offset} 无商品数据 {rate_tag}{proxy_tag}")

            if total is not None and next_off >= total:
                logger.info(f"店铺 {shop_id}({cc}) 账号 {phone} 采集完成，共 {collected} 条")
                return "done"

            offset = next_off
            time.sleep(random.uniform(0.3, 0.8))

    finally:
        if holding_account and phone:
            rds.hset(pool.account_key, phone, json.dumps(acc, ensure_ascii=False))
            pool.put_cookie(phone, "ok")
            logger.debug(f"[释放账号] {shop_id}({cc}) {phone} cnt={pool.get_count(phone)}/{pool.LIMIT} pages={pages} collected={collected}")

    if total and collected >= total * 0.8:
        return "done"
    if collected > 0 and not total:
        return "done"
    if pages >= 50:
        return "done"
    return "retry"


# ====== 主循环 ======

class Collector:
    def __init__(self, concurrent=1):
        self.concurrent = concurrent
        self._stop = threading.Event()
        self._done = 0
        self._lock = threading.Lock()

        signal.signal(signal.SIGINT, self._shutdown)
        signal.signal(signal.SIGTERM, self._shutdown)

    def _shutdown(self, *_):
        self._stop.set()
        _return_all()
        for cc in _active_cc():
            POOLS[cc].clear_locks()
        logger.info("安全退出")

    def run(self):
        active = _active_cc()
        for cc in active:
            POOLS[cc].clear_locks()
        logger.info(
            f"采集启动，并发: {self.concurrent}，活跃国家: {active}，"
            f"USE_PROXY={USE_PROXY}，ONLY_BOUND_IP_ACCOUNTS={ONLY_BOUND_IP_ACCOUNTS}"
        )
        if INCLUDE_CC:
            logger.info(f"  INCLUDE_CC = {INCLUDE_CC}")
        if EXCLUDE_CC:
            logger.info(f"  EXCLUDE_CC = {EXCLUDE_CC}")
        for cc in active:
            logger.info(f"  {cc}: {QUEUE[cc]}")
        _prepare_bound_accounts(active)
        for cc in active:
            atexit.register(POOLS[cc].clear_locks)

        while not self._stop.is_set():
            try:
                _recover()

                if _queue_total() > 0:
                    ts = [threading.Thread(target=self._worker, args=(i+1,), daemon=True) for i in range(self.concurrent)]
                    for t in ts: t.start()
                    for t in ts: t.join()
                    logger.info(f"本轮完成，累计成功: {self._done}")
                    continue

                if sum(rds.llen(PROC[cc]) for cc in _active_cc()) == 0:
                    logger.info("所有队列为空，全部完成")
                    break

                time.sleep(10)
            except Exception:
                logger.error(traceback.format_exc())
                _return_all()
                _feishu("items/list接口异常！")
                break

        if self._stop.is_set():
            _return_all()

    def _worker(self, wid):
        active = _active_cc()
        while not self._stop.is_set():
            cc_with_tasks = [cc for cc in active if rds.llen(QUEUE[cc]) > 0]
            if not cc_with_tasks:
                if _queue_total() == 0:
                    break
                time.sleep(1)
                continue

            cc = random.choice(cc_with_tasks)
            pool = POOLS[cc]
            acc = pool.get_cookie(timeout=120, stop_event=self._stop)
            if not acc:
                if self._stop.is_set():
                    break
                logger.warning(f"[线程{wid}] 无可用 {cc} 账号，退出本轮")
                break
            phone = acc["phone"]

            sid = _fetch(cc)
            if not sid:
                pool.put_cookie(phone, "ok")
                if _queue_total() == 0:
                    break
                time.sleep(1)
                continue

            logger.info(f"[线程{wid}] {cc} {phone} -> {sid}")
            try:
                r = _collect(sid, acc, cc, self._stop)
                if r == "fatal":
                    _nack(sid, cc)
                    break
                elif r == "done":
                    _ack(sid, cc)
                    with self._lock:
                        self._done += 1
                    logger.info(f"[线程{wid}] 店铺 {sid}({cc}) 完成，累计: {self._done}")
                else:
                    _nack(sid, cc)
            except Exception:
                logger.error(traceback.format_exc())
                _nack(sid, cc)


if __name__ == "__main__":
    _conc = os.environ.get("ITEM_LIST_CONCURRENT", "").strip()
    Collector(concurrent=int(_conc) if _conc else 10).run()

