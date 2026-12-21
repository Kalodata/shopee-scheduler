"""更新 shop_info 会话（ID / TH / VN 三并发）：出现验证码就过掉，把整份 cookie + 证书写入 Redis。

Redis 结构（hash）：
  key   : shopee:shop_info_AC_CERT_D
  field : 国家代码（ID / TH / VN）
  value : JSON {"AC_CERT_D": "...", "cookies": {...}, "updated_at": ...}

cookie 来源：shopee:cookies:{CC}_APP 各取一个账号；
affiliate 接口调用某国时就用该国这份 cookies（所以必须整份保存）。

节奏：
  - 每 10 秒探测一次；无验证码不更新
  - 出现验证码 → 解题；失败每 3 秒换新验证码，至少独立解 5 次
  - ID / TH / VN 各一条线程并发处理
"""
import json
import os
import random
import sys
import threading
import time
from pathlib import Path

import redis
import requests
import urllib3
from loguru import logger

# 屏蔽 https 证书校验告警
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# 找 verify 项目根目录（含 main.py 和 captcha/solve.py），不写死层级
def _find_verify_root():
    candidates = []
    env = os.environ.get("VERIFY_ROOT")
    if env:
        candidates.append(Path(env))
    here = Path(__file__).resolve()
    candidates.append(here.parent)
    candidates.extend(here.parents)
    for c in candidates:
        if (c / "main.py").exists() and (c / "captcha" / "solve.py").exists():
            return c
    return None


VERIFY_ROOT = _find_verify_root()
if VERIFY_ROOT is None:
    raise SystemExit("找不到 verify 项目根目录（需包含 main.py 和 captcha/solve.py），"
                     "可设置环境变量 VERIFY_ROOT 指向该目录")
sys.path.insert(0, str(VERIFY_ROOT))
from main import solve_captcha  # noqa: E402
from captcha.solve import _generate_type  # noqa: E402
from captcha.miss_monitor import captcha_miss_scope  # noqa: E402

# ==================== 运行配置 ====================
COUNTRIES = ["ID", "TH", "VN"]
USE_CAP_PROXY = False      # 验证码出口代理开关（True 时走 Comonxp）
MIN_SOLVE_ATTEMPTS = 5    # 每个验证码至少独立解 5 次（换图也算一次）
POLL_SECONDS = 10         # 无验证码时的探测间隔
REFRESH_SECONDS = 3       # 解题失败后换新验证码的间隔

# 各国探测店铺 ID（任意有数据的店铺即可，仅用于触发验证码）
SHOP_IDS = {
    "ID": 15912281,
    "TH": 1806382406,
    "VN": 768425741,
}

# ==================== Redis ====================
REDIS_HOST = "r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com"
REDIS_PORT = 6379
REDIS_DB = 0
REDIS_PASSWORD = "r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^"
CERT_KEY = "shopee:shop_info_AC_CERT_D"

rds = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, db=REDIS_DB,
                  password=REDIS_PASSWORD, decode_responses=True)

DOMAIN = {
    "ID": "shopee.co.id",
    "TH": "shopee.co.th",
    "VN": "shopee.vn",
    "BR": "shopee.com.br",
}

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36")

SESSION = requests.Session()
SESSION.trust_env = False


# ==================== cookie ====================

def pick_account_cookie(cc: str) -> dict:
    """从 shopee:cookies:{CC}_APP 随机取一个账号的 cookies。"""
    key = f"shopee:cookies:{cc}_APP"
    keys = rds.hkeys(key)
    if not keys:
        raise RuntimeError(f"{key} 为空，没有可用账号")
    for _ in range(5):
        f = random.choice(keys)
        try:
            ck = json.loads(rds.hget(key, f)).get("cookies") or {}
        except Exception:
            continue
        if ck:
            logger.info(f"[{cc}] 使用账号 {f} 的 cookies（{len(ck)} 个字段）")
            return ck
    raise RuntimeError(f"{key} 里没有可用 cookies")


# ==================== 请求 ====================

def _proxy():
    if not USE_CAP_PROXY:
        return ""
    from captcha.proxy import new_proxy_url
    return new_proxy_url()


def _headers(cc: str, cookies: dict) -> dict:
    domain = "https://" + DOMAIN[cc]
    return {
        "accept": "application/json",
        "accept-language": "zh-CN,zh;q=0.9",
        "af-ac-enc-dat": "8822698998ec52a6",
        "cache-control": "no-cache",
        "content-type": "application/json",
        "origin": domain,
        "pragma": "no-cache",
        "referer": domain,
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": UA,
        "x-api-source": "pc",
        "x-csrftoken": cookies.get("csrftoken", ""),
        "x-requested-with": "XMLHttpRequest",
        "x-shopbff-version": "2026042900",
        "x-shopee-language": cookies.get("language", "en"),
    }


def fetch_shop(cc: str, shop_id: int, cookies: dict) -> dict:
    url = f"https://{DOMAIN[cc]}/api/v4/shop/get_shop_base_v2"
    body = json.dumps({
        "entry_point": "",
        "request_source": "pc_shop_home_page",
        "livestream_params": {},
        "user_address": {},
        "shopid": shop_id,
    }, separators=(",", ":"))
    resp = SESSION.post(url, headers=_headers(cc, cookies), cookies=cookies,
                        data=body, timeout=20, verify=False,
                        proxies={"http": _proxy(), "https": _proxy()} if _proxy() else None)
    resp.raise_for_status()
    return resp.json()


def _build_captcha_url(tracking_id: str, domain: str) -> str:
    d = domain
    return (
        f"https://{d}/verify/captcha?"
        f"anti_bot_tracking_id={tracking_id}"
        f"&app_key=Cart.PC&client_id=1"
        f"&next=https%3A%2F%2F{d}%2Fverify%2Ftraffic%3F%3Fclient_id%3D"
        f"%26next%3Dhttps%253A%252F%252F{d}%252Fm%252Fbelanja-instant"
        f"%26redirect_type%3D2%26should_replace_history%3Dtrue"
        f"&redirect_type=2&scene=crawler_item&should_replace_history=true"
    )


# ==================== Redis 存取 ====================

def load_saved(cc: str):
    """返回 {"AC_CERT_D":..., "cookies":{...}} 或 None（兼容旧格式纯字符串）。"""
    raw = rds.hget(CERT_KEY, cc)
    if not raw:
        return None
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    return {"AC_CERT_D": raw, "cookies": {}}


def save_session(cc: str, cert: str, cookies: dict):
    rds.hset(CERT_KEY, cc, json.dumps({
        "AC_CERT_D": cert,
        "cookies": cookies,
        "updated_at": int(time.time()),
    }, ensure_ascii=False))


def _resolve_tracking_id(res: dict) -> str:
    """验证码 token 优先 captcha_extra_info.tracking_id（PC 真实 token）。"""
    return ((res.get("6") or {}).get("0")
            or (res.get("captcha_extra_info") or {}).get("tracking_id")
            or res.get("tracking_id") or "")


# ==================== 单国家主循环 ====================

def run_country(cc: str, shop_id: int):
    try:
        cookies = pick_account_cookie(cc)
    except Exception as e:
        logger.error(f"[{cc}] 获取 cookie 失败: {e}")
        return

    # 若 Redis 已有该国会话，直接沿用（保证接口侧与解题侧是同一份 cookie）
    saved = load_saved(cc)
    if saved and saved.get("cookies"):
        cookies.update(saved["cookies"])
        logger.info(f"[{cc}] 沿用 Redis 中已保存的会话（{len(saved['cookies'])} 字段）")
    if saved and saved.get("AC_CERT_D"):
        cookies["AC_CERT_D"] = saved["AC_CERT_D"]

    logger.info(f"[{cc}] 启动，每 {POLL_SECONDS} 秒探测，验证码至少解 {MIN_SOLVE_ATTEMPTS} 次")

    while True:
        try:
            res = fetch_shop(cc, shop_id, cookies)
        except Exception as e:
            logger.error(f"[{cc}] 请求异常: {type(e).__name__}: {e}")
            time.sleep(POLL_SECONDS)
            continue

        if not res.get("error") and res.get("data"):
            logger.info(f"[{cc}] 店铺信息正常返回（无验证码），不更新")
            time.sleep(POLL_SECONDS)
            continue

        # 账号会话被拒（403 error_forbidden）：换一个账号再试
        if str(res.get("error")) == "error_forbidden":
            logger.warning(f"[{cc}] 账号会话被拒(error_forbidden)，换新账号")
            try:
                cookies = pick_account_cookie(cc)
            except Exception as e:
                logger.error(f"[{cc}] 无可用账号: {e}")
                time.sleep(POLL_SECONDS)
            continue

        # 出现验证码（或其它错误）
        attempt = 0
        while True:
            tracking_id = _resolve_tracking_id(res)
            if not tracking_id:
                logger.warning(f"[{cc}] 错误但无验证码 token: "
                               f"{json.dumps(res, ensure_ascii=False)[:200]}")
                time.sleep(REFRESH_SECONDS)
                try:
                    res = fetch_shop(cc, shop_id, cookies)
                except Exception:
                    continue
                if not res.get("error") and res.get("data"):
                    break
                continue

            attempt += 1
            cap_url = _build_captcha_url(tracking_id, DOMAIN[cc])
            try:
                ctype, _, _ = _generate_type(cap_url, _proxy(), cookies)
            except Exception as e:
                ctype = f"获取失败:{type(e).__name__}"
            logger.info(f"[{cc}] 触发验证码，第 {attempt} 次解题"
                        f"（至少 {MIN_SOLVE_ATTEMPTS} 次） type={ctype}")

            # max_retry=1：每次只解当前这张图，失败换新验证码，保证是多次独立解题
            with captcha_miss_scope(
                cc,
                target=f"shop={shop_id}",
                proxy=_proxy(),
                source=Path(__file__).name,
            ):
                result = solve_captcha(cap_url, proxy=_proxy(), cookies=cookies, max_retry=1)
            if isinstance(result, str):
                cookies["AC_CERT_D"] = result
                save_session(cc, result, cookies)
                logger.success(f"[{cc}] 验证码通过（第 {attempt} 次），已写入 "
                               f"{CERT_KEY}[{cc}]（证书 {len(result)}，cookie {len(cookies)} 字段）")
                break

            if isinstance(result, int):
                logger.warning(f"[{cc}] 第 {attempt} 次：题型 type={result}（非 5/10/11）")
            else:
                logger.warning(f"[{cc}] 第 {attempt} 次：识别/轨迹/verify 未通过")

            time.sleep(REFRESH_SECONDS)
            try:
                res = fetch_shop(cc, shop_id, cookies)
            except Exception as e:
                logger.error(f"[{cc}] 刷新验证码异常: {type(e).__name__}: {e}")
                continue
            if not res.get("error") and res.get("data"):
                logger.info(f"[{cc}] 刷新后已正常返回（无验证码），不更新")
                break

        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    threads = []
    for cc in COUNTRIES:
        sid = SHOP_IDS.get(cc)
        t = threading.Thread(target=run_country, args=(cc, sid), daemon=True, name=f"shopinfo-{cc}")
        t.start()
        threads.append(t)
    logger.info(f"已启动 {len(threads)} 条线程并发：{COUNTRIES}")
    for t in threads:
        t.join()
