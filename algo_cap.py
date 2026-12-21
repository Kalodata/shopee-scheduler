import json
import os
import random
import sys
import time
import traceback
import uuid
import threading
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED

import redis
from loguru import logger

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from main import solve_captcha

MAX_WORKERS = 2
SCAN_BATCH_SIZE = 100

logger.remove()
logger.add(
    lambda msg: print(msg, end=""),
    format="<green>{time:HH:mm:ss}</green> | <level>{level: <8}</level> | {message}",
    colorize=True,
)

REMOTE_HOST = "r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com"
REMOTE_PORT = 6379
REMOTE_DB = 0
REMOTE_PASSWORD = "r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^"
server_redis = redis.Redis(host=REMOTE_HOST, port=REMOTE_PORT, db=REMOTE_DB, password=REMOTE_PASSWORD,
                           decode_responses=True)

# SHOP_CAPTCHA_KEY = "shopee:test_app2"
SHOP_CAPTCHA_KEY = "shopee:test"
LOCK_PREFIX = "shopee:lock:"
LOCK_EXPIRE = 600
LOCK_RENEW_INTERVAL = 120
local_blacklist = {}
local_blacklist_lock = threading.Lock()

# Lua脚本：原子拉取并加锁
LUA_CLAIM_TASKS = """
local hash_key = KEYS[1]
local lock_prefix = ARGV[1]
local lock_value = ARGV[2]
local lock_expire = tonumber(ARGV[3])
local max_count = tonumber(ARGV[4])

local cursor = "0"
local claimed = {}
local count = 0

repeat
    local result = redis.call('HSCAN', hash_key, cursor, 'COUNT', 100)
    cursor = result[1]
    local items = result[2]

    for i = 1, #items, 2 do
        if count >= max_count then
            break
        end

        local email = items[i]
        local data = items[i + 1]
        local obj = cjson.decode(data)

        if obj.verifyed == false then
            local lock_key = lock_prefix .. email
            local locked = redis.call('SET', lock_key, lock_value, 'NX', 'EX', lock_expire)
            if locked then
                table.insert(claimed, email)
                table.insert(claimed, data)
                count = count + 1
            end
        end
    end
until cursor == "0" or count >= max_count

return claimed
"""


def try_claim(email, lock_value):
    try:
        return server_redis.set(LOCK_PREFIX + email, lock_value, nx=True, ex=LOCK_EXPIRE)
    except Exception as e:
        logger.error(f"try_claim失败 {email}: {e}")
        return False


def release_claim(email, lock_value):
    try:
        lua_script = """
        if redis.call('GET', KEYS[1]) == ARGV[1] then
            return redis.call('DEL', KEYS[1])
        else
            return 0
        end
        """
        result = server_redis.eval(lua_script, 1, LOCK_PREFIX + email, lock_value)
        return result == 1
    except Exception as e:
        logger.error(f"release_claim失败 {email}: {e}")
        return False


def renew_lock(email, lock_value, stop_event):
    while not stop_event.is_set():
        try:
            time.sleep(LOCK_RENEW_INTERVAL)
            if stop_event.is_set():
                break
            lua_script = """
            if redis.call('GET', KEYS[1]) == ARGV[1] then
                return redis.call('EXPIRE', KEYS[1], ARGV[2])
            else
                return 0
            end
            """
            result = server_redis.eval(lua_script, 1, LOCK_PREFIX + email, lock_value, LOCK_EXPIRE)
            if result == 1:
                logger.debug(f"锁续期成功: {email}")
            else:
                logger.warning(f"锁续期失败(所有权丢失): {email}")
                break
        except Exception as e:
            logger.error(f"锁续期异常 {email}: {e}")
            break


def add_local_blacklist(email, duration=30):
    with local_blacklist_lock:
        local_blacklist[email] = time.time() + duration


def is_local_blacklisted(email):
    with local_blacklist_lock:
        expire_time = local_blacklist.get(email, 0)
        if time.time() < expire_time:
            return True
        elif email in local_blacklist:
            del local_blacklist[email]
        return False


COUNTRY_DOMAIN = {
    "ID": "shopee.co.id",
    "TH": "shopee.co.th",
    "VN": "shopee.vn",
}

CAPTCHA_DOMAIN_MAP = {
    "shopee.co.id": "shopee.co.id",
    "shopee.co.th": "shopee.co.th",
    "shopee.vn": "shopee.vn",
    "seller.shopee.co.id": "shopee.co.id",
    "seller.shopee.co.th": "shopee.co.th",
    "banhang.shopee.vn": "shopee.vn",
}


# ====== 纯协议验证码处理 ======

def deal_cap(cookies, ac_cert_d, domain):
    """构造验证码URL，调用纯协议 solve_captcha 过验证码，返回新AC_CERT_D或None"""
    cap_url = (
        f"https://{domain}/verify/captcha?"
        f"anti_bot_tracking_id={ac_cert_d}"
        f"&app_key=Cart.PC&client_id=1"
        f"&next=https%3A%2F%2F{domain}%2Fverify%2Ftraffic%3F%3Fclient_id%3D"
        f"%26next%3Dhttps%253A%252F%252F{domain}%252Fm%252Fbelanja-instant"
        f"%26redirect_type%3D2%26should_replace_history%3Dtrue"
        f"&redirect_type=2&scene=crawler_item&should_replace_history=true"
    )
    logger.info(f"验证码URL: {cap_url[:120]}...")
    new_ac_cert_d = solve_captcha(cap_url, cookies=cookies, max_retry=3)
    return new_ac_cert_d


def process_account(account_email, account_data, lock_value):
    """处理单个账号，带锁续期和幂等性检查"""
    stop_renew = threading.Event()
    renew_thread = threading.Thread(target=renew_lock, args=(account_email, lock_value, stop_renew), daemon=True)
    renew_thread.start()

    try:
        try:
            latest_data = server_redis.hget(SHOP_CAPTCHA_KEY, account_email)
            if latest_data:
                latest_obj = json.loads(latest_data)
                if latest_obj.get("verifyed", True) is not False:
                    logger.info(f"账号 {account_email} 已被其他服务器处理，跳过")
                    return True
        except Exception as e:
            logger.warning(f"幂等性检查失败 {account_email}: {e}")

        raw_domain = str(account_data.get("domain", "")).strip().lower()
        raw_domain = raw_domain.replace("https://", "").replace("http://", "").rstrip("/")
        domain = CAPTCHA_DOMAIN_MAP.get(raw_domain, "shopee.co.id")
        cookies = account_data.get("cookies", {})
        cookies['language'] = 'en'

        logger.info(f"处理账号: {account_email}, domain: {domain}")

        ac_cert_d = cookies.get("AC_CERT_D", "")
        if not ac_cert_d:
            logger.error(f"账号 {account_email} 缺少AC_CERT_D，跳过")
            return False

        new_ac_cert_d = deal_cap(cookies, ac_cert_d, domain)

        if new_ac_cert_d:
            account_data["cookies"]["AC_CERT_D"] = new_ac_cert_d
            account_data["verifyed"] = True
            server_redis.hset(SHOP_CAPTCHA_KEY, account_email, json.dumps(account_data, ensure_ascii=False))
            logger.success(f"账号 {account_email} 验证码通过，AC_CERT_D已更新")
            return True
        else:
            logger.error(f"账号 {account_email} 验证码处理失败")
            return False
    finally:
        stop_renew.set()
        renew_thread.join(timeout=2)


# ====== 调度主循环 ======

COUNTRY_SUFFIXES = (
    (".co.id", "ID"),
    (".co.th", "TH"),
    (".vn", "VN"),
)

COUNTRY_ORDER = ["TH", "VN", "ID", "UNKNOWN"]


def infer_country(account_data):
    explicit = account_data.get("country") or account_data.get("countryCode")
    if explicit:
        c = str(explicit).upper()
        if c in COUNTRY_DOMAIN:
            return c

    domain = str(account_data.get("domain") or "").lower()
    for suffix, country in COUNTRY_SUFFIXES:
        if domain.endswith(suffix):
            return country

    return "UNKNOWN"


def main():
    poll_interval = 2
    max_poll_interval = 60
    empty_rounds = 0

    while True:
        try:
            lock_value = str(uuid.uuid4())
            try:
                claimed_data = server_redis.eval(
                    LUA_CLAIM_TASKS,
                    1,
                    SHOP_CAPTCHA_KEY,
                    LOCK_PREFIX,
                    lock_value,
                    LOCK_EXPIRE,
                    MAX_WORKERS * 3
                )
            except Exception as e:
                logger.error(f"Lua脚本执行失败: {e}，降级到传统模式")
                claimed_data = []
                cursor = 0
                temp_tasks = []
                while True:
                    cursor, items = server_redis.hscan(SHOP_CAPTCHA_KEY, cursor, count=SCAN_BATCH_SIZE)
                    for email, value in items.items():
                        try:
                            obj = json.loads(value)
                        except Exception:
                            continue
                        if obj.get("verifyed", True) is False:
                            if is_local_blacklisted(email):
                                continue
                            if try_claim(email, lock_value):
                                temp_tasks.append((email, obj))
                            else:
                                add_local_blacklist(email, 30)
                            if len(temp_tasks) >= MAX_WORKERS * 3:
                                break
                    if cursor == 0 or len(temp_tasks) >= MAX_WORKERS * 3:
                        break

                for email, obj in temp_tasks:
                    claimed_data.append(email)
                    claimed_data.append(json.dumps(obj, ensure_ascii=False))

            if not claimed_data:
                empty_rounds += 1
                poll_interval = min(poll_interval * 1.5, max_poll_interval)
                logger.debug(f"暂无待验证账号，等待 {poll_interval:.1f} 秒... (空轮次: {empty_rounds})")
                time.sleep(poll_interval)
                continue

            empty_rounds = 0
            poll_interval = 2

            queues = {}
            for i in range(0, len(claimed_data), 2):
                email = claimed_data[i]
                try:
                    obj = json.loads(claimed_data[i + 1])
                except Exception:
                    release_claim(email, lock_value)
                    continue

                queues.setdefault(infer_country(obj), []).append((email, obj))

            total = sum(len(v) for v in queues.values())
            active = [c for c in COUNTRY_ORDER if queues.get(c)]
            detail = ", ".join(f"{c}={len(queues[c])}" for c in active)
            logger.info(f"本轮认领 {total} 个账号，按国家轮询[{' -> '.join(active)}]处理(并发{MAX_WORKERS})")
            logger.info(f"队列明细: {detail}")

            with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
                running = {}
                served_this_round = set()

                while active or running:
                    while active and len(running) < MAX_WORKERS:
                        if len(served_this_round) >= len(active):
                            break

                        country = next(c for c in active if c not in served_this_round)
                        if not queues[country]:
                            served_this_round.add(country)
                            continue

                        email, obj = queues[country].pop(0)
                        served_this_round.add(country)

                        future = executor.submit(process_account, email, obj, lock_value)
                        running[future] = (email, country)
                        logger.info(f"[调度] 第{len(served_this_round)}个 {country} -> {email} "
                                    f"(运行中 {len(running)}/{MAX_WORKERS})")

                    if not running:
                        break

                    done, _ = wait(list(running), return_when=FIRST_COMPLETED)
                    for f in done:
                        email, country = running.pop(f)
                        try:
                            if f.result():
                                logger.success(f"账号 {email} 处理完成")
                            else:
                                logger.warning(f"账号 {email} 处理失败")
                        except Exception:
                            logger.error(f"账号 {email} 异常: {traceback.format_exc()}")
                        finally:
                            if not release_claim(email, lock_value):
                                logger.warning(f"释放锁失败(可能已被接管): {email}")

                    if len(served_this_round) >= len(active) and not running:
                        served_this_round.clear()
                        active = [c for c in active if queues[c]]
                        if active:
                            logger.info(f"[轮次] 一轮完成，开始新一轮 -> {' -> '.join(active)}")

            time.sleep(random.uniform(0.5, 1.5))

        except KeyboardInterrupt:
            logger.info("收到退出信号")
            break
        except Exception:
            logger.error(traceback.format_exc())
            time.sleep(10)


if __name__ == '__main__':
    main()
