"""
get_item_collector_algo_ID.py — Shopee get_item_batch 采集调度（app 采集）

与 collector.py（web 采集）相互独立：
  - 处理 get_item_batch 接口（无翻页，一次最多 50 个 item_id）
  - 使用独立账号池 account_pool_app（每小时限 200 次，不与 web 冲突）

数据来源：查app 构建的窗口
  shop_products:{COUNTRY}:{PARTITION_DAY}:{shard}  hash  field=shop_id  value=该店全部 pid 的 JSON 数组

调度模型（店铺级抢占 + item 级勾销清单）：
  1. 从窗口原子抢占一个店铺（SADD 到 processing 集合）
  2. 首次处理该店：把它的全部 item_id 灌进 ib:pending:{shop_id}（Set，即"待采清单"）
  3. 每轮 SRANDMEMBER 50 个 → get_item_batch → 成功才 SREM 这 50 个（失败不勾销，留待重试）
  4. 清单空 = 整店采完 → 删 pending Set + consume_shop 从窗口删店（驱动查app补下一批）

断点续传：item 只在接口确认成功后才 SREM；进程崩溃时未完成 item 仍在 Set 里，
店铺超时后从 processing 释放，重新抢到时跳过初始化、从剩余 item 继续。既不重复也不丢。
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
import uuid
from pathlib import Path

import httpx
import requests

os.environ.pop("HTTP_PROXY", None)
os.environ.pop("HTTPS_PROXY", None)
os.environ.pop("http_proxy", None)
os.environ.pop("https_proxy", None)
from loguru import logger
from retry import retry

_VERIFY_ROOT = str(Path(__file__).resolve().parents[2])
if _VERIFY_ROOT not in sys.path:
    sys.path.insert(0, _VERIFY_ROOT)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from main import solve_captcha
from captcha.miss_monitor import captcha_miss_scope

from account_pool_app import AccountPool
pool = AccountPool("ib", account_key="shopee:cookies:ID_APP", limit=400)


# ====== Redis 连接 & 窗口配置 ======

import redis as _redis
rds = _redis.Redis(
    host="r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com",
    port=6379, db=0,
    password="r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^",
    decode_responses=True, socket_connect_timeout=5,
)

COUNTRY = "id"
CC = COUNTRY.upper()
PARTITION_DAY = "20261019"
REDIS_HASH_SHARDS = 64


def _redis_key(shard):
    return f"shop_products:{COUNTRY}:{PARTITION_DAY}:{shard}"


def peek_shop(shop_id):
    shard = int(shop_id) % REDIS_HASH_SHARDS
    raw = rds.hget(_redis_key(shard), shop_id)
    return json.loads(raw) if raw else None


def consume_shop(shop_id):
    shard = int(shop_id) % REDIS_HASH_SHARDS
    rds.hdel(_redis_key(shard), shop_id)


def window_count():
    pipe = rds.pipeline(transaction=False)
    for shard in range(REDIS_HASH_SHARDS):
        pipe.hlen(_redis_key(shard))
    return sum(pipe.execute())

# ====== 调度国家开关 ======
# 只对列表内的国家调度；账号池 get_cookie(cc) 会按域名(seller.shopee.co.id → ID)过滤账号。
# 窗口目前是单国家（= 查app 的 COUNTRY），如需换国家，改查app的 COUNTRY 重新构建窗口。
SCHEDULE_COUNTRIES = {"ID"}       # 可改成 {"ID", "TH", "VN"}

# ====== 接口 ======
# API_URL = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/app/get_item_batch_backup"
API_URL = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/app/get_item_batch"
ATHENA_API_URL = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/data/athena/shop_products"
API_TOKEN = "Bearer shopee&10086"
MAX_BATCH = 50                    # get_item_batch 单次最多 item 数
REFILL_SIZE = 1000                # 每次从队列取多少个店铺补货
SHOP_QUEUE_KEY = "shopee:shop_queue"

# ====== 调度 Redis Key ======
PROC_SET = f"shopee:ib_processing:{CC}"        # 正在处理的店铺集合（抢占锁）
TIMEOUT_KEY = f"shopee:ib_timeout:{CC}"        # 店铺处理超时跟踪 shop_id -> ts
PENDING_PREFIX = "shopee:ib_pending:"          # 每店待采清单 ib_pending:{shop_id}
DONE_SHOPS = f"shopee:ib_done_shops:{CC}"      # 已采完店铺 id 集合（统计用）
READY_ZSET = f"shopee:ib_ready:{CC}"           # 就绪队列 ZSET，score=商品数，大店优先
ITEM_COUNT = f"shopee:ib_item_count:{CC}"      # 成功采集并上传S3的商品计数器（不过期，手动删重置）

TASK_TIMEOUT = 600                # 店铺处理超时（秒），超时回收重采
BATCH_RETRY = 3                   # 单批连续失败多少次后放弃整店本轮
CAPTCHA_RETRY = 5                 # 验证码非 type5/10 时重试请求次数

CAPTCHA_DOMAIN = {
    "ID": "shopee.co.id",
    "TH": "shopee.co.th",
    "VN": "shopee.vn",
}

USE_CAPTCHA_PROXY = False          # True=走代理，False=直连
CAPTCHA_PROXY = "http://brd-customer-hl_c3e36c6d-zone-unlimited_datacenter_2:668ztxl17bw8@brd.superproxy.io:44445"


def _proxy_with_session():
    return CAPTCHA_PROXY if USE_CAPTCHA_PROXY else ""


def _build_captcha_url(ac_cert_d, domain):
    # self.page.get(f'https://shopee.co.id/verify/captcha?__mobile__=1&anti_bot_tracking_id=gqRjZGVrxHSFomtptTE0MjUxOnRyYWNraW5nX2lkX2tleaJrdtEAAaRhbGdv0gAAAGSjZGVrwKJjdMRAAAAADGtcqJDJs1-Cltn8Cf6JkWg1rPErpfdwePwa3ho_3OhpDQBcpi1XBhrKxMv5zu28rufOY1e3GBCfcKyDrqpjaXBoZXJ0ZXh0xQRZAAAADIyidfy4pE1VkOOT2TEZCFIwOeymALErwKoqlUcbVcO3GQ0xsC6iwTDEMyYKFl7p3df8AOkzz4WMkOaiangADh0ru8d3TC7yQ14qMJVeGOuLrgeFRox5M98-zX6Y7ywdPWaL9zn43rk71XOcL4ImYUIib8ydT0eQEkIt-R-wiCy3ztTpQhlCXsFGFK4qaaDRncgjNwQQJHNAXNHcL1-PGxGGxtqYtug53Udv-EQmmWooOxj6mBf4caBJ_SdMcaJtiAt7jXPnm1DQveManMduVbzmY7vFStAgi8sWH4q9t4U4Nlj-It6hlCrh3DjbdLlnSur-SCOXuHIH0ptgav7wVgkHpLQzP5L1Z-BqVe392cNH5CTRmYLgPFjDb29X-teHlwO4ktaIkNZ3XbU6_Z5SpjXamEocx4jTAj0Z9qJwb6CBWNZjpI2dqwBOZsPt3M5G9ccUPUDxQ3aHuvRUnaLC9cwRIgiYdk7C-QZY5eIRhrqqMte_TD-Ceq-vyS_PtMRBndujsF2KEYw2LkA0fe9InQlMBtV5DB2tG64Ef6t0kQMA0Ds8mCN84HtMkfr_HRWhD8mw4VEA04pWVsFzXlW6_jeVeOj4W4IyF6KWY7F24HQUlW0jG7dM3wTc7jgDKXPHaN2von8K4SiuwusatFx_Uy8pD4HbzbgdnDSgYhoFtHHHtgcrPNWWv7GLB7mAX2NDnKvlEhtjTMDvgrmFRAIGmxCsGbhkes2DV-cooUDfdHATMlrtTS4-vufBr4aNmh9sQIp8BVyVyH4I8obMDR_7GtmrQ98gLjkN3gF7zmOqgvJ3QmSnbfY64vCYWmoOnKotb-sAn8osO7IZdJols-zce8rZfhM8vLnT-uWQap_H36iKNOfor5U2eB4omTZYOIrpoTAdNC_keAOZkTMABLOek4wVlThOPe3lDnjq10x6V_X4KhfmbH7ze64z4Pn1aGGOAoRRo63E_wCRaSN50QKUaYt1l55__nQDUJKAX0VjfAcdBURnhWG63AfxI2Q8t13peX49iZBbIAOW8akLN7xnk8dkN-S9689IY1603h6EHtI46iJi_KegzkJyZP6MSQEs73KN-b0bQmwbkqijhzuxMVx0CPe2ga5uZCJZzkCGBjmGIMTxZ_rLOilNUytwcqcETinFgQPj5msf5S8DB48CBsqrCabrEiwXEXhpRWgQZ8vPB4nquQOeIaN6spXvCHWeY1PbHnT48fH9-b_yclPRRcNC5-f3zTmXy8GjaNo6d2nRcRKiSSMUIKvh2Ltvl37_cvBl9Ca15_nisR93b06f7yjV7t5zk3-ZrwCw8AuF3THfDNlwA16KWlvR5cfamzuJ16mAtE5mMbalqpWKpwrjnC-pEF5j0q9gPsmxkhUgtyM1zm99vPzZZbvmeUXL7dz6WVdAgnwNHpHlsUxS73RDUjcX5DFk3KG23OwagpBjx6bb_DAge2KaK79nH5GTPIQkzSfhRImm&app_key=Chat.APP&client_id=1&next=https%3A%2F%2Fshopee.co.id%2Fverify%2Ftraffic%3F%3Fclient_id%3D2%26redirect_type%3D2%26should_replace_history%3Dfalse&redirect_type=2&scene=crawler_item&should_replace_history=false')

    return (
        f"https://{domain}/verify/captcha?"
        f"__mobile__=1&anti_bot_tracking_id={ac_cert_d}"
        f"&app_key=Chat.APP&client_id=1"
        f"&next=https%3A%2F%2F{domain}%2Fverify%2Ftraffic%3F%3Fclient_id%3D"
        f"%26next%3Dhttps%253A%252F%252F{domain}%252Fm%252Fbelanja-instant"
        f"%26redirect_type%3D2%26should_replace_history%3Dtrue"
        f"&redirect_type=2&scene=crawler_item&should_replace_history=true"
    )

# ====== 飞书告警 ======
FEISHU = "https://open.feishu.cn/open-apis/bot/v2/hook/6dc9f41a-6d36-4c35-b87f-0b14db07a875"

@retry(tries=3, delay=1)
def post_2_s3(payload, country, source="items_batch"):
    headers = {
        "accept": "application/json",
        "Authorization": "Bearer shopee&10086",
        "Content-Type": "application/json"
    }
    url = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/web/affiliate/upload_shopee_product_details"
    params = {
        "country": country,
        "source": source
    }
    response = requests.post(url, headers=headers, params=params, json=payload, timeout=10)
    response.raise_for_status()
    body = response.json()
    if body.get("code") != 200 or not body.get("data", {}).get("s3_uploaded"):
        raise RuntimeError(f"S3上传业务失败: {body.get('message')} bucket={body.get('data', {}).get('bucket')}")
    return True


def _feishu(msg):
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


def _pending_key(shop_id):
    return f"{PENDING_PREFIX}{shop_id}"


def _dump_wrong_data(shop_id, item_ids):
    """Extra data 减半后仍失败时，把该批 item_id 落盘到 C:\\wrong_data，文件名不重名。"""
    out_dir = r"C:\wrong_data"
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"{shop_id}_{uuid.uuid4().hex}.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(str(i) for i in item_ids))
    logger.warning(f"店铺 {shop_id} 放弃 {len(item_ids)} 个 item（Extra data），已写入 {path}")
    return path


# ====== 店铺抢占 / 回收 ======

def _window_shops():
    """列出窗口内全部 shop_id（扫 64 个分片 HKEYS）。"""
    pipe = rds.pipeline(transaction=False)
    for shard in range(REDIS_HASH_SHARDS):
        pipe.hkeys(_redis_key(shard))
    shops = []
    for keys in pipe.execute():
        shops.extend(keys)
    return shops


def find_shop(shop_id):
    """定位某店铺在窗口的位置并返回其商品列表；不在窗口返回 None。"""
    shard = int(shop_id) % REDIS_HASH_SHARDS
    raw = rds.hget(_redis_key(shard), shop_id)
    return {
        "shard": shard,
        "key": _redis_key(shard),
        "pids": json.loads(raw) if raw else None,
    }


def delete_shop(shop_id):
    """按 shop_id 从窗口删除数据（含就绪队列与处理态），返回是否删到。"""
    shard = int(shop_id) % REDIS_HASH_SHARDS
    removed = rds.hdel(_redis_key(shard), shop_id)
    rds.zrem(READY_ZSET, shop_id)
    rds.srem(PROC_SET, shop_id)
    rds.hdel(TIMEOUT_KEY, shop_id)
    return bool(removed)


def refill_ready():
    """
    把窗口里尚未就绪、也不在处理中的店铺加入就绪 ZSET，score=商品数。
    用按分片 HGETALL（64 次往返）批量读，避免逐店 HGET 的网络开销。
    """
    scored = set(rds.zrange(READY_ZSET, 0, -1))
    processing = set(rds.smembers(PROC_SET))
    known = scored | processing

    pipe = rds.pipeline(transaction=False)
    for shard in range(REDIS_HASH_SHARDS):
        pipe.hgetall(_redis_key(shard))
    shards = pipe.execute()

    mapping = {}
    for shard_data in shards:
        for sid, raw in shard_data.items():
            if sid in known:
                continue
            try:
                mapping[sid] = len(json.loads(raw))
            except Exception:
                mapping[sid] = 0

    if mapping:
        # 分批 ZADD，避免单命令参数过多
        items = list(mapping.items())
        for i in range(0, len(items), 5000):
            rds.zadd(READY_ZSET, dict(items[i : i + 5000]))
    return len(mapping)


def refill_from_athena():
    """
    窗口为空时自动补货：从 shopee:shop_queue 取 REFILL_SIZE 个店铺，
    调 Athena API 查商品写入窗口分片，完成后从队列删除已入库的店铺。
    返回补入窗口的店铺数。
    """
    queue_len = rds.llen(SHOP_QUEUE_KEY)
    if queue_len == 0:
        logger.warning("shopee:shop_queue 为空，无法补货")
        return 0

    batch = min(REFILL_SIZE, queue_len)
    shop_ids = []
    for _ in range(batch):
        sid = rds.lpop(SHOP_QUEUE_KEY)
        if sid:
            shop_ids.append(sid)
    if not shop_ids:
        return 0

    logger.info(f"[补货] 从队列取出 {len(shop_ids)} 个店铺，调 Athena 查商品...")

    redis_key_base = f"shop_products:{COUNTRY}:{PARTITION_DAY}"
    try:
        resp = requests.post(
            ATHENA_API_URL,
            headers={"Content-Type": "application/json", "Authorization": API_TOKEN},
            json={
                "shop_ids": shop_ids,
                "country": CC,
                "partition_day": PARTITION_DAY,
                "redis_key": redis_key_base,
                "shards": REDIS_HASH_SHARDS,
            },
            timeout=120,
        )
        resp.raise_for_status()
        body = resp.json()
    except Exception as e:
        logger.error(f"[补货] Athena API 调用失败: {e}，把店铺放回队列")
        if shop_ids:
            rds.rpush(SHOP_QUEUE_KEY, *shop_ids)
        return 0

    data = body.get("data", {})
    completed = set(data.get("completed_shop_ids", []))
    failed = [sid for sid in shop_ids if sid not in completed]

    if failed:
        rds.rpush(SHOP_QUEUE_KEY, *failed)
        logger.info(f"[补货] {len(failed)} 个店铺未查到数据，放回队列")

    logger.info(
        f"[补货] 完成：{len(completed)}/{len(shop_ids)} 个店铺入窗口，"
        f"Athena {data.get('elapsed_s', '?')}s，{data.get('total_pids', 0)} 商品"
    )
    return len(completed)


def claim_shop():
    """
    从就绪 ZSET 弹出商品数最多的店铺（ZPOPMAX 原子，多 worker 不冲突）。
    就绪队列空时先补货再弹。按商品数降序 = 大店优先。

    若弹出的店铺不在窗口（悬空 ID），自动跳过并继续弹下一个，直到找到有效店铺或队列空。
    连续 100 次悬空说明就绪队列已损坏，强制清空并从窗口重建。
    """
    max_attempts = 100

    for attempt in range(max_attempts):
        res = rds.zpopmax(READY_ZSET)
        if not res:
            # 就绪队列空，从窗口补货
            refilled = refill_ready()
            if refilled == 0:
                # 窗口也空了，没店可采
                return None
            res = rds.zpopmax(READY_ZSET)
            if not res:
                return None

        shop = res[0][0]

        # 验证店铺是否在窗口（防止悬空 ID）
        if peek_shop(shop) is None:
            # 悬空 ID，直接跳过（不加回队列，不占锁）
            continue

        # 有效店铺，占锁并返回
        rds.sadd(PROC_SET, shop)
        rds.hset(TIMEOUT_KEY, shop, int(time.time()))
        return shop

    # 100 次都是悬空 ID → 就绪队列损坏，清空并从窗口重建
    logger.error(f"claim_shop 连续 {max_attempts} 次悬空 ID，就绪队列损坏，强制重建")
    rds.delete(READY_ZSET)
    refilled = refill_ready()
    if refilled == 0:
        logger.warning("窗口也是空的，无店可采")
        return None

    logger.info(f"从窗口重建就绪队列：{refilled} 店")
    res = rds.zpopmax(READY_ZSET)
    if res:
        shop = res[0][0]
        rds.sadd(PROC_SET, shop)
        rds.hset(TIMEOUT_KEY, shop, int(time.time()))
        return shop
    return None


def ack_shop(shop_id):
    """整店采完：记录到已完成集合 + 删清单 + 从 processing 释放 + 从窗口删店（驱动补货）。"""
    rds.sadd(DONE_SHOPS, shop_id)     # 记录已采店铺 id（幂等，重复采不会重复计数）
    rds.delete(_pending_key(shop_id))
    rds.srem(PROC_SET, shop_id)
    rds.hdel(TIMEOUT_KEY, shop_id)
    rds.zrem(READY_ZSET, shop_id)     # 已采完，确保不再回到就绪队列
    consume_shop(shop_id)


def done_count():
    """已采完店铺总数。"""
    return rds.scard(DONE_SHOPS)


def item_count():
    """已成功采集并上传 S3 的商品总数（不过期，手动删 ITEM_COUNT 键重置）。"""
    return int(rds.get(ITEM_COUNT) or 0)


def _requeue_ready(shop_id):
    """把店铺按商品数放回就绪队列，以便按优先级被重新抢占。"""
    pids = peek_shop(shop_id)
    if pids is not None:
        rds.zadd(READY_ZSET, {shop_id: len(pids)})


def nack_shop(shop_id):
    """本轮未采完：从 processing 释放并放回就绪队列，保留 pending 清单续采。"""
    rds.srem(PROC_SET, shop_id)
    rds.hdel(TIMEOUT_KEY, shop_id)
    _requeue_ready(shop_id)


def recover_stale():
    """回收超时未完成的店铺：释放 processing、放回就绪队列，pending 清单保留以便续采。"""
    now = int(time.time())
    for shop, ts in rds.hgetall(TIMEOUT_KEY).items():
        if now - int(ts) > TASK_TIMEOUT:
            rds.srem(PROC_SET, shop)
            rds.hdel(TIMEOUT_KEY, shop)
            _requeue_ready(shop)
            logger.warning(f"[回收] 店铺 {shop} 处理超时，释放待重采")


def release_all_processing():
    """进程退出时释放本进程持有的店铺锁，并放回就绪队列（pending 清单保留，下次续采）。"""
    shops = list(rds.smembers(PROC_SET))
    if shops:
        rds.srem(PROC_SET, *shops)
        rds.hdel(TIMEOUT_KEY, *shops)
        for shop in shops:
            _requeue_ready(shop)
        logger.info(f"释放 {len(shops)} 个处理中店铺锁")


# ====== pending 清单初始化 ======

def ensure_pending(shop_id):
    """
    确保该店的待采清单存在。
    清单已存在（续采场景）直接复用；否则从窗口读取全部 item_id 建清单。
    返回剩余 item 数；店铺已不在窗口返回 None。
    """
    key = _pending_key(shop_id)
    if rds.exists(key):
        return rds.scard(key)

    pids = peek_shop(shop_id)   # 从窗口 hash 读该店全部 item_id
    if pids is None:
        return None                   # 店铺已被消费/淘汰，不在窗口
    if not pids:
        return 0                      # 空店，视为直接完成

    # 分块 SADD，避免单命令参数过多
    for i in range(0, len(pids), 5000):
        rds.sadd(key, *pids[i : i + 5000])
    return rds.scard(key)


# ====== 请求 get_item_batch ======

def request_item_batch(cookies, item_ids, shop_id, country):
    """
    调 get_item_batch，返回 (shopee, raw)。
    shopee = body["data"]（Shopee 原始响应，非 dict 时为 {}）
    raw    = 封装层完整响应（dict 或非 JSON 时的文本），用于异常时排查
    """
    data = [{"shop_id": shop_id, "item_id": iid} for iid in item_ids]
    resp = requests.post(
        API_URL,
        headers={"Content-Type": "application/json", "Authorization": API_TOKEN},
        json={"data": data, "cookie": cookies, "country": country},
        timeout=30,
    )
    resp.raise_for_status()
    try:
        body = resp.json()
    except Exception:
        return {}, resp.text[:1000]
    shopee = (
        body["data"]
        if isinstance(body, dict) and isinstance(body.get("data"), dict)
        else {}
    )
    return shopee, body


def extract_items(shopee):
    """成功才有 data.items；返回 list 或 None。
    error=0 且 data 是 dict 时，即使没有 items 也返回空列表（商品已下架）。
    """
    if shopee.get("error") == 0 and isinstance(shopee.get("data"), dict):
        return shopee["data"].get("items") or []
    inner = shopee.get("data")
    if isinstance(inner, dict):
        return inner.get("items")
    return None


# ====== 采集单个店铺 ======

def collect_shop(shop_id, acc, cc, stop):
    """
    把一个店铺的全部 item 按 50 一批采完。
    返回 "done"（清单已空）/ "retry"（本轮未采完，稍后重采）/ "fatal"（需终止）。
    """
    phone = acc["phone"]
    cookies = acc["cookies"]

    n = ensure_pending(shop_id)
    if n is None:
        # 窗口里已无此店（被消费/窗口过期），不是采完，跳过且不记 done
        logger.warning(f"店铺 {shop_id} 不在窗口（可能窗口已过期），跳过")
        return "skip"
    logger.info(f"采集店铺 {shop_id}，待采 {n} 个 item，账号 {phone}")

    key = _pending_key(shop_id)
    batch_fails = 0
    sign_fails = 0
    extra_half = False
    orig_batch = None

    try:
        while not stop.is_set():
            if not extra_half:
                remaining = rds.srandmember(key, MAX_BATCH)
                orig_batch = list(remaining)
            # extra_half=True 时沿用上轮减半后的 remaining，orig_batch 保留原批用于丢弃
            logger.debug(f"remaining:{len(remaining)}")
            if not remaining:
                logger.success(f"店铺 {shop_id} 全部 item 采集完成")
                return "done"

            # 账号达到调用上限 → 换号，继续采当前批次
            if pool.get_count(phone) >= pool.LIMIT:
                logger.info(f"账号 {phone} 达到上限，换号继续采店铺 {shop_id}")
                pool.put_cookie(phone, "limit")
                new = pool.try_get_cookie()
                if not new:
                    logger.warning(f"无可用 {cc} 账号，店铺 {shop_id} 稍后重采")
                    return "retry"
                acc = new
                phone = new["phone"]
                cookies = new["cookies"]
                logger.info(f"店铺 {shop_id} 换用账号 {phone} 继续")

            try:
                pool.incr_count(phone)
                shopee, raw = request_item_batch(cookies, remaining, shop_id, cc)
            except Exception:
                logger.error(f"请求异常: {traceback.format_exc()}")
                batch_fails += 1
                if batch_fails >= BATCH_RETRY:
                    return "retry"
                time.sleep(2)
                continue

            if not isinstance(shopee, dict):
                time.sleep(2)
                continue

            # —— 判断顺序必须与 collector.py 一致（验证码在签名之前）——

            # 1) 验证码：带 "6"，纯协议过验证码
            #    solve_captcha 返回值: str=成功(新AC_CERT_D), int=类型不匹配(返回实际type), None=识别/轨迹/verify 未通过
            if shopee.get("6"):
                new_ac = shopee["6"].get("0", "")
                if new_ac:
                    acc["cookies"]["AC_CERT_D"] = new_ac
                    cookies = acc["cookies"]

                captcha_domain = CAPTCHA_DOMAIN.get(cc, "shopee.co.id")
                solved = False

                for cap_i in range(CAPTCHA_RETRY):
                    ac_d = acc["cookies"].get("AC_CERT_D", "")
                    if not ac_d:
                        break
                    cap_url = _build_captcha_url(ac_d, captcha_domain)
                    proxy = _proxy_with_session()
                    logger.info(f"账号 {phone} 触发验证码，尝试过验证 [{cap_i+1}/{CAPTCHA_RETRY}]")
                    with captcha_miss_scope(
                        cc,
                        phone=phone,
                        target=f"shop={shop_id}",
                        proxy=proxy,
                        source=Path(__file__).name,
                        notify_fn=_feishu,
                    ):
                        result = solve_captcha(cap_url, proxy=proxy, cookies=cookies, max_retry=5)

                    if isinstance(result, str):
                        acc["cookies"]["AC_CERT_D"] = result
                        cookies = acc["cookies"]
                        rds.hset(pool.account_key, phone, json.dumps(acc, ensure_ascii=False))
                        logger.success(f"账号 {phone} 验证码通过，AC_CERT_D已更新到Redis")
                        solved = True
                        break

                    if isinstance(result, int):
                        logger.warning(
                            f"账号 {phone} 验证码类型 type={result}，非type5/10/11，"
                            f"重新请求获取新验证码 [{cap_i+1}/{CAPTCHA_RETRY}]"
                        )
                        try:
                            pool.incr_count(phone)
                            shopee2, _ = request_item_batch(cookies, remaining, shop_id, cc)
                        except Exception:
                            continue
                        if isinstance(shopee2, dict) and shopee2.get("6"):
                            new_ac2 = shopee2["6"].get("0", "")
                            if new_ac2:
                                acc["cookies"]["AC_CERT_D"] = new_ac2
                                cookies = acc["cookies"]
                        else:
                            solved = True
                            break
                        continue

                    logger.warning(f"账号 {phone} 验证码解题失败(识别/轨迹/verify未通过)，重新请求刷新验证码 [{cap_i+1}/{CAPTCHA_RETRY}]")
                    try:
                        pool.incr_count(phone)
                        shopee2, _ = request_item_batch(cookies, remaining, shop_id, cc)
                    except Exception:
                        continue
                    if isinstance(shopee2, dict) and shopee2.get("6"):
                        new_ac2 = shopee2["6"].get("0", "")
                        if new_ac2:
                            acc["cookies"]["AC_CERT_D"] = new_ac2
                            cookies = acc["cookies"]
                    else:
                        solved = True
                        break
                    continue

                if solved:
                    continue

                pool.put_cookie(phone, "captcha", acc)
                logger.warning(f"账号 {phone} 验证码 {CAPTCHA_RETRY} 次都未通过，换号")
                new = pool.try_get_cookie()
                if not new:
                    return "retry"
                acc, phone, cookies = new, new["phone"], new["cookies"]
                continue

            # 2) 封号：base64 解 "1" 后匹配特征
            encoded = shopee.get("1")
            if encoded:
                try:
                    pad = len(encoded) % 4
                    decoded = base64.b64decode(
                        encoded + "=" * (4 - pad) if pad else encoded
                    ).decode()
                    if json.loads(decoded).get("7") == "msg_ac_error_unknown_issue_1":
                        pool.put_cookie(phone, "banned", acc)
                        logger.error(f"账号 {phone} 被封!")
                        new = pool.try_get_cookie()
                        if not new:
                            return "retry"
                        acc, phone, cookies = new, new["phone"], new["cookies"]
                        continue
                except Exception:
                    pass

            # 3) 签名被拒
            if "90309999" in str(shopee):
                sign_fails += 1
                logger.warning(f"账号 {phone} 签名被拒 [{sign_fails}/5]")
                if sign_fails >= 3:
                    pool.put_cookie(phone, "sign_fail")
                    new = pool.try_get_cookie()
                    if not new:
                        return "retry"
                    acc, phone, cookies = new, new["phone"], new["cookies"]
                    sign_fails = 0
                continue

            # 4) 授权过期 → 终止
            if shopee.get("error_code") == "user_is_unauthorizedUser is unauthorized.":
                _feishu("get_item_batch 账号参数过期，任务终止！")
                stop.set()
                return "fatal"

            # 5) 成功：data.items 存在才算拿到数据
            items = extract_items(shopee)
            if items is not None:
                # 先把成功数据传 S3，上传成功才勾销；上传失败则保留任务重试，避免丢数据
                if items:
                    try:
                        post_data = {
                            "req": {
                                "countryCode": CC,
                                "instanceId": f'{shop_id}.{int(time.time() * 1000)}',
                            },
                            "resp": {
                                'code': 200,
                                'data': shopee,
                                "message": "success",
                            }
                        }
                        post_2_s3(post_data, CC)
                        rds.incrby(ITEM_COUNT, len(items))   # 以上传S3的明细数为准累加
                        logger.success(f"店铺 {shop_id} 上传 {len(items)} 条明细到 S3")
                    except Exception as e:
                        batch_fails += 1
                        logger.error(
                            f"店铺 {shop_id} S3 上传失败 [{batch_fails}/{BATCH_RETRY}]，保留任务: {e}"
                        )
                        if batch_fails >= BATCH_RETRY:
                            return "retry"
                        time.sleep(2)
                        continue

                rds.srem(key, *remaining)       # 上传成功（或本批无明细）后勾销
                extra_half = False
                batch_fails = 0
                sign_fails = 0
                logger.info(
                    f"店铺 {shop_id} 采 {len(remaining)} 个，剩余 {rds.scard(key)}"
                )
                time.sleep(random.uniform(0.3, 0.8))
                continue

            # 6) 其它未知错误：打印接口原始返回 + 随机一个 item_id 供核对
            # 特殊处理：code=500 且 Extra data 错误时，先减半(50->25)重试一次；减半后仍失败则丢弃并落盘
            if (isinstance(raw, dict) and
                raw.get("code") == 500 and
                "Extra data" in str(raw.get("message", ""))):
                if not extra_half:
                    # 第一次：从原始批次里随机取一半重试
                    half = max(1, len(orig_batch) // 2)
                    remaining = random.sample(orig_batch, half)
                    extra_half = True
                    logger.warning(f"店铺 {shop_id} Extra data，从 {len(orig_batch)} 个中随机取 {half} 个重试")
                    continue
                # 减半后仍失败：把原始整批全部丢弃并落盘
                _dump_wrong_data(shop_id, orig_batch)
                rds.srem(key, *orig_batch)
                logger.warning(f"店铺 {shop_id} Extra data 减半后仍失败，丢弃整批 {len(orig_batch)} 个 item")
                extra_half = False
                orig_batch = None
                continue

            batch_fails += 1
            sample_item = random.choice(remaining) if remaining else None
            logger.warning(
                f"店铺 {shop_id} 批次失败 [{batch_fails}/{BATCH_RETRY}] "
                f"样本item_id={sample_item} 接口返回: {str(raw)[:800]}"
            )
            if batch_fails >= BATCH_RETRY:
                return "retry"
            time.sleep(2)

        return "retry"
    finally:
        # 释放当前持有的账号（换号时旧账号已在各分支释放）
        pool.put_cookie(phone, "ok")


# ====== 主循环 ======

class ItemCollector:
    def __init__(self, concurrent=2):
        self.concurrent = concurrent
        self._stop = threading.Event()
        self._done = 0
        self._lock = threading.Lock()

        signal.signal(signal.SIGINT, self._shutdown)
        signal.signal(signal.SIGTERM, self._shutdown)

    def _shutdown(self, *_):
        self._stop.set()
        release_all_processing()
        pool.clear_locks()
        logger.info("安全退出")

    def run(self):
        if CC not in SCHEDULE_COUNTRIES:
            logger.error(
                f"当前窗口国家 {CC} 不在调度开关 {SCHEDULE_COUNTRIES} 内，退出。"
                f"（如需调度 {CC}，把它加入 SCHEDULE_COUNTRIES）"
            )
            return

        pool.clear_locks()
        recover_stale()
        logger.info(f"get_item_batch 采集启动，并发: {self.concurrent}，国家: {CC}")
        logger.info(
            f"窗口店铺数: {window_count()}，历史已采完店铺: {done_count()}，"
            f"已采商品数: {item_count()}"
        )
        atexit.register(release_all_processing)

        while not self._stop.is_set():
            try:
                recover_stale()
                refill_ready()        # 把新进窗口的店铺按商品数加入就绪队列

                if not _window_shops():
                    logger.info("窗口暂无店铺，自动从队列补货...")
                    filled = refill_from_athena()
                    if filled == 0:
                        logger.info("补货无数据，等待 30s 后重试")
                        time.sleep(30)
                    continue

                threads = [
                    threading.Thread(target=self._worker, args=(i + 1,), daemon=True)
                    for i in range(self.concurrent)
                ]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                logger.info(f"本轮结束，累计完成店铺: {self._done}")
            except Exception:
                logger.error(traceback.format_exc())
                _feishu("get_item_batch 调度异常！")
                time.sleep(5)

        release_all_processing()

    def _worker(self, wid):
        while not self._stop.is_set():
            acc = pool.get_cookie()
            phone = acc["phone"]

            shop = claim_shop()
            if not shop:
                pool.put_cookie(phone, "ok")
                if not _window_shops():
                    break
                time.sleep(2)
                continue

            logger.info(f"[线程{wid}] 抢到店铺 {shop}")
            try:
                r = collect_shop(shop, acc, CC, self._stop)
                if r == "fatal":
                    nack_shop(shop)
                    break
                elif r == "done":
                    ack_shop(shop)
                    with self._lock:
                        self._done += 1
                    logger.info(
                        f"[线程{wid}] 店铺 {shop} 完成，本次累计: {self._done}，"
                        f"历史店铺: {done_count()}，已采商品: {item_count()}"
                    )
                elif r == "skip":
                    # 窗口已无此店：释放锁、清理悬空清单，不记 done、不回队
                    rds.srem(PROC_SET, shop)
                    rds.hdel(TIMEOUT_KEY, shop)
                    rds.zrem(READY_ZSET, shop)
                    rds.delete(_pending_key(shop))
                else:
                    nack_shop(shop)
            except Exception:
                logger.error(traceback.format_exc())
                nack_shop(shop)


if __name__ == "__main__":
    ItemCollector(concurrent=5).run()
