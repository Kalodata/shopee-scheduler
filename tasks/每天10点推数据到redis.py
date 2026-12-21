import time
import schedule
import redis
import requests
from loguru import logger

# ====== Redis ======
REMOTE_HOST = "r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com"
REMOTE_PORT = 6379
REMOTE_DB = 0
REMOTE_PASSWORD = "r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^"

r = redis.Redis(
    host=REMOTE_HOST,
    port=REMOTE_PORT,
    db=REMOTE_DB,
    password=REMOTE_PASSWORD,
    decode_responses=True,
)

COUNTRIES = ["ID", "TH", "VN"]

# ====== 飞书机器人通知 ======
FEISHU_WEBHOOK = "https://open.feishu.cn/open-apis/bot/v2/hook/6dc9f41a-6d36-4c35-b87f-0b14db07a875"


def notify_feishu(msg: str):
    try:
        requests.post(FEISHU_WEBHOOK, json={
            "msg_type": "text",
            "content": {"text": f"<at user_id=\"ou_ae4ab09893560016dd58ee3ffbedf5b5\">Rolins</at>\n{msg}"}
        }, timeout=10)
    except Exception as e:
        logger.error(f"飞书通知发送失败: {e}")


# ====== 通过接口查询 Athena ======
API_BASE = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com"
API_TOKEN = "Bearer shopee&10086"


def query_shop_ids(country):
    url = f"{API_BASE}/api/v1/shopee/data/athena/competitor_shop_ids"
    resp = requests.get(
        url,
        params={"country": country},
        headers={"Authorization": API_TOKEN},
        timeout=300,
    )
    resp.raise_for_status()
    data = resp.json()

    if data.get("code") != 200:
        raise RuntimeError(f"接口返回错误: {data.get('message')}")

    shop_ids = data["data"]["shop_ids"]
    logger.info(f"[{country}] 接口查询到 {len(shop_ids)} 个店铺")
    return shop_ids



# ====== 推送 Redis ======

def push_shops_to_redis(cc, shop_ids, batch_size=10000):
    queue = f"shopee:shop_queue_daily_{cc}"
    processing = f"shopee:shop_queue_daily_{cc}:processing"
    existing = set(r.lrange(queue, 0, -1)) | set(r.lrange(processing, 0, -1))
    seen = set()
    new_ids = []
    for sid in shop_ids:
        s = str(sid)
        if s in existing or s in seen:
            continue
        seen.add(s)
        new_ids.append(s)
    skipped = len(shop_ids) - len(new_ids)
    if skipped:
        logger.info(f"[{cc}] 跳过重复/已存在 {skipped} 个，新增 {len(new_ids)} 个")
    if not new_ids:
        logger.info(f"[{cc}] 无新任务需要推送")
        return
    for i in range(0, len(new_ids), batch_size):
        batch = new_ids[i:i + batch_size]
        r.lpush(queue, *batch)
        logger.info(f"[{cc}] 已推送 {min(i + batch_size, len(new_ids)):,}/{len(new_ids):,}")
    logger.success(f"[{cc}] 推送完成，queue 长度: {r.llen(queue)}")


def push_all_countries():
    logger.info("=" * 60)
    logger.info("开始查询接口并推送所有国家 daily 数据到 Redis")
    logger.info("=" * 60)

    results = {}
    for cc in COUNTRIES:
        try:
            shop_ids = query_shop_ids(cc)
            push_shops_to_redis(cc, shop_ids)
            if cc == "ID":
                push_shops_to_redis(cc, [1776969995,865018696,1452313288])
            elif cc == "TH":
                push_shops_to_redis(cc, [1806382406,926039642,1633371285])
            elif cc == "VN":
                push_shops_to_redis(cc, [308461157])

            results[cc] = len(shop_ids)
        except Exception as e:
            logger.error(f"[{cc}] 查询/推送失败: {e}")
            results[cc] = f"失败: {e}"

    summary = "\n".join(
        f"  {cc}: {v} 条" if isinstance(v, int) else f"  {cc}: {v}"
        for cc, v in results.items()
    )
    notify_feishu(f"日更店铺数据已推入Redis\n{summary}")
    logger.info("所有国家推送完毕")


if __name__ == "__main__":
    push_all_countries()
    # schedule.every().day.at("22:00").do(push_all_countries)
    # logger.info("定时任务已注册，每天 22:00 查询 Athena 并推送 ID/TH/VN 数据到 Redis")
    #
    # while True:
    #     schedule.run_pending()
    #     time.sleep(30)
