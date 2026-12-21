"""
Athena 批量查询测试：从 shopee:shop_queue 随机取 1000 个店铺，
查 Athena 聚合商品列表，结果直接写入 Redis hash。

用法：python athena_batch_test.py
"""
import json
import random
import time

import boto3
import redis

# ==================== Redis ====================

REMOTE_HOST = "r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com"
REMOTE_PORT = 6379
REMOTE_DB = 0
REMOTE_PASSWORD = "r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^"
rds = redis.Redis(host=REMOTE_HOST, port=REMOTE_PORT, db=REMOTE_DB,
                  password=REMOTE_PASSWORD, decode_responses=True)

# ==================== AWS ====================

AWS_REGION = "ap-southeast-1"
ATHENA_DATABASE = "kalo_data_shopee"
ATHENA_WORKGROUP = "local_query"

COUNTRY = "id"
PARTITION_DAY = "20261019"

# Redis 目标 key
REDIS_HASH_SHARDS = 64
RESULT_KEY_PREFIX = f"shop_products:{COUNTRY}:{PARTITION_DAY}"

BATCH_SIZE = 1000


def redis_key(shard):
    return f"{RESULT_KEY_PREFIX}:{shard}"


def pick_shops(n=BATCH_SIZE):
    all_shops = rds.lrange("shopee:shop_queue", 0, -1)
    sample = random.sample(all_shops, min(n, len(all_shops)))
    return sample


def run_athena_query(athena, shop_ids):
    in_clause = ",".join(f"'{sid}'" for sid in shop_ids)
    sql = f"""
    SELECT shop_id, ARRAY_AGG(pid) AS pids
    FROM {ATHENA_DATABASE}.dwd_shopee_product_detail_v2
    WHERE country = '{COUNTRY}'
      AND partition_day = '{PARTITION_DAY}'
      AND shop_id IN ({in_clause})
    GROUP BY shop_id
    """

    print(f"  提交查询，{len(shop_ids)} 个店铺...")
    resp = athena.start_query_execution(
        QueryString=sql,
        QueryExecutionContext={"Database": ATHENA_DATABASE},
        WorkGroup=ATHENA_WORKGROUP,
    )
    qid = resp["QueryExecutionId"]
    print(f"  QueryExecutionId: {qid}")

    while True:
        result = athena.get_query_execution(QueryExecutionId=qid)
        state = result["QueryExecution"]["Status"]["State"]
        if state == "SUCCEEDED":
            stats = result["QueryExecution"].get("Statistics", {})
            scanned_mb = stats.get("DataScannedInBytes", 0) / 1024 / 1024
            exec_ms = stats.get("EngineExecutionTimeInMillis", 0)
            print(f"  查询完成：扫描 {scanned_mb:.1f} MB，引擎耗时 {exec_ms} ms")
            return qid
        if state in ("FAILED", "CANCELLED"):
            reason = result["QueryExecution"]["Status"].get("StateChangeReason", "")
            raise RuntimeError(f"Athena {state}: {reason}")
        time.sleep(1)


def fetch_results(athena, qid):
    rows = []
    paginator = athena.get_paginator("get_query_results")
    first = True
    for page in paginator.paginate(QueryExecutionId=qid):
        for row in page["ResultSet"]["Rows"]:
            if first:
                first = False
                continue
            cols = row["Data"]
            shop_id = cols[0].get("VarCharValue", "")
            pids_raw = cols[1].get("VarCharValue", "[]")
            pids = [p.strip() for p in pids_raw.strip("[]").split(",") if p.strip()]
            if shop_id:
                rows.append((shop_id, pids))
    return rows


def push_to_redis(rows):
    pipe = rds.pipeline(transaction=False)
    for shop_id, pids in rows:
        shard = int(shop_id) % REDIS_HASH_SHARDS
        pipe.hset(redis_key(shard), shop_id, json.dumps(pids, ensure_ascii=False))
    pipe.execute()
    return len(rows)


def main():
    t0 = time.time()

    print("[1/4] 从 shopee:shop_queue 随机取 1000 个店铺")
    shop_ids = pick_shops(BATCH_SIZE)
    print(f"  取到 {len(shop_ids)} 个")
    t1 = time.time()

    print(f"\n[2/4] 查询 Athena")
    session = boto3.Session(region_name=AWS_REGION)
    athena = session.client("athena")
    qid = run_athena_query(athena, shop_ids)
    t2 = time.time()

    print(f"\n[3/4] 拉取结果")
    rows = fetch_results(athena, qid)
    print(f"  返回 {len(rows)} 个店铺")
    t3 = time.time()

    print(f"\n[4/4] 写入 Redis")
    n = push_to_redis(rows)
    print(f"  写入 {n} 个店铺")
    t4 = time.time()

    total = t4 - t0
    print(f"\n{'=' * 40}")
    print(f"总耗时: {total:.1f}s")
    print(f"  取店铺: {t1 - t0:.1f}s")
    print(f"  Athena: {t2 - t1:.1f}s")
    print(f"  拉结果: {t3 - t2:.1f}s")
    print(f"  写Redis: {t4 - t3:.1f}s")
    print(f"{'=' * 40}")

    if rows:
        sample = rows[0]
        print(f"\n示例: shop_id={sample[0]}, {len(sample[1])} 个商品")


if __name__ == "__main__":
    main()
