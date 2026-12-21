"""
Athena → Redis 店铺商品缓存

流程：
  1. UNLOAD 把查询结果直接写成 S3 上的 gzip CSV 分片
  2.txt. 下载分片到 E:\csv
  3. 流式解压写入本地 SQLite（内存友好）
  4. 单次有序扫描 SQLite，按 shop_id 分片批量写入 Redis hash

Redis 结构：
  key   = shop_products:{COUNTRY}:{PARTITION_DAY}:{shop_id % 64}
  field = shop_id
  value = ["pid1", "pid2", ...]
  TTL   = 7 天

用法：
  python 查app用shop和商品数据.py              # 全流程
  python 查app用shop和商品数据.py redis-only    # 跳过 Athena，用本地 DB 重灌 Redis
  python 查app用shop和商品数据.py query 12345   # 查单个店铺
"""

import csv
import gzip
import json
import sqlite3
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import boto3
import redis
from botocore.exceptions import ClientError


REMOTE_HOST = "r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com"
REMOTE_PORT = 6379
REMOTE_DB = 0
REMOTE_PASSWORD = "r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^"
server_redis = redis.Redis(host=REMOTE_HOST, port=REMOTE_PORT, db=REMOTE_DB, password=REMOTE_PASSWORD,
                       decode_responses=True)

# ==================== AWS 配置 ====================

AWS_REGION = "ap-southeast-1"

ATHENA_CATALOG = "AwsDataCatalog"
ATHENA_DATABASE = "kalo_data_shopee"
ATHENA_WORKGROUP = "local_query"

# S3 缓存桶和前缀（上传商品缓存 JSON 的目标位置）
CACHE_BUCKET = "kalowave.athena"
CACHE_PREFIX = "shop_products"

# ==================== 查询配置 ====================

COUNTRY = "id"
PARTITION_DAY = "20261019"

LOCAL_DIR = Path(__file__).resolve().parent / "shop_cache"
LOCAL_DB = LOCAL_DIR / "shop_products.db"

# Athena 结果 CSV 下载目录
CSV_DIR = Path(r"E:\csv")

# UNLOAD 临时导出前缀（S3 上的中间产物，上传完可清理）
EXPORT_PREFIX = f"shop_products_export/{COUNTRY}/{PARTITION_DAY}"

POLL_INTERVAL = 1
DB_BATCH_SIZE = 50000
UPLOAD_WORKERS = 50

# ==================== Redis 缓存配置 ====================

REDIS_HASH_SHARDS = 64        # 按 shop_id % N 拆分，避免单个 bigkey
REDIS_WINDOW_MAX = 2000       # 窗口最多缓存的店铺数
REDIS_WINDOW_MIN = 200        # 低于此数就补充到上限
REDIS_LOOP_INTERVAL = 60      # 监控间隔（秒）
UPLOAD_S3 = False             # Redis 灌完即可不传 S3，需要时改 True


# ==================== AWS 客户端 ====================


def create_session():
    return boto3.Session(region_name=AWS_REGION)


# ==================== 步骤 1：Athena UNLOAD 导出 ====================


def run_query(athena, sql):
    """提交 SQL 并轮询到结束，返回 QueryExecutionId。"""
    response = athena.start_query_execution(
        QueryString=sql,
        QueryExecutionContext={
            "Catalog": ATHENA_CATALOG,
            "Database": ATHENA_DATABASE,
        },
        WorkGroup=ATHENA_WORKGROUP,
    )
    qid = response["QueryExecutionId"]
    print(f"  QueryExecutionId: {qid}")

    while True:
        result = athena.get_query_execution(QueryExecutionId=qid)
        status = result["QueryExecution"]["Status"]
        state = status["State"]

        if state == "SUCCEEDED":
            return qid

        if state in ("FAILED", "CANCELLED"):
            reason = status.get("StateChangeReason", "未知错误")
            raise RuntimeError(f"Athena 查询{state}：{reason}")

        print(f"  状态：{state}，等待中...")
        time.sleep(POLL_INTERVAL)


def unload_to_s3(session, select_sql, export_prefix):
    """
    用 UNLOAD 把结果直接写成 S3 上的 gzip CSV 分片。
    该工作组开启了 Managed Query Results，普通查询结果不落 S3，必须走 UNLOAD。
    """
    athena = session.client("athena")
    export_uri = f"s3://{CACHE_BUCKET}/{export_prefix}"

    # 清理上一次的同前缀残留，避免混入旧分片
    s3 = session.client("s3")
    while True:
        resp = s3.list_objects_v2(
            Bucket=CACHE_BUCKET, Prefix=export_prefix, MaxKeys=1000
        )
        contents = resp.get("Contents", [])
        if not contents:
            break
        s3.delete_objects(
            Bucket=CACHE_BUCKET,
            Delete={"Objects": [{"Key": o["Key"]} for o in contents]},
        )
        print(f"  清理旧分片 {len(contents)} 个")

    sql = f"""
    UNLOAD (
{select_sql}
    )
    TO '{export_uri}'
    WITH (format='CSV')
    """

    print(f"  导出目标：{export_uri}")
    qid = run_query(athena, sql)
    print(f"  UNLOAD 完成：{qid}")
    return export_uri


# ==================== 步骤 2.txt：下载分片 ====================


def download_parts(session, export_prefix):
    """列出导出前缀下的所有 .gz 分片并下载到 E:\\csv。"""
    s3 = session.client("s3")
    keys = []
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=CACHE_BUCKET, Prefix=export_prefix):
        for obj in page.get("Contents", []):
            if obj["Key"].endswith(".gz"):
                keys.append(obj["Key"])

    if not keys:
        raise RuntimeError(f"导出目录下没有分片：{export_prefix}")

    CSV_DIR.mkdir(parents=True, exist_ok=True)
    print(f"  共 {len(keys)} 个分片")

    start = time.time()

    def download_one(key):
        local = CSV_DIR / Path(key).name
        s3.download_file(CACHE_BUCKET, key, str(local))
        return local, local.stat().st_size

    parts = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(download_one, k) for k in keys]
        for i, future in enumerate(as_completed(futures), 1):
            local, size = future.result()
            parts.append(local)
            if i % 20 == 0 or i == len(keys):
                print(f"  下载进度 {i}/{len(keys)}")

    total_mb = sum(p.stat().st_size for p in parts) / 1024 / 1024
    print(
        f"  下载完成：{total_mb:.1f} MB（压缩），耗时 {time.time() - start:.1f}s"
    )
    return sorted(parts)


# ==================== 步骤 3：分片 → SQLite ====================


def build_local_db(part_files):
    """
    逐块解压 gzip CSV 分片写入 SQLite，内存占用恒定。
    分片无表头，列序固定为 pid, shop_id。
    """
    if LOCAL_DB.exists():
        LOCAL_DB.unlink()

    LOCAL_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(LOCAL_DB))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA cache_size=-256000")
    conn.execute(
        "CREATE TABLE products (shop_id TEXT NOT NULL, pid TEXT NOT NULL)"
    )

    start = time.time()
    batch = []
    total = 0

    for part_no, part in enumerate(part_files, 1):
        part_rows = 0
        with gzip.open(part, "rt", encoding="utf-8", newline="") as f:
            for row in csv.reader(f):
                if len(row) < 2:
                    continue
                pid, shop_id = row[0], row[1]
                batch.append((shop_id, pid))
                part_rows += 1

                if len(batch) >= DB_BATCH_SIZE:
                    conn.executemany(
                        "INSERT INTO products VALUES (?, ?)", batch
                    )
                    conn.commit()
                    total += len(batch)
                    batch.clear()

        print(
            f"  分片 {part_no}/{len(part_files)}：{part_rows:,} 条，"
            f"累计 {total + len(batch):,} 条"
        )

    if batch:
        conn.executemany("INSERT INTO products VALUES (?, ?)", batch)
        conn.commit()
        total += len(batch)

    print(f"  写入完成：{total:,} 条，耗时 {time.time() - start:.1f}s")

    print("  创建索引...")
    conn.execute("CREATE INDEX idx_shop_id ON products(shop_id)")
    conn.commit()
    conn.close()

    print(f"  本地 DB：{LOCAL_DB}（{LOCAL_DB.stat().st_size / 1024 / 1024:.1f} MB）")
    return total


# ==================== 步骤 4：本地分片文件 → Redis 窗口 ====================
#
# 数据流：
#   E:\csv\*.gz（Athena UNLOAD 原始分片）
#     ↓ build_units() 按商品数排序、切分成单元文件
#   E:\csv\units\unit_000001.gz …（每单元最多 REDIS_WINDOW_MAX 个店铺）
#     ↓ push_next_unit() 推入 Redis，成功后移入 done/
#   Redis 窗口（消费端 consume_shop 取走）
#
# 单元文件是唯一的进度记录：文件还在 = 没推过，文件没了 = 已推过。
# 进程重启后自动从剩下的文件继续，不需要额外游标。


def redis_key(shard, day=None):
    return f"shop_products:{COUNTRY}:{day or PARTITION_DAY}:{shard}"


def metric_key(day=None):
    return f"shop_products:meta:{COUNTRY}:{day or PARTITION_DAY}"


def pushed_key(day=None):
    """已推送过的单元文件名，防止异常重跑时重复推送。不带 TTL。"""
    return f"shop_products:pushed:{COUNTRY}:{day or PARTITION_DAY}"


def unit_dir():
    return CSV_DIR / "units"


def done_dir():
    return CSV_DIR / "done"


# 取走即删除：消费端调用后窗口数量自然下降
_CONSUME_LUA = """
local v = redis.call('HGET', KEYS[1], ARGV[1])
if v then redis.call('HDEL', KEYS[1], ARGV[1]) end
return v
"""
_consume_sha = None


def consume_shop(shop_id):
    """原子取走一个店铺（读 + 删），返回 pid 列表或 None。"""
    global _consume_sha
    shard = int(shop_id) % REDIS_HASH_SHARDS
    key = redis_key(shard)

    if _consume_sha is None:
        _consume_sha = server_redis.script_load(_CONSUME_LUA)

    try:
        raw = server_redis.evalsha(_consume_sha, 1, key, shop_id)
    except redis.exceptions.NoScriptError:
        _consume_sha = server_redis.script_load(_CONSUME_LUA)
        raw = server_redis.evalsha(_consume_sha, 1, key, shop_id)

    return json.loads(raw) if raw else None


def peek_shop(shop_id):
    """只读不删。"""
    shard = int(shop_id) % REDIS_HASH_SHARDS
    raw = server_redis.hget(redis_key(shard), shop_id)
    return json.loads(raw) if raw else None


def window_count():
    """窗口内当前店铺数。"""
    pipe = server_redis.pipeline(transaction=False)
    for shard in range(REDIS_HASH_SHARDS):
        pipe.hlen(redis_key(shard))
    return sum(pipe.execute())


def clear_window():
    """清空窗口。不碰单元文件，重启后仍可继续推送。"""
    server_redis.delete(*[redis_key(s) for s in range(REDIS_HASH_SHARDS)])
    print("  已清空 Redis 窗口")


def build_units(parts=None, max_shops=None):
    """
    把全部店铺按「商品数降序」切成单元文件，每单元最多 REDIS_WINDOW_MAX 个店铺。
    一个店铺只会出现在一个单元里。
    """
    unit_dir().mkdir(parents=True, exist_ok=True)
    done_dir().mkdir(parents=True, exist_ok=True)

    existing = sorted(unit_dir().glob("unit_*.gz"))
    if existing:
        print(f"  单元文件已存在：{len(existing)} 个，跳过切分")
        return len(existing)

    start = time.time()
    conn = sqlite3.connect(str(LOCAL_DB))
    shop_total = conn.execute(
        "SELECT COUNT(DISTINCT shop_id) FROM products"
    ).fetchone()[0]

    size = REDIS_WINDOW_MAX
    limit_sql = f"LIMIT {int(max_shops)}" if max_shops else ""
    shop_order = conn.execute(
        f"""
        SELECT shop_id FROM products
        GROUP BY shop_id
        ORDER BY COUNT(*) DESC, shop_id
        {limit_sql}
        """
    ).fetchall()
    order = [r[0] for r in shop_order]
    rank_of = {sid: i for i, sid in enumerate(order)}

    # 一次流式扫描收集 pid，避免每个店铺单独查一次
    collected = {}
    for shop_id, pid in conn.execute("SELECT shop_id, pid FROM products"):
        if shop_id in rank_of:
            collected.setdefault(shop_id, []).append(pid)
    conn.close()

    unit_no = 0
    written_shops = 0
    for start_idx in range(0, len(order), size):
        chunk = order[start_idx : start_idx + size]
        unit_no += 1
        path = unit_dir() / f"unit_{unit_no:06d}.gz"
        with gzip.open(path, "wt", encoding="utf-8") as f:
            for sid in chunk:
                f.write(
                    json.dumps(
                        {"shop_id": sid, "pids": collected.get(sid, [])},
                        ensure_ascii=False,
                    )
                    + "\n"
                )
        written_shops += len(chunk)
        if unit_no % 50 == 0:
            print(f"  已切分 {unit_no} 个单元，{written_shops:,} 店")

    print(
        f"  切分完成：{unit_no} 个单元，{written_shops:,}/{shop_total:,} 店，"
        f"耗时 {time.time() - start:.1f}s"
    )
    return unit_no


def next_unit_path():
    """取下一个待推单元（文件名升序 = 商品数优先级降序）。"""
    units = sorted(unit_dir().glob("unit_*.gz"))
    return units[0] if units else None


def push_next_unit(delete_after=True):
    """
    推送一个单元文件到 Redis。
    用 pushed 集合做去重：同一文件只会被推送一次（进程重启/重复调用都安全）。
    返回 (写入店铺数, 单元文件名)，没有待推文件时返回 (0, None)。
    """
    path = next_unit_path()
    if not path:
        return 0, None

    # 抢占式去重：只有第一次 SADD 成功才继续
    if not server_redis.sadd(pushed_key(), path.name):
        print(f"  {path.name} 已推送过，跳过")
        path.unlink()
        return 0, path.name

    try:
        rows = []
        with gzip.open(path, "rt", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))

        pipe = server_redis.pipeline(transaction=True)
        for row in rows:
            sid = row["shop_id"]
            shard = int(sid) % REDIS_HASH_SHARDS
            pipe.hset(redis_key(shard), sid, json.dumps(row["pids"], ensure_ascii=False))

        # 窗口不设过期：采不完就一直留着，直到被消费端删除
        pipe.hincrby(metric_key(), "pushed", len(rows))
        pipe.execute()
    except Exception:
        # 写入失败则撤销去重标记，下次重试
        server_redis.srem(pushed_key(), path.name)
        raise

    if delete_after:
        path.unlink()
    else:
        path.replace(done_dir() / path.name)

    return len(rows), path.name


def load_redis(loop=True, interval=None, max_count=None, min_count=None):
    """
    把窗口填到不低于 min_count，之后常驻监控：低于水位就继续推单元。
    每个单元 = REDIS_WINDOW_MAX 个店铺。已推过的单元（pushed 集合记录）会被跳过。
    """
    interval = interval or REDIS_LOOP_INTERVAL
    min_count = min_count or REDIS_WINDOW_MIN

    pending = len(list(unit_dir().glob("unit_*.gz")))
    if not pending:
        print("  没有待推单元，请先执行 build_units 或 action='split'")
        return

    print(f"  待推单元 {pending} 个，低水位 {min_count:,} 店")

    def fill():
        """连续推单元直到窗口 >= min_count 或单元耗尽；跳过陈旧单元不等待。"""
        while window_count() < min_count:
            n, name = push_next_unit()
            if n:
                print(f"  推送 {name}：{n:,} 店，窗口 {window_count():,}")
            elif name:
                # 已推送过的陈旧单元，push_next_unit 内部已打印并删除，立即试下一个
                continue
            else:
                print("  所有单元已推送完毕，窗口内店铺等待消费")
                return

    fill()
    if not loop:
        return

    while True:
        count = window_count()
        if count < min_count:
            fill()
        else:
            print(f"  当前 {count:,} 店 ≥ 水位，等待 {interval}s")
        time.sleep(interval)


def build_local(rebuild_db=True, loop=True, interval=None, window_min=None):
    """
    复用 E:\\csv 下已下载的原始 gz 分片，跳过 Athena 和 S3 下载。
    流程：(可选)重建 SQLite → 切分单元 → 推送并监控窗口。

    rebuild_db=True : 用现有原始分片重建 SQLite（分区数据变了时用）
    rebuild_db=False: 直接复用现有 SQLite（只想重新切分/推送时用）
    """
    raw_parts = sorted(p for p in CSV_DIR.glob("*.gz") if p.is_file())

    if rebuild_db:
        if raw_parts:
            print(f"[1/3] 用本地 {len(raw_parts)} 个原始分片重建 SQLite")
            build_local_db(raw_parts)
        elif LOCAL_DB.exists():
            print("[1/3] 无原始分片，复用现有 SQLite")
        else:
            raise RuntimeError(
                f"{CSV_DIR} 下没有 gz 分片，也没有现成的 {LOCAL_DB}，无法构建"
            )
    else:
        if not LOCAL_DB.exists():
            raise RuntimeError(f"未找到 {LOCAL_DB}，请先 rebuild_db=True")
        print("[1/3] 复用现有 SQLite")

    print("\n[2.txt/3] 切分单元文件（已存在则跳过）")
    units = build_units()

    print("\n[3/3] 推送并监控窗口")
    load_redis(loop=loop, interval=interval, min_count=window_min)
    return units


# ==================== S3 上传（可选） ====================


def upload_shop_files(session):
    """
    按 shop_id 有序扫描一次 SQLite 完成分组，再并发上传。
    分块读取而不是逐店查询，几十万店铺可省掉几十万次索引查询。
    """
    shop_count = sqlite3.connect(str(LOCAL_DB)).execute(
        "SELECT COUNT(DISTINCT shop_id) FROM products"
    ).fetchone()[0]
    print(f"  共 {shop_count:,} 个店铺待上传")

    s3 = session.client("s3")
    prefix = f"{CACHE_PREFIX}/{COUNTRY}/{PARTITION_DAY}"

    uploaded = 0
    failed = 0
    start = time.time()

    def upload_one(shop_id, pids):
        body = json.dumps(pids, ensure_ascii=False).encode("utf-8")
        key = f"{prefix}/{shop_id}.json"
        s3.put_object(
            Bucket=CACHE_BUCKET,
            Key=key,
            Body=body,
            ContentType="application/json",
        )

    conn = sqlite3.connect(str(LOCAL_DB))
    cur = conn.execute("SELECT shop_id, pid FROM products ORDER BY shop_id")

    pool = ThreadPoolExecutor(max_workers=UPLOAD_WORKERS)
    pending = deque()
    current_shop = None
    current_pids = []

    def drain(done_set):
        nonlocal uploaded, failed
        for future in done_set:
            try:
                future.result()
                uploaded += 1
            except Exception as e:
                failed += 1
                print(f"  上传失败：{e}")

    def progress():
        done = uploaded + failed
        if done % 5000 < UPLOAD_WORKERS or done == shop_count:
            elapsed = time.time() - start
            speed = done / elapsed if elapsed > 0 else 0
            print(f"  进度 {done:,}/{shop_count:,}（{speed:.0f} 个/秒）")

    def submit(shop_id, pids):
        if not pids:
            return
        pending.append(pool.submit(upload_one, shop_id, pids))
        # 队列达到上限时，等最早的一批完成，保持内存有界
        if len(pending) >= UPLOAD_WORKERS * 4:
            batch = [pending.popleft() for _ in range(UPLOAD_WORKERS)]
            drain(batch)
            progress()

    for shop_id, pid in cur:
        if shop_id != current_shop:
            if current_shop is not None:
                submit(current_shop, current_pids)
            current_shop = shop_id
            current_pids = []
        current_pids.append(pid)

    if current_shop is not None:
        submit(current_shop, current_pids)

    drain(list(pending))
    progress()

    pool.shutdown(wait=True)
    conn.close()

    # 上传 manifest 文件（店铺列表索引）
    manifest = {
        "country": COUNTRY,
        "partition_day": PARTITION_DAY,
        "shop_count": shop_count,
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    s3.put_object(
        Bucket=CACHE_BUCKET,
        Key=f"{prefix}/_manifest.json",
        Body=json.dumps(manifest, ensure_ascii=False).encode("utf-8"),
        ContentType="application/json",
    )

    print(f"  上传完成：成功 {uploaded:,}，失败 {failed}，耗时 {time.time() - start:.1f}s")
    print(f"  S3 路径：s3://{CACHE_BUCKET}/{prefix}/{{shop_id}}.json")
    return uploaded


# ==================== S3 查询接口 ====================


# ==================== 查询接口 ====================


def query_shop_from_redis(shop_id):
    """只读查询窗口内某个店铺的商品 pid，不删除。"""
    return peek_shop(str(shop_id))


def query_shop_from_s3(shop_id, session=None):
    """从 S3 缓存查询单个店铺的所有商品 pid。"""
    if session is None:
        session = create_session()
    s3 = session.client("s3")
    key = f"{CACHE_PREFIX}/{COUNTRY}/{PARTITION_DAY}/{shop_id}.json"
    try:
        resp = s3.get_object(Bucket=CACHE_BUCKET, Key=key)
        return json.loads(resp["Body"].read())
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchKey":
            return None
        raise


# ==================== 主流程 ====================


def build_cache(
    upload_s3=UPLOAD_S3,
    loop=True,
    interval=REDIS_LOOP_INTERVAL,
    window_max=REDIS_WINDOW_MAX,
    window_min=REDIS_WINDOW_MIN,
):
    session = create_session()

    select_sql = f"""
    SELECT pid, shop_id
    FROM kalo_data_shopee.dwd_shopee_product_detail_v2
    WHERE country = '{COUNTRY}'
      AND partition_day = '{PARTITION_DAY}'
      AND shop_id IN (
        SELECT shop_id
        FROM kalo_data_shopee.dwd_shopee_product_detail_v2
        WHERE country = '{COUNTRY}'
          AND partition_day = '{PARTITION_DAY}'
        GROUP BY shop_id
        HAVING COUNT(*) >= 50
      )
    """

    print("[1/4] UNLOAD 导出到 S3")
    print(select_sql.strip())
    unload_to_s3(session, select_sql, EXPORT_PREFIX)

    print("\n[2.txt/4] 下载分片到 E:\\csv")
    parts = download_parts(session, EXPORT_PREFIX)

    print("\n[3/5] 构建本地索引")
    total = build_local_db(parts)

    print("\n[4/5] 切分单元文件")
    units = build_units(parts)

    print("\n[5/5] 推送首个单元到窗口")
    n, name = push_next_unit()
    if n:
        print(f"  推送 {name}：{n:,} 店")

    if upload_s3:
        print("\n[可选] 上传到 S3")
        upload_shop_files(session)

    pending = len(list(unit_dir().glob("unit_*.gz")))
    print("\n" + "=" * 50)
    print("全部完成！")
    print(f"  商品总数：{total:,}")
    print(f"  单元文件：{units} 个，剩余待推 {pending} 个")
    print(f"  Redis 窗口：{window_count():,} 店")
    print(f"  Redis key：shop_products:{COUNTRY}:{PARTITION_DAY}:{{0..{REDIS_HASH_SHARDS - 1}}}")
    print("=" * 50)


def main(
    action="build",
    shop_id=None,
    window_max=REDIS_WINDOW_MAX,
    window_min=REDIS_WINDOW_MIN,
    loop=True,
    interval=REDIS_LOOP_INTERVAL,
    upload_s3=UPLOAD_S3,
):
    """
    action:
      "build"        —— Athena → S3 → SQLite → 切分单元 → 推送首个单元
      "local"        —— 复用 E:\\csv 已有原始分片：重建 SQLite → 切分 → 推送监控
      "local-resume" —— 复用现有 SQLite（不重建）→ 切分(已存在跳过) → 推送监控
      "split"        —— 用本地 SQLite 切分单元文件（unit_*.gz）
      "push"         —— 推送下一个单元文件到 Redis
      "redis"        —— 常驻监控，窗口店铺数低于 window_min 就推下一个单元
      "reset"        —— 清空 Redis 窗口（不动单元文件）
      "query"        —— 取走一个店铺（读 + 删）
      "peek"         —— 只读查询一个店铺
    """
    if action == "query":
        if not shop_id:
            raise ValueError("action='query' 需要提供 shop_id")
        pids = consume_shop(str(shop_id))
        if pids is None:
            print(f"店铺 {shop_id} 不在窗口内")
        else:
            print(f"店铺 {shop_id} 共 {len(pids)} 个商品")
            for pid in pids:
                print(pid)
        return pids

    if action == "peek":
        if not shop_id:
            raise ValueError("action='peek' 需要提供 shop_id")
        pids = peek_shop(str(shop_id))
        if pids is None:
            print(f"店铺 {shop_id} 不在窗口内")
        else:
            print(f"店铺 {shop_id} 共 {len(pids)} 个商品")
            for pid in pids:
                print(pid)
        return pids

    if action == "reset":
        clear_window()
        return None

    if action == "split":
        return build_units()

    if action == "local":
        # 复用 E:\csv 已有原始分片：重建 SQLite → 切分 → 推送监控
        return build_local(
            rebuild_db=True, loop=loop, interval=interval, window_min=window_min
        )

    if action == "local-resume":
        # 复用现有 SQLite（不重建）→ 切分(已存在则跳过) → 推送监控
        return build_local(
            rebuild_db=False, loop=loop, interval=interval, window_min=window_min
        )

    if action == "push":
        n, name = push_next_unit()
        print(f"推送 {name}：{n:,} 店，当前窗口 {window_count():,}")
        return n

    if action == "redis":
        return load_redis(
            loop=loop, interval=interval,
            max_count=window_max, min_count=window_min,
        )

    if action == "build":
        return build_cache(
            upload_s3=upload_s3, loop=loop, interval=interval,
            window_max=window_max, window_min=window_min,
        )

    raise ValueError(f"未知 action: {action!r}")


if __name__ == "__main__":
    #初始化
    main(action="build")

    #监控推任务
    # main(action="redis", window_min=200)
