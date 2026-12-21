"""
Athena → Redis：dim_shopee_scraper_product_list（grade A/S/B 商品）

流程（对齐 查app用shop和商品数据.py）：
  1. UNLOAD 把查询结果直接写成 S3 上的 gzip CSV 分片
  2. 下载分片到 E:\csv
  3. 流式解压写入本地 SQLite（内存友好）
  4. 单次有序扫描 SQLite，按 shop_id 分片批量写入 Redis 窗口
  5. 常驻监控：窗口低于水位就推下一个单元文件

Redis 结构：
  key   = shop_products_week:{COUNTRY}:{PARTITION_DAY}:{shop_id % 64}
  field = shop_id
  value = ["pid1", "pid2", ...]

用法（在文件底部 __main__ 里改参数，或直接调用 main(...)）：
  main(action="build")                                        # 初始化（自动取最新分区）
  main(action="build", country="id", data_date="20261109")    # 指定分区初始化
  main(action="redis", window_min=200)                        # 监控推任务（常驻）
  main(action="query", shop_id="12345")                       # 取走一个店铺（读 + 删）
  main(action="peek", shop_id="12345")                        # 只读查一个店铺
  main(action="stats", country="id", data_date="20261109", limit=10)  # 只统计，不下载
"""

import csv
import gzip
import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import boto3
import redis


# ==================== Redis 配置 ====================

REMOTE_HOST = "r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com"
REMOTE_PORT = 6379
REMOTE_DB = 0
REMOTE_PASSWORD = "r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^"
server_redis = redis.Redis(
    host=REMOTE_HOST, port=REMOTE_PORT, db=REMOTE_DB,
    password=REMOTE_PASSWORD, decode_responses=True,
)

# ==================== AWS 配置 ====================

AWS_REGION = "ap-southeast-1"
ATHENA_CATALOG = "AwsDataCatalog"
ATHENA_DATABASE = "kalo_data_shopee"
ATHENA_WORKGROUP = "local_query"

CACHE_BUCKET = "kalowave.athena"

# ==================== 查询配置 ====================

COUNTRY = "id"
PARTITION_DAY = "20261109"   # 已知最新分区；main() 默认 latest 自动探测，此值作 fallback

TABLE = "kalo_data_shopee.dim_shopee_scraper_product_list"

# ==================== 本地路径（与 shop_products 隔离） ====================

LOCAL_DIR = Path(__file__).resolve().parent / "scraper_cache"
LOCAL_DB = LOCAL_DIR / "scraper_products.db"

CSV_DIR = Path(r"E:\csv")

# Redis key 前缀：shop_products_week（区别于 shop_products）
REDIS_KEY_PREFIX = "shop_products_week"

POLL_INTERVAL = 1
DB_BATCH_SIZE = 50000
DOWNLOAD_WORKERS = 8

# ==================== Redis 窗口配置 ====================

REDIS_HASH_SHARDS = 64        # 按 shop_id % N 拆分，避免单个 bigkey
REDIS_WINDOW_MAX = 2000       # 窗口最多缓存的店铺数
REDIS_WINDOW_MIN = 200        # 低于此数就补充到上限
REDIS_LOOP_INTERVAL = 60      # 监控间隔（秒）


# ==================== AWS 客户端 ====================


def create_session():
    return boto3.Session(region_name=AWS_REGION)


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

    while True:
        result = athena.get_query_execution(QueryExecutionId=qid)
        status = result["QueryExecution"]["Status"]
        state = status["State"]

        if state == "SUCCEEDED":
            return qid

        if state in ("FAILED", "CANCELLED"):
            reason = status.get("StateChangeReason", "未知错误")
            raise RuntimeError(f"Athena 查询 {state}：{reason}")

        print(f"  状态：{state}，等待中...")
        time.sleep(POLL_INTERVAL)


def fetch_results(athena, qid):
    """用 get_query_results 取回全部结果行，返回 (表头, 数据行列表)。"""
    header = None
    rows = []
    token = None
    while True:
        kwargs = {"QueryExecutionId": qid, "MaxResults": 1000}
        if token:
            kwargs["NextToken"] = token
        resp = athena.get_query_results(**kwargs)
        result_rows = resp["ResultSet"]["Rows"]

        for row in result_rows:
            values = [field.get("VarCharValue", "") for field in row["Data"]]
            if header is None:
                header = values
                continue
            rows.append(values)

        token = resp.get("NextToken")
        if not token:
            break
    return header, rows


def get_latest_partition(athena, country):
    sql = f"""
        SELECT MAX(partition_day) AS latest_partition
        FROM {TABLE}
        WHERE country = '{country}'
    """
    print("  查询最新分区...")
    qid = run_query(athena, sql)
    _, rows = fetch_results(athena, qid)
    return rows[0][0] if rows else None


# ==================== 步骤 1：Athena UNLOAD 导出 ====================


def build_select_sql(country, data_date):
    return f"""
SELECT pid, shop_id
FROM {TABLE}
WHERE country = '{country}'
  AND partition_day = '{data_date}'
  AND product_grade IN ('A','S')
"""

#     return f"""
# SELECT pid, shop_id
# FROM {TABLE}
# WHERE country = '{country}'
#   AND partition_day = '{data_date}'
#   AND product_grade IN ('A','S','B')
# """


def unload_to_s3(session, select_sql, export_prefix):
    """用 UNLOAD 把结果直接写成 S3 上的 gzip CSV 分片。

    不删除旧分片：每次运行必须传入「唯一前缀」（见 build_cache），
    这样每个前缀只有本次的结果，天然不会混入脏数据。
    """
    athena = session.client("athena")
    export_uri = f"s3://{CACHE_BUCKET}/{export_prefix}"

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


# ==================== 步骤 2：下载分片 ====================


def download_parts(session, export_prefix):
    """列出导出前缀下的所有 .gz 分片并下载到 E:\\csv。"""
    s3 = session.client("s3")
    all_keys = []
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=CACHE_BUCKET, Prefix=export_prefix):
        for obj in page.get("Contents", []):
            all_keys.append(obj["Key"])

    if not all_keys:
        raise RuntimeError(
            f"{export_prefix} 下没有任何导出文件：\n"
            f"    说明该查询返回 0 行（该 country/partition_day/product_grade 下无数据），\n"
            f"    UNLOAD 对空结果不产生分片，这不是下载失败。\n"
            f"    请先用 stats 核对该分区是否真的有数据，或换正确的分区/国家。"
        )

    keys = [k for k in all_keys if k.endswith(".gz")]
    if not keys:
        sample = "、".join(all_keys[:5])
        raise RuntimeError(
            f"导出目录下没有 .gz 分片，实际文件形如：{sample}\n"
            f"    可能是 UNLOAD 的命名/压缩与预期不符，请检查。"
        )

    CSV_DIR.mkdir(parents=True, exist_ok=True)
    print(f"  共 {len(keys)} 个分片")

    start = time.time()

    def download_one(key):
        local = CSV_DIR / Path(key).name
        s3.download_file(CACHE_BUCKET, key, str(local))
        return local, local.stat().st_size

    parts = []
    with ThreadPoolExecutor(max_workers=DOWNLOAD_WORKERS) as pool:
        futures = [pool.submit(download_one, k) for k in keys]
        for i, future in enumerate(as_completed(futures), 1):
            local, _ = future.result()
            parts.append(local)
            if i % 20 == 0 or i == len(keys):
                print(f"  下载进度 {i}/{len(keys)}")

    total_mb = sum(p.stat().st_size for p in parts) / 1024 / 1024
    print(f"  下载完成：{total_mb:.1f} MB（压缩），耗时 {time.time() - start:.1f}s")
    return sorted(parts)


# ==================== 步骤 3：分片 → SQLite ====================


def build_local_db(part_files):
    """逐块解压 gzip CSV 分片写入 SQLite。分片无表头，列序固定为 pid, shop_id。"""
    if LOCAL_DB.exists():
        LOCAL_DB.unlink()

    LOCAL_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(LOCAL_DB))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA cache_size=-256000")
    conn.execute("CREATE TABLE products (shop_id TEXT NOT NULL, pid TEXT NOT NULL)")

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
                    conn.executemany("INSERT INTO products VALUES (?, ?)", batch)
                    conn.commit()
                    total += len(batch)
                    batch.clear()

        print(f"  分片 {part_no}/{len(part_files)}：{part_rows:,} 条，累计 {total + len(batch):,} 条")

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


# ==================== 步骤 4：切分单元 → 推 Redis 窗口 ====================
#
# 数据流：
#   E:\csv\*.gz（Athena UNLOAD 原始分片）
#     ↓ build_units() 按商品数排序、切分成单元文件
#   E:\csv\scraper_units\unit_000001.gz …（每单元最多 REDIS_WINDOW_MAX 个店铺）
#     ↓ push_next_unit() 推入 Redis，成功后删除
#   Redis 窗口（消费端 consume_shop 取走）
#
# 单元文件是唯一的进度记录：文件还在 = 没推过，文件没了 = 已推过。
# 进程重启后自动从剩下的文件继续，不需要额外游标。


def redis_key(shard, day=None):
    return f"{REDIS_KEY_PREFIX}:{COUNTRY}:{day or PARTITION_DAY}:{shard}"


def metric_key(day):
    return f"{REDIS_KEY_PREFIX}:meta:{COUNTRY}:{day}"


def pushed_key(day):
    """已推送过的单元文件名，防止异常重跑时重复推送。不带 TTL。"""
    return f"{REDIS_KEY_PREFIX}:pushed:{COUNTRY}:{day}"


def unit_dir():
    return CSV_DIR / "scraper_units"


def done_dir():
    return CSV_DIR / "scraper_done"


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
    key = redis_key(shard, PARTITION_DAY)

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
    raw = server_redis.hget(redis_key(shard, PARTITION_DAY), shop_id)
    return json.loads(raw) if raw else None


def window_count():
    """窗口内当前店铺数。"""
    pipe = server_redis.pipeline(transaction=False)
    for shard in range(REDIS_HASH_SHARDS):
        pipe.hlen(redis_key(shard, PARTITION_DAY))
    return sum(pipe.execute())


def clear_window():
    """清空窗口。不碰单元文件，重启后仍可继续推送。"""
    server_redis.delete(*[redis_key(s, PARTITION_DAY) for s in range(REDIS_HASH_SHARDS)])
    print("  已清空 Redis 窗口")


def build_units(max_shops=None):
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
        chunk = order[start_idx:start_idx + size]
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
    if not server_redis.sadd(pushed_key(PARTITION_DAY), path.name):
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
            pipe.hset(redis_key(shard, PARTITION_DAY), sid, json.dumps(row["pids"], ensure_ascii=False))

        # 窗口不设过期：采不完就一直留着，直到被消费端删除
        pipe.hincrby(metric_key(PARTITION_DAY), "pushed", len(rows))
        pipe.execute()
    except Exception:
        # 写入失败则撤销去重标记，下次重试
        server_redis.srem(pushed_key(PARTITION_DAY), path.name)
        raise

    if delete_after:
        path.unlink()
    else:
        path.replace(done_dir() / path.name)

    return len(rows), path.name


def load_redis(loop=True, interval=None, min_count=None):
    """
    把窗口填到不低于 min_count，之后常驻监控：低于水位就继续推单元。
    每个单元 = REDIS_WINDOW_MAX 个店铺。已推过的单元（pushed 集合记录）会被跳过。
    """
    interval = interval or REDIS_LOOP_INTERVAL
    min_count = min_count or REDIS_WINDOW_MIN

    pending = len(list(unit_dir().glob("unit_*.gz")))
    if not pending:
        print("  没有待推单元，请先执行初始化（默认 action）或 action='split'")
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
    rebuild_db=True : 用现有原始分片重建 SQLite
    rebuild_db=False: 直接复用现有 SQLite
    """
    raw_parts = sorted(p for p in CSV_DIR.glob("*.gz") if p.is_file())

    if rebuild_db:
        if raw_parts:
            print(f"[1/3] 用本地 {len(raw_parts)} 个原始分片重建 SQLite")
            build_local_db(raw_parts)
        elif LOCAL_DB.exists():
            print("[1/3] 无原始分片，复用现有 SQLite")
        else:
            raise RuntimeError(f"{CSV_DIR} 下没有 gz 分片，也没有现成的 {LOCAL_DB}，无法构建")
    else:
        if not LOCAL_DB.exists():
            raise RuntimeError(f"未找到 {LOCAL_DB}，请先 rebuild_db=True")
        print("[1/3] 复用现有 SQLite")

    print("\n[2/3] 切分单元文件（已存在则跳过）")
    build_units()

    print("\n[3/3] 推送并监控窗口")
    load_redis(loop=loop, interval=interval, min_count=window_min)


# ==================== 主流程：初始化 ====================


def build_cache(country, data_date):
    session = create_session()
    # 每次运行用唯一子目录，无需删除旧分片也不会混入脏数据
    run_id = time.strftime("%Y%m%d_%H%M%S")
    export_prefix = f"scraper_products_export/{country}/{data_date}/{run_id}"
    select_sql = build_select_sql(country, data_date)

    print("[1/4] UNLOAD 导出到 S3")
    print(select_sql.strip())
    unload_to_s3(session, select_sql, export_prefix)

    print("\n[2/4] 下载分片到 E:\\csv")
    parts = download_parts(session, export_prefix)

    print("\n[3/4] 构建本地索引")
    total = build_local_db(parts)

    print("\n[4/4] 切分单元文件")
    units = build_units()

    pending = len(list(unit_dir().glob("unit_*.gz")))
    print("\n" + "=" * 50)
    print("初始化完成！")
    print(f"  商品总数：{total:,}")
    print(f"  单元文件：{units} 个，剩余待推 {pending} 个")
    print(f"  Redis key：shop_products_week:{country}:{data_date}:{{0..{REDIS_HASH_SHARDS - 1}}}")
    print("  下一步：python 查询dim_shopee_scraper_product_list.py redis   # 监控推任务")
    print("=" * 50)
    return units


# ==================== 只统计，不下载 ====================


def stats(country, data_date, limit=10):
    session = create_session()
    athena = session.client("athena")
    where = (
        f"country = '{country}' "
        f"AND partition_day = '{data_date}' "
        f"AND product_grade IN ('A','S','B')"
    )

    print("[1/2] 统计数量")
    count_sql = f"""
        SELECT
            COUNT(*) AS total_rows,
            COUNT(DISTINCT pid) AS distinct_pid,
            COUNT(DISTINCT shop_id) AS distinct_shop_id
        FROM {TABLE}
        WHERE {where}
    """
    qid = run_query(athena, count_sql)
    _, rows = fetch_results(athena, qid)
    total, distinct_pid, distinct_shop = rows[0]

    print("[2/2] 取样例")
    sample_sql = f"""
        SELECT pid, shop_id
        FROM {TABLE}
        WHERE {where}
        LIMIT {int(limit)}
    """
    qid = run_query(athena, sample_sql)
    header, sample_rows = fetch_results(athena, qid)

    print("\n" + "=" * 60)
    print(f"country={country}  partition_day={data_date}  product_grade IN ('A','S','B')")
    print("=" * 60)
    print(f"总行数:          {total}")
    print(f"distinct pid:    {distinct_pid}")
    print(f"distinct shop_id:{distinct_shop}")
    print(f"\n样例（前 {len(sample_rows)} 行）：")
    if header:
        print("  " + "  |  ".join(header))
    for row in sample_rows:
        print("  " + "  |  ".join(row))
    if not sample_rows:
        print("  （无数据）")
    return total, distinct_pid, distinct_shop


# ==================== 入口 ====================


def main(
    action="build",
    country=None,
    data_date="latest",
    shop_id=None,
    limit=10,
    window_min=REDIS_WINDOW_MIN,
):
    """
    action:
      "build"        —— Athena → S3 → SQLite → 切分单元（初始化）
      "redis"        —— 常驻监控，窗口低于 window_min 就推下一个单元
      "local"        —— 复用 E:\\csv 已有原始分片：重建 SQLite → 切分 → 推送监控
      "local-resume" —— 复用现有 SQLite（不重建）→ 切分(已存在跳过) → 推送监控
      "split"        —— 用本地 SQLite 切分单元文件
      "push"         —— 推送下一个单元文件到 Redis
      "query"        —— 取走一个店铺（读 + 删）
      "peek"         —— 只读查询一个店铺
      "reset"        —— 清空 Redis 窗口（不动单元文件）
      "stats"        —— 只统计数量和样例，不下载
    """
    global COUNTRY, PARTITION_DAY

    if country:
        COUNTRY = country

    # 解析分区：latest 自动探测，否则用传入值
    if data_date in (None, "", "latest"):
        athena = create_session().client("athena")
        data_date = get_latest_partition(athena, COUNTRY)
        if not data_date:
            print(f"  未找到 country={COUNTRY} 的分区数据")
            return None
        print(f"  最新分区: {data_date}")
    PARTITION_DAY = data_date
    # 记录当前激活分区，供消费端(2.py)读取，保证生产/消费同一天取数
    server_redis.set(f"{REDIS_KEY_PREFIX}:active:{COUNTRY}", PARTITION_DAY)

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

    if action == "push":
        n, name = push_next_unit()
        print(f"推送 {name}：{n:,} 店，当前窗口 {window_count():,}")
        return n

    if action == "stats":
        return stats(COUNTRY, PARTITION_DAY, limit)

    if action == "local":
        return build_local(rebuild_db=True, loop=True, window_min=window_min)

    if action == "local-resume":
        return build_local(rebuild_db=False, loop=True, window_min=window_min)

    if action == "redis":
        return load_redis(loop=True, min_count=window_min)

    if action == "build":
        return build_cache(COUNTRY, PARTITION_DAY)

    raise ValueError(f"未知 action: {action!r}")


if __name__ == "__main__":
    # 初始化（自动取最新分区）
    # main(action="build")

    # 指定国家和日期初始化
    # main(action="build", country="id")
    # main(action="build", country="id", data_date="20261109")

    # 监控推任务
    main(action="redis", window_min=200)

    # 只统计数量和样例
    # main(action="stats", country="id", data_date="20261109", limit=10)

    # 查店铺（取走 / 只读）
    # main(action="query", shop_id="12345")
    # main(action="peek", shop_id="12345")
