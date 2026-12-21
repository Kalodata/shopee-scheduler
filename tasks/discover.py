import json
import random
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import redis
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

PROXY_USER = "brd-customer-hl_c3e36c6d-zone-sg"
PROXY_PASS = "q7o62ktcgcmp"
PROXY_HOST = "brd.superproxy.io:44445"

PAGES_PER_WORKER = 100
ROTATE_EVERY = 10

url = "https://mall.shopee.co.id/api/v4/homepage/get_daily_discover"

BASE_HEADERS = {
  'User-Agent': 'okhttp/3.12.4 app_type=1 platform=native_android os_ver=36 appver=38037',
  'Accept-Encoding': 'gzip',
  'x-shopee-client-timezone': 'Asia/Shanghai',
  'shopee_http_dns_mode': '1',
  'cache-control': 'no-cache, no-store',
  'client-request-id': 'c8e0c989-6928-4cb3-ba78-9b85e034d94d.2315',
  'referer': 'https://mall.shopee.co.id/',
  'content-type': 'application/json; charset=utf-8',
  'af-ac-enc-sz-token': '74BLg5MEGJvyxG8htUWXpg==|MomnSYt6MD7awfo0SQNZq2AV9kao2lKLFZKirnonTUlUAeQ/D7WCCqslgLDDLM5w6rXVsvpRoXrrxYxYBLb2thlWeKDkI9zfgfb+tpxDi+EKjXFG|dc3h8zT/3lK/dfne|08|1',
}

ITEM_CARD_KEYS = [
    "centralised_item_card",
    "item_card",
    "ads_item_card",
    "centralised_ads_card",
    "top_product_card",
    "cheapest_product_card",
    "new_arrival_card",
    "price_drop_card",
    "flash_sale_card",
    "repurchase_card",
]

# ====== Redis 读取账号 ======
rds = redis.Redis(
    host="r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com",
    port=6379, db=0,
    password="r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^",
    decode_responses=True,
)

ACCOUNT_KEY = "xiapibuy:buy_account_pool"
# ACCOUNT_KEY = "shopee:test"

def load_accounts():
    all_data = rds.hgetall(ACCOUNT_KEY)
    accounts = []
    for phone, raw in all_data.items():
        try:
            acc = json.loads(raw)
            cookies = acc.get("cookies", {})
            if not cookies or not cookies.get("SPC_T_ID"):
                continue
            csrftoken = cookies.get("csrftoken", "")
            accounts.append({
                "phone": phone,
                "csrftoken": csrftoken,
                "cookies": cookies,
            })
        except Exception:
            continue
    return accounts

ACCOUNTS = load_accounts()
random.shuffle(ACCOUNTS)
CONCURRENT = 5
print(f"从 {ACCOUNT_KEY} 加载了 {len(ACCOUNTS)} 个账号, 并发: {CONCURRENT}")

if not ACCOUNTS:
    print("无可用账号，退出")
    exit(1)

# ====== 工具函数 ======

def _proxy(sid=None):
    if sid is None:
        sid = random.randint(100000, 9999999)
    p = f"http://{PROXY_USER}-session-{sid}:{PROXY_PASS}@{PROXY_HOST}"
    return {"http": p, "https": p}

def _build_headers(account):
    h = dict(BASE_HEADERS)
    h['x-csrftoken'] = account['csrftoken']
    return h

def _post_with_retry(payload, h, cookies, proxies, max_retry=3):
    for attempt in range(max_retry):
        try:
            # proxies = None
            resp = requests.post(url, headers=h, cookies=cookies, json=payload, proxies=proxies, verify=False, timeout=20)
            return resp.json()
        except Exception:
            if attempt < max_retry - 1:
                continue
    return None

def extract_itemids(feed):
    ids = set()
    for key in ITEM_CARD_KEYS:
        card = feed.get(key)
        if not card:
            continue
        iid = None
        if isinstance(card, dict):
            iid = card.get("item_data", {}).get("itemid")
            if not iid:
                iid = card.get("itemid")
            if not iid:
                iid = card.get("item_basic", {}).get("itemid")
        if iid:
            ids.add(iid)
    return ids

# ====== 共享状态 ======
all_item_ids = set()
lock = threading.Lock()

acc_index = 0
acc_lock = threading.Lock()

def _next_account():
    global acc_index
    with acc_lock:
        acc = ACCOUNTS[acc_index % len(ACCOUNTS)]
        acc_index += 1
        return acc

def _worker(worker_id):
    sid = random.randint(100000, 9999999)
    proxy = _proxy(sid)
    local_ids = set()
    success = 0
    fail = 0

    for i in range(PAGES_PER_WORKER):
        acc = _next_account()
        h = _build_headers(acc)
        cookies = acc['cookies']

        offset = i * 100
        payload = {
            "bundle": "daily_discover_main",
            "limit": 100,
            "experiment_toggle": False,
            "offset": offset,
        }

        if i > 0 and i % ROTATE_EVERY == 0:
            sid = random.randint(100000, 9999999)
            proxy = _proxy(sid)

        rdata = _post_with_retry(payload, h, cookies, proxy)
        if rdata is None:
            fail += 1
            sid = random.randint(100000, 9999999)
            proxy = _proxy(sid)
            continue

        feeds = rdata.get("data", {}).get("feeds", [])
        page_count = 0
        for feed in feeds:
            ids = extract_itemids(feed)
            local_ids.update(ids)
            page_count += 1
        success += 1

        with lock:
            before = len(all_item_ids)
            all_item_ids.update(local_ids)
            print(f"[W{worker_id} {acc['phone'][-4:]}] 第{i+1}/{PAGES_PER_WORKER}页 offset={offset} 本页{page_count}条 | 去重总数: {len(all_item_ids)} (+{len(all_item_ids)-before})")

    with lock:
        all_item_ids.update(local_ids)
    return success, fail, len(local_ids)


print(f"===== 启动 {CONCURRENT} 并发 x {PAGES_PER_WORKER} 页 = {CONCURRENT * PAGES_PER_WORKER} 次请求 =====\n")

with ThreadPoolExecutor(max_workers=CONCURRENT) as executor:
    futures = {executor.submit(_worker, w): w for w in range(CONCURRENT)}
    results = []
    for f in as_completed(futures):
        wid = futures[f]
        s, fail, local = f.result()
        results.append((wid, s, fail, local))
        print(f"[W{wid}] 完成: 成功{s}次 失败{fail}次 本worker去重{local}条")

print(f"\n===== 全部完成 =====")
print(f"去重后共 {len(all_item_ids)} 个不同商品")
