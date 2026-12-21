# -*- coding: utf-8 -*-
"""签名探测：用一个账号连续打 rcmd_items，观察第几页开始返回 90309999

用法:
  python tasks\test_sign_probe.py 14554231847
  python tasks\test_sign_probe.py 14554231847 200 30     # 指定 shop_id、最大页数
"""
import base64
import json
import random
import sys
import time
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from account_pool_app import rds
from tasks.rcmd_items_collector_algo import API_BASE, API_TOKEN, PAGE_LIMIT

ACCOUNT_KEY = "shopee:app_cookies:ID"


def load_acc(phone):
    raw = rds.hget(ACCOUNT_KEY, phone)
    if not raw:
        raise SystemExit(f"账号 {phone} 不在 {ACCOUNT_KEY}")
    return json.loads(raw)


def main():
    phone = sys.argv[1]
    shop_id = sys.argv[2] if len(sys.argv) > 2 else "131618408"
    max_pages = int(sys.argv[3]) if len(sys.argv) > 3 else 100

    acc = load_acc(phone)
    cookies = acc["cookies"]
    print(f"账号 {phone}  domain={acc.get('domain')}  cookies={len(cookies)}")

    t0 = time.time()
    for page in range(max_pages):
        offset = page * PAGE_LIMIT
        t = time.time()
        try:
            resp = requests.post(
                f"{API_BASE}/rcmd_items",
                params={"shop_id": shop_id, "offset": offset, "limit": PAGE_LIMIT,
                        "country": "ID", "sort_type": 1, "upload_s3": "false"},
                headers={"Authorization": API_TOKEN, "Content-Type": "application/json"},
                json=cookies, timeout=30,
            )
            body = resp.json()
        except Exception as e:
            print(f"[{page}] HTTP异常: {e}")
            break
        dt = time.time() - t

        data = body.get("data", {})
        res = data.get("response", {}) if isinstance(data, dict) else {}

        if res.get("6"):
            ac = res["6"].get("0", "")
            print(f"[{page}] 验证码(应重新过验证) tracking=...{ac[-12:]}  {dt:.2f}s  (脚本不自动解题)")
            break
        if "90309999" in json.dumps(res)[:4000]:
            print(f"[{page}] >>> 签名被拒 90309999  offset={offset}  {dt:.2f}s  累计耗时{time.time()-t0:.0f}s")
            print(json.dumps(res, ensure_ascii=False)[:800])
            break
        if res.get("error"):
            print(f"[{page}] 接口error={res.get('error')} msg={res.get('error_msg')}  {dt:.2f}s")
            continue

        inner = res.get("data") or {}
        n = data.get("item_cards_len", 0)
        total = inner.get("total") or data.get("total")
        print(f"[{page}] OK 条数={n} 累计至/{total} no_more={inner.get('no_more')}  {dt:.2f}s")

        if inner.get("no_more") or (total and offset + PAGE_LIMIT >= total):
            print("店铺采集完成，换下一个 shop_id 继续测")
            break
        time.sleep(random.uniform(0.3, 0.8))


if __name__ == "__main__":
    main()
