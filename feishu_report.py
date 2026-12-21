import os
from datetime import datetime, timedelta, timezone

import requests
from account_pool_app import BANNED_KEY, rds

FEISHU_STATS_WEBHOOK = os.getenv(
    "FEISHU_STATS_WEBHOOK",
    "https://open.feishu.cn/open-apis/bot/v2/hook/0984713d-e296-40c6-96c4-2c90bb4d202f",
)
COUNTRIES = ("ID", "TH", "VN")
ACCOUNT_LIMIT = 5000
LOCK_KEY = "shopee:lock:feishu_rcmd_stats_10m"
PREV_DONE_PREFIX = "shopee:stats:rcmd_prev_done:"
TZ_MY = timezone(timedelta(hours=8))


def _decode(val) -> str:
    return val.decode("utf-8", "ignore") if isinstance(val, bytes) else str(val)


def _get_account_counts(cc: str) -> tuple[int, int]:
    pool_key = f"shopee:rcmd_cookie:{cc}"
    phones = [_decode(p) for p in rds.hkeys(pool_key)]
    total = len(phones)
    if total == 0:
        return 0, 0

    pipe = rds.pipeline(transaction=False)
    for p in phones:
        pipe.sismember(BANNED_KEY, p)
        pipe.exists(f"shopee:rcmd_lock:{cc}:{p}")
        pipe.exists(f"shopee:rcmd_sleep:{cc}:{p}")
        pipe.get(f"shopee:rcmd_count:{cc}:{p}")
    res = pipe.execute()

    avail = 0
    for i in range(total):
        banned, locked, sleeping, cnt_raw = res[i * 4 : (i + 1) * 4]
        cnt = int(cnt_raw or 0)
        if not banned and not locked and not sleeping and cnt < ACCOUNT_LIMIT:
            avail += 1
    return avail, total


def collect_10m_stats(update_baseline: bool = True) -> list[dict]:
    rows = []
    for cc in COUNTRIES:
        done_total = int(rds.scard(f"shopee:pt_done_shops:{cc}") or 0)
        pending = int(rds.scard(f"shopee:pt_tasks:{cc}") or 0)
        items_total = int(rds.get(f"shopee:pt_item_count:{cc}") or 0)
        avail_accounts, total_accounts = _get_account_counts(cc)

        prev_key = f"{PREV_DONE_PREFIX}{cc}"
        prev_raw = rds.get(prev_key)
        if prev_raw is None:
            delta_10m = 0
        else:
            prev_val = int(prev_raw)
            delta_10m = max(0, done_total - prev_val)

        if update_baseline:
            rds.set(prev_key, str(done_total))

        rows.append(
            {
                "country": cc,
                "shops_10m": delta_10m,
                "accounts": f"{avail_accounts}/{total_accounts}",
                "done_total": done_total,
                "pending": pending,
                "items_total": items_total,
            }
        )
    return rows


def build_feishu_card(rows: list[dict], window_minutes: int = 10) -> dict:
    now_str = datetime.now(TZ_MY).strftime("%Y-%m-%d %H:%M:%S")
    table_rows = [
        {
            "country": r["country"],
            "shops_10m": str(r["shops_10m"]),
            "accounts": r["accounts"],
            "done_total": f"{r['done_total']:,}",
            "pending": f"{r['pending']:,}",
            "items_total": f"{r['items_total']:,}",
        }
        for r in rows
    ]
    return {
        "msg_type": "interactive",
        "card": {
            "schema": "2.0",
            "config": {"wide_screen_mode": True},
            "header": {
                "template": "turquoise",
                "title": {
                    "tag": "plain_text",
                    "content": f"SHOPEE任务统计报告 --- 店铺采集（近{window_minutes}分钟）",
                },
            },
            "body": {
                "elements": [
                    {
                        "tag": "table",
                        "page_size": 10,
                        "row_height": "low",
                        "header_style": {
                            "text_align": "left",
                            "text_size": "normal",
                            "background_style": "grey",
                            "bold": True,
                        },
                        "columns": [
                            {"name": "country", "display_name": "Country", "width": "auto", "data_type": "text"},
                            {"name": "shops_10m", "display_name": "10分钟采集", "width": "auto", "data_type": "text"},
                            {"name": "accounts", "display_name": "可用账号", "width": "auto", "data_type": "text"},
                            {"name": "done_total", "display_name": "累计完成", "width": "auto", "data_type": "text"},
                            {"name": "pending", "display_name": "待采队列", "width": "auto", "data_type": "text"},
                            {"name": "items_total", "display_name": "累计商品", "width": "auto", "data_type": "text"},
                        ],
                        "rows": table_rows,
                    },
                    {
                        "tag": "markdown",
                        "content": f"统计时间：{now_str} (UTC+8)",
                    },
                ]
            },
        },
    }


def send_10m_report(use_cluster_lock: bool = True) -> dict:
    if use_cluster_lock:
        acquired = rds.set(LOCK_KEY, "1", nx=True, ex=540)
        if not acquired:
            return {"sent": False, "reason": "skipped_by_cluster_lock"}

    rows = collect_10m_stats(update_baseline=True)
    payload = build_feishu_card(rows, window_minutes=10)
    resp = requests.post(FEISHU_STATS_WEBHOOK, json=payload, timeout=10)
    resp.raise_for_status()
    return {"sent": True, "rows": rows, "feishu_resp": resp.json()}
