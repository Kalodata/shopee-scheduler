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

ITEM_LIST_CONFIG = (
    ("ID", "shopee:shop_queue", "shopee:shop_processing_api", "shopee:shop_processing_id_direct", "shopee:cookies:ID_APP_ITEM_LIST", 500, "shopee:cookies:ID_DIRECT_ITEM_LIST", 600),
    ("TH", "shopee:shop_queue_th", "shopee:shop_processing_th_api", "shopee:shop_processing_th_direct", "shopee:cookies:TH_APP_ITEM_LIST", 500, "shopee:cookies:TH_DIRECT_ITEM_LIST", 500),
    ("VN", "shopee:shop_queue_vn", "shopee:shop_processing_vn_api", "shopee:shop_processing_vn_direct", "shopee:cookies:VN_APP_ITEM_LIST", 500, "shopee:cookies:VN_DIRECT_ITEM_LIST", 650),
    ("BR", "shopee:shop_queue_br", "shopee:shop_processing_br_api", "shopee:shop_processing_br_direct", "shopee:cookies:BR_APP_ITEM_LIST", 800, "shopee:cookies:BR_DIRECT_ITEM_LIST", 400),
)
IL_LOCK_KEY = "shopee:lock:feishu_il_stats_10m"
IL_PREV_QUEUE_PREFIX = "shopee:stats:il_prev_queue:"
ITEM_CARD_LEGACY_LOCK_KEY = "shopee:lock:feishu_item_card_stats_10m"
ITEM_CARD_LOCK_KEY = "shopee:lock:feishu_item_card_stats_10m_v2"
ITEM_CARD_PREV_ITEMS_PREFIX = "shopee:stats:item_card_prev_items:"
TZ_MY = timezone(timedelta(hours=8))


def _decode(val) -> str:
    return val.decode("utf-8", "ignore") if isinstance(val, bytes) else str(val)


def _get_pool_counts(pool_key: str, lock_key: str, sleep_prefix: str, cnt_prefix: str, limit: int) -> tuple[int, int]:
    phones = [_decode(p) for p in rds.hkeys(pool_key)]
    total = len(phones)
    if total == 0:
        return 0, 0

    locked_set = {_decode(x) for x in rds.smembers(lock_key)}
    banned_set = {_decode(x) for x in rds.smembers(BANNED_KEY)}

    pipe = rds.pipeline(transaction=False)
    for p in phones:
        pipe.exists(f"{sleep_prefix}{p}")
        pipe.get(f"{cnt_prefix}{p}")
    res = pipe.execute()

    avail = 0
    for i, p in enumerate(phones):
        sleeping, cnt_raw = res[i * 2 : (i + 1) * 2]
        cnt = int(cnt_raw or 0)
        if p not in banned_set and p not in locked_set and not sleeping and cnt < limit:
            avail += 1
    return avail, total


def _get_account_counts(cc: str) -> tuple[int, int]:
    return _get_pool_counts(
        f"shopee:rcmd_cookie:{cc}",
        f"shopee:rcmd_lock:{cc}",
        f"shopee:rcmd_sleep:{cc}:",
        f"shopee:rcmd_count:{cc}:",
        ACCOUNT_LIMIT,
    )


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


def collect_item_list_10m_stats(update_baseline: bool = True) -> list[dict]:
    rows = []
    for cc, queue_key, proc_api_key, proc_direct_key, app_pool_key, app_limit, direct_pool_key, direct_limit in ITEM_LIST_CONFIG:
        queue_now = int(rds.llen(queue_key) or 0)
        processing = int(rds.llen(proc_api_key) or 0) + int(rds.llen(proc_direct_key) or 0)
        app_avail, app_total = _get_pool_counts(
            app_pool_key,
            f"shopee:lock:{cc}",
            f"shopee:sleep:{cc}:",
            f"shopee:count:{cc}:",
            app_limit,
        )
        direct_avail, direct_total = _get_pool_counts(
            direct_pool_key,
            f"shopee:lock:{cc}_DIRECT",
            f"shopee:sleep:{cc}_DIRECT:",
            f"shopee:count:{cc}_DIRECT:",
            direct_limit,
        )

        prev_key = f"{IL_PREV_QUEUE_PREFIX}{cc}"
        prev_raw = rds.get(prev_key)
        if prev_raw is None:
            consumed_10m = 0
        else:
            prev_val = int(prev_raw)
            consumed_10m = max(0, prev_val - queue_now)

        if update_baseline:
            rds.set(prev_key, str(queue_now))

        rows.append(
            {
                "country": cc,
                "consumed_10m": consumed_10m,
                "app_accounts": f"{app_avail}/{app_total}",
                "direct_accounts": f"{direct_avail}/{direct_total}",
                "processing": processing,
                "pending": queue_now,
            }
        )
    return rows


def build_item_list_feishu_card(rows: list[dict], window_minutes: int = 10) -> dict:
    now_str = datetime.now(TZ_MY).strftime("%Y-%m-%d %H:%M:%S")
    table_rows = [
        {
            "country": r["country"],
            "consumed_10m": str(r["consumed_10m"]),
            "app_accounts": r["app_accounts"],
            "direct_accounts": r["direct_accounts"],
            "processing": str(r["processing"]),
            "pending": f"{r['pending']:,}",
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
                    "content": f"SHOPEE任务统计报告 --- ITEMS/LIST采集（近{window_minutes}分钟）",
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
                            {"name": "consumed_10m", "display_name": "10分钟消耗", "width": "auto", "data_type": "text"},
                            {"name": "app_accounts", "display_name": "绑IP账号", "width": "auto", "data_type": "text"},
                            {"name": "direct_accounts", "display_name": "直连账号", "width": "auto", "data_type": "text"},
                            {"name": "processing", "display_name": "处理中", "width": "auto", "data_type": "text"},
                            {"name": "pending", "display_name": "待采队列", "width": "auto", "data_type": "text"},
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


def send_item_list_10m_report(use_cluster_lock: bool = True) -> dict:
    if use_cluster_lock:
        acquired = rds.set(IL_LOCK_KEY, "1", nx=True, ex=540)
        if not acquired:
            return {"sent": False, "reason": "skipped_by_cluster_lock"}

    rows = collect_item_list_10m_stats(update_baseline=True)
    payload = build_item_list_feishu_card(rows, window_minutes=10)
    resp = requests.post(FEISHU_STATS_WEBHOOK, json=payload, timeout=10)
    resp.raise_for_status()
    return {"sent": True, "rows": rows, "feishu_resp": resp.json()}


def _infer_item_card_cc(ak: str, raw_val: str) -> str:
    if ":" in ak:
        pfx = ak.split(":", 1)[0].strip().upper()
        if pfx in ("ID", "TH", "VN", "BR", "MY", "PH", "SG", "TW"):
            return pfx
    try:
        import json as _json
        obj = _json.loads(raw_val)
        c = str(obj.get("country") or "").strip().upper()
        if c:
            return c
        dom = str(obj.get("host") or obj.get("domain") or "").lower()
        for cc, suffix in (("ID", "shopee.co.id"), ("TH", "shopee.co.th"), ("VN", "shopee.vn"), ("BR", "shopee.com.br")):
            if suffix in dom:
                return cc
    except Exception:
        pass
    return ""


def collect_item_card_10m_stats(update_baseline: bool = True) -> list[dict]:
    all_raw = rds.hgetall("shopee:item_card_cookies")
    by_cc_accts: dict[str, list[str]] = {c: [] for c in COUNTRIES}
    for k, v in all_raw.items():
        ks = _decode(k)
        c = _infer_item_card_cc(ks, _decode(v))
        if c in by_cc_accts:
            by_cc_accts[c].append(ks)

    rows = []
    for cc in COUNTRIES:
        cc_l = cc.lower()
        base = f"shopee:item_card:{cc_l}"
        total_batches = int(rds.get(f"{base}:total_batches") or 0)
        done_batches = int(rds.bitcount(f"{base}:done_bmp") or 0)
        stats = rds.hgetall(f"{base}:stats") or {}
        ok_items = int(stats.get("ok_items") or 0)
        dead_items = int(stats.get("dead_items") or 0)
        done_shops = int(stats.get("done_shops") or 0)
        total_shops = int(stats.get("total_shops") or 0)
        pending_shops = max(0, total_shops - done_shops)

        cc_accts = by_cc_accts.get(cc, [])
        total_accounts = len(cc_accts)
        if total_accounts > 0:
            pipe = rds.pipeline(transaction=False)
            for ak in cc_accts:
                pipe.exists(f"shopee:item_card:sleep:{cc}:{ak}")
            sleep_flags = pipe.execute()
            avail_accounts = sum(1 for fl in sleep_flags if not fl)
        else:
            avail_accounts = 0

        prev_key = f"{ITEM_CARD_PREV_ITEMS_PREFIX}{cc}"
        prev_raw = rds.get(prev_key)
        delta_10m = 0 if prev_raw is None else max(0, ok_items - int(prev_raw))
        if update_baseline:
            rds.set(prev_key, str(ok_items))

        pct = (done_shops * 100.0 / total_shops) if total_shops > 0 else ((done_batches * 100.0 / total_batches) if total_batches > 0 else 0.0)
        rows.append(
            {
                "country": cc,
                "items_10m": delta_10m,
                "accounts": f"{avail_accounts}/{total_accounts}",
                "done_shops": done_shops,
                "pending_shops": pending_shops,
                "total_shops": total_shops,
                "items_total": ok_items,
                "dead_items": dead_items,
                "done_batches": done_batches,
                "total_batches": total_batches,
                "pct": pct,
            }
        )
    return rows


def build_item_card_feishu_card(rows: list[dict], window_minutes: int = 10) -> dict:
    now_str = datetime.now(TZ_MY).strftime("%Y-%m-%d %H:%M:%S")
    table_rows = [
        {
            "country": r["country"],
            "items_10m": f"{r['items_10m']:,}",
            "accounts": r["accounts"],
            "done_shops": f"{r['done_shops']:,}",
            "pending_shops": f"{r['pending_shops']:,}",
            "items_total": f"{r['items_total']:,}",
            "dead_items": f"{r['dead_items']:,}",
        }
        for r in rows
    ]
    progress_rows = [
        {
            "country": r["country"],
            "pct": f"{r['pct']:.1f}%",
            "shop_prog": f"{r['done_shops']:,} / {r['total_shops']:,}",
            "batch_prog": f"{r['done_batches']:,} / {r['total_batches']:,}",
        }
        for r in rows
        if r["total_shops"] > 0 or r["total_batches"] > 0
    ]
    elements = [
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
                {"name": "items_10m", "display_name": "10分钟采集", "width": "auto", "data_type": "text"},
                {"name": "accounts", "display_name": "可用账号", "width": "auto", "data_type": "text"},
                {"name": "done_shops", "display_name": "累计完成店铺", "width": "auto", "data_type": "text"},
                {"name": "pending_shops", "display_name": "待采队列", "width": "auto", "data_type": "text"},
                {"name": "items_total", "display_name": "累计商品", "width": "auto", "data_type": "text"},
                {"name": "dead_items", "display_name": "失效记录", "width": "auto", "data_type": "text"},
            ],
            "rows": table_rows,
        }
    ]
    if progress_rows:
        elements.append({"tag": "markdown", "content": "**采集进度**"})
        elements.append(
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
                    {"name": "pct", "display_name": "完成度", "width": "auto", "data_type": "text"},
                    {"name": "shop_prog", "display_name": "店铺进度", "width": "auto", "data_type": "text"},
                    {"name": "batch_prog", "display_name": "批次进度", "width": "auto", "data_type": "text"},
                ],
                "rows": progress_rows,
            }
        )
    elements.append({"tag": "markdown", "content": f"统计时间：{now_str} (UTC+8)"})
    return {
        "msg_type": "interactive",
        "card": {
            "schema": "2.0",
            "config": {"wide_screen_mode": True},
            "header": {
                "template": "turquoise",
                "title": {
                    "tag": "plain_text",
                    "content": f"SHOPEE任务统计报告 --- 卡片销量采集（近{window_minutes}分钟）",
                },
            },
            "body": {
                "elements": elements
            },
        },
    }


def send_item_card_10m_report(use_cluster_lock: bool = True) -> dict:
    if use_cluster_lock:
        rds.set(ITEM_CARD_LEGACY_LOCK_KEY, "v2_muted", ex=660)
        acquired = rds.set(ITEM_CARD_LOCK_KEY, "1", nx=True, ex=540)
        if not acquired:
            return {"sent": False, "reason": "skipped_by_cluster_lock"}

    rows = collect_item_card_10m_stats(update_baseline=True)
    payload = build_item_card_feishu_card(rows, window_minutes=10)
    resp = requests.post(FEISHU_STATS_WEBHOOK, json=payload, timeout=10)
    resp.raise_for_status()
    return {"sent": True, "rows": rows, "feishu_resp": resp.json()}
