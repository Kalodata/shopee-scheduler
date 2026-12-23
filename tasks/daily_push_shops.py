import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from loguru import logger

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from account_pool_app import rds

COUNTRIES = ["ID", "TH", "VN"]
TZ_MY = timezone(timedelta(hours=8))

FEISHU_WEBHOOK = os.getenv(
    "DAILY_PUSH_FEISHU_WEBHOOK",
    "https://open.feishu.cn/open-apis/bot/v2/hook/0984713d-e296-40c6-96c4-2c90bb4d202f",
)
API_BASE = os.getenv(
    "API_BASE",
    "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com",
)
API_TOKEN = os.getenv("API_TOKEN", "Bearer shopee&10086")


def build_push_card(rows: list[dict], triggered_consume: bool) -> dict:
    now_str = datetime.now(TZ_MY).strftime("%Y-%m-%d %H:%M:%S")
    footer = f"推送时间：{now_str} (UTC+8)" + (" | 已自动拉起日更消费任务" if triggered_consume else " | 队列为空，未拉起消费")
    return {
        "msg_type": "interactive",
        "card": {
            "schema": "2.0",
            "config": {"wide_screen_mode": True},
            "header": {
                "template": "turquoise",
                "title": {
                    "tag": "plain_text",
                    "content": "SHOPEE任务统计报告 --- 日更店铺推送",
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
                            {"name": "total", "display_name": "查询数", "width": "auto", "data_type": "text"},
                            {"name": "added", "display_name": "新增推入", "width": "auto", "data_type": "text"},
                            {"name": "skipped", "display_name": "去重跳过", "width": "auto", "data_type": "text"},
                            {"name": "queue_len", "display_name": "队列总计", "width": "auto", "data_type": "text"},
                            {"name": "status", "display_name": "状态", "width": "auto", "data_type": "text"},
                        ],
                        "rows": rows,
                    },
                    {
                        "tag": "markdown",
                        "content": footer,
                    },
                ]
            },
        },
    }


def notify_feishu_card(rows: list[dict], triggered_consume: bool):
    try:
        payload = build_push_card(rows, triggered_consume)
        requests.post(FEISHU_WEBHOOK, json=payload, timeout=10)
    except Exception as e:
        logger.error(f"飞书通知发送失败: {e}")


def query_shop_ids(country: str) -> list:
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


def push_shops_to_redis(cc: str, shop_ids: list, batch_size: int = 10000) -> dict:
    key = f"shopee:shop_queue_daily_{cc}"
    proc_key = f"{key}:processing"

    existing = set(rds.lrange(key, 0, -1))
    processing = set(rds.lrange(proc_key, 0, -1))
    blocked = existing | processing

    new_ids = []
    seen = set()
    for sid in shop_ids:
        s = str(sid)
        if s in blocked or s in seen:
            continue
        seen.add(s)
        new_ids.append(s)

    skipped = len(shop_ids) - len(new_ids)
    if skipped:
        logger.info(f"[{cc}] 去重跳过 {skipped} 个（队列已有/处理中/列表重复），新增 {len(new_ids)} 个")

    if not new_ids:
        logger.info(f"[{cc}] 无新任务需要推送")
        return {"total": len(shop_ids), "added": 0, "skipped": skipped, "queue_len": rds.llen(key)}

    for i in range(0, len(new_ids), batch_size):
        batch = new_ids[i : i + batch_size]
        rds.lpush(key, *batch)
        logger.info(f"[{cc}] 已推送 {min(i + batch_size, len(new_ids)):,}/{len(new_ids):,}")

    q_len = rds.llen(key)
    logger.success(f"[{cc}] 推送完成，queue 长度: {q_len}")
    return {"total": len(shop_ids), "added": len(new_ids), "skipped": skipped, "queue_len": q_len}


def push_all_countries():
    logger.info("=" * 60)
    logger.info("开始查询接口并推送所有国家 daily 数据到 Redis（去重）")
    logger.info("=" * 60)

    table_rows = []
    total_queued = 0
    for cc in COUNTRIES:
        try:
            shop_ids = query_shop_ids(cc)
            stat = push_shops_to_redis(cc, shop_ids)
            total_queued += stat["queue_len"]
            table_rows.append(
                {
                    "country": cc,
                    "total": f"{stat['total']:,}",
                    "added": f"{stat['added']:,}",
                    "skipped": f"{stat['skipped']:,}",
                    "queue_len": f"{stat['queue_len']:,}",
                    "status": "成功",
                }
            )
        except Exception as e:
            logger.error(f"[{cc}] 查询/推送失败: {e}")
            table_rows.append(
                {
                    "country": cc,
                    "total": "-",
                    "added": "-",
                    "skipped": "-",
                    "queue_len": "-",
                    "status": f"失败: {str(e)[:40]}",
                }
            )

    triggered = False
    if total_queued > 0 and os.getenv("AUTO_START_DAILY_CONSUME", "1") == "1":
        try:
            port = os.getenv("PORT", "8000")
            r = requests.post(
                f"http://127.0.0.1:{port}/tasks/run",
                json={"task": "daily_items_list"},
                timeout=10,
            )
            logger.info(f"已触发日更消费任务 daily_items_list: {r.status_code} {r.text}")
            triggered = r.status_code == 200
        except Exception as e:
            logger.error(f"触发日更消费任务失败: {e}")

    notify_feishu_card(table_rows, triggered)
    logger.info("所有国家推送完毕")


if __name__ == "__main__":
    push_all_countries()
