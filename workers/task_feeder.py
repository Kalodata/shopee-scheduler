"""多客户任务拉取进程（单进程）：按 PG task_clients 优先级顺序拉取任务写入各自本地 Redis Stream。"""
from __future__ import annotations

import argparse
import signal
import sys
import time
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import ACCOUNT_DB_DSN, REDIS_BACKPRESSURE_MAX, REDIS_URL
from core.account_pg import AccountPGStore
from core.redis_pool import RedisTaskPool
from tasks import load_task_plugin

_BJ_TZ = ZoneInfo("Asia/Shanghai")


def _in_window(start_hhmm: str, end_hhmm: str) -> bool:
    if not start_hhmm or not end_hhmm:
        return False
    now_hhmm = datetime.now(_BJ_TZ).strftime("%H:%M")
    return start_hhmm <= now_hhmm <= end_hhmm


def main() -> None:
    ap = argparse.ArgumentParser(description="多客户优先级任务拉取进程 -> 本地 Redis Stream")
    ap.add_argument("--task", default="", help="可选单任务兼容模式；留空则从 PG task_clients 动态加载全部启用客户")
    ap.add_argument("--redis-url", default=REDIS_URL)
    ap.add_argument("--db-dsn", default=ACCOUNT_DB_DSN)
    ap.add_argument("--claim-limit", type=int, default=500)
    ap.add_argument("--max-backlog", type=int, default=REDIS_BACKPRESSURE_MAX)
    ap.add_argument("--peak-interval", type=float, default=31.0)
    ap.add_argument("--idle-interval", type=float, default=60.0)
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args()

    pg = None if args.task else AccountPGStore(args.db_dsn, worker_id="task-feeder")
    if pg is not None:
        pg.ensure_task_clients_schema()

    running = True

    def _stop(_sig, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    plugin_cache: dict[str, tuple[object, RedisTaskPool]] = {}
    last_claim_ts: dict[str, float] = {}
    last_done_sync_ts: dict[str, float] = {}

    print(
        f"[{time.strftime('%H:%M:%S')}] [FEEDER] 启动 mode={'multi-client' if pg else f'single:{args.task}'} "
        f"max_backlog={args.max_backlog}",
        flush=True,
    )

    while running:
        clients = (
            [{"client_key": args.task, "task_plugin": args.task, "priority": 100, "schedule_start": "09:00", "schedule_end": "12:00"}]
            if args.task
            else pg.list_enabled_clients()  # type: ignore[union-attr]
        )

        any_peak = False
        for cfg in clients:
            if not running:
                break
            ckey = str(cfg["client_key"])
            peak = _in_window(str(cfg.get("schedule_start") or ""), str(cfg.get("schedule_end") or ""))
            if peak:
                any_peak = True
            interval = args.peak_interval if peak else args.idle_interval

            now = time.monotonic()
            # 高峰或全天候任务在有单连续补仓时允许 0.5s 快速拉取
            eff_interval = 15.0 if (str(cfg.get("schedule_start") or "") == "00:00" and str(cfg.get("schedule_end") or "") == "23:59") else interval
            if now - last_claim_ts.get(ckey, 0.0) < eff_interval:
                continue

            if ckey not in plugin_cache:
                plg = load_task_plugin(str(cfg["task_plugin"]), client_cfg=cfg)
                pool = RedisTaskPool(args.redis_url, task_name=ckey)
                pool.ensure_group()
                plugin_cache[ckey] = (plg, pool)
            else:
                plg, pool = plugin_cache[ckey]

            try:
                pending = pool.pending_estimate()
                last_claim_ts[ckey] = now
                if pending >= args.max_backlog:
                    print(
                        f"[{time.strftime('%H:%M:%S')}] [FEEDER:{ckey}] 背压暂停 pending={pending} >= {args.max_backlog}",
                        flush=True,
                    )
                    continue
                tasks = plg.claim_tasks(limit=args.claim_limit)  # type: ignore[attr-defined]
                if tasks:
                    pool.incr_record(ckey, "pulled", len(tasks))
                    pushed = pool.push_tasks(tasks)
                    cur_pending = pool.pending_estimate()
                    # 若本次满批且未达背压上限，按 2.5s 节奏连续补仓（避免触发上游 429 限流）
                    if cur_pending < args.max_backlog and str(cfg.get("task_plugin")) != "th_pdp":
                        last_claim_ts[ckey] = now - eff_interval + 2.5
                    print(
                        f"[{time.strftime('%H:%M:%S')}] [FEEDER:{ckey} P={cfg.get('priority')}] 写入 Redis {pushed} 条 | "
                        f"积压={cur_pending} | 模式={'高频' if peak else '低频'}",
                        flush=True,
                    )
                else:
                    print(
                        f"[{time.strftime('%H:%M:%S')}] [FEEDER:{ckey} P={cfg.get('priority')}] 暂无新任务 "
                        f"(pending={pending}) | {'高频' if peak else '低频'}",
                        flush=True,
                    )
            except Exception as exc:
                print(f"[{time.strftime('%H:%M:%S')}] [FEEDER:{ckey} ERR] {type(exc).__name__}: {exc}", flush=True)

            if now - last_done_sync_ts.get(ckey, 0.0) >= 60.0:
                last_done_sync_ts[ckey] = now
                try:
                    today_bj = datetime.now(_BJ_TZ).strftime("%Y-%m-%d")
                    rem_stat = plg.fetch_remote_stats(date_str=today_bj)  # type: ignore[attr-defined]
                    if rem_stat is not None:
                        pool.set_record(ckey, "done", int(rem_stat.get("done") or 0), day_str=today_bj)
                except Exception:
                    pass

        if args.once:
            break
        sleep_step = 0.5 if any_peak else 5.0
        time.sleep(sleep_step)


if __name__ == "__main__":
    main()
