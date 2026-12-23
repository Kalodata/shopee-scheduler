"""多客户优先级做任务 Worker（不加载打码模型，可单机多进程横向拉起）。

按 PG task_clients.priority 降序优先抢占高优先级队列；高优先级队列空时自动顺延消费低优先级客户；
支持每个客户插件自行声明 requires_login=True（PG 领号）或 False（内存游客会话）。
"""
from __future__ import annotations

import argparse
import os
import random
import resource
import signal
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import ACCOUNT_DB_DSN, PROXY_PROVIDER, REDIS_URL
from core.account_pg import AccountPGStore
from core.proxy_helper import rebind_account_proxy
from core.redis_pool import RedisTaskPool
from tasks import load_task_plugin


def _raise_nofile(target: int = 32768) -> None:
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        new_soft = min(hard, max(soft, target)) if hard != resource.RLIM_INFINITY else max(soft, target)
        if new_soft > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (new_soft, hard))
    except Exception:
        pass


def main() -> None:
    _raise_nofile()
    ap = argparse.ArgumentParser(description="多客户优先级做任务 Worker（支持登录/免登双模式）")
    ap.add_argument("--task", default="", help="可选单任务兼容模式；留空则按 PG task_clients 优先级动态调度")
    ap.add_argument("--worker-id", default=f"w-{os.getpid()}")
    ap.add_argument("--slots", type=int, default=12)
    ap.add_argument("--per-slot-cap", type=int, default=40, help="单次上号连续跑多少条后重检最高优先级队列")
    ap.add_argument("--gap", type=float, default=0.30)
    ap.add_argument("--jitter", type=float, default=0.20)
    ap.add_argument("--proxy-provider", default=PROXY_PROVIDER, choices=["vpsnb", "ipipgo", "shifter"])
    ap.add_argument("--rebind-on-claim", action="store_true", default=True)
    ap.add_argument("--no-rebind-on-claim", dest="rebind_on_claim", action="store_false")
    ap.add_argument("--redis-url", default=REDIS_URL)
    ap.add_argument("--db-dsn", default=ACCOUNT_DB_DSN)
    args = ap.parse_args()

    os.environ["SHOPEE_PDP_PROXY_PROVIDER"] = args.proxy_provider
    pg = AccountPGStore(args.db_dsn, worker_id=args.worker_id)
    if not args.task:
        pg.ensure_task_clients_schema()
    captcha_pool = RedisTaskPool(args.redis_url, task_name="global")

    stop_event = threading.Event()

    def _stop(_sig, _frame):
        stop_event.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    cfg_lock = threading.Lock()
    active_runtimes: list[tuple[dict[str, Any], Any, RedisTaskPool]] = []

    def _refresh_clients() -> list[tuple[dict[str, Any], Any, RedisTaskPool]]:
        if args.task:
            if not active_runtimes:
                plg = load_task_plugin(args.task)
                active_runtimes.append(
                    ({"client_key": args.task, "priority": 100}, plg, RedisTaskPool(args.redis_url, task_name=args.task))
                )
            return active_runtimes

        rows = pg.list_enabled_clients()
        new_list = []
        for cfg in rows:
            ckey = str(cfg["client_key"])
            plg = load_task_plugin(str(cfg["task_plugin"]), client_cfg=cfg)
            pool = RedisTaskPool(args.redis_url, task_name=ckey)
            new_list.append((cfg, plg, pool))
        with cfg_lock:
            active_runtimes.clear()
            active_runtimes.extend(new_list)
        return new_list

    _refresh_clients()

    def _cfg_refresher() -> None:
        while not stop_event.wait(15.0):
            try:
                _refresh_clients()
            except Exception:
                pass

    if not args.task:
        threading.Thread(target=_cfg_refresher, daemon=True).start()

    stat_lock = threading.Lock()
    stats = {"ok": 0, "submitted": 0, "submit_fail": 0, "captcha": 0, "denied": 0, "dead": 0}

    print(
        f"[{time.strftime('%H:%M:%S')}] [WORKER:{args.worker_id}] 启动 mode={'multi-client' if not args.task else args.task} "
        f"slots={args.slots} proxy={args.proxy_provider}",
        flush=True,
    )

    def _pick_highest_priority_client() -> tuple[dict[str, Any], Any, RedisTaskPool] | None:
        with cfg_lock:
            snapshot = list(active_runtimes)
        for cfg, plg, pool in snapshot:
            if pool.pending_estimate() > 0:
                return cfg, plg, pool
        return None

    def _slot_loop(slot_idx: int) -> None:
        while not stop_event.is_set():
            picked = _pick_highest_priority_client()
            if picked is None:
                stop_event.wait(2.5)
                continue

            cfg, plugin, pool = picked
            ckey = str(cfg["client_key"])
            consumer = f"{args.worker_id}-s{slot_idx}"

            if plugin.requires_login:
                claimed = pg.claim_account(plugin.region)
                if claimed is None:
                    stop_event.wait(2.0)
                    continue
                uid, ac, used_prev, quota_limit = claimed
            else:
                try:
                    ac = plugin.create_guest_context(args.proxy_provider)
                except Exception as exc:
                    print(
                        f"[{time.strftime('%H:%M:%S')}] [GUEST:{ckey} INIT ERR] {type(exc).__name__}: {str(exc)[:80]}",
                        flush=True,
                    )
                    stop_event.wait(2.0)
                    continue
                uid, used_prev, quota_limit = f"guest-{slot_idx}", 0, args.per_slot_cap

            used_delta = 0
            exc_streak = 0
            retire_reason = ""
            need_captcha = False

            try:
                if plugin.requires_login and (args.rebind_on_claim or not getattr(ac.transport, "http_proxy", "")):
                    try:
                        rebind_account_proxy(ac, provider=args.proxy_provider, refresh_risk=True)
                    except Exception as exc:
                        retire_reason = f"rebind_fail:{type(exc).__name__}"
                        continue

                while not stop_event.is_set():
                    if (used_prev + used_delta) >= quota_limit or used_delta >= args.per_slot_cap:
                        break

                    item = pool.read_task(consumer, block_ms=1500)
                    if item is None:
                        break
                    msg_id, task = item

                    try:
                        http_status, raw_body = plugin.execute(ac, task)
                        exc_streak = 0
                    except Exception as exc:
                        exc_streak += 1
                        pool.requeue_task(msg_id, task)
                        if exc_streak >= 3:
                            try:
                                rebind_account_proxy(ac, provider=args.proxy_provider, refresh_risk=True)
                                exc_streak = 0
                                continue
                            except Exception:
                                retire_reason = f"transport_dead:{type(exc).__name__}"
                                with stat_lock:
                                    stats["dead"] += 1
                                break
                        continue

                    outcome = plugin.validate(task, http_status, raw_body)
                    if outcome.status == "ok":
                        if hasattr(plugin, "maybe_send_companions"):
                            try:
                                comp_cap = plugin.maybe_send_companions(ac, task)
                            except Exception:
                                comp_cap = None
                        else:
                            comp_cap = None

                        accepted, sub_http, sub_msg = plugin.submit(task, outcome.payload_bytes)
                        if accepted:
                            pool.ack_task(msg_id)
                            pool.incr_stat(ckey, "ok", 1)
                            pool.incr_record(ckey, "pushed", 1)
                            used_delta += 1
                            with stat_lock:
                                stats["ok"] += 1
                                stats["submitted"] += 1
                        else:
                            pool.incr_stat(ckey, "fail", 1)
                            pool.incr_record(ckey, "push_fail", 1)
                            if sub_http in (0, 408, 429, 500, 502, 503, 504):
                                pool.requeue_task(msg_id, task)
                            else:
                                pool.ack_task(msg_id)
                            with stat_lock:
                                stats["submit_fail"] += 1
                            print(
                                f"[{time.strftime('%H:%M:%S')}] [SUBMIT WARN:{ckey}] task={task.get('id')} "
                                f"http={sub_http} msg={sub_msg[:100]}",
                                flush=True,
                            )

                        if comp_cap is not None and plugin.requires_login:
                            need_captcha = True
                            pg.mark_need_captcha(plugin.region, uid, ac, used_delta=used_delta)
                            captcha_pool.push_captcha_job(plugin.region, uid, comp_cap, app_key=plugin.app_key)
                            with stat_lock:
                                stats["captcha"] += 1
                            break

                    elif outcome.status == "captcha":
                        pool.requeue_task(msg_id, task)
                        if plugin.requires_login:
                            need_captcha = True
                            pg.mark_need_captcha(plugin.region, uid, ac, used_delta=used_delta)
                            captcha_pool.push_captcha_job(
                                plugin.region, uid, outcome.captcha_body or raw_body, app_key=plugin.app_key,
                            )
                            with stat_lock:
                                stats["captcha"] += 1
                        else:
                            retire_reason = "guest_captcha"
                        break

                    elif outcome.status == "denied":
                        pool.requeue_task(msg_id, task)
                        retire_reason = outcome.reason or "denied"
                        with stat_lock:
                            stats["denied"] += 1
                        break

                    else:
                        pool.requeue_task(msg_id, task)

                    if args.gap > 0 or args.jitter > 0:
                        stop_event.wait(args.gap + random.uniform(0.0, max(0.0, args.jitter)))
            finally:
                if plugin.requires_login and not need_captcha:
                    total_used = used_prev + used_delta
                    if retire_reason:
                        pg.release_account(
                            plugin.region, uid, ac, used_delta=used_delta, status=3, retire_reason=retire_reason,
                        )
                    elif total_used >= quota_limit:
                        pg.release_account(
                            plugin.region, uid, ac, used_delta=used_delta, status=2, cooldown_hours=4.0, retire_reason="quota_reached",
                        )
                    else:
                        pg.release_account(plugin.region, uid, ac, used_delta=used_delta, status=0)

    def _stat_loop() -> None:
        last_sub = 0
        last_t = time.monotonic()
        while not stop_event.wait(15.0):
            now = time.monotonic()
            with stat_lock:
                ok_n, sub_n, fail_n = stats["ok"], stats["submitted"], stats["submit_fail"]
                cap_n, den_n, dead_n = stats["captcha"], stats["denied"], stats["dead"]
            rate = (sub_n - last_sub) / max(0.1, now - last_t)
            last_sub, last_t = sub_n, now
            with cfg_lock:
                q_summary = " ".join(f"{c['client_key']}:{p.pending_estimate()}" for c, _, p in active_runtimes)
            print(
                f"[{time.strftime('%H:%M:%S')}] [WORKER:{args.worker_id}] rate={rate:.1f}/s | "
                f"ok={ok_n} sub={sub_n} fail={fail_n} cap={cap_n} denied={den_n} dead={dead_n} | "
                f"q=[{q_summary}] cap_q={captcha_pool.captcha_queue_len()}",
                flush=True,
            )

    threading.Thread(target=_stat_loop, daemon=True).start()
    with ThreadPoolExecutor(max_workers=max(1, args.slots), thread_name_prefix=f"slot-{args.worker_id}") as ex:
        futs = [ex.submit(_slot_loop, i + 1) for i in range(max(1, args.slots))]
        for f in futs:
            f.result()


if __name__ == "__main__":
    main()
