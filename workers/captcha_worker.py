"""独立过码进程（全执行机唯一加载 type10/type11 模型的进程）。"""
from __future__ import annotations

import argparse
import signal
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import ACCOUNT_DB_DSN, DEFAULT_REGION, REDIS_URL
from core.account_pg import AccountPGStore
from core.captcha_helper import solve_captcha_for_context
from core.redis_pool import RedisTaskPool


def main() -> None:
    ap = argparse.ArgumentParser(description="独立过码 Worker（消费 Redis captcha_queue，解锁后恢复 PG status=0）")
    ap.add_argument("--task", default="global", help="过码队列名（默认 global，跨任务共享）")
    ap.add_argument("--region", default=DEFAULT_REGION)
    ap.add_argument("--concurrency", type=int, default=12, help="并发过码线程数")
    ap.add_argument("--max-age-sec", type=float, default=150.0, help="验证码上下文最大有效秒数，超时直接放回")
    ap.add_argument("--redis-url", default=REDIS_URL)
    ap.add_argument("--db-dsn", default=ACCOUNT_DB_DSN)
    args = ap.parse_args()

    pool = RedisTaskPool(args.redis_url, task_name=args.task)
    pg = AccountPGStore(args.db_dsn, worker_id="captcha-solver")

    stop_event = threading.Event()

    def _stop(_sig, _frame):
        stop_event.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    stat_lock = threading.Lock()
    stats = {"ok": 0, "fail": 0, "expired": 0}

    print(
        f"[{time.strftime('%H:%M:%S')}] [CAPTCHA] 启动 task={args.task} concurrency={args.concurrency}",
        flush=True,
    )

    def _solve_loop(wid: int) -> None:
        while not stop_event.is_set():
            job = pool.pop_captcha_job(timeout_sec=2)
            if job is None:
                continue
            uid = str(job["userid"])
            reg = str(job.get("region") or args.region)
            app_key = str(job.get("app_key") or "PDP.PC")
            age = time.time() - float(job.get("enqueued_at") or 0)
            if age > args.max_age_sec:
                pg.release_account(reg, uid, status=0)
                with stat_lock:
                    stats["expired"] += 1
                continue

            ac = pg.load_account_for_captcha(reg, uid)
            if ac is None:
                pg.release_account(reg, uid, status=3, retire_reason="missing_ctx_for_captcha")
                continue

            ok, err = solve_captcha_for_context(ac, job["body"], app_key=app_key)
            if ok:
                pg.finish_captcha(reg, uid, ac, success=True)
                with stat_lock:
                    stats["ok"] += 1
            else:
                pg.finish_captcha(reg, uid, ac, success=False, retire_reason=f"captcha_fail:{err}")
                with stat_lock:
                    stats["fail"] += 1
                print(
                    f"[{time.strftime('%H:%M:%S')}] [CAPTCHA-{wid:02d}] FAIL uid={uid} err={err}",
                    flush=True,
                )

    def _stat_loop() -> None:
        while not stop_event.wait(30.0):
            with stat_lock:
                ok_n, fail_n, exp_n = stats["ok"], stats["fail"], stats["expired"]
            print(
                f"[{time.strftime('%H:%M:%S')}] [CAPTCHA STAT] ok={ok_n} fail={fail_n} expired={exp_n} "
                f"q={pool.captcha_queue_len()}",
                flush=True,
            )

    threading.Thread(target=_stat_loop, daemon=True).start()
    with ThreadPoolExecutor(max_workers=max(1, args.concurrency), thread_name_prefix="cap") as ex:
        futs = [ex.submit(_solve_loop, i + 1) for i in range(max(1, args.concurrency))]
        for f in futs:
            f.result()


if __name__ == "__main__":
    main()
