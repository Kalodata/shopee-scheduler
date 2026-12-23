"""独立补号与水位监控进程：
1. 定期回收 PG 超时僵尸锁（status=1 / status=4）；
2. 根据 PG task_clients 中启用的登录地区，动态维持各地区存活水位（平时 >=20，高峰/有单 >=80）。
"""
from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from account.auto_register import RegistrationOptions, register_with_device
from config import (
    ACCOUNT_DB_DSN,
    ACCOUNT_MIN_POOL,
    ACCOUNT_PEAK_POOL,
    ACCOUNT_QUOTA_LIMIT,
    DEFAULT_REGION,
    PROXY_PROVIDER,
    PROXY_SESSION_MINUTES,
    REDIS_URL,
)
from core.account_pg import AccountPGStore
from core.mail_client import HttpMailPool, create_mail_pool
from core.proxy_helper import pick_healthy_proxy
from core.redis_pool import RedisTaskPool
from device.endpoints.config import build_config_request, send_config_request
from device.endpoints.report import apply_risk_token, read_risk_token, report
from device.generated.generate_app_context import generate_app_context
from device.pdp import warmup_session

_BJ_TZ = ZoneInfo("Asia/Shanghai")


def _in_window(start_hhmm: str, end_hhmm: str) -> bool:
    if not start_hhmm or not end_hhmm:
        return False
    now_hhmm = datetime.now(_BJ_TZ).strftime("%H:%M")
    return start_hhmm <= now_hhmm <= end_hhmm


def main() -> None:
    ap = argparse.ArgumentParser(description="多地区账号池水位监控与自动补号进程")
    ap.add_argument("--region", default="", help="可选单地区固定模式；留空则按 PG task_clients 自动扫描所有启用的登录地区")
    ap.add_argument("--min-pool", type=int, default=ACCOUNT_MIN_POOL)
    ap.add_argument("--peak-pool", type=int, default=ACCOUNT_PEAK_POOL)
    ap.add_argument("--quota-limit", type=int, default=ACCOUNT_QUOTA_LIMIT)
    ap.add_argument("--reg-concurrency", type=int, default=16)
    ap.add_argument("--check-interval", type=float, default=20.0)
    ap.add_argument("--mail-source", default="auto", choices=["auto", "api", "file"])
    ap.add_argument("--proxy-provider", default=PROXY_PROVIDER, choices=["vpsnb", "ipipgo", "shifter"])
    ap.add_argument("--redis-url", default=REDIS_URL)
    ap.add_argument("--db-dsn", default=ACCOUNT_DB_DSN)
    args = ap.parse_args()

    os.environ["SHOPEE_PDP_PROXY_PROVIDER"] = args.proxy_provider
    pg = AccountPGStore(args.db_dsn, worker_id="account-keeper")
    pg.ensure_schema_status4()
    pg.ensure_task_clients_schema()

    mail_pools: dict[str, tuple[object, str]] = {}

    def _get_mail_pool(region: str):
        if region not in mail_pools:
            mail_pools[region] = create_mail_pool(args.mail_source, platform=f"shopee_{region}")
        return mail_pools[region]

    stop_event = threading.Event()

    def _stop(_sig, _frame):
        stop_event.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    print(
        f"[{time.strftime('%H:%M:%S')}] [KEEPER] 启动 mode={'multi-region' if not args.region else args.region} "
        f"min={args.min_pool} peak={args.peak_pool} proxy={args.proxy_provider}",
        flush=True,
    )

    def _register_one(region: str) -> bool:
        mail_pool, _ = _get_mail_pool(region)
        entry = mail_pool.take()  # type: ignore[attr-defined]
        if entry is None:
            return False
        email_consumed = False

        def _mark_consumed(_em: str) -> None:
            nonlocal email_consumed
            email_consumed = True
            mail_pool.commit_used(entry["email"])  # type: ignore[attr-defined]

        try:
            tr, ip_info = pick_healthy_proxy(region, provider=args.proxy_provider, session_minutes=PROXY_SESSION_MINUTES)
            ac = generate_app_context(region_code=region, anti_cluster=True)
            ac.transport = tr
            send_config_request(ac, build_config_request(ac))
            apply_risk_token(ac, read_risk_token(report(ac)))
            oauth_line = entry["oauth_line"]
            reg_ctx = register_with_device(
                ac,
                email=entry["email"],
                mail_code=oauth_line,
                password=entry["password"],
                options=RegistrationOptions(
                    transport=tr,
                    manual_code=False,
                    mail_platform="outlook",
                    mail_endpoint=oauth_line,
                    mail_token=oauth_line,
                    mail_timeout=120,
                    visit_homepage_after_login=True,
                ),
                output_dir=ROOT / f"logs/registered/{region}",
                on_email_consumed=_mark_consumed,
            )
            if not reg_ctx.account.complete:
                raise RuntimeError("register_incomplete")
            warmup_session(ac)
            mail_pool.commit_used(entry["email"])  # type: ignore[attr-defined]
            eid_val = int(entry["id"]) if str(entry.get("id") or "").isdigit() else None
            uid = pg.insert_new_account(
                ac,
                email=entry["email"],
                email_id=eid_val,
                password=entry.get("password", ""),
                quota_limit=args.quota_limit,
            )
            print(
                f"[{time.strftime('%H:%M:%S')}] [KEEPER REG OK:{region}] uid={uid} ip={ip_info.get('ip')}",
                flush=True,
            )
            return True
        except Exception as exc:
            err_msg = str(exc)
            is_dead = any(k in err_msg for k in ("invalid_grant", "授权已失效", "AADSTS"))
            if is_dead:
                if isinstance(mail_pool, HttpMailPool):
                    mail_pool.commit_used(entry["email"], dead=True)
                else:
                    mail_pool.commit_used(entry["email"])  # type: ignore[attr-defined]
            elif not email_consumed:
                mail_pool.release(entry)  # type: ignore[attr-defined]
            print(
                f"[{time.strftime('%H:%M:%S')}] [KEEPER REG FAIL:{region}] {entry['email']}: {type(exc).__name__}: {str(exc)[:80]}",
                flush=True,
            )
            return False

    while not stop_event.is_set():
        any_peak = False
        try:
            if args.region:
                targets = {args.region: {"peak": _in_window("08:45", "12:00"), "has_tasks": False}}
            else:
                targets: dict[str, dict[str, bool]] = {}
                for cfg in pg.list_enabled_clients():
                    if not cfg.get("requires_login"):
                        continue
                    reg = str(cfg.get("region") or DEFAULT_REGION).lower()
                    in_pk = _in_window("08:45", str(cfg.get("schedule_end") or "12:00"))
                    has_q = False
                    try:
                        has_q = RedisTaskPool(args.redis_url, task_name=str(cfg["client_key"])).pending_estimate() > 0
                    except Exception:
                        pass
                    prev = targets.setdefault(reg, {"peak": False, "has_tasks": False})
                    prev["peak"] = prev["peak"] or in_pk
                    prev["has_tasks"] = prev["has_tasks"] or has_q

            for reg, info in targets.items():
                r1, r2 = pg.release_stale_locks(reg, in_use_minutes=15, captcha_minutes=5)
                counts = pg.count_available(reg)
                live_total = counts["ready"] + counts["in_use"] + counts["need_captcha"]
                is_peak = info["peak"] or info["has_tasks"]
                if is_peak:
                    any_peak = True
                target = args.peak_pool if is_peak else args.min_pool
                deficit = max(0, target - live_total)

                print(
                    f"[{time.strftime('%H:%M:%S')}] [KEEPER:{reg}] ready={counts['ready']} in_use={counts['in_use']} "
                    f"cap={counts['need_captcha']} cd={counts['cooldown']} dead={counts['retired']} | "
                    f"target={target} deficit={deficit} recycled=({r1},{r2})",
                    flush=True,
                )

                if deficit > 0:
                    batch = min(deficit, args.reg_concurrency * 2)
                    with ThreadPoolExecutor(max_workers=min(args.reg_concurrency, batch), thread_name_prefix=f"reg-{reg}") as ex:
                        futs = [ex.submit(_register_one, reg) for _ in range(batch)]
                        for f in futs:
                            if stop_event.is_set():
                                break
                            f.result()
        except Exception as exc:
            print(f"[{time.strftime('%H:%M:%S')}] [KEEPER ERR] {type(exc).__name__}: {exc}", flush=True)

        stop_event.wait(10.0 if any_peak else args.check_interval)


if __name__ == "__main__":
    main()
