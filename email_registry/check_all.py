"""定时任务入口。每次只启动一轮，通过现有查活接口更新状态。"""
import argparse
import json
import time
import requests
import db
from settings import API_KEY


def check_one(email_id, scan_history=False, only_available=True):
    return requests.post(f"http://127.0.0.1:8000/emails/{email_id}/check",
                         params={"only_available": str(only_available).lower(), 'scan_history': str(scan_history).lower()},
                         headers={"X-API-Key": API_KEY}, timeout=(5, 600 if scan_history else 120))


def available_ids():
    with db.connect() as conn:
        return [row["id"] for row in db.execute(conn, "SELECT id FROM emails WHERE status=0 ORDER BY id").fetchall()]


def run(ids, pause=1, scan_history=False, only_available=True):
    stats = {"total": len(ids), "checked": 0, "alive": 0, "invalid": 0, "skipped": 0, "errors": 0}
    stats.update(history_checked=0, history_incomplete=0, platforms={p: 0 for p in sorted(db.PLATFORMS)})
    deadline = float('inf') if scan_history and not only_available else time.monotonic() + 4 * 3600
    consecutive_errors = 0
    print(json.dumps({"event": "started", **stats}), flush=True)
    for email_id in ids:
        if time.monotonic() >= deadline:
            stats["stopped"] = "本轮达到4小时上限，剩余邮箱留待下轮"
            break
        try:
            response = check_one(email_id, scan_history=scan_history, only_available=only_available)
            if response.status_code == 429:
                retry = response.headers.get("Retry-After", "60")
                seconds = int(retry) if retry.isdigit() else 60
                time.sleep(min(max(seconds, 1), max(0, deadline - time.monotonic())))
                if time.monotonic() >= deadline:
                    stats["stopped"] = "限流等待超过本轮时间上限"
                    break
                response = check_one(email_id, scan_history=scan_history, only_available=only_available)
                if response.status_code == 429:
                    retry = response.headers.get("Retry-After", "60")
                    seconds = int(retry) if retry.isdigit() else 60
                    time.sleep(min(max(seconds, 1), max(0, deadline - time.monotonic())))
            response.raise_for_status()
            data = response.json()
            if data.get("skipped"):
                outcome = "skipped"
            elif data.get("alive") is True:
                outcome = "alive"
                if data.get('history_checked'):
                    stats['history_checked'] += 1
                    stats['history_incomplete'] += not data.get('history_complete', False)
                    for platform in data.get('matched_platforms', []):
                        stats['platforms'][platform] += 1
            elif data.get("alive") is False:
                outcome = "invalid"
            else:
                raise ValueError("查活接口响应格式不正确")
            stats[outcome] += 1
            consecutive_errors = 0
        except (requests.RequestException, ValueError):
            outcome = "error"
            stats["errors"] += 1
            consecutive_errors += 1
        stats["checked"] += 1
        if stats["checked"] <= 3 or stats["checked"] % 25 == 0 or outcome == "error":
            print(json.dumps({"event": "progress", "email_id": email_id, "outcome": outcome, **stats}), flush=True)
        if consecutive_errors >= 5 and only_available:
            stats["stopped"] = "连续5次接口或网络错误，本轮停止，保留邮箱状态"
            break
        if pause:
            time.sleep(min(pause, max(0, deadline - time.monotonic())))
    stats["remaining"] = stats["total"] - stats["checked"]
    print(json.dumps({"event": "finished", **stats}, ensure_ascii=False), flush=True)
    return stats


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="顺序检查全部邮箱授权")
    parser.add_argument("--limit", type=int, default=0, help="测试时限制数量，0 表示全部")
    parser.add_argument('--all', action='store_true', help='一次性检查全部状态，定时任务不使用此参数')
    parser.add_argument('--history', action='store_true', help='查活通过后检查历史平台使用线索')
    args = parser.parse_args()
    if args.limit < 0:
        parser.error("limit 不能为负数")
    if args.all:
        with db.connect() as conn:
            ids = [row['id'] for row in db.execute(conn, 'SELECT id FROM emails ORDER BY id').fetchall()]
    else:
        ids = available_ids()
    if args.limit:
        ids = ids[:args.limit]
    result = run(ids, scan_history=args.history, only_available=not args.all)
    raise SystemExit(1 if result["remaining"] or result["errors"] else 0)
