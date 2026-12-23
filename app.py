import os
import subprocess
import sys
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from apscheduler.schedulers.background import BackgroundScheduler
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from account_pool_app import rds
from feishu_report import send_10m_report, send_item_list_10m_report

ROOT_DIR = Path(__file__).resolve().parent
TASK_SCRIPTS = {
    "rcmd_id": ROOT_DIR / "tasks" / "web" / "rcmd" / "rcmd_items_collector_algo_ID.py",
    "rcmd_th": ROOT_DIR / "tasks" / "web" / "rcmd" / "rcmd_items_collector_algo_TH.py",
    "rcmd_vn": ROOT_DIR / "tasks" / "web" / "rcmd" / "rcmd_items_collector_algo_VN.py",
    "rcmd_id_direct": ROOT_DIR / "tasks" / "web" / "rcmd" / "rcmd_items_collector_algo_ID_online_cap.py",
    "item_list_id": ROOT_DIR / "tasks" / "web" / "item_list" / "item_list_collector_algo_ID.py",
    "item_list_th": ROOT_DIR / "tasks" / "web" / "item_list" / "item_list_collector_algo_TH.py",
    "item_list_vn": ROOT_DIR / "tasks" / "web" / "item_list" / "item_list_collector_algo_VN.py",
    "item_list_br": ROOT_DIR / "tasks" / "web" / "item_list" / "item_list_collector_algo_BR.py",
    "mail_s3": ROOT_DIR / "tasks" / "mail_s3_sync.py",
}

scheduler = BackgroundScheduler(timezone="Asia/Kuala_Lumpur")
_proc_lock = threading.Lock()
_running_procs: dict[str, dict] = {}


def start_task_process(task_name: str, extra_env: Optional[dict[str, str]] = None) -> dict:
    script = TASK_SCRIPTS.get(task_name)
    if not script or not script.is_file():
        raise FileNotFoundError(f"任务脚本不存在: {task_name}")

    with _proc_lock:
        current = _running_procs.get(task_name)
        if current and current["proc"].poll() is None:
            return {
                "started": False,
                "reason": "already_running",
                "task": task_name,
                "pid": current["proc"].pid,
                "started_at": current["started_at"],
            }

        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env.setdefault("CLEAR_LOCKS", "0")
        if env.get("APP_ENV", "").lower() == "prod":
            env.setdefault("SAVE_LOG", "0")
        if extra_env:
            env.update(extra_env)

        proc = subprocess.Popen(
            [sys.executable, str(script)],
            cwd=str(ROOT_DIR),
            env=env,
        )
        info = {
            "proc": proc,
            "started_at": datetime.now(timezone.utc).isoformat(),
        }
        _running_procs[task_name] = info
        return {
            "started": True,
            "task": task_name,
            "pid": proc.pid,
            "started_at": info["started_at"],
        }


def stop_task_process(task_name: str) -> dict:
    with _proc_lock:
        current = _running_procs.get(task_name)
        if not current:
            return {"stopped": False, "reason": "not_found", "task": task_name}
        proc = current["proc"]
        if proc.poll() is not None:
            return {"stopped": False, "reason": "already_exited", "returncode": proc.returncode}
        proc.terminate()
        return {"stopped": True, "task": task_name, "pid": proc.pid}


def get_task_status(task_name: Optional[str] = None) -> dict:
    with _proc_lock:
        targets = [task_name] if task_name else list(TASK_SCRIPTS.keys())
        result = {}
        for name in targets:
            current = _running_procs.get(name)
            if not current:
                result[name] = {"status": "idle"}
                continue
            code = current["proc"].poll()
            result[name] = {
                "status": "running" if code is None else "exited",
                "pid": current["proc"].pid,
                "started_at": current["started_at"],
                "returncode": code,
            }
        return result


def scheduled_rcmd_id():
    res = start_task_process("rcmd_id")
    print(f"[scheduler] rcmd_id trigger -> {res}")


def scheduled_feishu_10m():
    try:
        res = send_10m_report(use_cluster_lock=True)
        print(f"[scheduler] feishu_10m -> {res}")
    except Exception as exc:
        print(f"[scheduler] feishu_10m error -> {exc}")


def scheduled_feishu_item_list_10m():
    try:
        res = send_item_list_10m_report(use_cluster_lock=True)
        print(f"[scheduler] feishu_item_list_10m -> {res}")
    except Exception as exc:
        print(f"[scheduler] feishu_item_list_10m error -> {exc}")


def scheduled_mail_s3():
    # Redis 分布式锁（50分钟 TTL），确保每小时整点全集群只有 1 台机器执行
    if not rds.set("shopee:lock:mail_s3_hourly", "1", nx=True, ex=3000):
        print("[scheduler] mail_s3 -> skipped_by_cluster_lock")
        return
    res = start_task_process("mail_s3")
    print(f"[scheduler] mail_s3 trigger -> {res}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # 定时执行示例：每天 02:00（吉隆坡时间）自动跑一次 rcmd_id；如需关闭可设置 ENABLE_RCMD_CRON=0
    if os.getenv("ENABLE_RCMD_CRON", "0") == "1":
        scheduler.add_job(
            scheduled_rcmd_id,
            "cron",
            hour=int(os.getenv("RCMD_CRON_HOUR", "2")),
            minute=int(os.getenv("RCMD_CRON_MINUTE", "0")),
            id="rcmd_id_daily",
            replace_existing=True,
        )
    if os.getenv("ENABLE_FEISHU_STATS", "1") == "1":
        scheduler.add_job(
            scheduled_feishu_10m,
            "interval",
            minutes=int(os.getenv("FEISHU_STATS_MINUTES", "10")),
            id="feishu_rcmd_stats_10m",
            replace_existing=True,
        )
    if os.getenv("ENABLE_ITEM_LIST_FEISHU_STATS", "1") == "1":
        scheduler.add_job(
            scheduled_feishu_item_list_10m,
            "interval",
            minutes=int(os.getenv("FEISHU_STATS_MINUTES", "10")),
            id="feishu_item_list_stats_10m",
            replace_existing=True,
        )
    if os.getenv("ENABLE_MAIL_S3_CRON", "1") == "1":
        scheduler.add_job(
            scheduled_mail_s3,
            "cron",
            minute=0,
            id="mail_s3_hourly",
            replace_existing=True,
        )
    scheduler.start()
    try:
        yield
    finally:
        scheduler.shutdown(wait=False)


app = FastAPI(title="shopee-scheduler", lifespan=lifespan)


class RunTaskRequest(BaseModel):
    task: str = "rcmd_id"
    env: Optional[dict[str, str]] = None


@app.get("/")
@app.get("/health")
def health():
    jobs = [
        {"id": job.id, "next_run_time": str(job.next_run_time)}
        for job in scheduler.get_jobs()
    ]
    return {
        "status": "ok",
        "service": "shopee-base",
        "app": "shopee-scheduler",
        "env": os.getenv("APP_ENV", "prod"),
        "jobs": jobs,
        "tasks": get_task_status(),
    }


@app.post("/tasks/run")
def run_task(req: RunTaskRequest):
    if req.task not in TASK_SCRIPTS:
        raise HTTPException(status_code=404, detail=f"未知任务: {req.task}")
    return start_task_process(req.task, extra_env=req.env)


@app.post("/tasks/{task_name}/stop")
def stop_task(task_name: str):
    if task_name not in TASK_SCRIPTS:
        raise HTTPException(status_code=404, detail=f"未知任务: {task_name}")
    return stop_task_process(task_name)


@app.get("/tasks/status")
def tasks_status():
    return get_task_status()


@app.post("/stats/feishu/send")
def trigger_feishu_stats():
    return send_10m_report(use_cluster_lock=False)


@app.post("/stats/feishu/item-list/send")
def trigger_feishu_item_list_stats():
    return send_item_list_10m_report(use_cluster_lock=False)
