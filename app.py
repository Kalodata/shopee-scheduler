import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from apscheduler.schedulers.background import BackgroundScheduler
from fastapi import FastAPI

scheduler = BackgroundScheduler(timezone="Asia/Kuala_Lumpur")


def heartbeat_job():
    print(f"[scheduler] heartbeat at {datetime.now(timezone.utc).isoformat()}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    scheduler.add_job(heartbeat_job, "interval", minutes=5, id="heartbeat", replace_existing=True)
    scheduler.start()
    try:
        yield
    finally:
        scheduler.shutdown(wait=False)


app = FastAPI(title="shopee-scheduler", lifespan=lifespan)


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
    }
