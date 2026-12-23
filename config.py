"""全局配置：统一从环境变量与项目根目录 .env 读取，不硬编码环境差异与业务凭据。"""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def load_dotenv(env_path: Path | None = None) -> None:
    target = env_path or (ROOT / ".env")
    if not target.is_file():
        return
    for raw in target.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


load_dotenv()


def env_str(key: str, default: str = "") -> str:
    return (os.environ.get(key) or default).strip()


def env_int(key: str, default: int) -> int:
    raw = env_str(key)
    return int(raw) if raw else default


def env_float(key: str, default: float) -> float:
    raw = env_str(key)
    return float(raw) if raw else default


# 执行机本地账号与任务配置库 PostgreSQL
ACCOUNT_DB_DSN = env_str(
    "SHOPEE_ACCOUNT_DB_DSN",
    "host=127.0.0.1 port=5432 dbname=shopee_accounts user=shopee password=CHANGE_ME_PG_PASS connect_timeout=10",
)

# 执行机本地 Redis（任务分发与过码队列）
REDIS_URL = env_str("SHOPEE_REDIS_URL", "redis://127.0.0.1:6379/0")

# 外部任务源 Redis（尚未对接时留空即可）
SOURCE_REDIS_URL = env_str("SOURCE_REDIS_URL", "")
SOURCE_REDIS_KEY = env_str("SOURCE_REDIS_KEY", "shopee:source:tasks")
SOURCE_REDIS_MODE = env_str("SOURCE_REDIS_MODE", "list")
RESULT_REDIS_URL = env_str("RESULT_REDIS_URL", "")
RESULT_REDIS_KEY = env_str("RESULT_REDIS_KEY", "shopee:result:tasks")

# 本机邮箱服务（email-registry）与本地兜底文件
EMAIL_API_BASE = env_str("EMAIL_REGISTRY_URL", "http://127.0.0.1:8002")
EMAIL_API_KEY = env_str("EMAIL_REGISTRY_KEY", "")
LOCAL_MAIL_FILE = Path(env_str("LOCAL_MAIL_FILE", str(ROOT / "data/mail_pool.txt")))
LOCAL_USED_MAIL_FILE = Path(env_str("LOCAL_USED_MAIL_FILE", str(ROOT / "data/used_emails.txt")))

# 代理默认配置
PROXY_PROVIDER = env_str("SHOPEE_PDP_PROXY_PROVIDER", "vpsnb")
PROXY_SESSION_MINUTES = env_int("SHOPEE_PROXY_SESSION_MINUTES", 60)

# 默认任务调度与账号水位
DEFAULT_REGION = env_str("SHOPEE_REGION", "th")
ACCOUNT_QUOTA_LIMIT = env_int("SHOPEE_ACCOUNT_QUOTA", 420)
ACCOUNT_MIN_POOL = env_int("SHOPEE_ACCOUNT_MIN_POOL", 20)
ACCOUNT_PEAK_POOL = env_int("SHOPEE_ACCOUNT_PEAK_POOL", 80)
REDIS_BACKPRESSURE_MAX = env_int("SHOPEE_REDIS_BACKPRESSURE_MAX", 2000)

# 控制面板配置
PANEL_PORT = env_int("PANEL_PORT", 8080)
PANEL_PASSWORD = env_str("PANEL_PASSWORD", "")
EMAIL_DB_DSN = env_str(
    "EMAIL_DB_DSN",
    "host=127.0.0.1 port=5432 dbname=shopee user=shopee password=CHANGE_ME_PG_PASS connect_timeout=10",
)
