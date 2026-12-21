"""items/list 调度公共秒级文件日志与账号频率/封禁诊断辅助。"""

from __future__ import annotations

import base64
import json
import os
import threading
import time
from pathlib import Path

from loguru import logger


def init_file_logger(prefix: str, base_dir: Path | None = None) -> Path | None:
    """开启秒级命名的本地日志落盘（可通过 SAVE_LOG=0 关闭），返回 logs 目录路径。"""
    if os.environ.get("SAVE_LOG", "1") != "1":
        return None
    root = Path(base_dir) if base_dir is not None else Path(__file__).resolve().parent
    log_dir = root / "logs"
    log_dir.mkdir(exist_ok=True)
    log_tpl = str(log_dir / f"{prefix}_{{time:YYYY-MM-DD_HH-mm-ss}}.log")
    logger.add(
        log_tpl,
        level="DEBUG",
        rotation="100 MB",
        encoding="utf-8",
        enqueue=True,
        backtrace=True,
        diagnose=False,
        format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level:<8} | {thread.name} | {function}:{line} - {message}",
    )
    return log_dir


class AcctRateTracker:
    """线程安全地记录同账号每次请求的间隔(gap_s)，用于分析采集频率与上限。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last_ts: dict[tuple[str, str], float] = {}

    def tick(self, cc: str, phone: str) -> float | None:
        now = time.monotonic()
        key = (cc.upper(), str(phone))
        with self._lock:
            prev = self._last_ts.get(key)
            self._last_ts[key] = now
        return None if prev is None else max(0.0, now - prev)


def format_rate_tag(used: int, limit: int, gap_s: float | None, cost_ms: int | None = None) -> str:
    gap_str = "-" if gap_s is None else f"{gap_s:.2f}s"
    cost_str = "-" if cost_ms is None else f"{cost_ms}ms"
    return f"cnt={used}/{limit} gap={gap_str} cost={cost_str}"


def decode_field1_reason(res: object) -> tuple[bool, str]:
    """尝试 base64 解码响应字段 `1`，返回 (是否封号标志, 解码原文)。"""
    if not isinstance(res, dict):
        return False, ""
    encoded = res.get("1")
    if not encoded or not isinstance(encoded, str):
        return False, ""
    try:
        pad = len(encoded) % 4
        raw = encoded + ("=" * (4 - pad) if pad else "")
        decoded = base64.b64decode(raw).decode("utf-8", errors="replace")
    except Exception:
        return False, ""
    try:
        obj = json.loads(decoded)
        if isinstance(obj, dict) and obj.get("7") == "msg_ac_error_unknown_issue_1":
            return True, decoded
    except Exception:
        pass
    return False, decoded


def brief_resp(res: object, limit: int = 300) -> str:
    """格式化异常/风控响应摘要，保留错误码与结构关键位。"""
    if not isinstance(res, dict):
        return f"raw={str(res)[:limit]}"
    meta = []
    for k in ("0", "3", "error", "error_code", "error_msg"):
        if k in res and res.get(k) not in (None, ""):
            meta.append(f"{k}={res.get(k)}")
    if "6" in res:
        meta.append("has6=True")
    if "9" in res:
        meta.append(f"9={res.get('9')}")
    try:
        raw = json.dumps(res, ensure_ascii=False, separators=(",", ":"))
    except Exception:
        raw = str(res)
    head = " ".join(meta)
    return f"{head} raw={raw[:limit]}" if head else f"raw={raw[:limit]}"
