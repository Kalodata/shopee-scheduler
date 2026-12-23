"""任务执行日志：把当前执行上下文的链路日志和原始响应转发到任务日志。

worker 在开始执行任务时设置 sink；业务代码调用 trace() 或使用 loguru 打日志，
都会进入当前任务的执行日志。没有 sink 时 trace() 只写 loguru DEBUG。
"""
import threading
from contextvars import ContextVar
from typing import Callable

from loguru import logger

_sink: ContextVar[Callable[[str], None] | None] = ContextVar("task_log_sink", default=None)
_sink_installed = False
_install_lock = threading.Lock()


def set_sink(sink):
    global _sink_installed
    with _install_lock:
        if not _sink_installed:
            logger.add(_forward, level="DEBUG", format="{message}", enqueue=False)
            _sink_installed = True
    _sink.set(sink)


def clear_sink():
    _sink.set(None)


def trace(message: str):
    sink = _sink.get()
    if sink is not None:
        try:
            sink(message)
        except Exception:
            pass
    else:
        logger.debug(message)


def trace_response(label: str, status, url: str, text: str, *, limit: int = 8000,
                   success_limit: int | None = None):
    """记录一次响应；成功的设备链路只保留预览，失败时保留完整内容。"""
    trace(f"[{label}] HTTP {status} {url}")
    if not text:
        return
    cap = success_limit if (success_limit and status == 200) else limit
    body = text if len(text) <= cap else f"{text[:cap]}...[truncated {len(text) - cap} chars]"
    trace(f"[{label}] response: {body}")


def _forward(message):
    sink = _sink.get()
    if sink is None:
        return
    record = message.record
    try:
        sink(f"{record['time'].strftime('%H:%M:%S')} | {record['level'].name:<7} | "
             f"{record['message']}")
    except Exception:
        pass
