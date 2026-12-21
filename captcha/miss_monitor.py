"""地区维度的验证码识别未命中滑动窗口监控与飞书告警（无重型依赖，避免提前拉起 PyTorch）。"""

from __future__ import annotations

import os
import threading
import time
from collections import Counter, deque
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlparse

import httpx
from loguru import logger

DEFAULT_WINDOW_SECONDS = int(os.environ.get("CAPTCHA_MISS_WINDOW", "60"))
DEFAULT_THRESHOLD = int(os.environ.get("CAPTCHA_MISS_THRESHOLD", "30"))
DEFAULT_COOLDOWN_SECONDS = int(os.environ.get("CAPTCHA_MISS_COOLDOWN", "300"))
DEFAULT_FEISHU_WEBHOOK = (
    "https://open.feishu.cn/open-apis/bot/v2/hook/6dc9f41a-6d36-4c35-b87f-0b14db07a875"
)
FEISHU_AT_USER_ID = "ou_ae4ab09893560016dd58ee3ffbedf5b5"
FEISHU_AT_TAG = f'<at user_id="{FEISHU_AT_USER_ID}">Rolins</at>'

_HOST_REGION_HINTS: tuple[tuple[str, str], ...] = (
    ("shopee.co.id", "ID"),
    ("id.xiapibuy.com", "ID"),
    ("shopee.co.th", "TH"),
    ("th.xiapibuy.com", "TH"),
    ("shopee.vn", "VN"),
    ("vn.xiapibuy.com", "VN"),
    ("shopee.com.br", "BR"),
    ("br.xiapibuy.com", "BR"),
    ("shopee.com.my", "MY"),
    ("my.xiapibuy.com", "MY"),
    ("shopee.ph", "PH"),
    ("shopee.com.ph", "PH"),
    ("ph.xiapibuy.com", "PH"),
    ("shopee.sg", "SG"),
    ("sg.xiapibuy.com", "SG"),
    ("shopee.tw", "TW"),
    ("xiapi.xiapibuy.com", "TW"),
    ("shopee.com.mx", "MX"),
    ("shopee.cl", "CL"),
    ("shopee.com.co", "CO"),
)


def infer_region_from_url(url: str) -> str:
    """从验证码或站点 URL 推断国家/地区代码；未知则返回 'UNKNOWN'。"""
    if not url:
        return "UNKNOWN"
    host = (urlparse(url).hostname or url).lower()
    for suffix, cc in _HOST_REGION_HINTS:
        if host == suffix or host.endswith("." + suffix):
            return cc
    return "UNKNOWN"


def send_default_feishu(msg: str) -> bool:
    """默认飞书 webhook 发送（自动 @Rolins）。"""
    text = msg if FEISHU_AT_USER_ID in msg else f"{FEISHU_AT_TAG}\n{msg}"
    try:
        resp = httpx.post(
            DEFAULT_FEISHU_WEBHOOK,
            json={"msg_type": "text", "content": {"text": text}},
            timeout=10,
        )
        return 200 <= resp.status_code < 300
    except Exception as exc:
        logger.error(f"[验证码监控] 飞书告警发送失败: {exc}")
        return False


def _mask_proxy(proxy: str) -> str:
    raw = (proxy or "").strip()
    if not raw:
        return "direct"
    return raw.split("@")[-1]


@dataclass(frozen=True)
class _MissEvent:
    ts: float
    wall_ts: float
    captcha_type: str
    reason: str
    phone: str
    target: str
    proxy: str
    source: str
    stage: str


@dataclass(frozen=True)
class _MissScope:
    region: str
    phone: str
    target: str
    proxy: str
    source: str
    notify_fn: Callable[[str], object] | None
    monitor: "CaptchaMissMonitor | None"


class CaptchaMissMonitor:
    """按地区统计滑动窗口内的验证码识别未命中次数，达阈值即飞书通知。"""

    def __init__(
        self,
        window_seconds: int | float | None = None,
        threshold: int | None = None,
        cooldown_seconds: int | float | None = None,
        notify_fn: Callable[[str], object] | None = None,
        now_fn: Callable[[], float] | None = None,
        wall_fn: Callable[[], float] | None = None,
    ) -> None:
        self.window_seconds = float(
            DEFAULT_WINDOW_SECONDS if window_seconds is None else window_seconds
        )
        self.threshold = int(DEFAULT_THRESHOLD if threshold is None else threshold)
        self.cooldown_seconds = float(
            DEFAULT_COOLDOWN_SECONDS if cooldown_seconds is None else cooldown_seconds
        )
        self._notify_fn = notify_fn or send_default_feishu
        self._now_fn = now_fn or time.monotonic
        self._wall_fn = wall_fn or time.time
        self._lock = threading.Lock()
        self._events: dict[str, deque[_MissEvent]] = {}
        self._last_alert_ts: dict[str, float] = {}

    def _evict_expired(self, dq: deque[_MissEvent], now: float) -> None:
        cutoff = now - self.window_seconds
        while dq and dq[0].ts < cutoff:
            dq.popleft()

    def get_window_count(self, region: str) -> int:
        cc = (region or "UNKNOWN").strip().upper() or "UNKNOWN"
        now = float(self._now_fn())
        with self._lock:
            dq = self._events.get(cc)
            if not dq:
                return 0
            self._evict_expired(dq, now)
            return len(dq)

    def reset(self, region: str | None = None) -> None:
        with self._lock:
            if region is None:
                self._events.clear()
                self._last_alert_ts.clear()
            else:
                cc = region.strip().upper() or "UNKNOWN"
                self._events.pop(cc, None)
                self._last_alert_ts.pop(cc, None)

    def record_miss(
        self,
        region: str,
        *,
        captcha_type: int | str | None = None,
        reason: str = "",
        stage: str = "recognize",
        phone: str = "",
        target: str = "",
        proxy: str = "",
        source: str = "",
        notify_fn: Callable[[str], object] | None = None,
    ) -> bool:
        """记录一次识别未命中；若在窗口内达到阈值且超出冷却时间，则触发飞书告警并返回 True。"""
        cc = (region or "UNKNOWN").strip().upper() or "UNKNOWN"
        now = float(self._now_fn())
        wall_now = float(self._wall_fn())
        ctype_str = (
            f"type{captcha_type}"
            if captcha_type not in (None, "", "?")
            else "unknown"
        )
        ev = _MissEvent(
            ts=now,
            wall_ts=wall_now,
            captcha_type=ctype_str,
            reason=(reason or "未命中").strip(),
            phone=str(phone or ""),
            target=str(target or ""),
            proxy=_mask_proxy(proxy),
            source=str(source or ""),
            stage=str(stage or "recognize"),
        )

        snapshot: list[_MissEvent] | None = None
        sender: Callable[[str], object] = self._notify_fn
        with self._lock:
            dq = self._events.setdefault(cc, deque())
            dq.append(ev)
            self._evict_expired(dq, now)
            if len(dq) >= self.threshold:
                last_ts = self._last_alert_ts.get(cc)
                if last_ts is None or (now - last_ts) >= self.cooldown_seconds:
                    self._last_alert_ts[cc] = now
                    snapshot = list(dq)
                    if notify_fn is not None:
                        sender = notify_fn

        if snapshot is None:
            return False

        msg = self._format_alert(cc, snapshot, wall_now)
        logger.error(f"[验证码监控][{cc}] {len(snapshot)}/{self.threshold} 次未命中，发送飞书告警")
        try:
            sender(msg)
        except Exception as exc:
            logger.error(f"[验证码监控][{cc}] 调用飞书通知回调异常: {exc}")
            if sender is not self._notify_fn:
                try:
                    self._notify_fn(msg)
                except Exception:
                    pass
        return True

    def _format_alert(self, cc: str, events: list[_MissEvent], wall_now: float) -> str:
        type_counts = Counter(e.captcha_type for e in events)
        reason_counts = Counter(e.reason for e in events)
        sources = sorted({e.source for e in events if e.source})

        type_summary = ", ".join(f"{k}={v}" for k, v in type_counts.most_common())
        reason_summary = "; ".join(f"{r} x{c}" for r, c in reason_counts.most_common(3))
        src_str = ", ".join(sources) if sources else "direct/unknown"
        now_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(wall_now))

        lines = [
            f"[验证码未命中告警][{cc}] {int(self.window_seconds)}秒内识别未命中 {len(events)} 次（阈值 {self.threshold} 次）",
            f"时间: {now_str}",
            f"调度来源: {src_str}",
            f"题型分布: {type_summary}",
            f"主要原因: {reason_summary}",
            "最近样本:",
        ]
        for item in events[-5:]:
            t_str = time.strftime("%H:%M:%S", time.localtime(item.wall_ts))
            acct = item.phone or "-"
            tgt = item.target or "-"
            lines.append(
                f"  - {t_str} {item.captcha_type} 账号={acct} 目标={tgt} 代理={item.proxy} | {item.reason[:60]}"
            )
        if self.cooldown_seconds > 0:
            lines.append(f"同地区冷却 {int(self.cooldown_seconds)} 秒内不重复通知")
        return "\n".join(lines)


_default_monitor_lock = threading.Lock()
_default_monitor: CaptchaMissMonitor | None = None
_tls = threading.local()


def get_default_monitor() -> CaptchaMissMonitor:
    global _default_monitor
    if _default_monitor is None:
        with _default_monitor_lock:
            if _default_monitor is None:
                _default_monitor = CaptchaMissMonitor()
    return _default_monitor


def _get_scope_stack() -> list[_MissScope]:
    stack = getattr(_tls, "stack", None)
    if stack is None:
        stack = []
        _tls.stack = stack
    return stack


@contextmanager
def captcha_miss_scope(
    country_code: str = "",
    *,
    phone: str = "",
    target: str = "",
    proxy: str = "",
    source: str = "",
    notify_fn: Callable[[str], object] | None = None,
    monitor: CaptchaMissMonitor | None = None,
):
    """在调度线程调用 solve_captcha 时绑定地区、账号、目标、代理与飞书通知上下文。"""
    scope = _MissScope(
        region=(country_code or "").strip().upper(),
        phone=str(phone or ""),
        target=str(target or ""),
        proxy=str(proxy or ""),
        source=str(source or ""),
        notify_fn=notify_fn,
        monitor=monitor,
    )
    stack = _get_scope_stack()
    stack.append(scope)
    try:
        yield scope
    finally:
        stack.pop()


def notify_active_miss(
    *,
    captcha_type: int | str | None = None,
    reason: str = "",
    stage: str = "recognize",
    page_url: str = "",
    proxy: str = "",
    region: str = "",
) -> bool:
    """由 captcha.solve 在识别阶段未命中时调用，上报至当前上下文对应的地区监控器。"""
    stack = _get_scope_stack()
    scope = stack[-1] if stack else None
    resolved_region = (
        (region or (scope.region if scope else "")).strip().upper()
        or infer_region_from_url(page_url)
    )
    mon = (scope.monitor if scope and scope.monitor is not None else get_default_monitor())
    return mon.record_miss(
        resolved_region,
        captcha_type=captcha_type,
        reason=reason,
        stage=stage,
        phone=scope.phone if scope else "",
        target=scope.target if scope else "",
        proxy=proxy or (scope.proxy if scope else ""),
        source=scope.source if scope else "",
        notify_fn=scope.notify_fn if scope else None,
    )
