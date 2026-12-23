"""代理挑选与跨机/跨天重绑辅助（不导入 captcha 模型，供轻量执行进程使用）。"""
from __future__ import annotations

import os
import threading
import time
from typing import Any

from clients import tls
from clients.proxy import ipipgo_transport, shifter_transport, vpsnb_transport
from config import PROXY_PROVIDER, PROXY_SESSION_MINUTES
from device.endpoints.report import apply_risk_token, read_risk_token, report
from service.models.app.device.AppContextModel import AppContext

_RECENT_IPS: dict[tuple[str, str], float] = {}
_RECENT_IPS_LOCK = threading.Lock()
_IP_TTL_SEC = 1800.0


def pick_healthy_proxy(region: str, *, provider: str = "", session_minutes: int = PROXY_SESSION_MINUTES) -> tuple[Any, dict[str, Any]]:
    prov = (provider or os.environ.get("SHOPEE_PDP_PROXY_PROVIDER") or PROXY_PROVIDER or "vpsnb").strip().lower()
    reg = (region or "th").lower()
    last_err = ""
    fallback = None

    for attempt in range(8):
        try:
            if prov == "vpsnb":
                tr = vpsnb_transport(reg, session_minutes=max(60, int(session_minutes)))
            elif prov == "shifter":
                tr = shifter_transport(reg, session_minutes=max(1, int(session_minutes)))
            else:
                os.environ["TK_PROXY_PROVIDER"] = "ipipgo"
                os.environ["TK_PROXY_SESSION_MINUTES"] = str(max(3, min(60, int(session_minutes))))
                tr = ipipgo_transport(reg)

            resp = tls.request("GET", "https://ipinfo.io/json", proxy=tr.http_proxy, timeout=(6.0, 10.0))
            if resp.status_code != 200:
                last_err = f"ipinfo_http={resp.status_code}"
                continue
            info = resp.json()
            country = str(info.get("country") or "").upper()
            if country and country != reg.upper():
                last_err = f"country={country}"
                continue
            org = str(info.get("org") or "")
            if reg == "th" and (org.startswith("AS23969") or "TOT Public Company" in org or org.startswith("AS132618") or "Real Future" in org):
                fallback = fallback or (tr, info)
                if attempt < 5:
                    last_err = f"deprioritized_isp={org}"
                    continue

            ip_addr = str(info.get("ip") or "")
            if ip_addr:
                now = time.monotonic()
                with _RECENT_IPS_LOCK:
                    expired = [k for k, ts in _RECENT_IPS.items() if now - ts > _IP_TTL_SEC]
                    for k in expired:
                        _RECENT_IPS.pop(k, None)
                    key = (reg, ip_addr)
                    if key not in _RECENT_IPS or attempt >= 6:
                        _RECENT_IPS[key] = now
                        return tr, info
                fallback = fallback or (tr, info)
                last_err = f"dup_ip={ip_addr}"
                continue
            return tr, info
        except Exception as exc:
            last_err = f"{type(exc).__name__}:{str(exc)[:60]}"
    if fallback is not None:
        return fallback
    raise RuntimeError(f"无法提取健康 {reg.upper()} {prov} 代理: {last_err}")


def rebind_account_proxy(ac: AppContext, *, provider: str = "", refresh_risk: bool = True) -> dict[str, Any]:
    """跨天/跨机领出账号时重绑当前机器可用代理并按需刷新 riskToken。"""
    tr, info = pick_healthy_proxy(ac.region.code, provider=provider)
    ac.transport = tr
    if refresh_risk:
        apply_risk_token(ac, read_risk_token(report(ac)))
    return info

