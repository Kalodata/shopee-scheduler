"""TH 商详采集任务插件（示例：新增店铺列表/搜索/其他站点时，直接复制本文件改 4 个方法即可）。"""
from __future__ import annotations

import json
import math
import os
import re
import threading
import time
from typing import Any

import requests

from clients import tls
from device.endpoints.request_config import resolve_context_tls_kwargs
from device.pdp import (
    _lock_for,
    apply_response_cookies,
    build_pdp_request,
    classify,
    fetch_pdp_companions_v387,
)
from device.signature_stats import record_signature_response
from service.models.app.device.AppContextModel import AppContext
from tasks.base import BaseTaskPlugin, ValidateOutcome

MAX_RESULT_BYTES = 2 * 1024 * 1024
_RISK_BLOCK_ERRORS = frozenset({90309999, 10002, -100, 403, 418, 429})


def _parse_product_id(product_id: str, url: str = "") -> tuple[str, str] | None:
    parts = [p for p in (product_id or "").strip().split(".") if p]
    if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
        return parts[0], parts[1]
    if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
        return parts[1], parts[2]
    m = re.search(r"/product/(\d+)/(\d+)", url or "")
    if m:
        return m.group(1), m.group(2)
    m2 = re.search(r"-i\.(\d+)\.(\d+)", url or "")
    if m2:
        return m2.group(1), m2.group(2)
    return None


def _sanitize_json(obj: Any) -> Any:
    if isinstance(obj, float) and (math.isnan(obj) or math.isinf(obj)):
        return None
    if isinstance(obj, dict):
        return {k: _sanitize_json(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_json(v) for v in obj]
    return obj


class TaskPlugin(BaseTaskPlugin):
    name = "th_pdp"
    region = "th"
    app_key = "PDP.PC"

    def __init__(self, client_cfg: dict[str, Any] | None = None) -> None:
        cfg = client_cfg or {}
        self.base_url = (cfg.get("api_base") or os.environ.get("TASK_API_BASE") or "").rstrip("/")
        self.api_key = cfg.get("api_key") or os.environ.get("TASK_API_KEY", "")
        self.source = cfg.get("source") or os.environ.get("TASK_SOURCE", "")
        self.platform = cfg.get("platform") or os.environ.get("TASK_PLATFORM", "shopee_th")
        self.with_companions = os.environ.get("TH_PDP_COMPANIONS", "1") != "0"
        self._tls = threading.local()

    def _session(self) -> requests.Session:
        sess = getattr(self._tls, "session", None)
        if sess is None:
            sess = requests.Session()
            sess.trust_env = False
            adapter = requests.adapters.HTTPAdapter(pool_connections=32, pool_maxsize=32)
            sess.mount("http://", adapter)
            sess.mount("https://", adapter)
            self._tls.session = sess
        return sess

    def claim_tasks(self, limit: int = 500) -> list[dict[str, Any]]:
        url = f"{self.base_url}/tasks/claim"
        limit_val = max(1, min(1000, int(limit)))
        last_err = ""
        for attempt in range(4):
            try:
                resp = self._session().post(
                    url,
                    headers={"X-API-Key": self.api_key, "Content-Type": "application/json"},
                    json={"source": self.source, "platform": self.platform, "limit": limit_val},
                    timeout=(10.0, 30.0),
                )
            except requests.RequestException as exc:
                last_err = f"{type(exc).__name__}: {exc}"
                time.sleep(min(8.0, 1.0 * (2 ** attempt)))
                continue
            if resp.status_code == 200:
                raw_list = list((resp.json() or {}).get("tasks") or [])
                out = []
                for t in raw_list:
                    pid = str(t.get("product_id") or "").strip()
                    turl = str(t.get("url") or "").strip()
                    ids = _parse_product_id(pid, turl)
                    if not ids:
                        continue
                    out.append({
                        "id": str(t["id"]),
                        "product_id": pid,
                        "url": turl,
                        "shop_id": ids[0],
                        "item_id": ids[1],
                        "lease_token": str(t["lease_token"]),
                        "lease_until": str(t.get("lease_until") or ""),
                    })
                return out
            if resp.status_code in (408, 429, 500, 502, 503, 504):
                last_err = f"HTTP {resp.status_code}"
                time.sleep(min(12.0, 1.5 * (2 ** attempt)))
                continue
            raise RuntimeError(f"claim 失败: HTTP {resp.status_code} {resp.text[:200]}")
        raise RuntimeError(f"claim 重试耗尽: {last_err}")

    def execute(self, ac: AppContext, task: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        item_id, shop_id = str(task["item_id"]), str(task["shop_id"])
        url, headers, cookies = build_pdp_request(ac, item_id, shop_id, language="th", rich_params=True)
        with _lock_for(ac):
            timeout = ac.transport.http_timeout
            proxy = ac.transport.http_proxy or None
        req_kwargs = {"headers": headers, "cookies": cookies, "timeout": timeout, "proxy": proxy}
        req_kwargs.update(resolve_context_tls_kwargs(ac))
        resp = tls.request("GET", url, **req_kwargs)
        with _lock_for(ac):
            record_signature_response(ac, "pdp_get")
        apply_response_cookies(ac, resp)
        http = resp.status_code
        body = resp.json()
        return http, body

    def validate(self, task: dict[str, Any], http_status: int, raw_body: dict[str, Any]) -> ValidateOutcome:
        rec = classify(raw_body, http_status)
        kind = rec["kind"]
        if kind == "captcha":
            return ValidateOutcome(status="captcha", reason="418_action_3", captcha_body=raw_body)
        if kind in ("denied", "blocked", "login_required"):
            return ValidateOutcome(status="denied", reason=f"{kind}:http={http_status}:err={raw_body.get('error')}")
        if not (http_status == 200 and isinstance(raw_body, dict) and ("data" in raw_body or "error" in raw_body)):
            return ValidateOutcome(status="retry", reason=f"http_{http_status}")

        # 本地合规校验
        if any(k in raw_body for k in ("0", "2", "4", "6")):
            return ValidateOutcome(status="retry", reason="risk_block_leaked")
        for req_key in ("bff_meta", "data", "error", "error_msg"):
            if req_key not in raw_body:
                return ValidateOutcome(status="retry", reason=f"missing_key:{req_key}")
        err_val = raw_body.get("error")
        if isinstance(err_val, int) and (err_val in _RISK_BLOCK_ERRORS or 90_300_000 <= err_val <= 90_399_999):
            return ValidateOutcome(status="retry", reason=f"risk_error:{err_val}")
        if err_val in (None, 0):
            data = raw_body.get("data")
            if not isinstance(data, dict) or not isinstance(data.get("item"), dict):
                return ValidateOutcome(status="retry", reason="ok_without_item")
            item_obj = data["item"]
            resp_iid = str(item_obj.get("item_id") or item_obj.get("itemid") or "").strip()
            if not resp_iid or resp_iid != str(task["item_id"]):
                return ValidateOutcome(status="retry", reason=f"item_mismatch:{resp_iid}")
            shop_det = data.get("shop_detailed")
            if not isinstance(shop_det, dict) or not shop_det:
                return ValidateOutcome(status="retry", reason="missing_shop_detailed")

        try:
            payload_str = json.dumps(raw_body, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        except ValueError:
            payload_str = json.dumps(_sanitize_json(raw_body), ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        payload = payload_str.encode("utf-8")
        if len(payload) > MAX_RESULT_BYTES:
            return ValidateOutcome(status="retry", reason=f"exceeds_2mib:{len(payload)}")

        return ValidateOutcome(status="ok", reason="ok", payload_bytes=payload)

    def maybe_send_companions(self, ac: AppContext, task: dict[str, Any]) -> dict[str, Any] | None:
        """可选伴随请求：若伴随接口返回 418 action=3，返回其 body 供触发异步过码。"""
        if not self.with_companions:
            return None
        comp = fetch_pdp_companions_v387(
            ac, str(task["item_id"]), str(task["shop_id"]), language="th", concurrent=True,
        )
        for c in comp:
            if c.get("http") == 418 and isinstance(c.get("body"), dict) and classify(c["body"], 418)["kind"] == "captcha":
                return c["body"]
        return None

    def submit(self, task: dict[str, Any], payload_bytes: bytes) -> tuple[bool, int, str]:
        url = f"{self.base_url}/tasks/result"
        headers = {
            "X-API-Key": self.api_key,
            "Content-Type": "application/json",
            "X-Task-Id": str(task["id"]),
            "X-Lease-Token": str(task["lease_token"]),
        }
        last_err = ""
        for attempt in range(4):
            try:
                resp = self._session().post(url, headers=headers, data=payload_bytes, timeout=(10.0, 45.0))
            except requests.RequestException as exc:
                last_err = f"{type(exc).__name__}: {exc}"
                time.sleep(min(10.0, 0.8 * (2 ** attempt)))
                continue
            try:
                body = resp.json()
            except ValueError:
                body = {"raw": (resp.text or "")[:300]}
            if resp.status_code == 200:
                return (body.get("accepted") is True), 200, str(body.get("receipt_id") or body.get("error") or "")
            if resp.status_code in (408, 429, 500, 502, 503, 504):
                last_err = f"HTTP {resp.status_code}"
                time.sleep(min(10.0, 1.0 * (2 ** attempt)))
                continue
            return False, resp.status_code, str(body)[:200]
        return False, 0, last_err
