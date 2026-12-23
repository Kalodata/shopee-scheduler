"""登录态 PDP 任务插件（从外部机器 Redis 拉取任务并回写结果，未对接时安全空转）。"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Any

import redis

from config import RESULT_REDIS_KEY, RESULT_REDIS_URL, SOURCE_REDIS_KEY, SOURCE_REDIS_MODE, SOURCE_REDIS_URL
from service.models.app.device.AppContextModel import AppContext
from tasks.base import ValidateOutcome
from tasks.th_pdp import TaskPlugin as _BaseLoginPdpPlugin


def _parse_ids(raw: dict[str, Any]) -> tuple[str, str] | None:
    sid = str(raw.get("shop_id") or raw.get("shopid") or "").strip()
    iid = str(raw.get("item_id") or raw.get("itemid") or "").strip()
    if sid.isdigit() and iid.isdigit():
        return sid, iid
    pid = str(raw.get("product_id") or "").strip()
    url = str(raw.get("url") or "").strip()
    parts = [p for p in pid.split(".") if p]
    if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
        return parts[0], parts[1]
    if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
        return parts[1], parts[2]
    m = re.search(r"/product/(\d+)/(\d+)", url)
    if m:
        return m.group(1), m.group(2)
    m2 = re.search(r"-i\.(\d+)\.(\d+)", url)
    if m2:
        return m2.group(1), m2.group(2)
    return None


class TaskPlugin(_BaseLoginPdpPlugin):
    name = "redis_pdp"
    region = os.environ.get("SHOPEE_REGION", "th").strip().lower() or "th"
    app_key = "PDP.PC"
    requires_login = True

    def __init__(self, client_cfg: dict[str, Any] | None = None) -> None:
        super().__init__(client_cfg=client_cfg)
        cfg = client_cfg or {}
        if cfg.get("region"):
            self.region = str(cfg["region"]).strip().lower()
        api_base = str(cfg.get("api_base") or "").strip()
        self.source_redis_url = api_base if api_base.startswith(("redis://", "rediss://")) else SOURCE_REDIS_URL
        self.source_redis_key = str(cfg.get("platform") or SOURCE_REDIS_KEY).strip() or "shopee:source:tasks"
        self.source_mode = (os.environ.get("SOURCE_REDIS_MODE") or SOURCE_REDIS_MODE or "list").strip().lower()
        self.result_redis_url = RESULT_REDIS_URL or self.source_redis_url
        self.result_redis_key = RESULT_REDIS_KEY or "shopee:result:tasks"
        self._src_client: redis.Redis | None = None
        self._res_client: redis.Redis | None = None

    def _get_src(self) -> redis.Redis | None:
        if not self.source_redis_url:
            return None
        if self._src_client is None:
            self._src_client = redis.Redis.from_url(
                self.source_redis_url,
                decode_responses=True,
                socket_connect_timeout=5.0,
                socket_timeout=8.0,
            )
        return self._src_client

    def _get_res(self) -> redis.Redis | None:
        if not self.result_redis_url:
            return None
        if self._res_client is None:
            self._res_client = redis.Redis.from_url(
                self.result_redis_url,
                decode_responses=False,
                socket_connect_timeout=5.0,
                socket_timeout=8.0,
            )
        return self._res_client

    def claim_tasks(self, limit: int = 500) -> list[dict[str, Any]]:
        src = self._get_src()
        if src is None:
            return []
        batch_n = max(1, min(1000, int(limit)))
        raw_items: list[str] = []
        if self.source_mode == "stream":
            group = "shopee_exec_group"
            try:
                src.xgroup_create(self.source_redis_key, group, id="0", mkstream=True)
            except redis.ResponseError:
                pass
            res = src.xreadgroup(group, "feeder", {self.source_redis_key: ">"}, count=batch_n)
            for _sname, entries in res:
                for msg_id, fields in entries:
                    payload = fields.get("payload") or json.dumps(fields, ensure_ascii=False)
                    raw_items.append(payload)
                    src.xack(self.source_redis_key, group, msg_id)
        else:
            pipe = src.pipeline()
            for _ in range(batch_n):
                pipe.lpop(self.source_redis_key)
            for val in pipe.execute():
                if val is not None:
                    raw_items.append(str(val))

        out: list[dict[str, Any]] = []
        for idx, raw in enumerate(raw_items):
            try:
                obj = json.loads(raw) if raw.strip().startswith("{") else {"product_id": raw.strip()}
            except Exception:
                continue
            ids = _parse_ids(obj)
            if not ids:
                continue
            tid = str(obj.get("id") or obj.get("task_id") or f"{ids[0]}.{ids[1]}.{int(time.time() * 1000)}_{idx}")
            out.append({
                "id": tid,
                "shop_id": ids[0],
                "item_id": ids[1],
                "product_id": str(obj.get("product_id") or f"{ids[0]}.{ids[1]}"),
                "url": str(obj.get("url") or ""),
                "raw": obj,
            })
        return out

    def execute(self, ac: AppContext, task: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return super().execute(ac, task)

    def validate(self, task: dict[str, Any], http_status: int, raw_body: dict[str, Any]) -> ValidateOutcome:
        return super().validate(task, http_status, raw_body)

    def submit(self, task: dict[str, Any], payload_bytes: bytes) -> tuple[bool, int, str]:
        res_cli = self._get_res()
        if res_cli is not None:
            record = json.dumps(
                {
                    "task_id": task.get("id"),
                    "shop_id": task.get("shop_id"),
                    "item_id": task.get("item_id"),
                    "region": self.region,
                    "payload": json.loads(payload_bytes.decode("utf-8")),
                },
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
            res_cli.rpush(self.result_redis_key, record)
            return True, 200, "redis_pushed"
        if self.base_url:
            return super().submit(task, payload_bytes)
        return True, 200, "no_sink_configured"
