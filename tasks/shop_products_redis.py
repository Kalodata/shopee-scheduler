"""对接主分支 Athena->Redis 店铺商品窗口的登录态采集插件。

消费格式（与主分支 tasks/查app用shop和商品数据.py 对齐）：
  key   = shop_products:{COUNTRY}:{PARTITION_DAY}:{shop_id % 64}
  field = shop_id
  value = ["pid1", "pid2", ...]
"""
from __future__ import annotations

import json
import os
import time
from typing import Any

import redis

from config import RESULT_REDIS_KEY, RESULT_REDIS_URL, SOURCE_REDIS_URL
from service.models.app.device.AppContextModel import AppContext
from tasks.base import ValidateOutcome
from tasks.th_pdp import TaskPlugin as _BaseLoginPdpPlugin

_REGION_LANG = {
    "th": "th",
    "id": "id",
    "vn": "vi",
    "br": "pt-BR",
    "tw": "zh-Hant",
    "my": "en",
    "sg": "en",
    "ph": "en",
}

# 原子从 Hash 中取出最多 ARGV[1] 个店铺并删除，避免重复消费且不阻塞 Redis
_POP_SHARD_LUA = """
local res = redis.call('HSCAN', KEYS[1], '0', 'COUNT', tonumber(ARGV[1]))
local arr = res[2]
local out = {}
for i = 1, #arr, 2 do
    local k = arr[i]
    local v = arr[i + 1]
    redis.call('HDEL', KEYS[1], k)
    table.insert(out, k)
    table.insert(out, v)
end
return out
"""


class TaskPlugin(_BaseLoginPdpPlugin):
    name = "shop_products_redis"
    region = os.environ.get("SHOPEE_REGION", "id").strip().lower() or "id"
    app_key = "PDP.PC"
    requires_login = True

    def __init__(self, client_cfg: dict[str, Any] | None = None) -> None:
        super().__init__(client_cfg=client_cfg)
        cfg = client_cfg or {}
        if cfg.get("region"):
            self.region = str(cfg["region"]).strip().lower()
        self.language = _REGION_LANG.get(self.region, "en")
        api_base = str(cfg.get("api_base") or "").strip()
        self.source_redis_url = api_base if api_base.startswith(("redis://", "rediss://")) else SOURCE_REDIS_URL
        self.country = str(cfg.get("source") or os.environ.get("SOURCE_COUNTRY") or self.region).strip().lower()
        self.partition_day = str(cfg.get("platform") or os.environ.get("SOURCE_PARTITION_DAY") or "").strip()
        self.shards = int(os.environ.get("SOURCE_REDIS_SHARDS") or 64)
        self.result_redis_url = RESULT_REDIS_URL
        self.result_redis_key = RESULT_REDIS_KEY or "shopee:result:tasks"
        self._src_client: redis.Redis | None = None
        self._res_client: redis.Redis | None = None
        self._pop_sha: str | None = None
        self._shard_cursor = 0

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

    def _resolve_partition_day(self, src: redis.Redis) -> str:
        if self.partition_day:
            return self.partition_day
        # 未指定分区日时，自动探测当前最新的 shop_products:{country}:{day}:*
        prefix = f"shop_products:{self.country}:"
        days: set[str] = set()
        for key in src.scan_iter(match=f"{prefix}*", count=200):
            parts = str(key).split(":")
            if len(parts) == 4 and parts[2].isdigit():
                days.add(parts[2])
        return max(days) if days else ""

    def claim_tasks(self, limit: int = 500) -> list[dict[str, Any]]:
        src = self._get_src()
        if src is None:
            return []
        day = self._resolve_partition_day(src)
        if not day:
            return []

        if self._pop_sha is None:
            self._pop_sha = src.script_load(_POP_SHARD_LUA)

        out: list[dict[str, Any]] = []
        target = max(1, int(limit))
        checked = 0
        while len(out) < target and checked < self.shards:
            shard = self._shard_cursor % self.shards
            self._shard_cursor += 1
            checked += 1
            key = f"shop_products:{self.country}:{day}:{shard}"
            try:
                raw_pairs = src.evalsha(self._pop_sha, 1, key, 10)
            except redis.exceptions.NoScriptError:
                self._pop_sha = src.script_load(_POP_SHARD_LUA)
                raw_pairs = src.evalsha(self._pop_sha, 1, key, 10)
            if not raw_pairs:
                continue
            for i in range(0, len(raw_pairs), 2):
                shop_id = str(raw_pairs[i]).strip()
                try:
                    pids = json.loads(raw_pairs[i + 1])
                except Exception:
                    continue
                if not isinstance(pids, list):
                    continue
                for pid in pids:
                    item_id = str(pid).strip()
                    if not item_id.isdigit() or not shop_id.isdigit():
                        continue
                    out.append({
                        "id": f"{shop_id}.{item_id}",
                        "shop_id": shop_id,
                        "item_id": item_id,
                        "region": self.region,
                        "partition_day": day,
                        "ts": int(time.time()),
                    })
        return out

    def execute(self, ac: AppContext, task: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        from clients import tls
        from device.endpoints.request_config import resolve_context_tls_kwargs
        from device.pdp import _lock_for, apply_response_cookies, build_pdp_request
        from device.signature_stats import record_signature_response

        item_id, shop_id = str(task["item_id"]), str(task["shop_id"])
        url, headers, cookies = build_pdp_request(
            ac, item_id, shop_id, language=self.language, rich_params=True
        )
        with _lock_for(ac):
            timeout = ac.transport.http_timeout
            proxy = ac.transport.http_proxy or None
        req_kwargs = {"headers": headers, "cookies": cookies, "timeout": timeout, "proxy": proxy}
        req_kwargs.update(resolve_context_tls_kwargs(ac))
        resp = tls.request("GET", url, **req_kwargs)
        with _lock_for(ac):
            record_signature_response(ac, "pdp_get")
        apply_response_cookies(ac, resp)
        return resp.status_code, resp.json()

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
