"""执行机本地 Redis 任务池与过码队列封装。

使用 Redis Stream 作为主任务池（支持消费者组 XREADGROUP + XACK + XAUTOCLAIM 防崩丢单）；
使用 Redis List 作为轻量高速过码队列（LPUSH / BRPOP）。
"""
from __future__ import annotations

import json
import time
from typing import Any

import redis

from config import REDIS_URL


class RedisTaskPool:
    def __init__(self, redis_url: str = REDIS_URL, *, task_name: str = "th_pdp"):
        self.redis_url = redis_url
        self.task_name = task_name
        self.stream_key = f"shopee:tasks:{task_name}"
        self.group_name = f"grp:{task_name}"
        self.captcha_queue_key = f"shopee:captcha:{task_name}"
        self.client = redis.Redis.from_url(redis_url, decode_responses=True)

    def ping(self) -> bool:
        return bool(self.client.ping())

    def ensure_group(self) -> None:
        try:
            self.client.xgroup_create(self.stream_key, self.group_name, id="0", mkstream=True)
        except redis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def pending_estimate(self) -> int:
        """当前 Stream 中尚未被消费确认（含未消费 + PEL 待确认）的估算积压数。"""
        try:
            info = self.client.xinfo_groups(self.stream_key)
            for g in info:
                if g.get("name") == self.group_name:
                    lag = g.get("lag")
                    pending = int(g.get("pending") or 0)
                    if lag is not None:
                        return int(lag) + pending
                    return int(self.client.xlen(self.stream_key))
        except redis.ResponseError:
            pass
        return int(self.client.xlen(self.stream_key))

    def push_tasks(self, tasks: list[dict[str, Any]]) -> int:
        if not tasks:
            return 0
        self.ensure_group()
        pipe = self.client.pipeline(transaction=False)
        for t in tasks:
            pipe.xadd(self.stream_key, {"payload": json.dumps(t, ensure_ascii=False)})
        pipe.execute()
        return len(tasks)

    def read_task(self, consumer: str, *, block_ms: int = 3000) -> tuple[str, dict[str, Any]] | None:
        """从消费者组读取 1 条任务；优先处理本消费者残留或超时的旧消息。"""
        self.ensure_group()
        # 1) 尝试认领超时（>120s）未 ACK 的消息（防其它 worker 崩掉导致丢单）
        try:
            claimed = self.client.xautoclaim(
                self.stream_key, self.group_name, consumer, min_idle_time=120_000, start_id="0-0", count=1,
            )
            # redis-py 返回 (next_start_id, [(msg_id, fields)], deleted_ids)
            msgs = claimed[1] if isinstance(claimed, (list, tuple)) and len(claimed) > 1 else []
            if msgs:
                msg_id, fields = msgs[0]
                return msg_id, json.loads(fields["payload"])
        except Exception:
            pass

        # 2) 读取新消息
        res = self.client.xreadgroup(
            self.group_name, consumer, {self.stream_key: ">"}, count=1, block=block_ms,
        )
        if not res:
            return None
        _, entries = res[0]
        if not entries:
            return None
        msg_id, fields = entries[0]
        return msg_id, json.loads(fields["payload"])

    def ack_task(self, msg_id: str) -> None:
        pipe = self.client.pipeline(transaction=False)
        pipe.xack(self.stream_key, self.group_name, msg_id)
        pipe.xdel(self.stream_key, msg_id)
        pipe.execute()

    def requeue_task(self, msg_id: str, task: dict[str, Any]) -> None:
        """任务未完成（如账号遇到 418 或重试）：确认原消息并重新入队尾。"""
        pipe = self.client.pipeline(transaction=False)
        pipe.xack(self.stream_key, self.group_name, msg_id)
        pipe.xdel(self.stream_key, msg_id)
        pipe.xadd(self.stream_key, {"payload": json.dumps(task, ensure_ascii=False)})
        pipe.execute()

    def push_captcha_job(self, region: str, userid: str, captcha_body: dict[str, Any], *, app_key: str = "PDP.PC") -> None:
        job = {
            "region": region,
            "userid": str(userid),
            "app_key": app_key,
            "body": captcha_body,
            "enqueued_at": time.time(),
        }
        self.client.lpush(self.captcha_queue_key, json.dumps(job, ensure_ascii=False))

    def pop_captcha_job(self, timeout_sec: int = 2) -> dict[str, Any] | None:
        item = self.client.brpop(self.captcha_queue_key, timeout=timeout_sec)
        if not item:
            return None
        _, raw = item
        return json.loads(raw)

    def captcha_queue_len(self) -> int:
        return int(self.client.llen(self.captcha_queue_key))

    def incr_stat(self, client_key: str, field: str, delta: int = 1) -> None:
        from datetime import datetime
        from zoneinfo import ZoneInfo

        day = datetime.now(ZoneInfo("Asia/Shanghai")).strftime("%Y-%m-%d")
        key = f"shopee:stats:{day}:{client_key}"
        pipe = self.client.pipeline(transaction=False)
        pipe.hincrby(key, field, delta)
        pipe.expire(key, 86400 * 30)
        pipe.execute()

    def read_today_stats(self, client_key: str, day_str: str = "") -> dict[str, int]:
        from datetime import datetime
        from zoneinfo import ZoneInfo

        day = day_str or datetime.now(ZoneInfo("Asia/Shanghai")).strftime("%Y-%m-%d")
        raw = self.client.hgetall(f"shopee:stats:{day}:{client_key}") or {}
        return {k: int(v) for k, v in raw.items()}

    def incr_record(self, task_name: str, field: str, delta: int = 1, day_str: str = "") -> None:
        """实时累加任务拉取/推送记录（键名 {task_name}:{YYYY-MM-DD}，TTL 30 天）。"""
        from datetime import datetime
        from zoneinfo import ZoneInfo

        day = day_str or datetime.now(ZoneInfo("Asia/Shanghai")).strftime("%Y-%m-%d")
        key = f"{task_name}:{day}"
        pipe = self.client.pipeline(transaction=False)
        pipe.hincrby(key, field, int(delta))
        pipe.expire(key, 86400 * 30)
        pipe.execute()

    def set_record(self, task_name: str, field: str, value: int, day_str: str = "") -> None:
        """写入任务远端确认成功数等绝对值（键名 {task_name}:{YYYY-MM-DD}，TTL 30 天）。"""
        from datetime import datetime
        from zoneinfo import ZoneInfo

        day = day_str or datetime.now(ZoneInfo("Asia/Shanghai")).strftime("%Y-%m-%d")
        key = f"{task_name}:{day}"
        pipe = self.client.pipeline(transaction=False)
        pipe.hset(key, field, int(value))
        pipe.expire(key, 86400 * 30)
        pipe.execute()

    def read_record(self, task_name: str, day_str: str = "") -> dict[str, int]:
        from datetime import datetime
        from zoneinfo import ZoneInfo

        day = day_str or datetime.now(ZoneInfo("Asia/Shanghai")).strftime("%Y-%m-%d")
        raw = self.client.hgetall(f"{task_name}:{day}") or {}
        return {k: int(v) for k, v in raw.items()}
