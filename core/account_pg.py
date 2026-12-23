"""PostgreSQL 账号池客户端（shopee_accounts）。

状态枚举：
  0 = active       空闲可领用
  1 = in_use       某执行槽正在占用
  2 = cooldown     阶段满额或冷却中（cooldown_until 到期后可重新领用）
  3 = retired      永久死亡/合规校验
  4 = need_captcha 触发 418 action=3，等待独立过码进程解锁
"""
from __future__ import annotations

import os
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

import psycopg
from psycopg.rows import dict_row

from config import ACCOUNT_DB_DSN
from service.models.app.device.AppContextModel import AppContext


class AccountPGStore:
    """按线程复用长连接的 PG 账号池客户端，减少跨机建连开销。"""

    def __init__(self, dsn: str = ACCOUNT_DB_DSN, *, worker_id: str = ""):
        self.dsn = dsn
        self.worker_id = worker_id or f"exec-{os.getpid()}"
        self._tls = threading.local()

    def _conn(self) -> psycopg.Connection:
        conn: psycopg.Connection | None = getattr(self._tls, "conn", None)
        if conn is not None and not conn.closed:
            return conn
        conn = psycopg.connect(self.dsn, row_factory=dict_row, autocommit=True)
        self._tls.conn = conn
        return conn

    def _reset_conn(self) -> None:
        conn: psycopg.Connection | None = getattr(self._tls, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            self._tls.conn = None

    def _execute(self, fn):
        for attempt in range(2):
            try:
                return fn(self._conn())
            except psycopg.OperationalError:
                self._reset_conn()
                if attempt == 1:
                    raise

    def ensure_schema_status4(self) -> None:
        """兼容扩展旧表 CHECK 约束以支持 status=4 (need_captcha)。"""
        def _run(conn: psycopg.Connection):
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT conname, pg_get_constraintdef(oid) AS def
                    FROM pg_constraint
                    WHERE conrelid = 'shopee_accounts'::regclass AND contype = 'c'
                    """
                )
                for row in cur.fetchall():
                    if "status" in (row["def"] or "") and "4" not in (row["def"] or ""):
                        cur.execute(f'ALTER TABLE shopee_accounts DROP CONSTRAINT "{row["conname"]}"')
                        cur.execute(
                            "ALTER TABLE shopee_accounts ADD CONSTRAINT shopee_accounts_status_check CHECK (status IN (0, 1, 2, 3, 4))"
                        )
        self._execute(_run)

    def ensure_task_clients_schema(self) -> None:
        """创建多业务优先级配置表 task_clients（独立部署，不预设任何外部业务凭据）。"""
        def _run(conn: psycopg.Connection):
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS task_clients (
                        id              SERIAL PRIMARY KEY,
                        client_key      VARCHAR(64) NOT NULL UNIQUE,
                        task_plugin     VARCHAR(64) NOT NULL,
                        region          VARCHAR(16) NOT NULL DEFAULT 'th',
                        requires_login  BOOLEAN NOT NULL DEFAULT TRUE,
                        priority        INTEGER NOT NULL DEFAULT 50,
                        schedule_start  VARCHAR(8) NOT NULL DEFAULT '09:00',
                        schedule_end    VARCHAR(8) NOT NULL DEFAULT '12:00',
                        api_base        VARCHAR(255) NOT NULL DEFAULT '',
                        api_key         VARCHAR(255) NOT NULL DEFAULT '',
                        source          VARCHAR(64) NOT NULL DEFAULT '',
                        platform        VARCHAR(64) NOT NULL DEFAULT '',
                        unit_price      NUMERIC(10, 4) NOT NULL DEFAULT 0.02,
                        enabled         BOOLEAN NOT NULL DEFAULT TRUE,
                        note            VARCHAR(255) NOT NULL DEFAULT '',
                        created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    );
                    """
                )
                cur.execute(
                    "ALTER TABLE task_clients ADD COLUMN IF NOT EXISTS unit_price NUMERIC(10, 4) NOT NULL DEFAULT 0.02;"
                )
        self._execute(_run)

    def list_enabled_clients(self) -> list[dict[str, Any]]:
        """按优先级降序返回所有启用的用户任务配置。"""
        def _run(conn: psycopg.Connection):
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, client_key, task_plugin, region, requires_login, priority,
                           schedule_start, schedule_end, api_base, api_key, source, platform,
                           COALESCE(unit_price, 0.02)::float AS unit_price, note
                    FROM task_clients
                    WHERE enabled = TRUE
                    ORDER BY priority DESC, id ASC
                    """
                )
                return [dict(r) for r in cur.fetchall()]
        return self._execute(_run)

    def count_available(self, region: str) -> dict[str, int]:
        def _run(conn: psycopg.Connection):
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        COUNT(*) FILTER (
                            WHERE used_count < quota_limit
                              AND (status = 0 OR (status = 2 AND (cooldown_until IS NULL OR cooldown_until <= NOW())))
                        ) AS ready,
                        COUNT(*) FILTER (WHERE status = 1) AS in_use,
                        COUNT(*) FILTER (WHERE status = 2 AND cooldown_until > NOW()) AS cooldown,
                        COUNT(*) FILTER (WHERE status = 3) AS retired,
                        COUNT(*) FILTER (WHERE status = 4) AS need_captcha
                    FROM shopee_accounts
                    WHERE region = %s
                    """,
                    (region,),
                )
                row = cur.fetchone() or {}
                return {k: int(row.get(k) or 0) for k in ("ready", "in_use", "cooldown", "retired", "need_captcha")}
        return self._execute(_run)

    def release_stale_locks(self, region: str, *, in_use_minutes: int = 15, captcha_minutes: int = 5) -> tuple[int, int]:
        def _run(conn: psycopg.Connection):
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE shopee_accounts
                    SET status = 0, worker_id = '', locked_at = NULL
                    WHERE region = %s AND status = 1 AND locked_at < NOW() - (%s * INTERVAL '1 minute')
                    """,
                    (region, max(1, int(in_use_minutes))),
                )
                c1 = cur.rowcount or 0
                cur.execute(
                    """
                    UPDATE shopee_accounts
                    SET status = 0, worker_id = '', locked_at = NULL
                    WHERE region = %s AND status = 4 AND locked_at < NOW() - (%s * INTERVAL '1 minute')
                    """,
                    (region, max(1, int(captcha_minutes))),
                )
                c2 = cur.rowcount or 0
                return c1, c2
        return self._execute(_run)

    def insert_new_account(
        self,
        ac: AppContext,
        *,
        email: str,
        email_id: int | None = None,
        password: str = "",
        quota_limit: int = 420,
    ) -> str:
        uid = str(ac.cookie.userid or ac.cookie.SPC_U or "").strip()
        if not uid:
            raise ValueError("AppContext 缺少 userid")
        region = str(getattr(ac.region, "code", "") or "th").lower()
        hw = getattr(getattr(ac, "environment", None), "hardware", None)
        rom = getattr(getattr(ac, "environment", None), "rom", None)
        device_model = f"{getattr(hw, 'brand', '')}/{getattr(hw, 'model', '')}".strip("/")
        android_api = int(getattr(rom, "android_api", 0) or 0)
        app_version = str(getattr(ac.region, "app_version", "") or "")
        ctx_json = ac.model_dump_json()

        def _run(conn: psycopg.Connection):
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO shopee_accounts (
                        userid, region, email, email_id, password, device_model, android_api, app_version,
                        status, worker_id, locked_at, used_count, quota_limit, daily_used, context_json, last_used_at
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s,
                        0, '', NULL, 0, %s, 0, %s::jsonb, NOW()
                    )
                    ON CONFLICT (region, userid) DO UPDATE SET
                        context_json = EXCLUDED.context_json,
                        status = 0,
                        worker_id = '',
                        locked_at = NULL
                    """,
                    (uid, region, email, email_id, password, device_model, android_api, app_version, quota_limit, ctx_json),
                )
        self._execute(_run)
        return uid

    def claim_account(self, region: str) -> tuple[str, AppContext, int, int] | None:
        """原子领取一个无验证码可用账号（status=0 或冷却到期 status=2），返回 (userid, ac, used_count, quota_limit)。"""
        def _run(conn: psycopg.Connection):
            with conn.cursor() as cur:
                cur.execute(
                    """
                    WITH picked AS (
                        SELECT id
                        FROM shopee_accounts
                        WHERE region = %s
                          AND used_count < quota_limit
                          AND context_json IS NOT NULL
                          AND (
                              status = 0
                              OR (status = 2 AND (cooldown_until IS NULL OR cooldown_until <= NOW()))
                          )
                        ORDER BY last_used_at ASC NULLS FIRST, used_count ASC
                        LIMIT 1
                        FOR UPDATE SKIP LOCKED
                    )
                    UPDATE shopee_accounts a
                    SET status = 1,
                        worker_id = %s,
                        locked_at = NOW(),
                        last_used_at = NOW()
                    FROM picked
                    WHERE a.id = picked.id
                    RETURNING a.userid, a.used_count, a.quota_limit, a.context_json
                    """,
                    (region, self.worker_id),
                )
                return cur.fetchone()

        row = self._execute(_run)
        if not row:
            return None
        raw_ctx = row["context_json"]
        ac = AppContext.model_validate(raw_ctx) if isinstance(raw_ctx, dict) else AppContext.model_validate_json(str(raw_ctx))
        return str(row["userid"]), ac, int(row.get("used_count") or 0), int(row.get("quota_limit") or 420)

    def mark_need_captcha(self, region: str, userid: str, ac: AppContext, *, used_delta: int = 0) -> None:
        """遇 418 action=3 时释放占用并标为 status=4，由过码进程接手解锁。"""
        ctx_json = ac.model_dump_json()

        def _run(conn: psycopg.Connection):
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE shopee_accounts
                    SET status = 4,
                        worker_id = '',
                        locked_at = NOW(),
                        used_count = used_count + %s,
                        daily_used = daily_used + %s,
                        context_json = %s::jsonb,
                        last_used_at = NOW()
                    WHERE region = %s AND userid = %s
                    """,
                    (int(used_delta), int(used_delta), ctx_json, region, str(userid)),
                )
        self._execute(_run)

    def finish_captcha(self, region: str, userid: str, ac: AppContext, *, success: bool, retire_reason: str = "") -> None:
        """过码进程完成解锁：成功写回新 AC_CERT_D 并恢复 status=0；失败标 status=3。"""
        ctx_json = ac.model_dump_json()

        def _run(conn: psycopg.Connection):
            with conn.cursor() as cur:
                if success:
                    cur.execute(
                        """
                        UPDATE shopee_accounts
                        SET status = 0,
                            worker_id = '',
                            locked_at = NULL,
                            captcha_count = captcha_count + 1,
                            context_json = %s::jsonb,
                            last_used_at = NOW()
                        WHERE region = %s AND userid = %s
                        """,
                        (ctx_json, region, str(userid)),
                    )
                else:
                    cur.execute(
                        """
                        UPDATE shopee_accounts
                        SET status = 3,
                            worker_id = '',
                            locked_at = NULL,
                            retire_reason = %s,
                            last_used_at = NOW()
                        WHERE region = %s AND userid = %s
                        """,
                        (retire_reason or "captcha_failed", region, str(userid)),
                    )
        self._execute(_run)

    def load_account_for_captcha(self, region: str, userid: str) -> AppContext | None:
        def _run(conn: psycopg.Connection):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT context_json FROM shopee_accounts WHERE region = %s AND userid = %s",
                    (region, str(userid)),
                )
                return cur.fetchone()

        row = self._execute(_run)
        if not row or not row.get("context_json"):
            return None
        raw = row["context_json"]
        return AppContext.model_validate(raw) if isinstance(raw, dict) else AppContext.model_validate_json(str(raw))

    def release_account(
        self,
        region: str,
        userid: str,
        ac: AppContext | None = None,
        *,
        used_delta: int = 0,
        status: int = 0,
        cooldown_hours: float = 0.0,
        retire_reason: str = "",
    ) -> None:
        """正常下号或淘汰回写；ac 为 None 时只更新状态与计数（轻量更新）。"""
        cooldown_until = (datetime.now(timezone.utc) + timedelta(hours=cooldown_hours)) if (status == 2 and cooldown_hours > 0) else None

        def _run(conn: psycopg.Connection):
            with conn.cursor() as cur:
                if ac is not None:
                    cur.execute(
                        """
                        UPDATE shopee_accounts
                        SET status = %s,
                            worker_id = '',
                            locked_at = NULL,
                            used_count = used_count + %s,
                            daily_used = daily_used + %s,
                            cooldown_until = %s,
                            retire_reason = CASE WHEN %s <> '' THEN %s ELSE retire_reason END,
                            context_json = %s::jsonb,
                            last_used_at = NOW()
                        WHERE region = %s AND userid = %s
                        """,
                        (
                            int(status), int(used_delta), int(used_delta), cooldown_until,
                            retire_reason, retire_reason, ac.model_dump_json(), region, str(userid),
                        ),
                    )
                else:
                    cur.execute(
                        """
                        UPDATE shopee_accounts
                        SET status = %s,
                            worker_id = '',
                            locked_at = NULL,
                            used_count = used_count + %s,
                            daily_used = daily_used + %s,
                            cooldown_until = %s,
                            retire_reason = CASE WHEN %s <> '' THEN %s ELSE retire_reason END,
                            last_used_at = NOW()
                        WHERE region = %s AND userid = %s
                        """,
                        (
                            int(status), int(used_delta), int(used_delta), cooldown_until,
                            retire_reason, retire_reason, region, str(userid),
                        ),
                    )
        self._execute(_run)
