"""邮箱资料和单一状态。"""
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import psycopg
from psycopg.rows import dict_row
from fastapi import HTTPException
from settings import DB, encrypt, decrypt

AVAILABLE, CLAIMED, INVALID = 0, 1, 2
STATUS_NAMES = {0: "可用", 1: "正在用", 2: "不可用"}
PLATFORMS = {"shopee", "ins", "tiktok", "facebook"}
COLUMNS = {"id", "email", "password_encrypted", "client_id",
           "refresh_token_encrypted", "created_at", "status", *PLATFORMS}


@contextmanager
def connect():
    conn = psycopg.connect(**DB, row_factory=dict_row, connect_timeout=5,
                           options="-c timezone=UTC -c statement_timeout=15000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def execute(conn, sql, args=()):
    return conn.execute(sql, args or None)


def column_names(conn):
    rows = execute(conn, """SELECT column_name FROM information_schema.columns
        WHERE table_schema='public' AND table_name='emails'""").fetchall()
    return {row['column_name'] for row in rows}


def init_db():
    with connect() as conn:
        execute(conn, Path(__file__).with_name("schema.sql").read_text(encoding="utf-8"))
        columns = column_names(conn)
        if columns != COLUMNS:
            raise RuntimeError("emails 表结构与精简版不一致，请核对字段")


def public_row(row, credentials=False):
    result = {name: row[name] for name in ("id", "email", "client_id", "created_at", "status")}
    result["status_name"] = STATUS_NAMES[row["status"]]
    result.update({platform: row[platform] for platform in sorted(PLATFORMS)})
    if isinstance(result["created_at"], datetime):
        created = result["created_at"]
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        result["created_at"] = created.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
    if credentials:
        result["password"] = decrypt(row["password_encrypted"])
        result["refresh_token"] = decrypt(row["refresh_token_encrypted"])
    return result


def get_email(conn, email_id, lock=False):
    sql = "SELECT * FROM emails WHERE id=%s" + (" FOR UPDATE" if lock else "")
    row = execute(conn, sql, (email_id,)).fetchone()
    if not row:
        raise HTTPException(404, "邮箱不存在")
    return row


def import_emails(rows):
    inserted = 0
    with connect() as conn:
        for email, password, client_id, token in rows:
            result = execute(conn, """INSERT INTO emails
                    (email, password_encrypted, client_id, refresh_token_encrypted)
                    VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING id""",
                        (email, encrypt(password), client_id, encrypt(token))).fetchone()
            inserted += result is not None
    return {"inserted": inserted, "skipped": len(rows) - inserted}


def platform_column(platform):
    name = platform.strip().lower()
    name = 'ins' if name == 'instagram' else name
    if name not in PLATFORMS:
        raise HTTPException(422, "未知平台，当前支持：" + ", ".join(sorted(PLATFORMS)))
    return name


def list_emails(platform, status, limit, after_id):
    column = platform_column(platform)
    with connect() as conn:
        rows = execute(conn, f'''SELECT * FROM emails WHERE status=%s AND id>%s AND "{column}"=0
            ORDER BY id LIMIT %s''', (status, after_id, limit)).fetchall()
        return {"platform": column, "items": [public_row(row, credentials=True) for row in rows], "count": len(rows)}


def claim_email(platform):
    column = platform_column(platform)
    with connect() as conn:
        row = execute(conn, f'''SELECT * FROM emails WHERE status=0 AND "{column}"=0
            ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED''').fetchone()
        if not row:
            raise HTTPException(404, "当前平台没有可领取的邮箱")
        execute(conn, "UPDATE emails SET status=1 WHERE id=%s", (row["id"],))
        row["status"] = CLAIMED
        return {**public_row(row, credentials=True), "platform": column}


def change_status(email_id, status, platform=None, used=None):
    if (platform is None) != (used is None):
        raise HTTPException(422, "platform 和 used 必须同时填写")
    column = platform_column(platform) if platform is not None else None
    with connect() as conn:
        get_email(conn, email_id, lock=True)
        if column:
            execute(conn, f'UPDATE emails SET status=%s, "{column}"=%s WHERE id=%s', (status, used, email_id))
        else:
            execute(conn, "UPDATE emails SET status=%s WHERE id=%s", (status, email_id))
        return public_row(get_email(conn, email_id))
