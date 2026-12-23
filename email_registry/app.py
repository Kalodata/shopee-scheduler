"""邮箱管理接口。业务程序拿到资料后自行接码。"""
from contextlib import asynccontextmanager
from typing import Literal
from uuid import UUID
import re
import secrets
from cryptography.fernet import InvalidToken
from fastapi import FastAPI, Depends, HTTPException, Query
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field, SecretStr, ConfigDict
import psycopg
import db
import outlook
from settings import API_KEY, encrypt, decrypt


@asynccontextmanager
async def lifespan(app):
    db.init_db()
    yield


api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def require_key(x_api_key: str | None = Depends(api_key_header)):
    if not secrets.compare_digest((x_api_key or "").encode(), API_KEY.encode()):
        raise HTTPException(401, "请填写正确的 X-API-Key")


app = FastAPI(title="邮箱资料管理", version="3.0", lifespan=lifespan,
              dependencies=[Depends(require_key)])


@app.exception_handler(RequestValidationError)
async def validation_error(request, exc):
    return JSONResponse(status_code=422, content={"detail": "请求字段不正确，请对照 /docs 检查"})


@app.exception_handler(psycopg.Error)
async def database_error(request, exc):
    return JSONResponse(status_code=503, content={"detail": "数据库暂时不可用，请检查配置"})


@app.exception_handler(InvalidToken)
async def decrypt_error(request, exc):
    return JSONResponse(status_code=500, content={"detail": "解密失败，请检查原来的 FERNET_KEY"})


class ImportBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: SecretStr = Field(description="每行 邮箱----密码----客户端ID----刷新令牌")


def parse_lines(text):
    if len(text) > 500_000:
        raise HTTPException(422, "一次最多提交 500000 个字符")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not 1 <= len(lines) <= 100:
        raise HTTPException(422, "一次提交 1 到 100 行")
    rows = []
    for number, line in enumerate(lines, 1):
        parts = line.split("----", 3)
        if len(parts) != 4 or not all(parts):
            raise HTTPException(422, f"第 {number} 行需要四个非空字段，用 ---- 分隔")
        email, password, client_id, token = parts
        if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            raise HTTPException(422, f"第 {number} 行邮箱格式不正确")
        try:
            client_id = str(UUID(client_id))
        except ValueError:
            raise HTTPException(422, f"第 {number} 行客户端 ID 需要 UUID 格式") from None
        if len(password) > 2048 or len(token) > 16000:
            raise HTTPException(422, f"第 {number} 行密码或令牌过长")
        rows.append((email.casefold(), password, client_id, token))
    return rows


@app.post("/emails/import", summary="解析并入库，重复邮箱跳过")
def import_emails(body: ImportBody):
    return db.import_emails(parse_lines(body.text.get_secret_value()))


@app.get("/emails", summary="按平台和状态查询，过滤该平台已使用的邮箱")
def list_emails(platform: str = Query(min_length=1, max_length=32),
                status: int = Query(default=0, ge=0, le=2),
                limit: int = Query(default=1, ge=1, le=100),
                after_id: int = Query(default=0, ge=0)):
    return db.list_emails(platform, status, limit, after_id)


@app.post("/emails/claim", summary="按平台领取未使用的邮箱，自动标记为正在用")
def claim_email(platform: str = Query(min_length=1, max_length=32)):
    return db.claim_email(platform)


@app.get("/emails/{email_id}", summary="按 ID 获取邮箱资料")
def get_email(email_id: int):
    with db.connect() as conn:
        return db.public_row(db.get_email(conn, email_id), credentials=True)


class StatusBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal[0, 1, 2] = Field(description="0 可用，1 正在用，2 不可用")
    platform: str | None = Field(default=None, min_length=1, max_length=32)
    used: Literal[0, 1] | None = Field(default=None, description="平台使用标记，0 未用，1 已用")


@app.patch("/emails/{email_id}", summary="业务程序按邮箱 ID 更新状态")
def change_status(email_id: int, body: StatusBody):
    return db.change_status(email_id, body.status, body.platform, body.used)


@app.post("/emails/{email_id}/check", summary="检查授权和邮件接口是否可用")
def check_email(email_id: int, only_available: bool = False, scan_history: bool = False):
    with db.connect() as conn:
        row = db.get_email(conn, email_id, lock=True)
        if only_available and row["status"] != db.AVAILABLE:
            return {**db.public_row(row), "alive": None, "skipped": True, "message": "仅检查状态0，当前邮箱跳过"}
        try:
            access_token, renewed, scopes = outlook.refresh_access(row["client_id"], decrypt(row["refresh_token_encrypted"]))
            if renewed:
                db.execute(conn, "UPDATE emails SET refresh_token_encrypted=%s WHERE id=%s",
                           (encrypt(renewed), email_id))
            report = outlook.inspect_mailbox(access_token, row['email'], scopes, scan_history)
        except outlook.MailError as exc:
            if exc.auth_failed:
                db.execute(conn, "UPDATE emails SET status=2 WHERE id=%s", (email_id,))
                return {**db.public_row(db.get_email(conn, email_id)), "alive": False, "message": str(exc)}
            conn.commit()
            headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
            raise HTTPException(exc.status, str(exc), headers=headers) from None
        status = db.CLAIMED if row["status"] == db.CLAIMED else db.AVAILABLE
        db.execute(conn, "UPDATE emails SET status=%s WHERE id=%s", (status, email_id))
        for platform in report['platforms']:
            column = db.platform_column(platform)
            db.execute(conn, f'UPDATE emails SET "{column}"=1 WHERE id=%s', (email_id,))
        return {**db.public_row(db.get_email(conn, email_id)), 'alive': True,
                'history_checked': scan_history, 'history_complete': report['complete'],
                'matched_platforms': report['platforms'], 'message': '授权和邮件接口可用'}
