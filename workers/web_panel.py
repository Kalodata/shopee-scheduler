"""独立 Web 控制面板：邮箱池查看/导入/测活 + 账号池监控 + 任务产出预留看板。"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import psycopg
import requests
from fastapi import Cookie, FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import (
    ACCOUNT_DB_DSN,
    EMAIL_API_BASE,
    EMAIL_API_KEY,
    EMAIL_DB_DSN,
    PANEL_PASSWORD,
    REDIS_URL,
    SOURCE_REDIS_KEY,
    SOURCE_REDIS_URL,
)
from core.account_pg import AccountPGStore
from core.redis_pool import RedisTaskPool

_BJ_TZ = ZoneInfo("Asia/Shanghai")
_SESSION_SECRET = os.environ.get("PANEL_SESSION_SECRET") or hashlib.sha256(
    (PANEL_PASSWORD or "default_panel_secret").encode()
).hexdigest()
_EFFECTIVE_PASSWORD = PANEL_PASSWORD or "admin123456"
_COOKIE_NAME = "panel_session"

app = FastAPI(title="任务控制平台", docs_url=None, redoc_url=None, openapi_url=None)


def _sign_token(ts: int) -> str:
    msg = str(ts).encode()
    sig = hmac.new(_SESSION_SECRET.encode(), msg, hashlib.sha256).hexdigest()
    return f"{ts}.{sig}"


def _verify_token(token: str | None) -> bool:
    if not token or "." not in token:
        return False
    raw_ts, sig = token.split(".", 1)
    if not raw_ts.isdigit():
        return False
    if int(time.time()) - int(raw_ts) > 7 * 86400:
        return False
    expected = hmac.new(_SESSION_SECRET.encode(), raw_ts.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def _require_auth(panel_session: str | None) -> None:
    if not _verify_token(panel_session):
        raise HTTPException(status_code=401, detail="未登录或会话已过期")


def _email_conn() -> psycopg.Connection:
    dsn = EMAIL_DB_DSN
    if "CHANGE_ME_PG_PASS" in dsn and "password=" in ACCOUNT_DB_DSN:
        pw = ACCOUNT_DB_DSN.split("password=", 1)[1].split()[0]
        dsn = dsn.replace("CHANGE_ME_PG_PASS", pw)
    return psycopg.connect(dsn, row_factory=dict_row, autocommit=True)


def _mail_headers() -> dict[str, str]:
    return {"X-API-Key": EMAIL_API_KEY, "Content-Type": "application/json"}


class LoginReq(BaseModel):
    password: str


class ImportReq(BaseModel):
    text: str


class StatusPatchReq(BaseModel):
    status: int
    used: int | None = None


@app.post("/api/login")
def api_login(req: LoginReq):
    if not secrets.compare_digest(req.password, _EFFECTIVE_PASSWORD):
        raise HTTPException(status_code=401, detail="密码错误")
    resp = JSONResponse({"ok": True})
    resp.set_cookie(
        _COOKIE_NAME,
        _sign_token(int(time.time())),
        httponly=True,
        samesite="lax",
        max_age=7 * 86400,
    )
    return resp


@app.post("/api/logout")
def api_logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(_COOKIE_NAME)
    return resp


@app.get("/api/overview")
def api_overview(panel_session: str | None = Cookie(default=None)):
    _require_auth(panel_session)
    today_bj = datetime.now(_BJ_TZ).strftime("%Y-%m-%d")

    # 1. 邮箱统计
    email_stats = {"total": 0, "available": 0, "in_use": 0, "dead": 0, "shopee_unused": 0, "shopee_used": 0}
    try:
        with _email_conn() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COUNT(*) FILTER (WHERE status = 0) AS available,
                    COUNT(*) FILTER (WHERE status = 1) AS in_use,
                    COUNT(*) FILTER (WHERE status = 2) AS dead,
                    COUNT(*) FILTER (WHERE status = 0 AND shopee = 0) AS shopee_unused,
                    COUNT(*) FILTER (WHERE shopee = 1) AS shopee_used
                FROM emails
                """
            )
            row = cur.fetchone()
            if row:
                email_stats = {k: int(v or 0) for k, v in row.items()}
    except Exception as exc:
        email_stats["error"] = str(exc)

    # 2. 账号池与业务配置
    pg = AccountPGStore(ACCOUNT_DB_DSN, worker_id="web-panel")
    pg.ensure_task_clients_schema()
    clients = pg.list_enabled_clients()
    account_pools: dict[str, dict[str, int]] = {}
    for reg in sorted({str(c.get("region") or "th").lower() for c in clients} | {"th"}):
        account_pools[reg] = pg.count_available(reg)

    # 3. Redis 与任务产出（未对接源 Redis 时展示预留状态）
    pool = RedisTaskPool(REDIS_URL, task_name="global")
    redis_ok = False
    captcha_q = 0
    try:
        redis_ok = bool(pool.client.ping())
        captcha_q = pool.captcha_queue_len()
    except Exception:
        pass

    task_outputs: list[dict[str, Any]] = []
    for c in clients:
        ck = str(c["client_key"])
        st = pool.read_today_stats(ck, day_str=today_bj)
        q_n = RedisTaskPool(REDIS_URL, task_name=ck).pending_estimate()
        task_outputs.append({
            "client_key": ck,
            "task_plugin": c["task_plugin"],
            "region": str(c["region"]).upper(),
            "priority": c["priority"],
            "ok": st.get("ok", 0),
            "fail": st.get("fail", 0),
            "queue": q_n,
        })

    # 4. 本机邮箱服务探活
    mail_api_ok = False
    try:
        r = requests.get(
            f"{EMAIL_API_BASE.rstrip('/')}/emails",
            params={"platform": "shopee", "status": 0, "limit": 1},
            headers=_mail_headers(),
            timeout=3.0,
        )
        mail_api_ok = r.status_code == 200
    except Exception:
        pass

    return {
        "server_time_bj": datetime.now(_BJ_TZ).strftime("%Y-%m-%d %H:%M:%S"),
        "email_stats": email_stats,
        "account_pools": account_pools,
        "captcha_queue": captcha_q,
        "source_redis": {
            "connected": bool(SOURCE_REDIS_URL),
            "key": SOURCE_REDIS_KEY,
        },
        "task_outputs": task_outputs,
        "services": {
            "postgres": True,
            "redis": redis_ok,
            "email_registry": mail_api_ok,
        },
    }


@app.get("/api/emails")
def api_list_emails(
    panel_session: str | None = Cookie(default=None),
    status: int | None = Query(default=None, ge=0, le=2),
    shopee: int | None = Query(default=None, ge=0, le=1),
    q: str = Query(default="", max_length=120),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=30, ge=1, le=100),
):
    _require_auth(panel_session)
    where = ["1=1"]
    params: list[Any] = []
    if status is not None:
        where.append("status = %s")
        params.append(status)
    if shopee is not None:
        where.append("shopee = %s")
        params.append(shopee)
    if q.strip():
        where.append("email ILIKE %s")
        params.append(f"%{q.strip()}%")
    where_sql = " AND ".join(where)
    offset = (page - 1) * page_size
    with _email_conn() as conn, conn.cursor() as cur:
        cur.execute(f"SELECT COUNT(*) AS cnt FROM emails WHERE {where_sql}", params)
        total = int((cur.fetchone() or {}).get("cnt") or 0)
        cur.execute(
            f"""
            SELECT id, email, client_id, status, shopee, created_at
            FROM emails
            WHERE {where_sql}
            ORDER BY id DESC
            LIMIT %s OFFSET %s
            """,
            params + [page_size, offset],
        )
        rows = []
        for r in cur.fetchall():
            d = dict(r)
            if d.get("created_at"):
                d["created_at"] = d["created_at"].astimezone(_BJ_TZ).strftime("%Y-%m-%d %H:%M:%S")
            rows.append(d)
    return {"total": total, "page": page, "page_size": page_size, "items": rows}


def _normalize_line(raw: str) -> str:
    line = raw.strip()
    if "----" in line:
        return line
    if "|" in line:
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 4:
            # email|pw|rt|cid -> email----pw----cid----rt
            return f"{parts[0]}----{parts[1]}----{parts[3]}----{parts[2]}"
    return line


@app.post("/api/emails/import")
def api_import_emails(req: ImportReq, panel_session: str | None = Cookie(default=None)):
    _require_auth(panel_session)
    lines = [_normalize_line(ln) for ln in (req.text or "").splitlines() if ln.strip()]
    if not lines:
        raise HTTPException(status_code=422, detail="没有可导入的邮箱行")

    total_imported = 0
    total_skipped = 0
    batch_errors: list[str] = []
    # email-registry 单次限制最多 100 行，自动分批调用
    for idx in range(0, len(lines), 100):
        chunk = lines[idx : idx + 100]
        try:
            r = requests.post(
                f"{EMAIL_API_BASE.rstrip('/')}/emails/import",
                headers=_mail_headers(),
                json={"text": "\n".join(chunk)},
                timeout=30.0,
            )
            if r.status_code == 200:
                data = r.json() or {}
                total_imported += int(data.get("inserted") or data.get("imported") or 0)
                total_skipped += int(data.get("skipped") or data.get("duplicates") or 0)
            else:
                detail = (r.json() or {}).get("detail") if r.headers.get("content-type", "").startswith("application/json") else r.text
                batch_errors.append(f"第 {idx + 1}-{idx + len(chunk)} 行: {detail}")
        except Exception as exc:
            batch_errors.append(f"第 {idx + 1}-{idx + len(chunk)} 行: {exc}")

    return {
        "submitted": len(lines),
        "inserted": total_imported,
        "skipped": total_skipped,
        "errors": batch_errors,
    }


@app.post("/api/emails/{email_id}/check")
def api_check_email(email_id: int, panel_session: str | None = Cookie(default=None)):
    _require_auth(panel_session)
    r = requests.post(
        f"{EMAIL_API_BASE.rstrip('/')}/emails/{email_id}/check",
        headers=_mail_headers(),
        timeout=25.0,
    )
    if r.status_code != 200:
        raise HTTPException(status_code=r.status_code, detail=r.text[:300])
    return r.json()


@app.patch("/api/emails/{email_id}")
def api_patch_email(email_id: int, body: StatusPatchReq, panel_session: str | None = Cookie(default=None)):
    _require_auth(panel_session)
    payload: dict[str, Any] = {"status": body.status}
    if body.used is not None:
        payload["platform"] = "shopee"
        payload["used"] = body.used
    r = requests.patch(
        f"{EMAIL_API_BASE.rstrip('/')}/emails/{email_id}",
        headers=_mail_headers(),
        json=payload,
        timeout=10.0,
    )
    if r.status_code != 200:
        raise HTTPException(status_code=r.status_code, detail=r.text[:300])
    return r.json()


_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>任务控制平台</title>
  <style>
    :root { --bg:#0f172a; --card:#1e293b; --border:#334155; --text:#e2e8f0; --muted:#94a3b8; --pri:#3b82f6; --ok:#10b981; --warn:#f59e0b; --err:#ef4444; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }
    .wrap { max-width:1180px; margin:0 auto; padding:24px 18px 60px; }
    .topbar { display:flex; justify-content:space-between; align-items:center; margin-bottom:20px; border-bottom:1px solid var(--border); padding-bottom:14px; }
    .title { font-size:20px; font-weight:700; }
    .muted { color:var(--muted); font-size:13px; }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:12px; margin-bottom:20px; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; margin-bottom:18px; }
    .stat-label { font-size:12px; color:var(--muted); margin-bottom:6px; }
    .stat-val { font-size:26px; font-weight:700; }
    .tabs { display:flex; gap:8px; margin-bottom:16px; flex-wrap:wrap; }
    .tab { padding:8px 16px; border-radius:8px; border:1px solid var(--border); background:var(--card); color:var(--text); cursor:pointer; font-size:14px; }
    .tab.active { background:var(--pri); border-color:var(--pri); font-weight:600; }
    .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-bottom:12px; }
    input, select, textarea { background:#0b1220; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:8px 11px; font-size:14px; }
    textarea { width:100%; min-height:220px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:13px; }
    button { background:var(--pri); color:#fff; border:none; border-radius:8px; padding:8px 15px; font-size:14px; cursor:pointer; }
    button.sec { background:#334155; }
    button.ok { background:var(--ok); }
    button.warn { background:var(--warn); color:#111; }
    button.err { background:var(--err); }
    button:disabled { opacity:.5; cursor:not-allowed; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th, td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); }
    th { color:var(--muted); font-weight:600; }
    .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; }
    .b-ok { background:rgba(16,185,129,.18); color:#34d399; }
    .b-warn { background:rgba(245,158,11,.18); color:#fbbf24; }
    .b-err { background:rgba(239,68,68,.18); color:#f87171; }
    .b-pri { background:rgba(59,130,246,.18); color:#60a5fa; }
    .hidden { display:none !important; }
    .login-box { max-width:360px; margin:110px auto; background:var(--card); border:1px solid var(--border); border-radius:12px; padding:24px; }
    pre { background:#0b1220; border:1px solid var(--border); border-radius:8px; padding:12px; overflow:auto; font-size:12px; }
  </style>
</head>
<body>
  <div id="loginView" class="login-box hidden">
    <div class="title" style="margin-bottom:8px;">任务控制平台</div>
    <div class="muted" style="margin-bottom:16px;">请输入访问密码</div>
    <div class="row"><input id="loginPwd" type="password" placeholder="访问密码" style="width:100%" /></div>
    <div class="row"><button onclick="doLogin()" style="width:100%">登录</button></div>
    <div id="loginErr" class="muted" style="color:#f87171"></div>
  </div>

  <div id="mainView" class="wrap hidden">
    <div class="topbar">
      <div>
        <div class="title">任务控制平台</div>
        <div class="muted" id="srvMeta">加载中...</div>
      </div>
      <div class="row" style="margin:0">
        <button class="sec" onclick="loadOverview()">刷新</button>
        <button class="sec" onclick="doLogout()">退出</button>
      </div>
    </div>

    <div class="tabs">
      <button class="tab active" onclick="switchTab('overview', this)">总览与任务产出</button>
      <button class="tab" onclick="switchTab('emails', this)">邮箱池管理</button>
      <button class="tab" onclick="switchTab('import', this)">导入邮箱</button>
    </div>

    <div id="tab-overview">
      <div class="grid" id="emailCards"></div>
      <div class="card">
        <div style="font-weight:600;margin-bottom:10px;">任务产出与外部 Redis 对接状态（预留看板）</div>
        <div id="redisStatus" class="muted" style="margin-bottom:12px;"></div>
        <table>
          <thead><tr><th>业务 Key</th><th>任务插件</th><th>地区</th><th>优先级</th><th>今日完成</th><th>失败</th><th>本地待抓队列</th></tr></thead>
          <tbody id="taskOutputBody"></tbody>
        </table>
      </div>
      <div class="card">
        <div style="font-weight:600;margin-bottom:10px;">登录态账号池水位</div>
        <table>
          <thead><tr><th>地区</th><th>可用</th><th>在跑</th><th>过码中</th><th>冷却</th><th>淘汰</th></tr></thead>
          <tbody id="poolBody"></tbody>
        </table>
      </div>
    </div>

    <div id="tab-emails" class="hidden">
      <div class="card">
        <div class="row">
          <input id="qEmail" placeholder="搜索邮箱..." style="min-width:220px" />
          <select id="fStatus">
            <option value="">全部状态</option>
            <option value="0">0 可用</option>
            <option value="1">1 正在用</option>
            <option value="2">2 不可用</option>
          </select>
          <select id="fShopee">
            <option value="">Shopee 全部</option>
            <option value="0">未用 (0)</option>
            <option value="1">已用 (1)</option>
          </select>
          <button onclick="loadEmails(1)">查询</button>
          <span class="muted" id="emailPageInfo"></span>
        </div>
        <table>
          <thead><tr><th>ID</th><th>邮箱</th><th>状态</th><th>Shopee</th><th>入库时间</th><th>操作</th></tr></thead>
          <tbody id="emailBody"></tbody>
        </table>
        <div class="row" style="margin-top:14px;justify-content:flex-end;">
          <button class="sec" onclick="prevPage()">上一页</button>
          <button class="sec" onclick="nextPage()">下一页</button>
        </div>
      </div>
    </div>

    <div id="tab-import" class="hidden">
      <div class="card">
        <div style="font-weight:600;margin-bottom:6px;">批量导入 Outlook 邮箱</div>
        <div class="muted" style="margin-bottom:12px;">每行一条，支持 <code>邮箱----密码----客户端ID----刷新令牌</code> 或 <code>邮箱|密码|刷新令牌|客户端ID</code>；超过 100 行会自动分批导入。</div>
        <div class="row">
          <input type="file" id="mailFile" accept=".txt" onchange="loadFile(this)" />
        </div>
        <textarea id="importText" placeholder="example@outlook.com----password----00000000-0000-0000-0000-000000000000----M.R3_..."></textarea>
        <div class="row" style="margin-top:12px;">
          <button id="importBtn" onclick="submitImport()">开始导入</button>
        </div>
        <pre id="importResult" class="hidden"></pre>
      </div>
    </div>
  </div>

<script>
let curPage = 1, totalEmails = 0, pageSize = 30;
async function api(url, opts={}) {
  const res = await fetch(url, opts);
  if (res.status === 401) { showLogin(); throw new Error('unauthorized'); }
  return res;
}
function showLogin() {
  document.getElementById('loginView').classList.remove('hidden');
  document.getElementById('mainView').classList.add('hidden');
}
function showMain() {
  document.getElementById('loginView').classList.add('hidden');
  document.getElementById('mainView').classList.remove('hidden');
}
async function doLogin() {
  const pwd = document.getElementById('loginPwd').value;
  const res = await fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({password:pwd})});
  if (res.ok) { showMain(); loadOverview(); } else { document.getElementById('loginErr').textContent = '密码错误'; }
}
async function doLogout() { await fetch('/api/logout', {method:'POST'}); showLogin(); }
function switchTab(name, btn) {
  ['overview','emails','import'].forEach(t => document.getElementById('tab-'+t).classList.add('hidden'));
  document.getElementById('tab-'+name).classList.remove('hidden');
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  if (name === 'emails') loadEmails(curPage);
}
async function loadOverview() {
  const res = await api('/api/overview');
  const d = await res.json();
  showMain();
  const s = d.services || {};
  document.getElementById('srvMeta').textContent =
    `北京时间 ${d.server_time_bj} | PG:${s.postgres?'正常':'异常'} | Redis:${s.redis?'正常':'异常'} | 邮箱服务:${s.email_registry?'正常':'异常'}`;
  const es = d.email_stats || {};
  document.getElementById('emailCards').innerHTML = [
    ['邮箱总数', es.total||0],
    ['可用邮箱 (status=0)', es.available||0],
    ['Shopee 未用可用', es.shopee_unused||0],
    ['Shopee 已使用', es.shopee_used||0],
    ['失效邮箱 (status=2)', es.dead||0],
    ['过码排队', d.captcha_queue||0],
  ].map(([k,v]) => `<div class="card" style="margin:0"><div class="stat-label">${k}</div><div class="stat-val">${v}</div></div>`).join('');

  const sr = d.source_redis || {};
  document.getElementById('redisStatus').innerHTML = sr.connected
    ? `<span class="badge b-ok">外部任务源 Redis 已对接</span> Key: <code>${sr.key}</code>`
    : `<span class="badge b-warn">外部任务源 Redis 暂未对接（预留）</span> 当前仅运行本地基础服务，待配置 <code>SOURCE_REDIS_URL</code> 与 <code>task_clients</code>`;

  const rows = d.task_outputs || [];
  document.getElementById('taskOutputBody').innerHTML = rows.length ? rows.map(r =>
    `<tr><td><b>${r.client_key}</b></td><td><code>${r.task_plugin}</code></td><td>${r.region}</td><td>P${r.priority}</td><td>${r.ok}</td><td>${r.fail}</td><td>${r.queue}</td></tr>`
  ).join('') : '<tr><td colspan="7" class="muted">暂无启用的任务配置（待接入外部 Redis 后生效）</td></tr>';

  const pools = d.account_pools || {};
  document.getElementById('poolBody').innerHTML = Object.entries(pools).map(([reg, c]) =>
    `<tr><td><b>${reg.toUpperCase()}</b></td><td>${c.ready}</td><td>${c.in_use}</td><td>${c.need_captcha}</td><td>${c.cooldown}</td><td>${c.retired}</td></tr>`
  ).join('');
}
function statusBadge(st) {
  if (st===0) return '<span class="badge b-ok">0 可用</span>';
  if (st===1) return '<span class="badge b-warn">1 正在用</span>';
  return '<span class="badge b-err">2 不可用</span>';
}
async function loadEmails(page) {
  curPage = page;
  const p = new URLSearchParams({page:String(page), page_size:String(pageSize)});
  const q = document.getElementById('qEmail').value.trim();
  const st = document.getElementById('fStatus').value;
  const sp = document.getElementById('fShopee').value;
  if (q) p.set('q', q);
  if (st !== '') p.set('status', st);
  if (sp !== '') p.set('shopee', sp);
  const res = await api('/api/emails?' + p.toString());
  const d = await res.json();
  totalEmails = d.total || 0;
  document.getElementById('emailPageInfo').textContent = `共 ${totalEmails} 条 | 第 ${curPage} 页`;
  document.getElementById('emailBody').innerHTML = (d.items||[]).map(it => `
    <tr>
      <td>${it.id}</td>
      <td><code>${it.email}</code></td>
      <td>${statusBadge(it.status)}</td>
      <td>${it.shopee===1?'<span class="badge b-pri">已用</span>':'<span class="badge b-ok">未用</span>'}</td>
      <td class="muted">${it.created_at||''}</td>
      <td>
        <button class="sec" onclick="checkMail(${it.id})">测活</button>
        <button class="ok" onclick="setMailStatus(${it.id},0)">置可用</button>
        <button class="err" onclick="setMailStatus(${it.id},2)">置失效</button>
      </td>
    </tr>`).join('') || '<tr><td colspan="6" class="muted">暂无数据</td></tr>';
}
function prevPage(){ if(curPage>1) loadEmails(curPage-1); }
function nextPage(){ if(curPage*pageSize<totalEmails) loadEmails(curPage+1); }
async function checkMail(id) {
  const res = await api(`/api/emails/${id}/check`, {method:'POST'});
  const d = await res.json();
  alert(`ID ${id}: ${d.message || JSON.stringify(d)}`);
  loadEmails(curPage);
}
async function setMailStatus(id, st) {
  await api(`/api/emails/${id}`, {method:'PATCH', headers:{'Content-Type':'application/json'}, body:JSON.stringify({status:st})});
  loadEmails(curPage);
}
function loadFile(input) {
  const f = input.files && input.files[0];
  if (!f) return;
  const rd = new FileReader();
  rd.onload = () => { document.getElementById('importText').value = rd.result || ''; };
  rd.readAsText(f);
}
async function submitImport() {
  const txt = document.getElementById('importText').value.trim();
  if (!txt) return;
  const btn = document.getElementById('importBtn');
  btn.disabled = true; btn.textContent = '导入中...';
  try {
    const res = await api('/api/emails/import', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({text:txt})});
    const d = await res.json();
    const out = document.getElementById('importResult');
    out.classList.remove('hidden');
    out.textContent = JSON.stringify(d, null, 2);
    loadOverview();
  } finally {
    btn.disabled = false; btn.textContent = '开始导入';
  }
}
loadOverview().catch(()=>{});
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(_HTML)
