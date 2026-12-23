"""邮箱池客户端：支持 email-registry HTTP API 与本地 txt 文件双模式自动切换。"""
from __future__ import annotations

import threading
from collections import deque
from pathlib import Path
from typing import Any

import requests

from config import EMAIL_API_BASE, EMAIL_API_KEY, LOCAL_MAIL_FILE, LOCAL_USED_MAIL_FILE


def parse_hotmail_line(line: str) -> dict[str, str] | None:
    raw = (line or "").strip()
    if not raw:
        return None
    if "----" in raw:
        parts = [p.strip() for p in raw.split("----")]
        if len(parts) < 4:
            return None
        email, pw, cid, rt = parts[0], parts[1], parts[2], parts[3]
    elif "|" in raw:
        parts = [p.strip() for p in raw.split("|")]
        if len(parts) < 4:
            return None
        email, pw, rt, cid = parts[0], parts[1], parts[2], parts[3]
    else:
        return None
    if "@" not in email or not rt or not cid:
        return None
    return {
        "email": email,
        "password": pw,
        "refresh_token": rt,
        "client_id": cid,
        "oauth_line": f"{email}----{pw}----{cid}----{rt}",
    }


class HttpMailPool:
    def __init__(self, base_url: str = EMAIL_API_BASE, api_key: str = EMAIL_API_KEY, *, platform: str = "shopee"):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        norm_plat = (platform or "shopee").strip().lower()
        self.platform = "shopee" if norm_plat.startswith("shopee") else norm_plat
        self._lock = threading.Lock()
        self._entries_by_email: dict[str, dict[str, Any]] = {}
        self._tls = threading.local()

    def _session(self) -> requests.Session:
        sess = getattr(self._tls, "session", None)
        if sess is None:
            sess = requests.Session()
            sess.trust_env = False
            self._tls.session = sess
        return sess

    def _headers(self) -> dict[str, str]:
        return {"X-API-Key": self.api_key, "Content-Type": "application/json"}

    def probe_ready(self) -> tuple[bool, str]:
        try:
            resp = self._session().get(
                f"{self.base_url}/emails",
                params={"platform": self.platform, "status": 0, "limit": 1},
                headers=self._headers(),
                timeout=8.0,
            )
            if resp.status_code == 200:
                cnt = int((resp.json() or {}).get("count") or 0)
                return cnt > 0, f"http=200 count={cnt}"
            return False, f"http={resp.status_code} {resp.text[:120]}"
        except Exception as exc:
            return False, f"{type(exc).__name__}: {exc}"

    def take(self) -> dict[str, str] | None:
        resp = self._session().post(
            f"{self.base_url}/emails/claim",
            params={"platform": self.platform},
            headers=self._headers(),
            timeout=10.0,
        )
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            raise RuntimeError(f"POST /emails/claim 失败: HTTP {resp.status_code} {resp.text[:200]}")
        data = resp.json()
        email = str(data["email"]).strip()
        pw = str(data["password"])
        cid = str(data["client_id"]).strip()
        rt = str(data["refresh_token"]).strip()
        entry = {
            "id": str(data["id"]),
            "email": email,
            "password": pw,
            "client_id": cid,
            "refresh_token": rt,
            "oauth_line": f"{email}----{pw}----{cid}----{rt}",
        }
        with self._lock:
            self._entries_by_email[email.lower()] = entry
        return entry

    def commit_used(self, email: str, *, dead: bool = False) -> None:
        em = (email or "").strip().lower()
        with self._lock:
            entry = self._entries_by_email.pop(em, None)
        if not entry:
            return
        payload = {"status": 2} if dead else {"status": 0, "platform": self.platform, "used": 1}
        try:
            self._session().patch(
                f"{self.base_url}/emails/{entry['id']}",
                headers=self._headers(),
                json=payload,
                timeout=8.0,
            )
        except Exception:
            pass

    def release(self, entry: dict[str, str] | None) -> None:
        if not entry:
            return
        em = (entry.get("email") or "").strip().lower()
        with self._lock:
            saved = self._entries_by_email.pop(em, entry)
        eid = saved.get("id")
        if not eid:
            return
        try:
            self._session().patch(
                f"{self.base_url}/emails/{eid}",
                headers=self._headers(),
                json={"status": 0},
                timeout=8.0,
            )
        except Exception:
            pass


class FileMailPool:
    def __init__(self, mail_file: Path = LOCAL_MAIL_FILE, used_file: Path = LOCAL_USED_MAIL_FILE):
        self.mail_file = Path(mail_file)
        self.used_file = Path(used_file)
        self._lock = threading.Lock()
        self._used: set[str] = set()
        self._inflight: set[str] = set()
        if self.used_file.exists():
            for line in self.used_file.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.strip():
                    self._used.add(line.strip().lower())
        self._entries: deque[dict[str, str]] = deque()
        if self.mail_file.exists():
            seen: set[str] = set()
            for line in self.mail_file.read_text(encoding="utf-8", errors="replace").splitlines():
                parsed = parse_hotmail_line(line)
                if parsed:
                    em = parsed["email"].lower()
                    if em not in self._used and em not in seen:
                        seen.add(em)
                        self._entries.append(parsed)

    def remaining(self) -> int:
        with self._lock:
            return len(self._entries)

    def take(self) -> dict[str, str] | None:
        with self._lock:
            while self._entries:
                entry = self._entries.popleft()
                em = entry["email"].lower()
                if em in self._used or em in self._inflight:
                    continue
                self._inflight.add(em)
                return entry
            return None

    def commit_used(self, email: str, *, dead: bool = False) -> None:
        em = (email or "").strip().lower()
        if not em:
            return
        with self._lock:
            self._inflight.discard(em)
            if em in self._used:
                return
            self._used.add(em)
            self.used_file.parent.mkdir(parents=True, exist_ok=True)
            with self.used_file.open("a", encoding="utf-8") as f:
                f.write(em + "\n")

    def release(self, entry: dict[str, str] | None) -> None:
        if not entry:
            return
        em = (entry.get("email") or "").strip().lower()
        if not em:
            return
        with self._lock:
            self._inflight.discard(em)
            if em not in self._used:
                self._entries.append(entry)


def create_mail_pool(source: str = "auto", *, platform: str = "shopee_th"):
    if source in ("auto", "api"):
        api_pool = HttpMailPool(platform=platform)
        ok, msg = api_pool.probe_ready()
        if ok:
            return api_pool, f"api ({msg})"
        if source == "api":
            raise RuntimeError(f"email-registry API 不可用: {msg}")
    return FileMailPool(), f"file ({LOCAL_MAIL_FILE})"
