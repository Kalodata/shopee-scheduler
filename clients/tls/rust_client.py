"""Rust (BoringSSL + http2) TLS/HTTP2 client wrapper.

Completely standalone new module; does NOT touch clients/tls/client.py or native.py.
Backed by clients/tls_rs (wreq + btls BoringSSL + http2).
"""

from __future__ import annotations

import contextlib
import contextvars
import importlib.machinery
import importlib.util
import json as jsonlib
from collections import OrderedDict
from dataclasses import dataclass
from email.message import Message
import os
from pathlib import Path
import secrets
import threading
from urllib.parse import urlencode, urlsplit, urlunsplit
import hashlib

DEFAULT_PROFILE = os.getenv("SHOPEE_TLS_PROFILE", "cronet_102")
DEFAULT_TLS_MODE = os.getenv("SHOPEE_TLS_MODE", "fixed")

FIXED_PROFILE_POOL = (
    "cronet_102",
    "cronet_108_fixed",
    "cronet_116_fixed",
    "cronet_120_fixed",
    "okhttp_android16",
    "okhttp_conscrypt_strict",
    "okhttp_410",
    "okhttp_412",
)
DYNAMIC_CRONET_POOL = (
    "cronet_102_perm",
    "cronet_108",
    "cronet_116",
    "cronet_120",
    "cronet_124",
)
# 默认按设备粘性池：仅使用 TLS 与 HTTP/2 严格同源配套的高存活栈（剔除低存活 cronet_108_fixed 与 okhttp_android16，
# 严禁 Chrome TLS + OkHttp H2 缝合栈 okhttp_cronet_tls / okhttp_cronet_perm）
STICKY_PROFILE_POOL = (
    "cronet_102",
    "cronet_102_perm",
    "cronet_108",
    "okhttp_conscrypt_strict",
)
# 按线上多轮合规实证与全周期动态扩展乱序优势：100% 全量采用 cronet_102_perm（每次握手仍随机重排 TLS 扩展维持反聚类特性）
_STICKY_WEIGHTED_POOL = ("cronet_102_perm",)


def parse_permute_flag(val: bool | str | None) -> bool | None:
    """解析 permute_extensions 开关：bool 或 '0'/'1'/'true'/'false'/'auto'。"""
    if val is None or isinstance(val, bool):
        return val
    text = str(val).strip().lower()
    if not text or text in ("auto", "default", "none"):
        return None
    if text in ("1", "true", "yes", "on", "random", "perm", "permute"):
        return True
    if text in ("0", "false", "no", "off", "fixed", "static"):
        return False
    raise ValueError(f"unsupported SHOPEE_TLS_PERMUTE value: {val!r}")


STICKY_PROFILE_POOL_MODERN = (
    "cronet_102",
    "cronet_102_perm",
    "cronet_108",
    "okhttp_conscrypt_strict",
)
STICKY_PROFILE_POOL_LEGACY = (
    "cronet_102",
    "cronet_102_perm",
    "cronet_108",
    "okhttp_shopee",
)
_STICKY_WEIGHTED_POOL_MODERN = _STICKY_WEIGHTED_POOL
_STICKY_WEIGHTED_POOL_LEGACY = ("cronet_102_perm",)


def choose_device_profile(identifier: str = "", *, mode: str | None = None, os_api: int | None = None) -> str:
    """按模式（sticky/fixed/random）与设备 Android OS API 代际为单机分配 TLS Profile。"""
    eff_mode = (mode or os.getenv("SHOPEE_TLS_MODE") or DEFAULT_TLS_MODE or "sticky").strip().lower()
    if eff_mode == "fixed":
        explicit = os.getenv("SHOPEE_TLS_PROFILE", "").strip()
        if explicit and explicit.lower() not in ("auto", "random"):
            return explicit
        return "cronet_102"
    if eff_mode == "random":
        return secrets.choice(DYNAMIC_CRONET_POOL)
    if os_api is not None and os_api >= 35:
        pool = _STICKY_WEIGHTED_POOL_MODERN
    elif os_api is not None and os_api <= 31:
        pool = _STICKY_WEIGHTED_POOL_LEGACY
    else:
        pool = _STICKY_WEIGHTED_POOL
    ident = (identifier or "").strip()
    if ident:
        idx = int.from_bytes(hashlib.sha256(ident.encode("utf-8")).digest()[:4], "big") % len(pool)
        return pool[idx]
    return secrets.choice(pool)


def resolve_profile_and_permute(
    profile: str | None = None,
    *,
    default_profile: str | None = None,
    mode: str | None = None,
    permute_extensions: bool | None = None,
) -> tuple[str, bool | None]:
    """统一解析 (profile, permute_extensions) 以支持 fixed / sticky / random 三模式切换。"""
    eff_mode = (mode or os.getenv("SHOPEE_TLS_MODE") or DEFAULT_TLS_MODE or "sticky").strip().lower()
    env_perm = os.getenv("SHOPEE_TLS_PERMUTE")
    eff_perm = permute_extensions if permute_extensions is not None else parse_permute_flag(env_perm)

    env_prof = os.getenv("SHOPEE_TLS_PROFILE", "").strip()
    raw_prof = (profile or env_prof or default_profile or DEFAULT_PROFILE).strip()

    if eff_mode == "fixed":
        if not raw_prof or raw_prof.lower() in ("auto", "random"):
            chosen = "cronet_102"
        elif profile is None and not env_prof:
            chosen = "cronet_102"
        else:
            chosen = raw_prof
        if eff_perm is None:
            eff_perm = False
        return chosen, eff_perm

    if eff_mode == "random":
        if not raw_prof or raw_prof.lower() in ("auto", "random") or (profile is None and not env_prof):
            chosen = secrets.choice(DYNAMIC_CRONET_POOL)
        else:
            chosen = raw_prof
        if eff_perm is None:
            eff_perm = True
        return chosen, eff_perm

    # sticky（默认）：尊重传入的粘性 profile；仅当明确 auto/random 时从粘性加权混合池随机
    if not raw_prof or raw_prof.lower() in ("auto", "random"):
        chosen = secrets.choice(_STICKY_WEIGHTED_POOL)
    else:
        chosen = raw_prof
    if eff_perm is None and chosen.lower() in (
        "cronet_102_perm",
        "cronet_108",
        "cronet_116",
        "cronet_120",
        "cronet_124",
    ):
        eff_perm = True
    return chosen, eff_perm


def resolve_profile(profile: str | None = None, *, default_profile: str | None = None) -> str:
    """兼容旧接口：解析生效 profile 名称。"""
    chosen, _ = resolve_profile_and_permute(profile, default_profile=default_profile)
    return chosen


class RustTlsError(ConnectionError):
    """Transport / TLS / HTTP2 failure raised by the Rust BoringSSL client (OSError subclass)."""

_TLS_DIR = Path(__file__).resolve().parent
_RS_DIR = _TLS_DIR.parent / "tls_rs"
_SO_CANDIDATES = (
    _TLS_DIR / "shopee_tls_rs.so",
    _RS_DIR / "target" / "release" / "shopee_tls_rs.so",
    _RS_DIR / "target" / "release" / "libshopee_tls_rs.dylib",
)


def _load_native_ext():
    for path in _SO_CANDIDATES:
        if path.is_file():
            loader = importlib.machinery.ExtensionFileLoader("shopee_tls_rs", str(path))
            spec = importlib.util.spec_from_loader("shopee_tls_rs", loader, origin=str(path))
            if spec is not None:
                mod = importlib.util.module_from_spec(spec)
                loader.exec_module(mod)
                return mod
    import shopee_tls_rs  # type: ignore

    return shopee_tls_rs


_native = None
_native_lock = threading.Lock()


def _get_native():
    global _native
    if _native is None:
        with _native_lock:
            if _native is None:
                _native = _load_native_ext()
    return _native


def available_profiles() -> list[str]:
    return list(_get_native().available_profiles())


class ResponseCookies(dict):
    def get_dict(self) -> dict[str, str]:
        return dict(self)


@dataclass
class Response:
    status_code: int
    headers: Message
    content: bytes
    url: str
    http_version: str
    tls_version: str = "TLS 1.3"
    cipher: str = ""
    remote_addr: str | None = None
    elapsed_ms: float = 0.0

    @property
    def text(self) -> str:
        return self.content.decode(self.headers.get_content_charset() or "utf-8", errors="replace")

    @property
    def cookies(self) -> ResponseCookies:
        jar = ResponseCookies()
        for raw in self.headers.get_all("Set-Cookie") or ():
            pair = raw.split(";", 1)[0]
            if "=" in pair:
                name, value = pair.split("=", 1)
                name = name.strip()
                if name:
                    jar[name] = value.strip()
        return jar

    def json(self):
        return jsonlib.loads(self.content)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}: {self.url}")


def _append_params(url: str, params) -> str:
    if not params:
        return url
    parts = urlsplit(url)
    encoded = urlencode(params, doseq=True)
    if not encoded:
        return url
    query = f"{parts.query}&{encoded}" if parts.query else encoded
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _normalize_proxy(proxy: str | None) -> str | None:
    if not proxy:
        return None
    norm = proxy.strip()
    if not norm:
        return None
    # Rust wreq 对 socks5:// 默认本地解析 DNS（ATYP=1），易命中污染 DNS；统一升级为 socks5h://（ATYP=3 远端解析）。
    if norm.lower().startswith("socks5://"):
        norm = "socks5h://" + norm[len("socks5://"):]
    return norm


def _prepare_headers_and_body(headers=None, cookies=None, data=None, json=None, *, profile: str | None = None):
    hdr_list: list[tuple[str, str]] = []
    has_ct = False
    has_cookie = False
    has_ae = False
    if headers:
        items = headers.items() if isinstance(headers, dict) else list(headers)
        for k, v in items:
            ks = str(k)
            kl = ks.lower()
            if kl == "content-type":
                has_ct = True
            elif kl == "cookie":
                has_cookie = True
            elif kl == "accept-encoding":
                has_ae = True
            hdr_list.append((ks, str(v)))

    # wreq 默认开启 gzip/deflate/br/zstd 会自动注入 "zstd,gzip,deflate,br"，
    # 而 OkHttp 仅在缺失时补 "Accept-Encoding: gzip"（不支持 br/zstd），
    # Cronet <= 120（如 APK 内置 libcronet.102）亦不支持 2024 年才上线的 zstd，避免与 TLS 代际矛盾。
    if not has_ae:
        eff_prof = (profile or DEFAULT_PROFILE).strip().lower()
        if eff_prof.startswith("okhttp"):
            hdr_list.append(("accept-encoding", "gzip"))
        elif eff_prof.startswith("cronet_124"):
            hdr_list.append(("accept-encoding", "gzip, deflate, br, zstd"))
        elif eff_prof.startswith("cronet"):
            hdr_list.append(("accept-encoding", "gzip, deflate, br"))

    if cookies and not has_cookie:
        if isinstance(cookies, str):
            cookie_val = cookies
        elif hasattr(cookies, "items"):
            cookie_val = "; ".join(f"{k}={v}" for k, v in cookies.items())
        else:
            cookie_val = "; ".join(f"{k}={v}" for k, v in cookies)
        if cookie_val:
            hdr_list.append(("cookie", cookie_val))

    body_bytes: bytes | None = None
    if json is not None:
        if data is not None:
            raise ValueError("data and json cannot both be specified")
        body_bytes = jsonlib.dumps(json, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if not has_ct:
            hdr_list.append(("content-type", "application/json"))
    elif data is not None:
        if isinstance(data, bytes):
            body_bytes = data
        elif isinstance(data, str):
            body_bytes = data.encode("utf-8")
        elif isinstance(data, dict):
            body_bytes = urlencode(data, doseq=True).encode("ascii")
            if not has_ct:
                hdr_list.append(("content-type", "application/x-www-form-urlencoded"))
        else:
            body_bytes = bytes(data)

    return hdr_list, body_bytes


def _to_response(raw_resp) -> Response:
    msg = Message()
    for k, v in raw_resp.headers:
        msg.add_header(k, v)
    return Response(
        status_code=int(raw_resp.status_code),
        headers=msg,
        content=bytes(raw_resp.content),
        url=str(raw_resp.url),
        http_version=str(raw_resp.http_version),
        tls_version="TLSv1.3",
        cipher="BoringSSL",
        remote_addr=raw_resp.remote_addr,
        elapsed_ms=float(raw_resp.elapsed_ms),
    )


def _normalize_timeout(timeout, default: float = 15.0) -> float:
    if timeout is None:
        return float(default)
    if isinstance(timeout, (tuple, list)):
        vals = [float(x) for x in timeout if x is not None]
        return max(vals) if vals else float(default)
    return float(timeout)


class Session:
    """Stateful HTTP/2 + TLS session-ticket reusing Rust/BoringSSL client."""

    def __init__(
        self,
        *,
        profile: str = DEFAULT_PROFILE,
        proxy: str | None = None,
        interface: str | None = None,
        dns_overrides: dict[str, str] | list[tuple[str, str]] | None = None,
        verify: bool = True,
        ca_file: str | Path | None = None,
        http2: bool | None = None,
        mode: str | None = None,
        permute_extensions: bool | None = None,
        timeout: float | tuple[float, float] = 15.0,
        connect_timeout: float = 10.0,
        pool_max_idle_per_host: int = 8,
        session_cache_capacity: int = 64,
    ):
        ca_pem = Path(ca_file).read_bytes() if ca_file else None
        mod = _get_native()
        norm_proxy = _normalize_proxy(proxy)
        t_val = _normalize_timeout(timeout, 15.0)
        c_val = (
            float(timeout[0])
            if isinstance(timeout, (tuple, list)) and len(timeout) >= 1 and timeout[0] is not None
            else min(t_val, float(connect_timeout))
        )
        dns_list: list[tuple[str, str]] | None = None
        if dns_overrides:
            items = dns_overrides.items() if isinstance(dns_overrides, dict) else dns_overrides
            dns_list = [(str(k), str(v)) for k, v in items]
        try:
            chosen, eff_perm = resolve_profile_and_permute(
                profile,
                mode=mode,
                permute_extensions=permute_extensions,
            )
            self._inner = mod.RustSession(
                profile=chosen,
                proxy=norm_proxy,
                verify=verify,
                ca_pem=ca_pem,
                http2=http2,
                timeout=t_val,
                connect_timeout=c_val,
                pool_max_idle_per_host=int(pool_max_idle_per_host),
                session_cache_capacity=int(session_cache_capacity),
                interface=interface,
                dns_overrides=dns_list,
                permute_extensions=eff_perm,
            )
        except RuntimeError as exc:
            raise RustTlsError(str(exc)) from exc
        self.profile = self._inner.profile
        self.permute_extensions = eff_perm

    def close(self) -> None:
        self._inner = None

    def __enter__(self) -> Session:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def request(
        self,
        method: str,
        url: str,
        *,
        headers=None,
        cookies=None,
        data=None,
        json=None,
        params=None,
        timeout: float | tuple[float, float] | None = None,
    ) -> Response:
        inner = self._inner
        if inner is None:
            raise RustTlsError("session is closed")
        full_url = _append_params(url, params)
        hdr_list, body_bytes = _prepare_headers_and_body(
            headers, cookies, data, json, profile=self.profile
        )
        t_val = _normalize_timeout(timeout, 15.0) if timeout is not None else None
        try:
            raw = inner.request(method, full_url, hdr_list, body_bytes, t_val)
        except RuntimeError as exc:
            msg = str(exc)
            low = msg.lower()
            if "timed out" in low or "timeout" in low or "deadline" in low:
                raise TimeoutError(msg) from exc
            raise RustTlsError(msg) from exc
        return _to_response(raw)

    def get(self, url: str, **kwargs) -> Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> Response:
        return self.request("POST", url, **kwargs)


_SESSION_POOL: OrderedDict[tuple, Session] = OrderedDict()
_POOL_LOCK = threading.Lock()
_MAX_POOLED_SESSIONS = 64


def ensure_nofile_limit(min_nofile: int = 65536) -> int:
    """尽量将当前进程 RLIMIT_NOFILE 软限制抬高至 min_nofile，避免高并发报 EMFILE。"""
    try:
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = int(min_nofile)
        if hard != resource.RLIMIT_INFINITY:
            target = min(target, hard)
        if soft < target:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
            soft = target
        return int(soft)
    except Exception:
        return 0


class ScopedSessionPool:
    """线程安全的局部会话池（适合单账号全流程或单号多并发共用，用完即关闭释放连接与 FD）。"""

    def __init__(self, *, session_key: str = "") -> None:
        self.session_key = str(session_key or "")
        self._lock = threading.Lock()
        self._sessions: dict[tuple, Session] = {}
        self._closed = False
        self._ctx_tokens: list[contextvars.Token] = []

    def get_or_create(
        self,
        key: tuple,
        *,
        profile: str,
        proxy: str | None,
        verify: bool,
        ca_file: str | Path | None,
        http2: bool | None,
        permute_extensions: bool | None,
        timeout: float,
    ) -> Session:
        with self._lock:
            if self._closed:
                raise RustTlsError("scoped session pool is closed")
            sess = self._sessions.get(key)
            if sess is not None and getattr(sess, "_inner", True) is not None:
                return sess
            sess = Session(
                profile=profile,
                proxy=proxy,
                verify=verify,
                ca_file=ca_file,
                http2=http2,
                permute_extensions=permute_extensions,
                timeout=timeout,
            )
            self._sessions[key] = sess
            return sess

    def request(
        self,
        method: str,
        url: str,
        **kwargs,
    ) -> Response:
        return request(method, url, session_pool=self, **kwargs)

    def get(self, url: str, **kwargs) -> Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> Response:
        return self.request("POST", url, **kwargs)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            items = list(self._sessions.values())
            self._sessions.clear()
        for sess in items:
            try:
                sess.close()
            except Exception:
                pass

    def __enter__(self) -> ScopedSessionPool:
        self._ctx_tokens.append(_SCOPED_SESSIONS.set(self))
        return self

    def __exit__(self, *_exc) -> None:
        if self._ctx_tokens:
            _SCOPED_SESSIONS.reset(self._ctx_tokens.pop())
        self.close()


_SCOPED_SESSIONS: contextvars.ContextVar[ScopedSessionPool | None] = (
    contextvars.ContextVar("shopee_tls_scoped_sessions", default=None)
)


@contextlib.contextmanager
def scoped_sessions(pool: ScopedSessionPool | None = None, *, session_key: str = ""):
    """绑定当前上下文的独立 TLS 连接池；未传外部 pool 时会在退出作用域后自动关闭全部连接。"""
    owned = pool is None
    active = pool if pool is not None else ScopedSessionPool(session_key=session_key)
    token = _SCOPED_SESSIONS.set(active)
    try:
        yield active
    finally:
        _SCOPED_SESSIONS.reset(token)
        if owned:
            active.close()


def close_pooled_sessions() -> None:
    """清空全局复用的 Rust TLS 会话池（释放连接池引用）。"""
    with _POOL_LOCK:
        _SESSION_POOL.clear()


def _get_pooled_session(
    profile: str | None,
    proxy: str | None,
    verify: bool,
    ca_file: str | Path | None,
    http2: bool | None,
    timeout: float,
    *,
    mode: str | None = None,
    permute_extensions: bool | None = None,
    session_key: str | None = None,
    session_pool: ScopedSessionPool | None = None,
) -> Session:
    norm_profile, norm_perm = resolve_profile_and_permute(
        profile,
        mode=mode,
        permute_extensions=permute_extensions,
    )
    norm_proxy = _normalize_proxy(proxy) or ""
    active_pool = session_pool if session_pool is not None else _SCOPED_SESSIONS.get()
    eff_key = str(session_key if session_key is not None else (active_pool.session_key if active_pool else ""))
    key = (eff_key, norm_profile, norm_perm, norm_proxy, bool(verify), str(ca_file or ""), http2)
    if active_pool is not None:
        return active_pool.get_or_create(
            key,
            profile=norm_profile,
            proxy=norm_proxy or None,
            verify=verify,
            ca_file=ca_file,
            http2=http2,
            permute_extensions=norm_perm,
            timeout=timeout,
        )

    with _POOL_LOCK:
        sess = _SESSION_POOL.get(key)
        if sess is not None and getattr(sess, "_inner", True) is not None:
            _SESSION_POOL.move_to_end(key)
            return sess

    new_sess = Session(
        profile=norm_profile,
        proxy=norm_proxy or None,
        verify=verify,
        ca_file=ca_file,
        http2=http2,
        permute_extensions=norm_perm,
        timeout=timeout,
    )
    with _POOL_LOCK:
        existing = _SESSION_POOL.get(key)
        if existing is not None and getattr(existing, "_inner", True) is not None:
            _SESSION_POOL.move_to_end(key)
            return existing
        while len(_SESSION_POOL) >= _MAX_POOLED_SESSIONS:
            # 仅移出池缓存，不显式置空 old_sess._inner，避免在途并发线程触发 session is closed
            _SESSION_POOL.popitem(last=False)
        _SESSION_POOL[key] = new_sess
        return new_sess


def request(
    method: str,
    url: str,
    *,
    headers=None,
    cookies=None,
    data=None,
    json=None,
    params=None,
    timeout: float | tuple[float, float] = 15,
    proxy: str | None = None,
    ca_file: str | Path | None = None,
    http2: bool | None = None,
    profile: str | None = None,
    verify: bool = True,
    mode: str | None = None,
    permute_extensions: bool | None = None,
    session_key: str | None = None,
    session_pool: ScopedSessionPool | None = None,
) -> Response:
    """Drop-in compatible request function reusing pooled H2 + TLS session tickets."""
    t_val = _normalize_timeout(timeout, 15.0)
    sess = _get_pooled_session(
        profile,
        proxy,
        verify,
        ca_file,
        http2,
        t_val,
        mode=mode,
        permute_extensions=permute_extensions,
        session_key=session_key,
        session_pool=session_pool,
    )
    return sess.request(
        method,
        url,
        headers=headers,
        cookies=cookies,
        data=data,
        json=json,
        params=params,
        timeout=t_val,
    )


def get(url: str, **kwargs) -> Response:
    return request("GET", url, **kwargs)


def post(url: str, **kwargs) -> Response:
    return request("POST", url, **kwargs)
