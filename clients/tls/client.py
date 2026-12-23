"""HTTP/TLS 统一入口：默认走 Rust BoringSSL + HTTP/2 客户端（clients.tls.rust_client）。

设置环境变量 SHOPEE_TLS_BACKEND=legacy 可切回旧版 tlslite-ng 实现（legacy_client）。
同时保留原生的二进制 TCP 帧收发与 _tcp 代理建连工具以兼容 clients.tcp.session。
"""

from __future__ import annotations

import os

from . import legacy_client, rust_client
from .legacy_client import (
    ALPNNotNegotiated,
    Response as LegacyResponse,
    TCPResponse,
    _tcp,
    connect,
    pack_frame,
    request as legacy_request,
    tcp_request,
    unpack_frame,
)
from .rust_client import (
    DEFAULT_PROFILE,
    DEFAULT_TLS_MODE,
    DYNAMIC_CRONET_POOL,
    FIXED_PROFILE_POOL,
    Response as RustResponse,
    RustTlsError,
    STICKY_PROFILE_POOL,
    ScopedSessionPool,
    Session,
    available_profiles,
    choose_device_profile,
    close_pooled_sessions,
    ensure_nofile_limit,
    parse_permute_flag,
    request as rust_request,
    resolve_profile,
    resolve_profile_and_permute,
    scoped_sessions,
)

__all__ = [
    "get",
    "post",
    "request",
    "Response",
    "Session",
    "ScopedSessionPool",
    "scoped_sessions",
    "ensure_nofile_limit",
    "RustTlsError",
    "available_profiles",
    "choose_device_profile",
    "close_pooled_sessions",
    "DEFAULT_PROFILE",
    "DEFAULT_TLS_MODE",
    "FIXED_PROFILE_POOL",
    "DYNAMIC_CRONET_POOL",
    "STICKY_PROFILE_POOL",
    "parse_permute_flag",
    "resolve_profile",
    "resolve_profile_and_permute",
    "legacy_request",
    "rust_request",
    "tcp_request",
    "TCPResponse",
    "pack_frame",
    "unpack_frame",
]


def _use_legacy_backend() -> bool:
    return os.getenv("SHOPEE_TLS_BACKEND", "rust").strip().lower() == "legacy"


Response = LegacyResponse if _use_legacy_backend() else RustResponse


def request(
    method,
    url,
    *,
    headers=None,
    cookies=None,
    data=None,
    json=None,
    params=None,
    timeout=15,
    proxy=None,
    ca_file=None,
    http2=None,
    profile=None,
    verify=True,
    mode=None,
    permute_extensions=None,
    session_key=None,
    session_pool=None,
):
    """统一 HTTP/TLS 请求入口；支持 scoped_sessions 隔离、fixed / sticky / random 三模式。"""
    if _use_legacy_backend():
        return legacy_request(
            method,
            url,
            headers=headers,
            cookies=cookies,
            data=data,
            json=json,
            params=params,
            timeout=timeout,
            proxy=proxy,
            ca_file=ca_file,
            http2=http2,
        )
    chosen_profile, eff_perm = resolve_profile_and_permute(
        profile,
        mode=mode,
        permute_extensions=permute_extensions,
    )
    return rust_request(
        method,
        url,
        headers=headers,
        cookies=cookies,
        data=data,
        json=json,
        params=params,
        timeout=timeout,
        proxy=proxy,
        ca_file=ca_file,
        http2=http2,
        profile=chosen_profile,
        verify=verify,
        mode=mode,
        permute_extensions=eff_perm,
        session_key=session_key,
        session_pool=session_pool,
    )


def get(url, **kwargs):
    return request("GET", url, **kwargs)


def post(url, **kwargs):
    return request("POST", url, **kwargs)
