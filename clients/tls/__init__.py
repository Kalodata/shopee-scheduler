"""TLS 传输层：默认 HTTP 走 Rust BoringSSL + HTTP/2（rust_client），原生 TCP 保留 connect_native。

    tls.client       默认 HTTP/2 + TLS 1.3 PSK 通道（设 SHOPEE_TLS_BACKEND=legacy 可回退 tlslite-ng）
    tls.rust_client  Rust BoringSSL + HTTP/2 客户端及有状态 Session
    tls.legacy_client 原 tlslite-ng 实现备份
    tls.native       原生 TCP 档（用于 ClientStats 等 0xBC 二进制帧）
"""
from . import legacy_client, rust_client
from .client import (
    DEFAULT_PROFILE,
    DEFAULT_TLS_MODE,
    Response,
    RustTlsError,
    ScopedSessionPool,
    Session,
    TCPResponse,
    available_profiles,
    choose_device_profile,
    ensure_nofile_limit,
    get,
    pack_frame,
    post,
    request,
    scoped_sessions,
    tcp_request,
    unpack_frame,
)
from .native import connect_native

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
    "DEFAULT_PROFILE",
    "DEFAULT_TLS_MODE",
    "rust_client",
    "legacy_client",
    "tcp_request",
    "TCPResponse",
    "pack_frame",
    "unpack_frame",
    "connect_native",
]
