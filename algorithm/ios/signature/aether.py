"""iOS 业务层网关签名与安全头注入：对应 AetherSecurityManager 与 SecurityInjector。

逆向来源（ShopeeTW 3.87.12）：
  - APANetJsonDataSignatureProcess::handleTask: (0x1011c4214)
    -> [AetherSecurityManager generateSignatureWithRequest:path:] (0x1011d0348)
    -> generateSignatureWithMethod:path:requestBody:timestamp:secretKey: (0x1011cca44)
  - ShopeeSecuritySDKManager setup: appId=21001 (0x5209)
  - SecurityInjector (0x101f88288 -> 0x101b928e4): 注入 af-ac-enc-sz-token 请求头
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import time

AETHER_SDK_APP_ID = 21001
EXCHANGE_SK_PATH = "/base/v1/exchange_sk"


def build_aether_signature(
    method: str,
    path: str,
    body: bytes | str | None = None,
    *,
    timestamp_ms: int | None = None,
    secret_key: bytes | str,
) -> tuple[str, int]:
    """生成 Aether 业务请求头 X-Signature 与配对时间戳 X-Timestamp-Ms。

    拼接格式严格对应 0x1011cca44：
      ``f"{method.upper()}:{path}:{body_utf8}:{ts_ms}"``
    使用 HMAC-SHA256(secretKey_utf8, payload) 后作标准 Base64 编码。
    """
    ts_ms = int(time.time() * 1000) if timestamp_ms is None else int(timestamp_ms)
    if body is None:
        body_text = ""
    elif isinstance(body, (bytes, bytearray, memoryview)):
        body_text = bytes(body).decode("utf-8", errors="surrogateescape")
    else:
        body_text = str(body)

    key_bytes = secret_key.encode("utf-8") if isinstance(secret_key, str) else bytes(secret_key)
    message = f"{method.upper()}:{path}:{body_text}:{ts_ms}".encode("utf-8")
    digest = hmac.new(key_bytes, message, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii"), ts_ms


def build_aether_headers(
    method: str,
    path: str,
    body: bytes | str | None = None,
    *,
    secret_key: bytes | str | None = None,
    timestamp_ms: int | None = None,
    af_ac_enc_sz_token: str = "",
) -> dict[str, str]:
    """构造 iOS 业务请求的 X-Signature / X-Timestamp-Ms 与 SecurityInjector 头。"""
    headers: dict[str, str] = {}
    if secret_key:
        signature, ts_ms = build_aether_signature(
            method,
            path,
            body,
            timestamp_ms=timestamp_ms,
            secret_key=secret_key,
        )
        headers["X-Signature"] = signature
        headers["X-Timestamp-Ms"] = str(ts_ms)
    if af_ac_enc_sz_token:
        headers["af-ac-enc-sz-token"] = af_ac_enc_sz_token
    return headers
