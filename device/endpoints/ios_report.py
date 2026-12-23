# -*- coding: utf-8 -*-
"""iOS 设备上报请求与响应摘要；纯计算复用 algorithm.ios.device.report。

按 SHPSECProtectNetworkHelper createReqeustWithUrlString:stream:method: 的原生流程：
  - POST https://df.infra.shopee.tw/v2/shpsec/report
  - 请求体必须携带 SHPSECDataModel 产出的完整 Base64 文本，空 body 不应作为正式上报
  - 显式头：Content-Type: text/plain、szdet（当前毫秒时间戳）
  - 签名头：genSignWithURLWithoutEnvCheck（System A）生成的 x-sap-ri、x-sap-s
  - 响应 data.riskToken 为 5 段竖线分隔结构（段长随版本变化）
"""
from __future__ import annotations

import hashlib
import time
from typing import Any

import requests

from algorithm.ios.device.report import (
    IOS_REPORT_CONTENT_TYPE, IOS_REPORT_HOST, IOS_REPORT_PATH, IOS_REPORT_URL,
    build_ios_report_headers, encode_ios_report_body, parse_ios_risk_token,
)


def mask_token(token: str) -> str:
    """只保留首段与长度，便于日志/报告留证。"""
    parts = token.split("|")
    head = parts[0][:8] if parts else ""
    return f"{head}...|len={len(token)}"


def send_ios_report(
    body_b64: str,
    *,
    url: str = IOS_REPORT_URL,
    timeout: float = 20.0,
    session: requests.Session | None = None,
) -> tuple[requests.Response, dict[str, str]]:
    """按官方流程向 iOS report 端点发送完整 Base64 请求体。"""
    headers = build_ios_report_headers(url, body_b64)
    sender = session or requests
    response = sender.post(
        url,
        headers=headers,
        data=body_b64.encode("ascii"),
        timeout=timeout,
    )
    return response, headers


def summarize_report_response(
    response: requests.Response,
    headers: dict[str, str] | None = None,
    *,
    started_at: float | None = None,
) -> dict[str, Any]:
    """把一次 report 响应整理成可写入证据 JSON 的结构（不含完整 riskToken）。"""
    summary: dict[str, Any] = {
        "http_status": response.status_code,
        "elapsed_ms": (
            round((time.monotonic() - started_at) * 1000)
            if started_at is not None else None
        ),
        "request_header_names": sorted(headers or {}),
    }
    try:
        payload = response.json()
    except ValueError:
        summary.update({"json": False, "detail": response.text[:300]})
        return summary
    data = payload.get("data") if isinstance(payload, dict) else None
    token = (data or {}).get("riskToken", "") if isinstance(data, dict) else ""
    summary.update({
        "json": True,
        "code": payload.get("code"),
        "msg": payload.get("msg"),
        "riskToken_present": isinstance(token, str) and bool(token),
        "riskToken_length": len(token) if isinstance(token, str) else 0,
        "riskToken_sha256": (
            hashlib.sha256(token.encode()).hexdigest() if token else ""
        ),
        "riskToken_masked": mask_token(token) if token else "",
        "cfgInfo": (data or {}).get("cfgInfo", "") if isinstance(data, dict) else "",
    })
    if token:
        try:
            summary["riskToken_parsed"] = parse_ios_risk_token(token)
        except ValueError as exc:
            summary["riskToken_error"] = str(exc)
    return summary
