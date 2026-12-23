"""设备端网关配置下发接口（/v3/config）：上报机型与品牌加密载荷并解析下发风控规则。"""

import uuid

from loguru import logger
from pydantic import BaseModel

from algorithm.app.device.encrypt import encrypt_body
from algorithm.app.device.materials import make_body_params
from algorithm.app.signature.core import sign
from clients import tls
from device.endpoints.request_config import build_dalvik_user_agent, resolve_dalvik_tls_kwargs, sync_request_config
from device.environment.layout import build_signature_runtime
from device.region_context import accept_language_for_context
from device.signature_stats import record_signature_response, update_signature_stats
from logs.trace import trace, trace_response
from service.models.app.device.AppContextModel import AppContext
from service.models.app.signature.SignRequestModel import SignRequest


class ConfigRequest(BaseModel):
    url: str
    headers: dict[str, str]
    body: bytes
    params: dict


def build_config_request(ac: AppContext) -> ConfigRequest:
    env = ac.environment
    url = f"https://{ac.region.df_host}/v3/config"
    logger.info("[config] 构造型号/品牌明文，生成本次ECDH、nonce、IV并加密正文")
    runtime = build_signature_runtime(env.session)
    params = make_body_params(
        nonce_seed_us=runtime.control_us,
        timestamp_ms=runtime.control_us // 1000,
        iv_seed_ns=runtime.ri_ns,
        sdk_version=ac.region.body_sdk_version,
    )
    body = encrypt_body(ac.config_plaintext.to_fields(), **params).encode("ascii")
    update_signature_stats(ac, "config", runtime.seconds)
    headers = {
        "os": "android", "appId": "1001", "sdkVersion": str(ac.region.sdk_version),
        "model": env.hardware.model, "osver": str(env.rom.android_api), "brand": env.hardware.brand,
        "Accept-Language": accept_language_for_context(ac),
        "Charset": "UTF-8", "Connection": "Keep-Alive",
        "Content-Type": "application/json; charset=utf-8", "Accept-Encoding": "gzip",
        "User-Agent": build_dalvik_user_agent(ac),
        "shopee-traceid": str(uuid.uuid4()),
    }
    headers.update(sign(SignRequest(
        url=url, body=body, device=ac.algorithm, runtime=runtime,
        request_config=ac.server.request_config,
    )))
    logger.info("[config] POST {}：正文={}B，已生成业务签名，签名请求计数={}",
                url, len(body), ac.algorithm.request_count_7)
    trace(f"[config] POST {url}")
    return ConfigRequest(url=url, headers=headers, body=body, params=params)


def send_config_request(ac: AppContext, request: ConfigRequest) -> tls.Response:
    response = tls.post(request.url, headers=request.headers, data=request.body,
                        timeout=ac.transport.http_timeout,
                        proxy=ac.transport.http_proxy or None,
                        **resolve_dalvik_tls_kwargs(ac))
    record_signature_response(ac, "config")
    sync_request_config(ac, response)
    trace_response("config", response.status_code, request.url, response.text, success_limit=600)
    logger.info("[config] 收到响应：HTTP {}", response.status_code)
    return response
