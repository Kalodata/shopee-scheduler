"""全量设备指纹采集与核心风控令牌换取接口（/v3/shpsec/report）。"""

import uuid

from loguru import logger

from algorithm.app.device import fields
from algorithm.app.device.encrypt import encrypt_body
from algorithm.app.device.materials import make_body_params
from algorithm.app.device.signature import sign_report
from clients import tls
from device.endpoints.request_config import build_dalvik_user_agent, resolve_dalvik_tls_kwargs, sync_request_config
from device.environment.layout import build_signature_runtime
from device.generated.assemble_report import assemble_report
from device.region_context import accept_language_for_context
from device.signature_stats import record_signature_response, update_signature_stats
from logs.trace import trace, trace_response
from service.models.app.device.AppContextModel import AppContext


def report(ac: AppContext) -> tls.Response:
    env = ac.environment
    url = f"https://{ac.region.df_host}/v3/shpsec/report"
    logger.info("[report] 按本次采集时刻组装设备指纹，生成本次加密材料及report专用签名")
    ac.fingerprint = assemble_report(ac)
    runtime = build_signature_runtime(env.session)
    params = make_body_params(
        nonce_seed_us=runtime.control_us,
        timestamp_ms=runtime.control_us // 1000,
        iv_seed_ns=runtime.ri_ns,
        sdk_version=ac.region.body_sdk_version,
    )
    body = encrypt_body(ac.fingerprint.to_report(), **params).encode("ascii")
    ac.collect.report_count += 1
    update_signature_stats(ac, "report", runtime.seconds)
    ac.report_signature.plain.request_count_7 = ac.algorithm.request_count_7
    ac.report_signature.plain.elapsed_seconds_15 = ac.algorithm.elapsed_seconds_15
    ac.report_signature.plain.window_count_27 = ac.algorithm.window_count_27
    ac.report_signature.plain.stats_16 = ac.algorithm.stats_16.model_copy(deep=True)
    ac.report_signature.plain.ri_hash_9 = None
    synced_strings = {
        32455: ac.report_signature.plain.stack_trace_26,
        8147: ac.report_signature.plain.short_dfp_0,
        26972: ac.report_signature.plain.brand_35,
        13021: ac.report_signature.plain.certificate_md5_13,
        47044: ac.report_signature.plain.package_name_19,
        31071: ac.report_signature.plain.mini_uuid_31,
        51767: ac.report_signature.plain.persistent_uuid_17,
        63653: ac.report_signature.plain.android_id_10,
        3604: ac.report_signature.plain.advertising_id_33,
        13857: ac.report_signature.plain.app_label_2,
        17371: ac.report_signature.plain.model_36,
    }
    synced_ints = {
        15174: ac.report_signature.plain.sdk_status_word_21.to_bytes(8, "little").hex(),
        41993: (ac.report_signature.plain.state_count_23
                if ac.report_signature.plain.state_load_result_22 == 6 else 0).to_bytes(4, "little").hex(),
        61592: (ac.report_signature.plain.state_value_24
                if ac.report_signature.plain.state_load_result_22 == 6 else 0).to_bytes(4, "little").hex(),
    }
    for row in ac.report_signature.outer_fields:
        if row["tag"] in synced_strings:
            row["hex"] = synced_strings[row["tag"]].encode().hex()
        elif row["tag"] in synced_ints:
            row["hex"] = synced_ints[row["tag"]]
    headers = {
        "os": "android", "postType": "1", "appId": "1001",
        "sdkVersion": str(ac.region.sdk_version), "model": env.hardware.model,
        "osver": str(env.rom.android_api), "brand": env.hardware.brand,
        "Accept-Language": accept_language_for_context(ac), "Charset": "UTF-8", "Connection": "Keep-Alive",
        "Content-Type": "text/plain", "Accept-Encoding": "gzip",
        "User-Agent": build_dalvik_user_agent(ac),
        "shopee-traceid": str(uuid.uuid4()), "szdet": str(runtime.control_us // 1000),
    }
    headers.update(sign_report(body, ac.report_signature.model_dump(), runtime=runtime,
                               request_config=ac.server.request_config))
    logger.info("[report] POST {}：正文={}B，签名头=x-sap-a/x-sap-ri，签名请求计数={}",
                url, len(body), ac.report_signature.plain.request_count_7)
    trace(f"[report] POST {url}")
    response = tls.post(url, headers=headers, data=body,
                        timeout=ac.transport.http_timeout,
                        proxy=ac.transport.http_proxy or None,
                        **resolve_dalvik_tls_kwargs(ac))
    record_signature_response(ac, "report")
    sync_request_config(ac, response)
    trace_response("report", response.status_code, url, response.text, success_limit=800)
    logger.info("[report] 收到响应：HTTP {}，检查data.riskToken", response.status_code)
    return response


def read_risk_token(response: tls.Response) -> str:
    token = response.json()["data"]["riskToken"]
    if not isinstance(token, str) or not token:
        raise ValueError("report响应缺少riskToken")
    return token


def apply_risk_token(ac: AppContext, token: str) -> None:
    ac.server.risk_token = token
    ac.server.risk_token_proxy = (ac.transport.http_proxy or "").strip()
    ac.server.from_saved_snapshot = False
    ac.algorithm.short_dfp_0 = token
    # 真机 TH 3.86.40 实测 pdp/get（report 完成后）u8[14]=1 即 sdk_boolean_14=True。
    ac.algorithm.sdk_boolean_14 = True
    ac.algorithm.sdk_status_word_21 |= 1 << 10
    ac.report_signature.plain.short_dfp_0 = token
    ac.report_signature.plain.sdk_boolean_14 = True
    ac.report_signature.plain.sdk_status_word_21 = ac.algorithm.sdk_status_word_21
    status_hex = ac.report_signature.plain.sdk_status_word_21.to_bytes(8, "little").hex()
    token_hex = token.encode().hex()
    for row in ac.report_signature.outer_fields:
        tag = row.get("tag")
        if tag == 15174:
            row["hex"] = status_hex
        elif tag == 8147:
            row["hex"] = token_hex
    ac.headers.af_ac_enc_sz_token = token
    # command58/4242：token与自身firstInstallTime的摘要写入sz-time，下一次采集读取。
    ac.environment.session.sz_time_hex = fields.field146(
        token, ac.environment.installation.package.first_install_ms)
    logger.success("[report] 已取得riskToken，回填服务端状态、签名槽0、af-ac-enc-sz-token及sz-time缓存，长度={}",
                   len(token))
