"""轻量风控状态增量上报接口（/mini/rp）：上报场景计数并同步 X-Sp-A 与 Mini 状态。"""

import uuid

from loguru import logger

from algorithm.app.device.report_helper import ReportHelper
from algorithm.app.device.signature import sign_report
from clients import tls
from device.endpoints.request_config import _lock_for, build_dalvik_user_agent, resolve_dalvik_tls_kwargs, sync_request_config
from device.environment.layout import build_signature_runtime
from device.region_context import accept_language_for_context
from device.signature_stats import record_signature_response, update_signature_stats
from logs.trace import trace, trace_response
from service.models.app.device.AppContextModel import AppContext

MINI_REPORT_PATH = "/mini/rp"


def _sync_report_signature_fields(ac: AppContext) -> None:
    plain = ac.report_signature.plain
    synced_strings = {
        32455: plain.stack_trace_26,
        8147: plain.short_dfp_0,
        26972: plain.brand_35,
        13021: plain.certificate_md5_13,
        47044: plain.package_name_19,
        31071: plain.mini_uuid_31,
        51767: plain.persistent_uuid_17,
        63653: plain.android_id_10,
        3604: plain.advertising_id_33,
        13857: plain.app_label_2,
        17371: plain.model_36,
    }
    synced_ints = {
        15174: plain.sdk_status_word_21.to_bytes(8, "little").hex(),
        41993: (plain.state_count_23 if plain.state_load_result_22 == 6 else 0).to_bytes(4, "little").hex(),
        61592: (plain.state_value_24 if plain.state_load_result_22 == 6 else 0).to_bytes(4, "little").hex(),
    }
    for row in ac.report_signature.outer_fields:
        tag = row.get("tag")
        if tag in synced_strings:
            row["hex"] = synced_strings[tag].encode().hex()
        elif tag in synced_ints:
            row["hex"] = synced_ints[tag]


def mini_report(ac: AppContext, *, scene: str | None = None) -> tls.Response:
    """构造并发送 /mini/rp（MiniReport268 + /mini/rp 外层 TLV 签名）。"""
    env = ac.environment
    session = env.session
    url = f"https://{ac.region.df_host}{MINI_REPORT_PATH}"
    runtime = build_signature_runtime(session)

    with _lock_for(ac):
        target_scene = str(scene if scene is not None else (session.mini_report_scene or "2"))
        if session.mini_exec_count is None or session.mini_req_count is None:
            session.mini_exec_count = 1
            session.mini_req_count = 1
            if session.mini_resp_count is None:
                session.mini_resp_count = 0
            if session.mini_resp_count_dfp is None:
                session.mini_resp_count_dfp = 0
            if session.mini_resp_count_af_cb is None:
                session.mini_resp_count_af_cb = 0
        else:
            session.mini_exec_count += 1
            session.mini_req_count += 1
        session.mini_report_scene = target_scene
        session.mini_request_ms = runtime.control_us // 1000
        ac.fingerprint.field_268 = ReportHelper(env, ac.region).get_mini_report()
        body = str(ac.fingerprint.field_268.model_dump(mode="json")).encode("ascii")

    update_signature_stats(ac, "mini_report", runtime.seconds)
    with _lock_for(ac):
        ac.report_signature.plain.request_count_7 = ac.algorithm.request_count_7
        ac.report_signature.plain.elapsed_seconds_15 = ac.algorithm.elapsed_seconds_15
        ac.report_signature.plain.stats_16 = ac.algorithm.stats_16.model_copy(deep=True)
        ac.report_signature.plain.ri_hash_9 = None
        _sync_report_signature_fields(ac)
        sig_state = ac.report_signature.model_dump()
        req_cfg = ac.server.request_config

    headers = {
        "os": "android",
        "appId": "1001",
        "sdkVersion": str(ac.region.sdk_version),
        "model": env.hardware.model,
        "osver": str(env.rom.android_api),
        "brand": env.hardware.brand,
        "Accept-Language": accept_language_for_context(ac),
        "Charset": "UTF-8",
        "Connection": "Keep-Alive",
        "Content-Type": "application/json; charset=utf-8",
        "Accept-Encoding": "gzip",
        "User-Agent": build_dalvik_user_agent(ac),
        "shopee-traceid": str(uuid.uuid4()),
    }
    headers.update(sign_report(body, sig_state, runtime=runtime, path=MINI_REPORT_PATH, request_config=req_cfg))
    logger.info(
        "[mini_report] POST {}：scene={}，正文={}B，execCount={}，reqCount={}，签名请求计数={}",
        url, target_scene, len(body), session.mini_exec_count, session.mini_req_count,
        ac.report_signature.plain.request_count_7,
    )
    trace(f"[mini_report] POST {url} scene={target_scene}")
    response = tls.post(
        url,
        headers=headers,
        data=body,
        timeout=ac.transport.http_timeout,
        proxy=ac.transport.http_proxy or None,
        **resolve_dalvik_tls_kwargs(ac),
    )
    record_signature_response(ac, "mini_report")
    sync_request_config(ac, response)
    trace_response("mini_report", response.status_code, url, response.text, success_limit=400)
    logger.info("[mini_report] 收到响应：HTTP {}", response.status_code)
    return response


def read_mini_report_ack(response: tls.Response) -> dict:
    payload = response.json()
    if not isinstance(payload, dict) or payload.get("code") != 0:
        raise ValueError(f"mini_report响应无效：{payload}")
    return payload


def apply_mini_report_ack(ac: AppContext, *, scene: str | None = None) -> None:
    """按 ShpssInstall.wvuvuwwuw 语义递增对应场景持久化响应计数并刷新 field_268。"""
    with _lock_for(ac):
        session = ac.environment.session
        active_scene = str(scene if scene is not None else (session.mini_report_scene or "2"))
        if active_scene == "1":
            session.mini_resp_count = (session.mini_resp_count or 0) + 1
        elif active_scene == "2":
            session.mini_resp_count_dfp = (session.mini_resp_count_dfp or 0) + 1
        elif active_scene == "3":
            session.mini_resp_count_af_cb = (session.mini_resp_count_af_cb or 0) + 1
        ac.fingerprint.field_268 = ReportHelper(ac.environment, ac.region).get_mini_report()
    logger.success(
        "[mini_report] 上报成功，已回填会话状态：scene={}，exec={}，req={}，resp={}，dfp={}，af_cb={}",
        active_scene,
        session.mini_exec_count,
        session.mini_req_count,
        session.mini_resp_count,
        session.mini_resp_count_dfp,
        session.mini_resp_count_af_cb,
    )
