"""真机 UBT / UBTA / APM 行为遥测上报与首页推荐流 dd_token 商品卡片提取。

严格对齐真机抓包（Shopee 3.87.12 Android）：
1. ``ubt.tracking.{domain}/v4/event_batch``：启动上报 ``action_app_launch``、``action_dfp_report``（同步 ``af-ac-enc-sz-token``）及页面浏览事件；
2. ``ubta.tracking.{domain}/v4/event_batch``：进入商品页前触发 ``click/item``（含 ``dfp_sps``、``itemid``、``shopid``、``pub_context_id``）；
3. ``apm.tracking.{domain}/v4/event_batch``：轻量性能/生命周期心跳上报；
4. ``POST /api/v4/homepage/get_daily_discover``：提取服务端签发的 ``dd_token``、``model_id``、``image_ids`` 与归因元数据。
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
import gzip
import json
import random
import threading
import time
import uuid

from loguru import logger

from algorithm.app.signature.core import sign
from clients import tls
from device.endpoints.request_config import resolve_context_tls_kwargs
from device.environment.layout import build_signature_runtime
from device.pdp import apply_response_cookies
from device.signature_stats import record_signature_response, update_signature_stats
from service.models.app.device.AppContextModel import AppContext
from service.models.app.signature.SignRequestModel import SignRequest

_SEQ_LOCK = threading.Lock()
_SEQ_BY_CTX: dict[int, int] = {}
_SESSION_BY_CTX: dict[int, str] = {}
_UBT_EXECUTOR = ThreadPoolExecutor(max_workers=8, thread_name_prefix="ubt-async")
_UBT_TIMEOUT = (10.0, 12.0)


def submit_ubt_async(fn, *args, on_status=None, **kwargs) -> None:
    """非阻塞异步投递 UBT/UBTA/APM 遥测请求，避免追踪域名抖动拖慢主 PDP 会话节奏。"""
    ctx = copy_context()

    def _run() -> None:
        st = ctx.run(fn, *args, **kwargs)
        if on_status is not None:
            try:
                on_status(st)
            except Exception:
                pass

    try:
        _UBT_EXECUTOR.submit(_run)
    except Exception:
        pass


def _tracking_base_domain(mall_host: str) -> str:
    host = (mall_host or "mall.shopee.co.th").strip().lower()
    if host.startswith("mall."):
        return host[5:]
    return host


def _next_seq(ac: AppContext) -> int:
    key = id(ac)
    with _SEQ_LOCK:
        seq = _SEQ_BY_CTX.get(key, 0) + 1
        _SEQ_BY_CTX[key] = seq
        return seq


def _ubt_session_id(ac: AppContext) -> str:
    key = id(ac)
    with _SEQ_LOCK:
        sid = _SESSION_BY_CTX.get(key)
        if not sid:
            sid = str(getattr(getattr(ac.environment, "session", None), "session_uuid", "") or uuid.uuid4())
            _SESSION_BY_CTX[key] = sid
        return sid


def _de_device_id(ac: AppContext) -> str:
    spc_f = str(getattr(ac.cookie, "SPC_F", "") or "")
    if "_" in spc_f:
        return spc_f.split("_", 1)[0]
    if spc_f:
        return spc_f
    return str(getattr(getattr(ac.environment, "identity", None), "android_id", "") or "0000000000000000")[:16]


def _device_meta(ac: AppContext) -> dict:
    obs = ac.environment.rom.observations
    brand = str(getattr(obs, "field_52", "") or getattr(obs, "field_9", "") or "Google")
    model = str(getattr(obs, "field_10", "") or "Pixel 6")
    os_ver = str(getattr(obs, "field_90", "") or "35")
    appver_int = str(getattr(ac.region, "app_version", "") or "38712")
    app_ver_dot = str(getattr(ac.region, "app_version_name", "") or "3.87.12")
    adid = str(getattr(getattr(ac.environment, "identity", None), "advertising_id", "") or getattr(ac.cookie, "SPC_AFTID", "") or str(uuid.uuid4()))
    de_id = _de_device_id(ac)
    spc_f = str(getattr(ac.cookie, "SPC_F", "") or f"{de_id}_unknown")
    tz_name = str(getattr(obs, "field_89", "") or "Asia/Bangkok")
    return {
        "brand": brand,
        "model": model,
        "os_ver": os_ver,
        "appver_int": appver_int,
        "app_ver_dot": app_ver_dot,
        "adid": adid,
        "de_id": de_id,
        "spc_f": spc_f,
        "tz": tz_name,
        "country": str(getattr(ac.region, "code", "th") or "th").upper(),
        "dfp": str(getattr(ac.cookie, "af_ac_enc_sz_token", "") or getattr(ac.headers, "af_ac_enc_sz_token", "") or ""),
        "csrf": str(getattr(ac.cookie, "csrftoken", "") or ""),
        "rn_version": str(getattr(ac.region, "rn_client_version", None) or "7.27.6"),
        "spc_t_iv": str(getattr(ac.cookie, "SPC_T_IV", "") or ""),
        "spc_t_id": str(getattr(ac.cookie, "SPC_T_ID", "") or ""),
    }


def _build_tracking_headers(ac: AppContext, *, gzip_body: bool = False) -> tuple[dict[str, str], dict[str, str]]:
    m = _device_meta(ac)
    headers = {
        "x-spc-df": m["de_id"],
        "x-shopee-client-timezone": m["tz"],
        "client-request-id": f"{uuid.uuid4()}.{_next_seq(ac)}",
        "referer": f"https://{ac.region.mall_host}/",
        "x-csrftoken": m["csrf"],
        "content-type": "application/json; charset=utf-8" if not gzip_body else "application/json",
        "accept-encoding": "gzip",
        "user-agent": f"okhttp/3.12.4 app_type=1 platform=native_android os_ver={m['os_ver']} appver={m['appver_int']}",
        "af-ac-enc-sz-token": m["dfp"],
    }
    if gzip_body:
        headers["content-encoding"] = "gzip"
    cookies = {k: v for k, v in ac.cookie.model_dump().items() if v}
    return headers, cookies


def send_ubt_launch_and_dfp(ac: AppContext, *, profile: str | None = None) -> int | None:
    """在会话启动/预热期向 ubt.tracking.{domain}/v4/event_batch 发送启动与 DFP 对齐埋点。"""
    m = _device_meta(ac)
    now_ms = int(time.time() * 1000)
    sid = _ubt_session_id(ac)
    base = {
        "device_id": m["spc_f"],
        "app_id": 0,
        "app_version": m["app_ver_dot"],
        "country": m["country"],
        "advertising_id": m["adid"],
        "install_channel": 1,
        "sdk_version": "4.09.12",
        "de_device_id": m["de_id"],
        "os": "android",
        "os_version": m["os_ver"],
        "model": m["model"],
        "wifi": True,
        "brand": m["brand"],
        "platform": "android",
        "platform_implementation": "android",
        "token": "",
        "signature": "",
        "type": "v4",
        "usage_id": 0,
        "ads_info": {},
        "item_info": {},
        "target_property": {},
        "extra_data": {
            "shopeepay_userid": "",
            "token_r": "",
            "signature_r": "",
            "install_channel": "play",
            "adid": m["adid"],
        },
        "session_id": sid,
        "civ_id": "",
        "last_civ_id": "",
        "rn_version": m["rn_version"],
    }
    ev_launch = {
        **base,
        "event_timestamp": now_ms - 180,
        "operation": "action_app_launch",
        "page_type": "",
        "page_section": "",
        "target_type": "action_app_launch",
        "sequence_id": _next_seq(ac),
        "data": {
            "launch_type": "cold",
            "loading_type": "default",
            "page_name": "Homepage",
            "home_tab_id": "home",
            "current_resume_activity": "HomeActivity",
            "first_create_activity": "HomeActivity",
            "application_create_type": "launcher",
        },
    }
    events = [ev_launch]
    if m["dfp"]:
        events.append({
            **base,
            "event_timestamp": now_ms,
            "operation": "action_dfp_report",
            "page_type": None,
            "page_section": None,
            "target_type": "report_dfp",
            "sequence_id": _next_seq(ac),
            "data": {"dfp": m["dfp"]},
        })
    raw = gzip.compress(json.dumps(events, separators=(",", ":")).encode("utf-8"))
    url = f"https://ubt.tracking.{_tracking_base_domain(ac.region.mall_host)}/v4/event_batch"
    headers, cookies = _build_tracking_headers(ac, gzip_body=True)
    req_kwargs = {
        "headers": headers,
        "cookies": cookies,
        "data": raw,
        "timeout": _UBT_TIMEOUT,
        "proxy": ac.transport.http_proxy or None,
    }
    req_kwargs.update(resolve_context_tls_kwargs(ac, profile))
    try:
        resp = tls.request("POST", url, **req_kwargs)
        apply_response_cookies(ac, resp)
        return resp.status_code
    except Exception as err:
        logger.debug("[ubt] launch_and_dfp 失败：{}", err)
        return None


def send_ubta_item_click(
    ac: AppContext,
    item_id: str | int,
    shop_id: str | int = 0,
    *,
    card_meta: dict | None = None,
    page_type: str = "home",
    page_section: str = "daily_discover",
    profile: str | None = None,
) -> int | None:
    """点击商品进 PDP 前向 ubta.tracking.{domain}/v4/event_batch 上报 click/item 事件。"""
    m = _device_meta(ac)
    now_ms = int(time.time() * 1000)
    sid = _ubt_session_id(ac)
    meta = card_meta or {}
    iid_int = int(item_id)
    sid_int = int(shop_id or 0)
    view_sid = str(getattr(ac.environment.session, "collect_ms", now_ms))
    pub_ctx = str(meta.get("pub_context_id") or "")
    token_r = str(meta.get("token") or m["spc_t_iv"] or "")
    sig_r = str(meta.get("signature") or m["spc_t_id"] or "")
    model_id = int(meta.get("model_id") or 0)
    img_hash = str(meta.get("image_id") or "")
    rec_info = str(meta.get("recommendation_info") or "")

    payload = [{
        "wifi": True,
        "brand": m["brand"],
        "platform": "android",
        "platform_implementation": "android",
        "token": token_r,
        "signature": sig_r,
        "type": "v4",
        "pub_id": "",
        "pub_context_id": pub_ctx,
        "ads_info": {},
        "session_id": sid,
        "sequence_id": _next_seq(ac),
        "dfp_sps": m["dfp"],
        "operation": "click",
        "page_type": page_type,
        "page_section": page_section,
        "target_type": "item",
        "data": {
            "layout_id": 0,
            "itemid": iid_int,
            "unique_id": str(iid_int),
            "shopid": sid_int,
            "recommendation_info": rec_info,
            "recommendation_type": 5 if page_section == "daily_discover" else 0,
            "model_id": model_id,
            "image_hashcode": img_hash,
            "card_type": "item",
            "traffic_source": 1,
            "card_source": "organic",
            "card_unique_id": f"item::{iid_int}",
            "view_session_id": view_sid,
        },
        "tracker_id": 20,
        "target_property": {"itemid": iid_int, "shopid": sid_int},
        "extra_data": {
            "shopeepay_userid": "",
            "token_r": token_r,
            "signature_r": sig_r,
            "install_channel": "play",
            "sdfp_cs": m["dfp"],
            "adid": m["adid"],
        },
        "rn_version": m["rn_version"],
        "device_id": m["spc_f"],
        "app_id": 0,
        "app_version": m["app_ver_dot"],
        "country": m["country"],
        "advertising_id": m["adid"],
        "install_channel": 1,
        "event_timestamp": now_ms,
        "sdk_version": "4.09.12",
        "de_device_id": m["de_id"],
        "os": "android",
        "os_version": m["os_ver"],
        "model": m["model"],
    }]
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    url = f"https://ubta.tracking.{_tracking_base_domain(ac.region.mall_host)}/v4/event_batch"
    headers, cookies = _build_tracking_headers(ac, gzip_body=False)
    req_kwargs = {
        "headers": headers,
        "cookies": cookies,
        "data": raw,
        "timeout": _UBT_TIMEOUT,
        "proxy": ac.transport.http_proxy or None,
    }
    req_kwargs.update(resolve_context_tls_kwargs(ac, profile))
    try:
        resp = tls.request("POST", url, **req_kwargs)
        apply_response_cookies(ac, resp)
        return resp.status_code
    except Exception as err:
        logger.debug("[ubta] item click 失败：{}", err)
        return None


def send_ubt_pdp_view(
    ac: AppContext,
    item_id: str | int,
    shop_id: str | int = 0,
    *,
    dwell_ms: int | None = None,
    profile: str | None = None,
) -> int | None:
    """商品页浏览/停留期间向 ubt.tracking.{domain}/v4/event_batch 上报 pageview/impression 事件。"""
    m = _device_meta(ac)
    now_ms = int(time.time() * 1000)
    sid = _ubt_session_id(ac)
    iid_int = int(item_id)
    sid_int = int(shop_id or 0)
    stay_ms = dwell_ms if dwell_ms is not None else random.randint(950, 3200)
    ev = [{
        "device_id": m["spc_f"],
        "app_id": 0,
        "app_version": m["app_ver_dot"],
        "country": m["country"],
        "advertising_id": m["adid"],
        "install_channel": 1,
        "event_timestamp": now_ms,
        "sdk_version": "4.09.12",
        "de_device_id": m["de_id"],
        "os": "android",
        "os_version": m["os_ver"],
        "model": m["model"],
        "wifi": True,
        "brand": m["brand"],
        "platform": "android",
        "platform_implementation": "android",
        "token": "",
        "signature": "",
        "type": "v4",
        "operation": "view",
        "page_type": "product",
        "page_section": "pdp_main",
        "target_type": "item",
        "usage_id": 0,
        "data": {
            "itemid": iid_int,
            "shopid": sid_int,
            "stay_time_ms": stay_ms,
            "pdp_type": 0,
        },
        "item_info": {"itemid": iid_int, "shopid": sid_int},
        "ads_info": {},
        "target_property": {"itemid": iid_int, "shopid": sid_int},
        "extra_data": {
            "install_channel": "play",
            "adid": m["adid"],
            "sdfp_cs": m["dfp"],
        },
        "session_id": sid,
        "sequence_id": _next_seq(ac),
        "rn_version": m["rn_version"],
    }]
    raw = gzip.compress(json.dumps(ev, separators=(",", ":")).encode("utf-8"))
    url = f"https://ubt.tracking.{_tracking_base_domain(ac.region.mall_host)}/v4/event_batch"
    headers, cookies = _build_tracking_headers(ac, gzip_body=True)
    req_kwargs = {
        "headers": headers,
        "cookies": cookies,
        "data": raw,
        "timeout": _UBT_TIMEOUT,
        "proxy": ac.transport.http_proxy or None,
    }
    req_kwargs.update(resolve_context_tls_kwargs(ac, profile))
    try:
        resp = tls.request("POST", url, **req_kwargs)
        apply_response_cookies(ac, resp)
        return resp.status_code
    except Exception as err:
        logger.debug("[ubt] pdp view 失败：{}", err)
        return None


def send_apm_heartbeat(ac: AppContext, *, profile: str | None = None) -> int | None:
    """向 apm.tracking.{domain}/v4/event_batch 发送轻量页面性能事件。"""
    m = _device_meta(ac)
    now_ms = int(time.time() * 1000)
    ev = [{
        "version": "v1",
        "event_id": str(uuid.uuid4()),
        "event_timestamp": now_ms,
        "deviceid": m["de_id"],
        "country": m["country"],
        "platform": "android",
        "network_type": 1,
        "os": "android",
        "os_version": m["os_ver"],
        "brand": m["brand"],
        "model": m["model"],
        "app_version": m["app_ver_dot"],
        "app_id": 0,
        "type": 8,
        "data": {"reason": 13},
        "rn_version": m["rn_version"],
    }]
    raw = json.dumps(ev, separators=(",", ":")).encode("utf-8")
    url = f"https://apm.tracking.{_tracking_base_domain(ac.region.mall_host)}/v4/event_batch"
    headers, cookies = _build_tracking_headers(ac, gzip_body=False)
    req_kwargs = {
        "headers": headers,
        "cookies": cookies,
        "data": raw,
        "timeout": _UBT_TIMEOUT,
        "proxy": ac.transport.http_proxy or None,
    }
    req_kwargs.update(resolve_context_tls_kwargs(ac, profile))
    try:
        resp = tls.request("POST", url, **req_kwargs)
        apply_response_cookies(ac, resp)
        return resp.status_code
    except Exception as err:
        logger.debug("[apm] event_batch 失败：{}", err)
        return None


def _extract_cards_with_dd_token(obj: object) -> list[dict]:
    """从 native/homepage 或 get_daily_discover 响应中提取携带 dd_token 的完整商品卡片。"""
    cards: list[dict] = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            if isinstance(node.get("dd_token"), str) and node.get("dd_token") and isinstance(node.get("item_data"), dict):
                item_data = node["item_data"]
                iid = item_data.get("itemid")
                sid = item_data.get("shopid")
                if iid and sid:
                    disp_price = item_data.get("item_card_display_price") or {}
                    asset = node.get("item_card_displayed_asset") or {}
                    extra = node.get("extra_data") or {}
                    imgs = asset.get("images") or ([] if not asset.get("image") else [asset.get("image")])
                    cards.append({
                        "product_id": str(iid),
                        "item_id": str(iid),
                        "shop_id": str(sid),
                        "dd_token": str(node["dd_token"]),
                        "from_source": "dd",
                        "model_id": str(disp_price.get("model_id") or item_data.get("rcmd_model_id") or ""),
                        "image_id": str(imgs[0]) if imgs else "",
                        "pub_context_id": str(extra.get("pub_context_id") or ""),
                        "recommendation_info": str((node.get("recommendation_info") or "")),
                    })
                return
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(obj)
    return cards


def fetch_daily_discover_cards(
    ac: AppContext,
    *,
    offset: int = 0,
    limit: int = 20,
    language: str | None = None,
    profile: str | None = None,
) -> list[dict]:
    """请求 /api/v4/homepage/get_daily_discover 获取带真机签发 dd_token 的商品卡片池。"""
    from device.pdp import _build_common_headers, _lock_for

    url = f"https://{ac.region.mall_host}/api/v4/homepage/get_daily_discover"
    net_label = "wifi" if getattr(ac.fingerprint, "field_54", "") == "wlan0" else "cellular"
    payload = {
        "limit": limit,
        "offset": offset,
        "bundle": "daily_discover_main",
        "latitude": "",
        "longitude": "",
        "city": "",
        "district": "",
        "need_tab": True,
        "experiment_toggle": False,
        "treatment_group": "",
        "view_session_id": str(getattr(ac.environment.session, "collect_ms", int(time.time() * 1000))),
        "division_info_list": "[]",
        "network": net_label,
        "tms_session_id": _ubt_session_id(ac),
        "need_dynamic_translation": True,
        "force_itemcard3": 0,
        "has_migoo_btb": False,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    with _lock_for(ac):
        runtime = build_signature_runtime(ac.environment.session)
        update_signature_stats(ac, "get_daily_discover", runtime.seconds)
        headers = _build_common_headers(ac, url, "", runtime, language=language, method="POST", body=raw)
        cookies = {k: v for k, v in ac.cookie.model_dump().items() if v}
        timeout = ac.transport.http_timeout
        proxy = ac.transport.http_proxy or None
    req_kwargs = {"headers": headers, "cookies": cookies, "data": raw, "timeout": timeout, "proxy": proxy}
    req_kwargs.update(resolve_context_tls_kwargs(ac, profile))
    try:
        resp = tls.request("POST", url, **req_kwargs)
        with _lock_for(ac):
            record_signature_response(ac, "get_daily_discover")
        apply_response_cookies(ac, resp)
        if resp.status_code != 200:
            return []
        return _extract_cards_with_dd_token(resp.json())
    except Exception as err:
        logger.debug("[daily_discover] 请求异常：{}", err)
        return []


def refresh_client_session(ac: AppContext, *, profile: str | None = None) -> int | None:
    """长会话周期刷新 GET /api/v4/client/refresh 续签会话 Cookie（不重报 /v3/shpsec/report）。"""
    from device.pdp import _build_common_headers, _lock_for

    url = f"https://{ac.region.mall_host}/api/v4/client/refresh"
    with _lock_for(ac):
        runtime = build_signature_runtime(ac.environment.session)
        update_signature_stats(ac, "refresh", runtime.seconds)
        headers = _build_common_headers(ac, url, "", runtime, language=ac.region.lang, method="GET")
        cookies = {k: v for k, v in ac.cookie.model_dump().items() if v}
        proxy = ac.transport.http_proxy or None
        timeout = ac.transport.http_timeout
    req_kwargs = {"headers": headers, "cookies": cookies, "timeout": timeout, "proxy": proxy}
    req_kwargs.update(resolve_context_tls_kwargs(ac, profile))
    try:
        resp = tls.request("GET", url, **req_kwargs)
        with _lock_for(ac):
            record_signature_response(ac, "refresh")
        apply_response_cookies(ac, resp)
        logger.info("[client_refresh] GET {} -> HTTP {}", url, resp.status_code)
        return resp.status_code
    except Exception as err:
        logger.debug("[client_refresh] 请求异常：{}", err)
        return None
