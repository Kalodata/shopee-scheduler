"""pdp/get 业务请求：对齐官方 OkHttp 请求头、动态时区/ETag、线程安全并发签名、响应 Cookie 回填与会话预热。"""
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from datetime import datetime, timezone
import hashlib
from http.cookies import SimpleCookie
import json
import random
import threading
import time
import uuid
from pathlib import Path
from typing import Callable, Sequence
from urllib.parse import urlencode
import weakref
from zoneinfo import ZoneInfo

from algorithm.app.device.generated.generate_report_data import generate_report_data
from algorithm.app.device.report_helper import ReportHelper
from algorithm.app.signature.core import sign
from clients import tls
from clients.tls.rust_client import choose_device_profile
from device.apps.registry import AF_AC_CLI_ID_387, resolve_release_for_region
from device.endpoints.homepage import homepage
from device.environment.layout import build_signature_runtime
from device.generated.generate_app_context import default_report_stack, generate_app_context
from device.endpoints.request_config import resolve_context_tls_kwargs, sync_request_config
from device.signature_stats import record_signature_response, update_signature_stats
from logs.trace import trace
from service.models.app.device.AppContextModel import AppCookie, AppContext, TransportSettings
from service.models.app.device.report.config_model import ConfigPlaintext
from service.models.app.signature.SignatureDeviceModel import SignatureDevice
from service.models.app.signature.SignRequestModel import SignRequest, SignatureRuntime

_PDP_VIEW_SESSION_ANCHORS: dict[str, list] = {}


def _get_view_session_anchor(ac: AppContext, now_ms: int) -> tuple[int, float]:
    """按浏览批次（每 8~16 次或间隔 > 90s 自然切批）维护 pdp_view_id 基准，避免 400 次长跑共用同一锚点。"""
    key = ac.environment.session.session_uuid or ac.cookie.SPC_DID or "default"
    entry = _PDP_VIEW_SESSION_ANCHORS.get(key)
    rotate = (
        entry is None
        or entry[0] >= now_ms
        or (now_ms - entry[2]) >= 90_000
        or entry[3] >= entry[4]
    )
    if rotate:
        baseline = now_ms - random.randint(8_000, 120_000)
        floor = ac.environment.session.boot_ms + 1_000
        if baseline < floor < now_ms:
            baseline = floor
        entry = [baseline, random.random(), now_ms, 1, random.randint(8, 16)]
        if len(_PDP_VIEW_SESSION_ANCHORS) > 256:
            _PDP_VIEW_SESSION_ANCHORS.clear()
        _PDP_VIEW_SESSION_ANCHORS[key] = entry
    else:
        entry[2] = now_ms
        entry[3] += 1
    return entry[0], entry[1]


_LOCKS_GUARD = threading.Lock()
_CONTEXT_LOCKS: dict[int, threading.RLock] = {}


def _lock_for(ac: AppContext) -> threading.RLock:
    key = id(ac)
    with _LOCKS_GUARD:
        lock = _CONTEXT_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _CONTEXT_LOCKS[key] = lock
            try:
                weakref.finalize(ac, lambda k=key, m=_CONTEXT_LOCKS: m.pop(k, None))
            except TypeError:
                pass
        return lock


def compute_tz_offset_minutes(timezone_name: str, timestamp: float | None = None) -> str:
    """根据设备时区名计算当前 UTC 偏移分钟数（如 Asia/Bangkok -> '420'）。"""
    tz_name = (timezone_name or "").strip() or "Asia/Bangkok"
    try:
        tz = ZoneInfo(tz_name)
        dt = datetime.fromtimestamp(timestamp if timestamp is not None else time.time(), tz=timezone.utc).astimezone(tz)
        offset = dt.utcoffset()
        if offset is not None:
            return str(int(offset.total_seconds() // 60))
    except Exception:
        pass
    fallback = {
        "Asia/Bangkok": "420",
        "Asia/Jakarta": "420",
        "Asia/Makassar": "480",
        "Asia/Ho_Chi_Minh": "420",
        "Asia/Saigon": "420",
        "Asia/Taipei": "480",
        "Asia/Shanghai": "480",
        "Asia/Singapore": "480",
        "America/Sao_Paulo": "-180",
        "America/Fortaleza": "-180",
        "America/Bahia": "-180",
        "America/Manaus": "-240",
    }
    return fallback.get(tz_name, "420")


def compute_if_none_match(query: str) -> str:
    """生成 Shopee App 弱 ETag 头 if-none-match-（已与真机 3.86.40 抓包对齐验证）。"""
    inner = hashlib.md5(query.encode("utf-8")).hexdigest()
    outer = hashlib.md5(f"55b03{inner}55b03".encode("ascii")).hexdigest()
    return f"55b03-{outer}"


def apply_response_cookies(ac: AppContext, response) -> dict[str, str]:
    """线程安全解析响应 Set-Cookie 回填到 ac.cookie（忽略 Max-Age=0/-1 清旧指令）并同步 x-csrftoken。"""
    sync_request_config(ac, response)
    pending: dict[str, str] = {}
    raw_list = []
    if hasattr(response, "headers") and hasattr(response.headers, "get_all"):
        raw_list = response.headers.get_all("Set-Cookie") or []
    for raw in raw_list:
        jar = SimpleCookie()
        jar.load(raw)
        for name, cookie in jar.items():
            max_age = str(cookie.get("max-age") or "").strip()
            if max_age in ("0", "-1") or (not cookie.value and name in pending):
                continue
            pending[name] = cookie.value
    if not pending and hasattr(response, "cookies") and hasattr(response.cookies, "get_dict"):
        pending.update({k: v for k, v in response.cookies.get_dict().items() if v})
    if not pending:
        return pending
    with _lock_for(ac):
        for name, value in pending.items():
            setattr(ac.cookie, name, value)
        if ac.cookie.csrftoken:
            ac.headers.x_csrftoken = ac.cookie.csrftoken
    return pending


TH_38640_AF_AC_CLI_ID = AF_AC_CLI_ID_387

def _build_common_headers(
    ac: AppContext,
    url: str,
    query: str,
    runtime: SignatureRuntime,
    *,
    language: str | None = None,
    method: str = "GET",
    body: bytes | None = None,
    af_ac_cli_id: str = "",
) -> dict[str, str]:
    seq = max(1, int(ac.collect.signature_count))
    req_id = f"{uuid.uuid4()}.{seq}"
    ac.headers.client_request_id = req_id
    headers: dict[str, str] = {
        "referer": f"https://{ac.region.mall_host}",
        "x-api-source": "rn",
        "x-shopee-language": language or ac.region.lang,
    }
    if af_ac_cli_id:
        headers["af-ac-cli-id"] = af_ac_cli_id
    if method.upper() == "POST":
        headers["accept"] = "application/json"
        if ac.headers.x_csrftoken:
            headers["x-csrftoken"] = ac.headers.x_csrftoken
        headers["content-type"] = "application/json"
    headers.update({
        "if-none-match-": compute_if_none_match(query),
        "x-shopee-client-timezone": ac.headers.client_timezone,
        "client-request-id": req_id,
        "accept-encoding": "gzip",
        "user-agent": (f"Android app Shopee appver={ac.region.app_version} app_type=1 "
                       f"platform=native_android os_ver={ac.environment.rom.android_api}"),
        "af-ac-enc-sz-token": ac.headers.af_ac_enc_sz_token,
    })
    headers.update(sign(SignRequest(
        url=url, body=body, device=ac.algorithm,
        runtime=runtime,
        request_config=ac.server.request_config,
    )))
    return headers


def build_pdp_request(
    ac: AppContext,
    item_id: str,
    shop_id: str = "",
    *,
    language: str | None = None,
    rich_params: bool = False,
    dd_token: str | None = None,
    from_source: str | None = None,
    display_model_id: str | None = None,
    image_ids: str | None = None,
    legacy_view_id: bool = False,
):
    """按当前 ac 状态签名一次 pdp/get，返回 (url, headers, cookies)。"""
    now = time.time()
    ms = int(now * 1000)
    if rich_params:
        view_head = ac.cookie.SPC_DID or ac.environment.installation.device_id or str(uuid.uuid4())
        if legacy_view_id:
            session_ms, session_rand = _get_view_session_anchor(ac, ms)
            view_id = f"{view_head}:{ms}:{session_ms}{session_rand}"
        else:
            # 对齐 full.har HAR[337] 真机结构：<SPC_DID>:<ms>:<ms><0.rand>，与 apm_ts 同秒级同步，不使用落后数分钟的旧锚点
            view_id = f"{view_head}:{ms}:{ms}{random.random()}"
        tz_offset = compute_tz_offset_minutes(ac.headers.client_timezone, now)
        params = [
            ("_pft", "4294933503"),
            ("ad_voucher_signature", ""),
            ("apm_fs", "true"),
            ("apm_p", "7"),
            ("apm_pid", "shopee/@shopee-rn/product-page/PRODUCT_PAGE"),
            ("apm_ts", str(ms)),
            ("closed_clip_session_ids", ""),
            ("closed_livestream_session_ids", ""),
            ("closed_video_item_ids", ""),
        ]
        if dd_token:
            params.append(("dd_token", str(dd_token)))
        if display_model_id:
            params.append(("display_model_id", str(display_model_id)))
        if from_source:
            params.append(("from_source", str(from_source)))
        elif dd_token:
            params.append(("from_source", "dd"))
        if image_ids:
            params.append(("image_ids", str(image_ids)))
        params.extend([
            ("incoming_pdp_page_scenario", "0"),
            ("incoming_pdp_page_source", "16"),
            ("item_id", str(item_id)),
        ])
        if display_model_id or dd_token:
            if display_model_id:
                params.append(("model_id", str(display_model_id)))
            params.append(("model_selection_logic", "3"))
        params.extend([
            ("pdp_type", "0"),
            ("pdp_view_id", view_id),
            ("shop_id", str(shop_id)),
            ("tz_offset_in_minutes", tz_offset),
        ])
        query = urlencode(params)
    else:
        query = f"item_id={item_id}"
        if shop_id:
            query += f"&shop_id={shop_id}"

    url = f"https://{ac.region.mall_host}/api/v4/pdp/get?{query}"
    runtime = build_signature_runtime(ac.environment.session, now_ns=int(now * 1_000_000_000))
    cli_id = resolve_release_for_region(ac.region).af_ac_cli_id
    with _lock_for(ac):
        update_signature_stats(ac, "pdp_get", runtime.seconds)
        headers = _build_common_headers(ac, url, query, runtime, language=language, af_ac_cli_id=cli_id)
        cookies = {key: value for key, value in ac.cookie.model_dump().items() if value}
    return url, headers, cookies


def fetch_pdp_companions(
    ac: AppContext,
    item_id: str,
    shop_id: str = "",
    *,
    keyword: str = "",
    catid: int = 0,
    language: str | None = None,
    profile: str | None = None,
    concurrent: bool = False,
) -> list[dict]:
    """按 TH 3.86.40 真机抓包节奏发送 pdp 伴随请求：get_pdp_prefill + hot_sales/get_item_cards + pdp_recommend。"""
    results: list[dict] = []
    results_lock = threading.Lock()
    now = time.time()
    ms = int(now * 1000)

    def _send(stat_key: str, method: str, url: str, query: str, body_bytes: bytes | None = None):
        with _lock_for(ac):
            runtime = build_signature_runtime(ac.environment.session)
            update_signature_stats(ac, stat_key, runtime.seconds)
            headers = _build_common_headers(
                ac, url, query, runtime, language=language, method=method, body=body_bytes,
            )
            cookies = {k: v for k, v in ac.cookie.model_dump().items() if v}
            timeout = ac.transport.http_timeout
            proxy = ac.transport.http_proxy or None
        req_kwargs = {"headers": headers, "cookies": cookies, "timeout": timeout, "proxy": proxy}
        if body_bytes is not None:
            req_kwargs["data"] = body_bytes
        req_kwargs.update(resolve_context_tls_kwargs(ac, profile))
        try:
            resp = tls.request(method, url, **req_kwargs)
            with _lock_for(ac):
                record_signature_response(ac, stat_key)
            apply_response_cookies(ac, resp)
            rec = {"endpoint": stat_key, "http": resp.status_code}
            if resp.status_code == 418:
                try:
                    rec["body"] = resp.json()
                except Exception:
                    pass
        except Exception as err:
            rec = {"endpoint": stat_key, "http": None, "error": f"{type(err).__name__}: {err}"[:120]}
        with results_lock:
            results.append(rec)

    prefill_q = urlencode([
        ("apm_fs", "true"),
        ("apm_p", "6"),
        ("apm_pid", "shopee/@shopee-rn/product-page/PRODUCT_PAGE"),
        ("apm_ts", str(ms)),
        ("entrance", ""),
        ("itemid", str(item_id)),
        ("keyword", keyword),
    ])
    hot_params = [("_pft", "4294933503"), ("item_id", str(item_id)), ("limit", "15")]
    if shop_id:
        hot_params.append(("shop_id", str(shop_id)))
    hot_params.append(("shop_type", "0"))
    hot_q = urlencode(hot_params)
    rec_payload = {
        "shopid": int(shop_id) if str(shop_id).isdigit() else 0,
        "itemid": int(item_id) if str(item_id).isdigit() else 0,
        "catid": int(catid),
        "keyword": keyword,
        "item_card": 3,
        "offset": 0,
        "upstream": "dd",
    }
    rec_body = json.dumps(rec_payload, separators=(",", ":")).encode("utf-8")

    jobs = [
        ("get_pdp_prefill", "GET", f"https://{ac.region.mall_host}/api/v4/search/get_pdp_prefill?{prefill_q}", prefill_q, None),
        ("pdp_hot_sales", "GET", f"https://{ac.region.mall_host}/api/v4/pdp/hot_sales/get_item_cards?{hot_q}", hot_q, None),
        ("pdp_recommend", "POST", f"https://{ac.region.mall_host}/api/v4/recommend/pdp_recommend", "", rec_body),
    ]
    if concurrent:
        with ThreadPoolExecutor(max_workers=len(jobs), thread_name_prefix="pdp-comp") as ex:
            futs = [ex.submit(copy_context().run, _send, *job) for job in jobs]
            for fut in futs:
                fut.result()
    else:
        for job in jobs:
            _send(*job)
    return results


def fetch_pdp_companions_v387(
    ac: AppContext,
    item_id: str,
    shop_id: str = "",
    *,
    keyword: str = "",
    language: str | None = None,
    profile: str | None = None,
    concurrent: bool = True,
    light: bool = False,
) -> list[dict]:
    """对齐真机 3.87.12 full.har 的商品详情 5 路伴随链路：
    get_recommend_batch_info + get_pdp_prefill + pdp/hot_sales/get_item_cards +
    itemcard/set/elements + shop/get_ratings。
    """
    results: list[dict] = []
    results_lock = threading.Lock()
    ms = int(time.time() * 1000)

    def _send(stat_key: str, method: str, url: str, query: str, body_bytes: bytes | None = None):
        with _lock_for(ac):
            runtime = build_signature_runtime(ac.environment.session)
            update_signature_stats(ac, stat_key, runtime.seconds)
            headers = _build_common_headers(
                ac, url, query, runtime, language=language, method=method, body=body_bytes,
            )
            cookies = {k: v for k, v in ac.cookie.model_dump().items() if v}
            timeout = ac.transport.http_timeout
            proxy = ac.transport.http_proxy or None
        req_kwargs = {"headers": headers, "cookies": cookies, "timeout": timeout, "proxy": proxy}
        if body_bytes is not None:
            req_kwargs["data"] = body_bytes
        req_kwargs.update(resolve_context_tls_kwargs(ac, profile))
        try:
            resp = tls.request(method, url, **req_kwargs)
            with _lock_for(ac):
                record_signature_response(ac, stat_key)
            apply_response_cookies(ac, resp)
            rec = {"endpoint": stat_key, "http": resp.status_code}
            if resp.status_code == 418:
                try:
                    rec["body"] = resp.json()
                except Exception:
                    pass
        except Exception as err:
            rec = {"endpoint": stat_key, "http": None, "error": f"{type(err).__name__}: {err}"[:120]}
        with results_lock:
            results.append(rec)

    prefill_q = urlencode([
        ("apm_fs", "true"),
        ("apm_p", "6"),
        ("apm_pid", "shopee/@shopee-rn/product-page/PRODUCT_PAGE"),
        ("apm_ts", str(ms)),
        ("entrance", ""),
        ("itemid", str(item_id)),
        ("keyword", keyword),
    ])
    hot_params = [("_pft", "4294933503"), ("item_id", str(item_id)), ("limit", "15")]
    if shop_id:
        hot_params.append(("shop_id", str(shop_id)))
    hot_params.append(("shop_type", "0"))
    hot_q = urlencode(hot_params)
    elem_q = urlencode([("set_ids", "3,9,15")])
    rate_q = urlencode([
        ("exclude_filter", "1"),
        ("filter", "0"),
        ("item_id", str(item_id)),
        ("limit", "2"),
        ("offset", "0"),
        ("request_source", "2"),
        ("shop_id", str(shop_id or 0)),
    ])
    batch_body = b'{"bundle":"product_detail_page"}'
    jobs = [
        ("get_recommend_batch_info", "POST", f"https://{ac.region.mall_host}/api/v4/recommend/get_recommend_batch_info", "", batch_body),
        ("get_pdp_prefill", "GET", f"https://{ac.region.mall_host}/api/v4/search/get_pdp_prefill?{prefill_q}", prefill_q, None),
        ("pdp_hot_sales", "GET", f"https://{ac.region.mall_host}/api/v4/pdp/hot_sales/get_item_cards?{hot_q}", hot_q, None),
    ]
    if not light:
        jobs.extend([
            ("itemcard_elements", "GET", f"https://{ac.region.mall_host}/api/v4/itemcard/set/elements?{elem_q}", elem_q, None),
            ("shop_get_ratings", "GET", f"https://{ac.region.mall_host}/api/v4/shop/get_ratings?{rate_q}", rate_q, None),
        ])
    if concurrent:
        with ThreadPoolExecutor(max_workers=len(jobs), thread_name_prefix="pdp-comp387") as ex:
            futs = [ex.submit(copy_context().run, _send, *job) for job in jobs]
            for fut in futs:
                fut.result()
    else:
        for job in jobs:
            _send(*job)
    return results


def fetch_search_items(
    ac: AppContext,
    keyword: str = "iphone",
    *,
    limit: int = 50,
    newest: int = 0,
    language: str | None = None,
    profile: str | None = None,
) -> list[tuple[str, str]]:
    """通过 search_items 获取当前地区的活跃 (item_id, shop_id) 商品池，并顺带更新会话 Cookie。"""
    params = [
        ("by", "relevancy"),
        ("keyword", keyword),
        ("limit", str(limit)),
        ("newest", str(newest)),
        ("order", "desc"),
        ("page_type", "search"),
        ("scenario", "PAGE_GLOBAL_SEARCH"),
        ("version", "2"),
    ]
    query = urlencode(params)
    url = f"https://{ac.region.mall_host}/api/v4/search/search_items?{query}"
    with _lock_for(ac):
        runtime = build_signature_runtime(ac.environment.session)
        update_signature_stats(ac, "search_items", runtime.seconds)
        headers = _build_common_headers(ac, url, query, runtime, language=language)
        cookies = {key: value for key, value in ac.cookie.model_dump().items() if value}
        timeout = ac.transport.http_timeout
        proxy = ac.transport.http_proxy or None
    req_kwargs = {
        "headers": headers,
        "cookies": cookies,
        "timeout": timeout,
        "proxy": proxy,
    }
    req_kwargs.update(resolve_context_tls_kwargs(ac, profile))
    response = tls.request("GET", url, **req_kwargs)
    with _lock_for(ac):
        record_signature_response(ac, "search_items")
    apply_response_cookies(ac, response)
    if response.status_code != 200:
        return []
    body = response.json()
    raw_items = body.get("items") or (body.get("data") or {}).get("items") or []
    items = []
    for entry in raw_items:
        basic = entry.get("item_basic") or entry
        iid = basic.get("itemid") or entry.get("itemid")
        sid = basic.get("shopid") or entry.get("shopid")
        if iid and sid:
            items.append((str(iid), str(sid)))
    return items


def warmup_session(ac: AppContext) -> int:
    """在详情批量请求前做一次轻量首页会话预热，刷新服务端会话状态与 Cookie。"""
    resp = homepage(ac, sign_request=True)
    apply_response_cookies(ac, resp)
    return resp.status_code


def extract_pdp_companion_hints(body: dict) -> tuple[int, str]:
    """从刚获取的 pdp/get 响应提取真实类目 catid，供伴随 pdp_recommend 使用（避免全部传 catid=0）。"""
    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, dict):
        return 0, ""
    item = data.get("item") if isinstance(data.get("item"), dict) else {}
    cat_id = item.get("cat_id") or item.get("catid") or 0
    if not cat_id and isinstance(item.get("categories"), list) and item["categories"]:
        last_cat = item["categories"][-1]
        if isinstance(last_cat, dict):
            cat_id = last_cat.get("catid") or last_cat.get("cat_id") or 0
    try:
        cat_int = int(cat_id) if cat_id else 0
    except (TypeError, ValueError):
        cat_int = 0
    return max(0, cat_int), ""


def heartbeat_session(ac: AppContext, *, scene: str = "3") -> bool:
    """长跑期间按真实经过时间演进电池/流量/传感器状态并补发轻量 /mini/rp 心跳。"""
    from device.endpoints.mini_report import apply_mini_report_ack, mini_report, read_mini_report_ack
    from device.environment.realistic import evolve_environment
    from device.generated.assemble_report import COLLECT_STAMPS

    try:
        with _lock_for(ac):
            now_ms = int(time.time() * 1000)
            session = ac.environment.session
            delta = now_ms - int(session.collect_ms)
            if delta > 0:
                evolve_environment(ac, delta)
                for field_name in COLLECT_STAMPS:
                    setattr(session, field_name, int(getattr(session, field_name)) + delta)
        resp = mini_report(ac, scene=scene)
        resp.raise_for_status()
        read_mini_report_ack(resp)
        apply_mini_report_ack(ac, scene=scene)
        return True
    except Exception:
        return False


def should_refresh_pdp_risk_token(
    ac: AppContext,
    *,
    mode: bool | str = "auto",
) -> tuple[bool, str]:
    """判断跑 pdp/get 前是否需要按当前代理/出口刷新设备 risk_token。"""
    if mode is False or str(mode).strip().lower() in ("never", "false", "0", "no"):
        return False, "disabled"
    if mode is True or str(mode).strip().lower() in ("always", "true", "1", "yes"):
        return True, "forced"
    if not (ac.server.risk_token or "").strip() or not (ac.headers.af_ac_enc_sz_token or "").strip():
        return True, "missing_risk_token"
    if getattr(ac.server, "from_saved_snapshot", False):
        return True, "from_saved_snapshot"
    cur_proxy = (ac.transport.http_proxy or "").strip()
    token_proxy = getattr(ac.server, "risk_token_proxy", None)
    if token_proxy is not None and token_proxy != cur_proxy:
        return True, "proxy_changed"
    if token_proxy is None:
        return False, "legacy_context_has_token"
    return False, "same_proxy_ready"


def ensure_pdp_risk_token(
    ac: AppContext,
    *,
    refresh_risk_token: bool | str = "auto",
) -> tuple[bool, str]:
    """在 pdp/get 入口按需刷新 risk_token：同 IP 注册完直跑跳过，跨 IP 或号池恢复自动刷新。"""
    need, reason = should_refresh_pdp_risk_token(ac, mode=refresh_risk_token)
    if not need:
        return False, reason
    from device.main import refresh_device_risk_token

    refresh_device_risk_token(ac)
    return True, reason


def classify(body: dict, http: int) -> dict:
    """把一次 pdp/get 响应归一成可统计的判定。"""
    challenge = body.get("6")
    action = body.get("0")
    challenge_type = body.get("4")
    if http == 418 and action == 3 and challenge_type == 1 and bool(challenge):
        kind = "captcha"
    elif http == 418 and action == 2:
        kind = "denied"
    elif challenge_type == 2:
        kind = "login_required"
    elif http == 418 and action is None:
        kind = "blocked"
    elif http == 200 and not body.get("error"):
        kind = "ok"
    else:
        kind = "other"
    return {
        "kind": kind, "http": http, "error": body.get("error"), "action": action,
        "challenge_type": challenge_type, "is_login": body.get("2"),
        "has_challenge": bool(challenge),
    }


def probe(
    ac: AppContext,
    item_id: str,
    shop_id: str,
    times: int,
    *,
    items: Sequence[tuple[str, str]] | None = None,
    interval: float = 0.0,
    jitter: float = 0.0,
    rich_params: bool = False,
    language: str | None = None,
    warmup: bool = False,
    with_companions: bool = False,
    profile: str | None = None,
    refresh_risk_token: bool | str = False,
    on_record=None,
    should_stop=None,
) -> list[dict]:
    """连续请求 times 次，每次都重新签名、回填 Set-Cookie 与响应计数，支持多商品池、预热、伴随链路与抖动间隔。"""
    ensure_pdp_risk_token(ac, refresh_risk_token=refresh_risk_token)
    if warmup:
        warmup_session(ac)
    results = []
    pool = list(items) if items else [(item_id, shop_id)]
    for index in range(1, times + 1):
        if should_stop is not None and should_stop():
            break
        cur_item, cur_shop = pool[(index - 1) % len(pool)]
        started = time.monotonic()
        http = None
        try:
            url, headers, cookies = build_pdp_request(
                ac, cur_item, cur_shop, language=language, rich_params=rich_params,
            )
            trace(f"[pdp {index}] GET {url}")
            req_kwargs = {
                "headers": headers,
                "cookies": cookies,
                "timeout": ac.transport.http_timeout,
                "proxy": ac.transport.http_proxy or None,
            }
            req_kwargs.update(resolve_context_tls_kwargs(ac, profile))
            response = tls.request("GET", url, **req_kwargs)
            with _lock_for(ac):
                record_signature_response(ac, "pdp_get")
            apply_response_cookies(ac, response)
            http = response.status_code
            trace(f"[pdp {index}] HTTP {http} {url}")
            trace(f"[pdp {index}] response: {response.text[:8000]}")
            body = response.json()
            record = classify(body, http)
            if record["kind"] == "ok":
                record["sections"] = len(body.get("data") or {})
                if with_companions:
                    real_catid, real_kw = extract_pdp_companion_hints(body)
                    record["companions"] = fetch_pdp_companions(
                        ac, cur_item, cur_shop, keyword=real_kw, catid=real_catid, language=language, profile=profile,
                    )
        except Exception as error:
            trace(f"[pdp {index}] exception: {type(error).__name__}: {error}")
            record = {"kind": "exception", "http": http,
                      "error_text": f"{type(error).__name__}: {error}"[:300]}
        record["index"] = index
        record["item_id"] = cur_item
        record["shop_id"] = cur_shop
        record["seconds"] = round(time.monotonic() - started, 3)
        results.append(record)
        if on_record is not None:
            on_record(record)
        if index != times and (interval > 0 or jitter > 0):
            delay = max(0.0, float(interval) + (random.uniform(0.0, float(jitter)) if jitter > 0 else 0.0))
            if delay > 0:
                time.sleep(delay)
    return results


def probe_concurrent(
    ac: AppContext,
    items: Sequence[tuple[str, str]],
    times: int,
    *,
    concurrency: int = 3,
    gap: float = 1.5,
    jitter: float = 0.5,
    rich_params: bool = True,
    language: str | None = None,
    profile: str | None = None,
    refresh_risk_token: bool | str = False,
    on_captcha: Callable[[AppContext, dict], bool] | None = None,
    on_record: Callable[[dict], None] | None = None,
) -> list[dict]:
    """线程安全并发执行 pdp/get 压测；遇 418 挑战暂停过码，遇 action=2 立即全员熔断。"""
    if concurrency < 1:
        raise ValueError("concurrency 必须 >= 1")
    if not items:
        raise ValueError("items 不能为空")
    ensure_pdp_risk_token(ac, refresh_risk_token=refresh_risk_token)
    # 尚无 AC_CERT_D 且提供了过码回调时，先单发打通首张验证码再开多并发，防止多线裸撞叠加风控
    if concurrency > 1 and times > 1 and on_captcha is not None and not getattr(ac.cookie, "AC_CERT_D", None):
        warm = probe_concurrent(
            ac,
            items,
            times=1,
            concurrency=1,
            gap=gap,
            jitter=jitter,
            rich_params=rich_params,
            language=language,
            profile=profile,
            on_captcha=on_captcha,
            on_record=on_record,
        )
        if not warm or warm[-1].get("kind") in ("denied", "blocked", "login_required") or not getattr(ac.cookie, "AC_CERT_D", None):
            return warm
        rest = probe_concurrent(
            ac,
            list(items[1:]) + list(items[:1]) if len(items) > 1 else items,
            times=times - 1,
            concurrency=concurrency,
            gap=gap,
            jitter=jitter,
            rich_params=rich_params,
            language=language,
            profile=profile,
            on_captcha=on_captcha,
            on_record=on_record,
        )
        for item in rest:
            item["index"] = item["index"] + 1
        return warm + rest
    pool = list(items)
    results: list[dict] = []
    results_lock = threading.Lock()
    gate_lock = threading.Lock()
    stop_event = threading.Event()
    counter_lock = threading.Lock()
    next_index = 1
    cert_gen = 0

    def _take_index() -> int | None:
        nonlocal next_index
        with counter_lock:
            if stop_event.is_set() or next_index > times:
                return None
            idx = next_index
            next_index += 1
            return idx

    def _worker():
        nonlocal cert_gen
        consecutive_errors = 0
        while not stop_event.is_set():
            # 若其他线程正在解验证码，等待其完成再取下一单
            with gate_lock:
                if stop_event.is_set():
                    return
                idx = _take_index()
                req_gen = cert_gen
            if idx is None:
                return
            cur_item, cur_shop = pool[(idx - 1) % len(pool)]
            started = time.monotonic()
            http = None
            body = {}
            try:
                url, headers, cookies = build_pdp_request(
                    ac, cur_item, cur_shop, language=language, rich_params=rich_params,
                )
                with _lock_for(ac):
                    timeout = ac.transport.http_timeout
                    proxy = ac.transport.http_proxy or None
                req_kwargs = {
                    "headers": headers,
                    "cookies": cookies,
                    "timeout": timeout,
                    "proxy": proxy,
                }
                req_kwargs.update(resolve_context_tls_kwargs(ac, profile))
                response = tls.request("GET", url, **req_kwargs)
                with _lock_for(ac):
                    record_signature_response(ac, "pdp_get")
                apply_response_cookies(ac, response)
                http = response.status_code
                body = response.json()
                record = classify(body, http)
                if record["kind"] == "ok":
                    record["sections"] = len(body.get("data") or {})
                    consecutive_errors = 0
                else:
                    consecutive_errors = consecutive_errors + 1 if record["kind"] == "other" else 0
            except Exception as error:
                record = {"kind": "exception", "http": http,
                          "error_text": f"{type(error).__name__}: {error}"[:300]}
                consecutive_errors += 1
            record["index"] = idx
            record["item_id"] = cur_item
            record["shop_id"] = cur_shop
            record["seconds"] = round(time.monotonic() - started, 3)
            with results_lock:
                results.append(record)
            if on_record is not None:
                on_record(record)
            kind = record["kind"]
            if kind in ("denied", "blocked", "login_required"):
                stop_event.set()
                return
            if kind == "captcha":
                if on_captcha is None:
                    stop_event.set()
                    return
                with gate_lock:
                    if not stop_event.is_set() and req_gen == cert_gen:
                        ok = on_captcha(ac, body)
                        if not ok:
                            stop_event.set()
                            return
                        cert_gen += 1
                continue
            if consecutive_errors >= 5:
                stop_event.set()
                return
            if gap > 0 or jitter > 0:
                delay = max(0.0, float(gap) + (random.uniform(0.0, float(jitter)) if jitter > 0 else 0.0))
                if delay > 0 and not stop_event.wait(delay):
                    continue

    with ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix="pdp-worker") as ex:
        futures = [ex.submit(_worker) for _ in range(concurrency)]
        for fut in futures:
            fut.result()
    results.sort(key=lambda r: r["index"])
    return results


def context_from_saved(
    saved: dict,
    *,
    region_code: str = "th",
    transport: TransportSettings | None = None,
) -> AppContext:
    """从 Redis/SavedAccount 的 {cookies, algorithm} 或完整 {app} 快照重建可请求/刷新 risk_token 的 AppContext。"""
    if isinstance(saved, dict) and "app" in saved and isinstance(saved["app"], dict):
        ac = AppContext.model_validate(saved["app"])
        if ac.tls_profile == "okhttp_cronet_perm":
            ac.tls_profile = "cronet_102_perm"
        elif ac.tls_profile == "okhttp_cronet_tls":
            ac.tls_profile = "cronet_102"
        elif not (ac.tls_profile or "").strip():
            eff_mode = (ac.tls_mode or "sticky").strip() or "sticky"
            ac.tls_mode = eff_mode
            ac.tls_profile = choose_device_profile(
                ac.environment.installation.device_id or ac.cookie.SPC_DID,
                mode=eff_mode,
                os_api=int(ac.environment.rom.android_api),
            )
        if transport is not None:
            ac.transport = transport.model_copy(deep=True)
        return ac
    raw_cookies = saved.get("cookies") or saved.get("cookie")
    raw_algo = saved.get("algorithm")
    if not raw_cookies or not raw_algo:
        raise ValueError("saved 快照缺少 cookies 或 algorithm")
    from device.pool import get_device_spec

    model_hint = str((raw_algo or {}).get("model_36") or "").strip()
    matched_spec = get_device_spec(model_hint) if model_hint else None
    matched_pid = str(matched_spec.get("profile_id") or "") if matched_spec else None
    ac = generate_app_context(region_code=region_code, device_profile=matched_pid or None)
    ac.cookie = AppCookie.model_validate(raw_cookies)
    ac.algorithm = SignatureDevice.model_validate(raw_algo)

    # 反向对齐底层环境与签名明文，确保在新 IP 重跑 /v3/config、/v3/shpsec/report、ClientStats 时设备身份一致
    if ac.cookie.SPC_DID:
        ac.environment.installation.device_id = ac.cookie.SPC_DID
    android_id = ac.algorithm.android_id_10 or (ac.cookie.SPC_F.split("_", 1)[0] if ac.cookie.SPC_F else "")
    if android_id:
        ac.environment.identity.android_id = android_id
    if ac.algorithm.advertising_id_33:
        ac.environment.identity.advertising_id = ac.algorithm.advertising_id_33
    if ac.algorithm.persistent_uuid_17:
        ac.environment.installation.persistent_uuid = ac.algorithm.persistent_uuid_17
    if ac.algorithm.mini_uuid_31:
        ac.environment.installation.mini_uuid = ac.algorithm.mini_uuid_31
    if ac.algorithm.mmp_id_37:
        ac.environment.installation.mmp_id = ac.algorithm.mmp_id_37
    if ac.algorithm.brand_35:
        ac.environment.hardware.brand = ac.algorithm.brand_35
    if ac.algorithm.model_36:
        ac.environment.hardware.model = ac.algorithm.model_36
    if ac.algorithm.android_api_43:
        api_int = int(ac.algorithm.android_api_43)
        api_to_ver = {
            29: "10", 30: "11", 31: "12", 32: "12",
            33: "13", 34: "14", 35: "15", 36: "16", 37: "17",
        }
        ac.environment.rom.android_api = api_int
        if api_int in api_to_ver:
            ac.environment.rom.android_version = api_to_ver[api_int]
        ac.environment.rom.observations.field_90 = str(api_int)
    ac.headers.user_agent = (
        f"okhttp/3.12.4 app_type=1 platform=native_android "
        f"os_ver={ac.environment.rom.android_api} appver={ac.region.app_version}"
    )
    ac.config_plaintext = ConfigPlaintext(
        device_model=ac.environment.hardware.model,
        brand=ac.environment.hardware.brand,
    )
    ac.fingerprint = generate_report_data(ReportHelper(ac.environment, ac.region))
    ac.report_signature.plain = ac.algorithm.model_copy(deep=True)
    ac.report_signature.plain.stack_trace_26 = default_report_stack(ac.region)

    risk_token = str(saved.get("risk_token") or ac.algorithm.short_dfp_0 or "")
    ac.collect.signature_count = max(0, int(ac.algorithm.request_count_7))
    ac.server.risk_token = risk_token
    ac.server.risk_token_proxy = None
    ac.server.from_saved_snapshot = True
    ac.algorithm.short_dfp_0 = risk_token
    ac.report_signature.plain.short_dfp_0 = risk_token
    ac.headers.x_csrftoken = ac.cookie.csrftoken
    ac.headers.af_ac_enc_sz_token = risk_token

    from device.endpoints.mini_report import _sync_report_signature_fields

    _sync_report_signature_fields(ac)
    saved_profile = str(saved.get("tls_profile") or "").strip()
    saved_mode = str(saved.get("tls_mode") or ac.tls_mode or "sticky").strip() or "sticky"
    ac.tls_mode = saved_mode
    ac.tls_profile = saved_profile or choose_device_profile(
        ac.environment.installation.device_id,
        mode=saved_mode,
        os_api=int(ac.environment.rom.android_api),
    )
    if transport is not None:
        ac.transport = transport.model_copy(deep=True)
    return ac


def load_account(path: Path) -> AppContext:
    """读取账号存档里的最终 ac。"""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return AppContext.model_validate(payload["app"])


def fetch_item_batch(
    ac: AppContext,
    item_shop_ids: Sequence[tuple[str, str]],
    *,
    language: str | None = None,
    profile: str | None = None,
) -> dict:
    """批量拉取商品详情（/api/v4/chat/get_item_batch，单次最多 50 条）。"""
    batch = [
        {"item_id": int(item_id), "shop_id": int(shop_id)}
        for item_id, shop_id in list(item_shop_ids)[:50]
    ]
    if not batch:
        return {"kind": "empty", "items": []}
    url = f"https://{ac.region.mall_host}/api/v4/chat/get_item_batch"
    body_bytes = json.dumps({"item_shop_ids": batch}, separators=(",", ":")).encode("utf-8")
    with _lock_for(ac):
        runtime = build_signature_runtime(ac.environment.session)
        seq = max(1, int(ac.collect.signature_count) + 1)
        update_signature_stats(ac, "get_item_batch", runtime.seconds)
        req_id = f"{uuid.uuid4()}.{seq}"
        ac.headers.client_request_id = req_id
        headers = {
            "host": ac.region.mall_host,
            "referer": f"https://{ac.region.mall_host}/",
            "accept-encoding": "gzip",
            "content-type": "application/json",
            "user-agent": (
                f"Android app Shopee appver={ac.region.app_version} app_type=1 "
                f"platform=native_android os_ver={ac.environment.rom.android_api}"
            ),
            "x-api-source": "rn",
            "x-shopee-language": language or ac.region.lang,
            "x-shopee-client-timezone": ac.headers.client_timezone,
            "client-request-id": req_id,
            "x-csrftoken": ac.headers.x_csrftoken,
            "af-ac-enc-sz-token": ac.headers.af_ac_enc_sz_token,
        }
        headers.update(sign(SignRequest(
            url=url, body=body_bytes, device=ac.algorithm,
            runtime=runtime,
            request_config=ac.server.request_config,
        )))
        cookies = {key: value for key, value in ac.cookie.model_dump().items() if value}
        timeout = ac.transport.http_timeout
        proxy = ac.transport.http_proxy or None
    req_kwargs = {
        "headers": headers,
        "cookies": cookies,
        "data": body_bytes,
        "timeout": timeout,
        "proxy": proxy,
    }
    req_kwargs.update(resolve_context_tls_kwargs(ac, profile))
    response = tls.request("POST", url, **req_kwargs)
    with _lock_for(ac):
        record_signature_response(ac, "get_item_batch")
    apply_response_cookies(ac, response)
    body = response.json()
    info = classify(body, response.status_code)
    items = ((body.get("data") or {}).get("items") or []) if info["kind"] == "ok" else []
    info["items"] = items
    info["raw"] = body
    return info


def probe_account_pool(
    accounts: Sequence[AppContext],
    items: Sequence[tuple[str, str]],
    target_ok: int,
    *,
    per_account_cap: int = 200,
    concurrency: int = 3,
    gap: float = 1.5,
    jitter: float = 0.5,
    rich_params: bool = True,
    language: str | None = None,
    profile: str | None = None,
    refresh_risk_token: bool | str = False,
    on_captcha: Callable[[AppContext, dict], bool] | None = None,
    on_record: Callable[[dict], None] | None = None,
) -> dict:
    """多账号接力执行 pdp/get，单号遇风控上限自动切换下一可用账号，直到凑满 target_ok。"""
    if target_ok < 1:
        raise ValueError("target_ok 必须 >= 1")
    if not accounts or not items:
        raise ValueError("accounts 和 items 均不能为空")

    pool = list(items)
    all_records: list[dict] = []
    ok_total = 0
    cursor = 0
    account_stats: list[dict] = []

    for acc_idx, ac in enumerate(accounts):
        if ok_total >= target_ok:
            break
        remaining = target_ok - ok_total
        batch_times = min(per_account_cap, max(remaining, remaining + 10))
        rotated = pool[cursor % len(pool):] + pool[:cursor % len(pool)]
        recs = probe_concurrent(
            ac,
            rotated,
            times=batch_times,
            concurrency=concurrency,
            gap=gap,
            jitter=jitter,
            rich_params=rich_params,
            language=language,
            profile=profile,
            refresh_risk_token=refresh_risk_token,
            on_captcha=on_captcha,
            on_record=on_record,
        )
        ok_acc = sum(1 for r in recs if r.get("kind") == "ok")
        ok_total += ok_acc
        cursor += len(recs)
        all_records.extend(recs)
        account_stats.append({
            "account_index": acc_idx,
            "userid": ac.cookie.SPC_U,
            "attempts": len(recs),
            "ok": ok_acc,
            "last_kind": recs[-1].get("kind") if recs else None,
        })
    return {
        "ok_total": ok_total,
        "target_ok": target_ok,
        "reached": ok_total >= target_ok,
        "accounts_used": len(account_stats),
        "account_stats": account_stats,
        "records": all_records,
    }
