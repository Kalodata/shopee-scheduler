"""应用冷启动首页预加载探针接口（/api/v4/homepage/homepage_feed 等初始化预热）。"""

import json
import uuid
from urllib.parse import quote

from loguru import logger

from algorithm.app.signature.core import sign
from clients import tls
from device.endpoints.request_config import resolve_context_tls_kwargs, sync_request_config
from device.environment.layout import build_signature_runtime
from device.signature_stats import record_signature_response, update_signature_stats
from logs.trace import trace, trace_response
from service.models.app.device.AppContextModel import AppContext
from service.models.app.signature.SignRequestModel import SignRequest


def homepage(ac: AppContext, *, sign_request: bool = False):
    """地区身份由调用方先用 prepare_device_context() 检查；这里只组装并发送首页请求。"""
    env = ac.environment
    site = ac.region
    ac.collect.homepage_count += 1
    ac.headers.client_request_id = f"{uuid.uuid4()}.{ac.collect.homepage_count}"
    headers = {key: value for key, value in ac.headers.model_dump(by_alias=True).items() if value}
    headers.update({"host": site.mall_host, "referer": f"https://{site.mall_host}/",
                    "content-type": "application/json", "accept-encoding": "gzip"})
    cookies = {key: value for key, value in ac.cookie.model_dump().items() if value}
    try:
        perm98 = int(ac.fingerprint.field_98 or "0")
    except ValueError:
        perm98 = 0
    is_wifi = (ac.fingerprint.field_54 == "wlan0") or bool(perm98 & 4)
    net_code = "1" if is_wifi else "2"
    net_type = "wifi" if is_wifi else "cellular"
    body = {
        "screen_height": round(env.hardware.screen_height / env.hardware.density),
        "screen_width": round(env.hardware.screen_width / env.hardware.density),
        "view_session_id": str(env.session.collect_ms),
        "ls_req_context": '{"scene":2,"previous_impr_list":[]}',
        "fs_tracker_info_version": 1, "device_model": env.hardware.model,
        "device_os": "android", "battery": env.observation.battery_level,
        "charging_status": int(env.observation.battery_plugged), "device_brand": env.hardware.brand,
        "x_ls_is_new_user": "false",
        "client_info": f"device_id={quote(ac.cookie.SPC_DID, safe='')};device_model={quote(env.hardware.model, safe='').replace('%20', '+')};os=0;os_version={env.rom.android_api};client_version={site.app_version};network={net_code};platform=1;rn_version={site.rn_client_version};api_source=na;cpu_model=;live_device_model={env.hardware.brand}+{env.rom.observations.field_60}",
        "pixel_ratio": str(env.hardware.density), "location": "[]", "lat": "", "lon": "",
        "fs_need_personalize": False, "fs_sort_soldout": True, "fs_with_mega_sale_items": False,
        "ft_dp_quick_buy": False, "home_carousel_space_key": f"NT-{site.country}-HOME_CAROUSEL_01",
        "skinny_space_key": f"NT-{site.country}-HOME_SKINNY_01", "fs_with_shopee_food_items": True,
        "network_type": net_type, "fs_need_mfs_personalize": True,
        "tms_session_id": env.session.session_uuid, "sp_need_search_suggest": True,
        "sp_trending_search_limit": 8, "sp_trigger_scene": "nativebff.get_homepage",
        "sp_extra_data": '{"supported_ui_types":["text_icon_v1.0"]}',
    }
    url = f"https://{site.mall_host}/api/v4/native/homepage"
    body_bytes = json.dumps(body, separators=(",", ":")).encode("utf-8")
    if sign_request:
        runtime = build_signature_runtime(env.session)
        update_signature_stats(ac, "homepage", runtime.seconds)
        headers.update(sign(SignRequest(
            url=url, body=body_bytes, device=ac.algorithm, runtime=runtime,
            request_config=ac.server.request_config,
        )))
    logger.info("[homepage] POST {}：发送设备及首页参数，获取会话Cookie", url)
    trace(f"[homepage] POST {url}")
    response = tls.post(url, headers=headers,
                        cookies=cookies, data=body_bytes, timeout=ac.transport.http_timeout,
                        proxy=ac.transport.http_proxy or None,
                        **resolve_context_tls_kwargs(ac))
    if sign_request:
        record_signature_response(ac, "homepage")
    sync_request_config(ac, response)
    trace_response("homepage", response.status_code, url, response.text, success_limit=1200)
    logger.info("[homepage] 收到响应：HTTP {}", response.status_code)
    return response
