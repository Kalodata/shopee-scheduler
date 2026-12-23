"""原生安全签名频次与滑动窗口统计状态维护模块。

模拟端上 Native 层全局原子计数器（槽 7 request_count）、进程启动耗时（槽 15）
以及按业务接口桶独立计数的 120 秒滑动窗口统计表（槽 16 SignatureStats）。
"""

from __future__ import annotations

from algorithm.ciphers.primitives import float32
from service.models.app.device.AppContextModel import AppContext, AppRequestStats
from service.models.app.signature.SignatureDeviceModel import SignatureStats

# 同业务域共享同一个 Native RI 统计窗口桶的接口映射（与 libshpssdk.so 0xd1e3c 前缀分桶一致）
_BUCKET_NAMES: dict[str, str] = {
    "pdp_get": "pdp",
    "pdp_hot_sales": "pdp",
    "search_items": "search",
    "get_pdp_prefill": "search",
    "search_page_common": "search",
    "search_suggestion": "search",
    "shop_info": "shop",
    "shop_detail": "shop",
    "shop_items": "shop",
    "shop_get_ratings": "shop",
    "recommend_items": "recommend",
    "recommend_feed": "recommend",
    "pdp_recommend": "recommend",
    "get_recommend_batch_info": "recommend",
    "itemcard_elements": "itemcard",
    "get_daily_discover": "homepage",
    "banner_batch_list": "banner",
    "banner_list": "banner",
}

_MODULE_BUCKETS: dict[str, tuple[str, ...]] = {
    "pdp_get": ("pdp_get", "pdp_hot_sales"),
    "pdp_hot_sales": ("pdp_get", "pdp_hot_sales"),
    "search_items": ("search_items", "get_pdp_prefill", "search_page_common", "search_suggestion"),
    "get_pdp_prefill": ("search_items", "get_pdp_prefill", "search_page_common", "search_suggestion"),
    "search_page_common": ("search_items", "get_pdp_prefill", "search_page_common", "search_suggestion"),
    "search_suggestion": ("search_items", "get_pdp_prefill", "search_page_common", "search_suggestion"),
    "shop_info": ("shop_info", "shop_detail", "shop_items", "shop_get_ratings"),
    "shop_detail": ("shop_info", "shop_detail", "shop_items", "shop_get_ratings"),
    "shop_items": ("shop_info", "shop_detail", "shop_items", "shop_get_ratings"),
    "shop_get_ratings": ("shop_info", "shop_detail", "shop_items", "shop_get_ratings"),
    "recommend_items": ("recommend_items", "recommend_feed", "pdp_recommend", "get_recommend_batch_info"),
    "recommend_feed": ("recommend_items", "recommend_feed", "pdp_recommend", "get_recommend_batch_info"),
    "pdp_recommend": ("recommend_items", "recommend_feed", "pdp_recommend", "get_recommend_batch_info"),
    "get_recommend_batch_info": ("recommend_items", "recommend_feed", "pdp_recommend", "get_recommend_batch_info"),
    "banner_batch_list": ("banner_batch_list", "banner_list"),
    "banner_list": ("banner_batch_list", "banner_list"),
}


def rate(count: int, seconds: int) -> float:
    minutes = float32(float32(seconds) / 60) if seconds > 60 else 1.0
    return float32(float32(count) / minutes)


def update_signature_stats(ac: AppContext, key: str, seconds: int):
    collect = ac.collect
    if collect.process_start_second is None:
        collect.process_start_second = seconds - 32
    if collect.first_sign_second is None:
        collect.first_sign_second = seconds
    record = collect.request_stats.setdefault(key, AppRequestStats())
    if record.window_started_second is None or seconds - record.window_started_second >= 120:
        record.window_started_second = seconds
        record.window_calls = 0
    collect.signature_count = (collect.signature_count + 1) & 0xffffffff
    record.total_count = (record.total_count + 1) & 0xffffffff
    record.window_calls = (record.window_calls + 1) & 0xffffffff
    elapsed = seconds - collect.process_start_second
    ac.algorithm.request_count_7 = collect.signature_count
    ac.algorithm.elapsed_seconds_15 = elapsed & 0xffffffff
    bucket_name = _BUCKET_NAMES.get(key, key)
    if collect.last_stats_bucket == bucket_name:
        collect.consecutive_bucket_calls += 1
    else:
        collect.last_stats_bucket = bucket_name
        collect.consecutive_bucket_calls = 1
    # 与 libshpssdk.so (0xd1e3c..0xd1e78) 一致：同模块桶连续命中则累加 window_count_27，切换桶立即归 1
    ac.algorithm.window_count_27 = (
        collect.consecutive_bucket_calls if ac.region.sdk_version >= 6410 else record.window_calls
    )
    ac.algorithm.ri_hash_9 = None
    bucket_keys = _MODULE_BUCKETS.get(key, (key,))
    bucket_records = [collect.request_stats[k] for k in bucket_keys if k in collect.request_stats]
    bucket_total = sum(r.total_count for r in bucket_records) & 0xffffffff
    bucket_window_calls = sum(
        r.window_calls for r in bucket_records
        if r.window_started_second is not None and seconds - r.window_started_second < 120
    ) & 0xffffffff
    bucket_window_starts = [
        r.window_started_second for r in bucket_records
        if r.window_started_second is not None and seconds - r.window_started_second < 120
    ]
    earliest_window_start = min(bucket_window_starts) if bucket_window_starts else record.window_started_second
    # SDK 6410/6500（BR/TH 全量 140+ 条真机签名）中 response_count_1 均恒为 0
    signed_response_count = 0 if ac.region.sdk_version >= 6410 else record.response_count
    ac.algorithm.stats_16 = SignatureStats(
        total_count_0=bucket_total, response_count_1=signed_response_count,
        total_rate_2=rate(bucket_total, elapsed),
        window_rate_3=rate(bucket_window_calls, max(1, seconds - earliest_window_start)),
    )


def record_signature_response(ac: AppContext, key: str):
    record = ac.collect.request_stats.get(key)
    if record is not None:
        record.response_count = (record.response_count + 1) & 0xffffffff
