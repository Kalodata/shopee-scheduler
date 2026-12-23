"""多地区站点与 APK 版本加载入口；统一从 device.apps 注册中心构造 RegionProfile。"""

from __future__ import annotations

from device.apps.registry import list_supported_versions, load_region_profile
from service.models.app.device.RegionProfileModel import RegionProfile


def load_region(code: str, version_name: str | None = None) -> RegionProfile:
    """按地区简写与可选版本号返回 RegionProfile；未指定版本时取该地区主线最新实包配置。"""
    return load_region_profile(code, version_name)


def load_id() -> RegionProfile:
    """加载印尼站（ID）当前主线 3.87.12 / SDK6500 配置。"""
    return load_region_profile("id")


def load_id_38537() -> RegionProfile:
    """加载印尼站（ID）3.85.37 / SDK6410 历史配置。"""
    return load_region_profile("id", "3.85.37")


def load_id_legacy() -> RegionProfile:
    """加载印尼站（ID）3.70.28 / SDK5940 历史配置（仅供旧上下文兼容校验）。"""
    return load_region_profile("id", "3.70.28")


def load_br() -> RegionProfile:
    """加载巴西站（BR）当前主线 3.87.12 / SDK6500 配置。"""
    return load_region_profile("br")


def load_br_38537() -> RegionProfile:
    """加载巴西站（BR）3.85.37 / SDK6410 历史真机抓包配置。"""
    return load_region_profile("br", "3.85.37")


def load_tw() -> RegionProfile:
    """加载台湾站（TW）当前主线 3.87.12 / SDK6500 配置。"""
    return load_region_profile("tw")


def load_tw_legacy() -> RegionProfile:
    """加载台湾站（TW）3.85.27 / SDK6410 历史配置。"""
    return load_region_profile("tw", "3.85.27")


def load_th() -> RegionProfile:
    """加载泰国站（TH）当前主线 3.87.12 / SDK6500 配置。"""
    return load_region_profile("th")


def load_th_38640() -> RegionProfile:
    """加载泰国站（TH）3.86.40 / SDK6500 历史真机抓包配置。"""
    return load_region_profile("th", "3.86.40")


def load_th_legacy() -> RegionProfile:
    """加载泰国站（TH）3.85.27 / SDK6410 历史配置。"""
    return load_region_profile("th", "3.85.27")


def load_vn() -> RegionProfile:
    """加载越南站（VN）当前主线 3.87.12 / SDK6500 配置。"""
    return load_region_profile("vn")


def load_vn_legacy() -> RegionProfile:
    """加载越南站（VN）3.85.27 / SDK6410 历史配置。"""
    return load_region_profile("vn", "3.85.27")


__all__ = [
    "list_supported_versions",
    "load_br",
    "load_br_38537",
    "load_id",
    "load_id_38537",
    "load_id_legacy",
    "load_region",
    "load_th",
    "load_th_38640",
    "load_th_legacy",
    "load_tw",
    "load_tw_legacy",
    "load_vn",
    "load_vn_legacy",
]
