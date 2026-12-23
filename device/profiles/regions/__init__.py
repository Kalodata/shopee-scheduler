"""地区配置导出入口（委托至 device.regions）。"""

from device.regions import (
    list_supported_versions,
    load_br,
    load_id,
    load_id_38537,
    load_id_legacy,
    load_region,
    load_th,
    load_th_38640,
    load_th_legacy,
    load_tw,
    load_tw_legacy,
    load_vn,
    load_vn_legacy,
)

__all__ = [
    "list_supported_versions",
    "load_br",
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
