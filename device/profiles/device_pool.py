"""兼容旧路径导出模块；实际实现位于 device.pool。"""

from device.pool import (
    apply_external_device_spec,
    get_device_spec,
    list_device_profile_ids,
    load_device_pool,
    pick_device_spec,
    pool_catalog,
)

__all__ = [
    "apply_external_device_spec",
    "get_device_spec",
    "list_device_profile_ids",
    "load_device_pool",
    "pick_device_spec",
    "pool_catalog",
]
