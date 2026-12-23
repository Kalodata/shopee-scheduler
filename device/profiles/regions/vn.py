"""VN 地区配置入口（委托至 device.regions）。"""

from device.regions import load_vn, load_vn_legacy

__all__ = ["load_vn", "load_vn_legacy"]
