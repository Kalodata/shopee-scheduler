"""TW 地区配置入口（委托至 device.regions）。"""

from device.regions import load_tw, load_tw_legacy

__all__ = ["load_tw", "load_tw_legacy"]
