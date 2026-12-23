"""TH 地区配置入口（委托至 device.regions）。"""

from device.regions import load_th, load_th_38640, load_th_legacy

__all__ = ["load_th", "load_th_38640", "load_th_legacy"]
