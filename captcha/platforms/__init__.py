"""平台选择：按 app_key 后缀返回对应平台模型。"""
from captcha.platforms.app_h5 import PLATFORM as APP_H5
from captcha.platforms.model import PlatformProfile
from captcha.platforms.regions import build_page_url, region_origin
from captcha.platforms.web_pc import PLATFORM as WEB_PC
from captcha.steps.page import CaptchaPage

PLATFORMS = (WEB_PC, APP_H5)

__all__ = ["APP_H5", "WEB_PC", "PLATFORMS", "PlatformProfile",
           "build_page_url", "get_platform", "region_origin", "select_platform"]


def select_platform(page: CaptchaPage) -> PlatformProfile:
    suffix = page.app_key.rsplit(".", 1)[-1].upper()
    for platform in PLATFORMS:
        if suffix in platform.app_key_suffixes:
            return platform
    raise ValueError("不支持的 app_key：" + page.app_key)


def get_platform(name: str) -> PlatformProfile:
    for platform in PLATFORMS:
        if platform.name == name:
            return platform
    raise ValueError("未知平台：" + name)
