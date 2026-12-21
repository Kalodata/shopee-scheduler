"""平台：Web PC 滑块（app_key 以 .PC 结尾）。

协议：config_type_current.bin + protocol/a0.py + Web 验证码几何。
样本：https://shopee.co.id/verify/captcha?...&app_key=Search.PC&scene=crawler_item
"""
from captcha.config import DATA_DIR
from captcha.platforms.model import PlatformProfile

PLATFORM = PlatformProfile(
    name="web_pc",
    mode="web",
    app_key_suffixes=("PC",),
    config_type_path=DATA_DIR / "config_type_current.bin",
    page_path="/verify/captcha",
    user_agent=None,
    sign_engine="pure",
    sample_url="https://shopee.co.id/verify/captcha?...&app_key=Search.PC&scene=crawler_item",
)
