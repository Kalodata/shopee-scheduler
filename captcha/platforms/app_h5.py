"""平台：App / H5 滑块（app_key 以 .APP 或 .H5 结尾）。

协议：config_type_h5.bin + protocol/a0_h5.py + H5 验证码几何 + 已验证 UA。
样本：https://shopee.co.id/verify/captcha?...&app_key=Search.APP
"""
from captcha.config import DATA_DIR, H5_USER_AGENT
from captcha.platforms.model import PlatformProfile

PLATFORM = PlatformProfile(
    name="app_h5",
    mode="h5",
    app_key_suffixes=("APP", "H5"),
    config_type_path=DATA_DIR / "config_type_h5.bin",
    page_path="/verify/captcha",
    user_agent=H5_USER_AGENT,
    sign_engine="pure",
    sample_url="https://shopee.co.id/verify/captcha?...&app_key=Search.APP",
)
