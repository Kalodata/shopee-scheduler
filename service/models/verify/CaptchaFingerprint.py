"""纯协议验证码指纹模型（显式字段，便于静态跳转）。

由 captcha/protocol/a0_env.py 的 A0Profile 生成；改字段请同步两处。
"""
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from captcha.protocol.a0_env import A0Profile


class CaptchaFingerprint(BaseModel):
    """验证码指纹；显式传入时使用完整模型的值，不再随机生成。"""

    model_config = ConfigDict(extra="forbid", validate_default=True)

    ua: str = Field(default='Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36')
    browser_name: str = Field(default='Chrome')
    ua_full_version: str = Field(default='155.0.8059.85')
    ua_platform: str = Field(default='macOS')
    ua_platform_version: str = Field(default='26.6.2')
    ua_architecture: str = Field(default='arm')
    ua_bitness: str = Field(default='64')
    ua_mobile: bool = Field(default=False)
    ua_model: str = Field(default='')
    ua_form_factors: tuple[str, ...] = Field(default=('Desktop',))
    brands: tuple[tuple[str, str, str], ...] = Field(default=(('Chromium', '155', '155.0.8059.85'), ('Google Chrome', '155', '155.0.8059.85'), ('Not(A:Brand', '24', '24.0.0.0')))
    platform: str = Field(default='MacIntel')
    platform_name: str = Field(default='macOS')
    vendor: str = Field(default='Google Inc.')
    language: str = Field(default='zh-CN')
    languages: tuple[str, ...] = Field(default=('zh-CN', 'zh'))
    hardware_concurrency: int = Field(default=10)
    device_memory: int = Field(default=32)
    online: bool = Field(default=True)
    max_touch_points: int = Field(default=2)
    screen_width: int = Field(default=1920)
    screen_height: int = Field(default=1080)
    avail_width: int = Field(default=1920)
    avail_height: int = Field(default=1050)
    color_depth: int = Field(default=24)
    pixel_depth: int = Field(default=24)
    inner_width: int = Field(default=1200)
    inner_height: int = Field(default=876)
    outer_width: int = Field(default=1200)
    outer_height: int = Field(default=963)
    screen_x: int = Field(default=2053)
    screen_y: int = Field(default=111)
    dpr: float = Field(default=2.0)
    scroll_x: int = Field(default=0)
    scroll_y: int = Field(default=0)
    timezone: str = Field(default='Asia/Shanghai')
    calendar: str = Field(default='gregory')
    numbering_system: str = Field(default='latn')
    hour_cycle: str = Field(default='h23')
    webgl_vendor: str = Field(default='Apple')
    webgl_renderer: str = Field(default='ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro, Unspecified Version)')
    pdf_viewers: tuple[str, ...] = Field(default=('Chrome PDF Viewer', 'Chromium PDF Viewer', 'Microsoft Edge PDF Viewer', 'PDF Viewer', 'WebKit built-in PDF'))
    touch_score: int = Field(default=2)
    ontouchstart: bool = Field(default=False)
    positive_max_touch_points: bool = Field(default=False)
    coarse_pointer: bool = Field(default=True)
    any_pointer_none: bool = Field(default=True)
    any_hover_none: bool = Field(default=True)
    display_fullscreen: bool = Field(default=True)
    display_standalone: bool = Field(default=True)
    display_minimal_ui: bool = Field(default=True)
    display_browser: bool = Field(default=True)
    network_type: str = Field(default='4g')
    network_downlink: int = Field(default=10)
    network_rtt: int = Field(default=250)
    storage_bytes: int = Field(default=10737418240)
    storage_limit: int = Field(default=1073741824)
    battery: dict[str, Any] = Field(default_factory=lambda: {'charging': True, 'chargingTime': 0, 'dischargingTime': None, 'level': 1, 'onchargingchange': None, 'onchargingtimechange': None, 'ondischargingtimechange': None, 'onlevelchange': None})
    automation: dict[str, bool] = Field(default_factory=lambda: {'cypress': False, 'playwrightInitScripts': False, 'playwrightSnapshotStreamer': False, 'genericInitScripts': False, 'perplexityAgent': False, 'claudeAgent': False, 'codexOverlay': False, 'operaOperator': False, 'codexComments': False})

    def to_profile(self) -> A0Profile:
        """每次构造独立对象，不修改默认值或其他请求的指纹。"""
        return A0Profile(**self.model_dump())
