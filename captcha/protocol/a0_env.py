# -*- coding: utf-8 -*-
"""a0 环境指纹（Python 版，单一数据源）。

旧 JSON 不再读取，a0.py 直接使用本模块。改环境只改 A0Profile 字段，
未映射的探测项沿用 _CAPTURED_HEX 里的抓包基线。

    from verify.protocol import a0_env
    a0_env.PROFILE.ua = "Mozilla/5.0 (...) Chrome/150.0.0.0 Safari/537.36"
    a0_env.PROFILE.screen_width = 2560
    a0_env.PROFILE.screen_height = 1440
    profile = a0_env.get_profile()          # 配置指纹；True 则随机生成
    env = a0_env.get_env(profile)

    python verify/protocol/a0_env.py            # 摘要
    python verify/protocol/a0_env.py --dump     # 打印所有 tag 的可读值

注意：
- 0x03ED / 0x03F3 / 0x03F4 / 0x07DD / 0x0816 / 0x0835 / 0x07F6 的值末尾
  带 2 字节抓包后缀，覆盖时保留（见 _KEEP_SUFFIX2）。
- 0x0485 / 0x0837 / 0x07EA 是 20B hash，来源未确认，保持原值；改 UA/屏幕后
  如果要完全自洽，需要重新抓包核对。
- values 里存的是 wire 前的值：非 PLAIN 是明文；PLAIN 是 明文 ^ ENV_KEY。
- 一次流程只取一个 A0Profile，a0 环境用 get_env(profile)。V8 签名模式
  还会把 profile 导出给 SAP；纯算模式使用 algorithm.py 内置的抓包基线。
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from typing import Any

ENV_KEY = 57

# a0 base 段的固定 2 字节；0x03E8 由会话写入，0x03EB 由 key 现算。
BASE: dict[int, bytes] = {
    0x03E9: b"\x00\x01",
    0x03EA: b"\x00\x01",
}

PLAIN_TAGS = frozenset({
    0x03F5,
    0x03F7,
    0x03FF,
    0x07D0,
    0x07D6,
    0x07E0,
    0x07E5,
    0x07F9,
    0x07FC,
    0x0808,
    0x0812,
    0x0822,
    0x0825,
    0x0826,
    0x0831,
    0x0839,
    0x0843,
    0x085E,
    0x086F,
    0x0870,
    0x0873,
    0x0877,
    0x087C,
    0x087D,
    0x088C,
    0x088E,
    0x0894,
})

# 这些 tag 的值末尾有 2 字节抓包后缀，动态覆盖时保留。
_KEEP_SUFFIX2 = frozenset({
    0x03ED, 0x03F3, 0x03F4, 0x07DD, 0x0816, 0x0835, 0x07F6,
})


def _j(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def _num(value: int | float) -> int | float:
    return int(value) if isinstance(value, float) and value.is_integer() else value


# 与 curl_cffi 的 impersonate="chrome" 对齐；改这里要同步 HTTP 头和 SAP profile。
_WIRE_CHROME_VERSION = "150.0.7339.80"

# (navigator.language, navigator.languages, Intl 时区, hourCycle)
_LOCALES: tuple[tuple[str, tuple[str, ...], str, str], ...] = (
    ("zh-CN", ("zh-CN", "zh"), "Asia/Shanghai", "h23"),
    ("zh-TW", ("zh-TW", "zh"), "Asia/Taipei", "h12"),
    ("th-TH", ("th-TH", "th", "en-US"), "Asia/Bangkok", "h23"),
    ("pt-BR", ("pt-BR", "pt", "en-US"), "America/Sao_Paulo", "h23"),
    ("vi-VN", ("vi-VN", "vi", "en-US"), "Asia/Ho_Chi_Minh", "h23"),
    ("id-ID", ("id-ID", "id", "en-US"), "Asia/Jakarta", "h23"),
    ("en-US", ("en-US", "en"), "America/New_York", "h12"),
    ("en-US", ("en-US", "en"), "America/Los_Angeles", "h12"),
    ("en-GB", ("en-GB", "en"), "Europe/London", "h23"),
    ("ja-JP", ("ja-JP", "ja"), "Asia/Tokyo", "h23"),
    ("ko-KR", ("ko-KR", "ko"), "Asia/Seoul", "h12"),
    ("de-DE", ("de-DE", "de"), "Europe/Berlin", "h23"),
    ("fr-FR", ("fr-FR", "fr"), "Europe/Paris", "h23"),
    ("es-ES", ("es-ES", "es"), "Europe/Madrid", "h23"),
)


def locale_for_origin(origin: str | None) -> str | None:
    """按验证码站点域名匹配当地合理系统语言与时区。"""
    host = (origin or "").lower()
    if "shopee.co.th" in host or "xiapibuy.co.th" in host:
        return "th-TH"
    if "shopee.tw" in host or "xiapibuy.tw" in host:
        return "zh-TW"
    if "shopee.com.br" in host or "br.xiapibuy" in host:
        return "pt-BR"
    if "shopee.vn" in host or "vn.xiapibuy" in host:
        return "vi-VN"
    if "shopee.co.id" in host or "id.xiapibuy" in host:
        return "id-ID"
    return None

# 每个平台一套真实可组合的 GPU / 分辨率 / 内存 / 核数。
_PLATFORMS: dict[str, dict[str, Any]] = {
    "macOS": {
        "platform": "MacIntel",
        "platform_name": "macOS",
        "ua_platform": "macOS",
        "architecture": "arm",
        "bitness": "64",
        "platform_versions": ("14.7.2", "15.6.1", "26.6.2"),
        "ua_template": ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/{major}.0.0.0 Safari/537.36"),
        "gpus": (
            ("Apple", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)"),
            ("Apple", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro, Unspecified Version)"),
            ("Apple", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)"),
            ("Apple", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Pro, Unspecified Version)"),
            ("Apple", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)"),
            ("Apple", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)"),
            ("Apple", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4, Unspecified Version)"),
        ),
        "screens": (
            (1440, 900, 2.0), (1512, 982, 2.0), (1728, 1117, 2.0),
            (1920, 1080, 2.0), (2560, 1440, 2.0), (3024, 1964, 2.0),
        ),
        "memories": (8, 16, 24, 32, 64),
        "cpus": (8, 10, 12, 14, 16),
        "avail_gaps": (25, 40, 63, 87, 105),
        "max_touch_points": 2,
        "touch": {
            "touch_score": 2,
            "ontouchstart": False,
            "positive_max_touch_points": False,
            "coarse_pointer": True,
            "any_pointer_none": True,
            "any_hover_none": True,
            "display_fullscreen": True,
            "display_standalone": True,
            "display_minimal_ui": True,
            "display_browser": True,
        },
    },
    "Windows": {
        "platform": "Win32",
        "platform_name": "Windows",
        "ua_platform": "Windows",
        "architecture": "x86",
        "bitness": "64",
        "platform_versions": ("10.0.0", "15.0.0"),
        "ua_template": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/{major}.0.0.0 Safari/537.36"),
        "gpus": (
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ),
        "screens": (
            (1366, 768, 1.0), (1536, 864, 1.25), (1920, 1080, 1.0),
            (1920, 1080, 1.25), (2560, 1440, 1.0), (2560, 1440, 1.5),
            (3840, 2160, 1.5),
        ),
        "memories": (8, 16, 32, 64),
        "cpus": (8, 12, 16, 20, 24),
        "avail_gaps": (40, 48, 60),
        "max_touch_points": 0,
        "touch": {
            "touch_score": 0,
            "ontouchstart": False,
            "positive_max_touch_points": False,
            "coarse_pointer": False,
            "any_pointer_none": True,
            "any_hover_none": True,
            "display_fullscreen": True,
            "display_standalone": True,
            "display_minimal_ui": True,
            "display_browser": True,
        },
    },
    "Linux": {
        "platform": "Linux x86_64",
        "platform_name": "Linux",
        "ua_platform": "Linux",
        "architecture": "x86",
        "bitness": "64",
        "platform_versions": ("6.8.0", "6.11.0", "6.14.0"),
        "ua_template": ("Mozilla/5.0 (X11; Linux x86_64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/{major}.0.0.0 Safari/537.36"),
        "gpus": (
            ("Google Inc. (Intel)", "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630 (CFL GT2), OpenGL 4.6)"),
            ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 580 Series (polaris10, LLVM 15.0.7, DRM 3.49, 6.8.0), OpenGL 4.6)"),
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660/PCIe/SSE2, OpenGL 4.6.0)"),
        ),
        "screens": (
            (1366, 768, 1.0), (1920, 1080, 1.0), (2560, 1440, 1.0),
        ),
        "memories": (8, 16, 32, 64),
        "cpus": (8, 12, 16, 32),
        "avail_gaps": (24, 32, 48),
        "max_touch_points": 0,
        "touch": {
            "touch_score": 0,
            "ontouchstart": False,
            "positive_max_touch_points": False,
            "coarse_pointer": False,
            "any_pointer_none": True,
            "any_hover_none": True,
            "display_fullscreen": True,
            "display_standalone": True,
            "display_minimal_ui": True,
            "display_browser": True,
        },
    },
}

_WINDOW_WIDTHS = (1200, 1280, 1366, 1440, 1536, 1600, 1728)
_WINDOW_HEIGHTS = (800, 864, 900, 963, 1000, 1050, 1080)
_CHROME_UI_HEIGHTS = (74, 79, 87, 91, 104)
_NETWORKS = ("4g;10;250", "4g;15;100", "4g;20;50", "wifi;50;50")


@dataclass
class A0Profile:
    # 页面上下文
    origin: str = "https://id.xiapibuy.com"
    app_key: str = "Search.PC"
    scene: str = "crawler_item"

    # UA / User-Agent Client Hints
    ua: str = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
               "AppleWebKit/537.36 (KHTML, like Gecko) "
               "Chrome/155.0.0.0 Safari/537.36")
    browser_name: str = "Chrome"
    ua_full_version: str = "155.0.8059.85"
    ua_platform: str = "macOS"
    ua_platform_version: str = "26.6.2"
    ua_architecture: str = "arm"
    ua_bitness: str = "64"
    ua_mobile: bool = False
    ua_model: str = ""
    ua_form_factors: tuple[str, ...] = ("Desktop",)
    # (name, major, full_version)
    brands: tuple[tuple[str, str, str], ...] = (
        ("Chromium", "155", "155.0.8059.85"),
        ("Google Chrome", "155", "155.0.8059.85"),
        ("Not(A:Brand", "24", "24.0.0.0"),
    )

    # navigator
    platform: str = "MacIntel"
    platform_name: str = "macOS"
    vendor: str = "Google Inc."
    language: str = "zh-CN"
    languages: tuple[str, ...] = ("zh-CN", "zh")
    hardware_concurrency: int = 10
    device_memory: int = 32
    online: bool = True
    max_touch_points: int = 2

    # screen / window
    screen_width: int = 1920
    screen_height: int = 1080
    avail_width: int = 1920
    avail_height: int = 1050
    color_depth: int = 24
    pixel_depth: int = 24
    inner_width: int = 1200
    inner_height: int = 876
    outer_width: int = 1200
    outer_height: int = 963
    screen_x: int = 2053
    screen_y: int = 111
    dpr: float = 2.0
    scroll_x: int = 0
    scroll_y: int = 0

    # 环境 / 图形
    timezone: str = "Asia/Shanghai"
    calendar: str = "gregory"
    numbering_system: str = "latn"
    hour_cycle: str = "h23"
    webgl_vendor: str = "Apple"
    webgl_renderer: str = ("ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro, "
                           "Unspecified Version)")
    pdf_viewers: tuple[str, ...] = (
        "Chrome PDF Viewer", "Chromium PDF Viewer", "Microsoft Edge PDF Viewer",
        "PDF Viewer", "WebKit built-in PDF",
    )

    # 触摸 / 显示模式
    touch_score: int = 2
    ontouchstart: bool = False
    positive_max_touch_points: bool = False
    coarse_pointer: bool = True
    any_pointer_none: bool = True
    any_hover_none: bool = True
    display_fullscreen: bool = True
    display_standalone: bool = True
    display_minimal_ui: bool = True
    display_browser: bool = True

    # 能力 / 网络
    network_type: str = "4g"
    network_downlink: int = 10
    network_rtt: int = 250
    storage_bytes: int = 10737418240
    storage_limit: int = 1073741824
    battery: dict[str, Any] = field(default_factory=lambda: {
        "charging": True,
        "chargingTime": 0,
        "dischargingTime": None,
        "level": 1,
        "onchargingchange": None,
        "onchargingtimechange": None,
        "ondischargingtimechange": None,
        "onlevelchange": None,
    })

    # 自动化检测项（保持 false 才是正常浏览器）
    automation: dict[str, bool] = field(default_factory=lambda: {
        "cypress": False,
        "playwrightInitScripts": False,
        "playwrightSnapshotStreamer": False,
        "genericInitScripts": False,
        "perplexityAgent": False,
        "claudeAgent": False,
        "codexOverlay": False,
        "operaOperator": False,
        "codexComments": False,
    })

    @property
    def app_version(self) -> str:
        """navigator.appVersion：去掉 UA 的 'Mozilla/' 前缀。"""
        return self.ua[8:] if self.ua.startswith("Mozilla/") else self.ua

    def brands_string(self) -> str:
        short = ",".join(f"{name}/{major}" for name, major, _ in self.brands)
        full = ",".join(f"{name}/{version}" for name, _, version in self.brands)
        return f"b:{short}|f:{full}"

    def ua_ch(self) -> dict[str, Any]:
        return {
            "mobile": self.ua_mobile,
            "model": self.ua_model,
            "platform": self.ua_platform,
            "platformVersion": self.ua_platform_version,
            "architecture": self.ua_architecture,
            "bitness": self.ua_bitness,
            "wow64": False,
            "uaFullVersion": self.ua_full_version,
            "formFactors": list(self.ua_form_factors),
            "timeout": False,
        }

    def screen(self) -> dict[str, int]:
        return {
            "width": self.screen_width,
            "height": self.screen_height,
            "colorDepth": self.color_depth,
            "pixelDepth": self.pixel_depth,
            "availWidth": self.avail_width,
            "availHeight": self.avail_height,
        }

    def window(self) -> dict[str, int | float]:
        return {
            "screenY": self.screen_y,
            "screenX": self.screen_x,
            "devicePixelRatio": _num(self.dpr),
            "pixelDepth": self.pixel_depth,
            "colorDepth": self.color_depth,
            "availWidth": self.avail_width,
            "availHeight": self.avail_height,
            "screenWidth": self.screen_width,
            "screenHeight": self.screen_height,
            "outerWidth": self.outer_width,
            "outerHeight": self.outer_height,
            "innerWidth": self.inner_width,
            "innerHeight": self.inner_height,
            "scrollX": self.scroll_x,
            "pageXOffset": self.scroll_x,
            "scrollY": self.scroll_y,
            "pageYOffset": self.scroll_y,
        }

    def touch(self) -> dict[str, Any]:
        return {
            "touchScore": self.touch_score,
            "ontouchstart": self.ontouchstart,
            "positiveMaxTouchPoints": self.positive_max_touch_points,
            "coarsePointer": self.coarse_pointer,
            "anyPointerNone": self.any_pointer_none,
            "anyHoverNone": self.any_hover_none,
            "displayFullscreen": self.display_fullscreen,
            "displayStandalone": self.display_standalone,
            "displayMinimalUi": self.display_minimal_ui,
            "displayBrowser": self.display_browser,
        }

    def iframe(self) -> dict[str, Any]:
        return {
            "iframePlatform": self.platform,
            "iframeVendor": self.vendor,
            "iframeDeviceMemory": self.device_memory,
            "iframeHardwareConcurrency": self.hardware_concurrency,
            "iframeUaDataPlatform": self.ua_platform,
            "iframeUaDataMobile": int(self.ua_mobile),
        }

    def plugin_string(self) -> str:
        return (f"vd:{self.vendor};ac:Mozilla;av:{self.app_version[:16]};"
                f"pdf:1;java:0;on:{int(self.online)};ll:{len(self.languages)};"
                f"mt:{self.max_touch_points};bid:x")

    @classmethod
    def get_new(
        cls,
        *,
        platform: str | None = None,
        chrome_version: str = _WIRE_CHROME_VERSION,
        locale: str | None = None,
        screen: tuple[int, int] | None = None,
        origin: str = "https://id.xiapibuy.com",
        app_key: str = "Search.PC",
        scene: str = "crawler_item",
        seed: int | None = None,
    ) -> "A0Profile":
        """生成一份连贯的新浏览器指纹。

        platform 为空时在 macOS/Windows/Linux 中按权重选择；locale 为空时
        从内置语言/时区池中随机选择。所有字段来自同一组池子，避免出现
        “M1 Pro + Windows UA”这类矛盾。
        """
        return _new_profile(
            cls, platform=platform, chrome_version=chrome_version,
            locale=locale, screen=screen, origin=origin,
            app_key=app_key, scene=scene, seed=seed,
        )

    @property
    def accept_language(self) -> str:
        """与 navigator.languages 对应的 Accept-Language 头。"""
        if not self.languages:
            return self.language
        head, *rest = self.languages
        return ",".join([head, *[f"{lang};q=0.9" for lang in rest]])

    def to_sap_profile(self, origin: str | None = None) -> dict[str, Any]:
        """导出 V8 签名器使用的 profile.json 结构，便于两层环境同步。"""
        origin = origin or self.origin
        return {
            "page": {"scripts": [origin]},
            "entropy": {"seed": 42},
            "surface": {
                "window": {
                    "location": {"href": origin + "/", "origin": origin},
                    "devicePixelRatio": _num(self.dpr),
                    "innerWidth": self.inner_width,
                    "innerHeight": self.inner_height,
                    "outerWidth": self.outer_width,
                    "outerHeight": self.outer_height,
                    "navigator": {
                        "userAgent": self.ua,
                        "platform": self.platform,
                        "vendor": self.vendor,
                        "language": self.language,
                        "languages": list(self.languages),
                        "hardwareConcurrency": self.hardware_concurrency,
                        "deviceMemory": self.device_memory,
                        "maxTouchPoints": self.max_touch_points,
                        "webdriver": False,
                        "cookieEnabled": True,
                        "onLine": self.online,
                    },
                    "screen": {
                        "width": self.screen_width,
                        "height": self.screen_height,
                        "availWidth": self.avail_width,
                        "availHeight": self.avail_height,
                        "colorDepth": self.color_depth,
                        "pixelDepth": self.pixel_depth,
                    },
                    "document": {
                        "hidden": False,
                        "visibilityState": "visible",
                    },
                },
            },
        }


def _new_profile(
    cls: type["A0Profile"],
    *,
    platform: str | None = None,
    chrome_version: str = _WIRE_CHROME_VERSION,
    locale: str | None = None,
    screen: tuple[int, int] | None = None,
    origin: str = "https://id.xiapibuy.com",
    app_key: str = "Search.PC",
    scene: str = "crawler_item",
    seed: int | None = None,
) -> "A0Profile":
    rng = random.Random(seed) if seed is not None else random.Random()
    if platform is None:
        platform = rng.choices(("macOS", "Windows", "Linux"),
                               weights=(5, 4, 1), k=1)[0]
    if platform not in _PLATFORMS:
        raise ValueError("不支持的 platform: " + repr(platform))
    data = _PLATFORMS[platform]

    if locale is None:
        language, languages, timezone, hour_cycle = rng.choice(_LOCALES)
    else:
        locale_matches = [item for item in _LOCALES if item[0] == locale]
        if not locale_matches:
            raise ValueError("不支持的 locale: " + repr(locale))
        language, languages, timezone, hour_cycle = rng.choice(locale_matches)

    if screen is not None:
        if len(screen) != 2 or screen[0] <= 0 or screen[1] <= 0:
            raise ValueError("screen 必须是 (width, height)")
        fixed_screen = (int(screen[0]), int(screen[1]))
    else:
        fixed_screen = None

    def make() -> "A0Profile":
        if fixed_screen is None:
            sw, sh, dpr = rng.choice(data["screens"])
        else:
            sw, sh = fixed_screen
            dpr = 2.0 if platform == "macOS" else 1.0

        avail_h = max(600, sh - rng.choice(data["avail_gaps"]))
        widths = [w for w in _WINDOW_WIDTHS if w <= sw] or [sw]
        heights = [h for h in _WINDOW_HEIGHTS if h <= avail_h] or [avail_h]
        outer_w = rng.choice(widths)
        outer_h = rng.choice(heights)
        inner_h = max(480, outer_h - rng.choice(_CHROME_UI_HEIGHTS))
        screen_x = rng.randint(0, max(0, sw - outer_w))
        screen_y = rng.randint(0, max(0, avail_h - outer_h))

        vendor, renderer = rng.choice(data["gpus"])
        major = str(chrome_version).split(".")[0]
        ua = data["ua_template"].format(major=major)
        platform_version = rng.choice(data["platform_versions"])
        memory = rng.choice(data["memories"])
        cpus = rng.choice(data["cpus"])

        touch = dict(data["touch"])
        max_touch_points = data["max_touch_points"]
        if platform != "macOS" and rng.random() < 0.2:
            max_touch_points = rng.choice((2, 5, 10))
            touch.update(
                touch_score=max_touch_points,
                positive_max_touch_points=True,
                coarse_pointer=True,
            )

        charging = rng.random() < 0.7
        battery = {
            "charging": charging,
            "chargingTime": 0 if charging else None,
            "dischargingTime": None if charging else rng.randint(3600, 21600),
            "level": 1 if charging else rng.choice((0.91, 0.78, 0.64, 0.47, 0.32)),
            "onchargingchange": None,
            "onchargingtimechange": None,
            "ondischargingtimechange": None,
            "onlevelchange": None,
        }

        network_type, downlink, rtt = rng.choice(_NETWORKS).split(";")
        storage_bytes = rng.choice((5368709120, 10737418240, 21474836480))

        return cls(
            origin=origin,
            app_key=app_key,
            scene=scene,
            ua=ua,
            browser_name="Chrome",
            ua_full_version=chrome_version,
            ua_platform=data["ua_platform"],
            ua_platform_version=platform_version,
            ua_architecture=data["architecture"],
            ua_bitness=data["bitness"],
            ua_mobile=False,
            ua_model="",
            brands=(
                ("Chromium", major, chrome_version),
                ("Google Chrome", major, chrome_version),
                ("Not(A:Brand", "24", "24.0.0.0"),
            ),
            platform=data["platform"],
            platform_name=data["platform_name"],
            vendor="Google Inc.",
            language=language,
            languages=languages,
            hardware_concurrency=cpus,
            device_memory=memory,
            max_touch_points=max_touch_points,
            screen_width=sw,
            screen_height=sh,
            avail_width=sw,
            avail_height=avail_h,
            color_depth=24,
            pixel_depth=24,
            inner_width=outer_w,
            inner_height=inner_h,
            outer_width=outer_w,
            outer_height=outer_h,
            screen_x=screen_x,
            screen_y=screen_y,
            dpr=dpr,
            timezone=timezone,
            hour_cycle=hour_cycle,
            webgl_vendor=vendor,
            webgl_renderer=renderer,
            battery=battery,
            network_type=network_type,
            network_downlink=int(downlink),
            network_rtt=int(rtt),
            storage_bytes=storage_bytes,
            storage_limit=1073741824,
            **touch,
        )

    return make()


@dataclass
class A0Environment:
    key: int
    base: dict[int, bytes]
    values: dict[int, tuple[bytes, ...]]


PROFILE = A0Profile()


def get_profile(random_fingerprint: bool = False, **overrides: Any) -> A0Profile:
    """返回本次流程使用的设备指纹。

    random_fingerprint=False 时返回配置指纹 PROFILE；
    True 时生成一套新指纹，未指定 locale 时按 origin 匹配地区语言/时区（回退 PROFILE），其余硬件环境随机。
    一次流程只调用一次，然后把返回值传给后续所有步骤。
    """
    if not random_fingerprint:
        return PROFILE
    origin = overrides.get("origin") or PROFILE.origin
    matched_locale = locale_for_origin(origin) or PROFILE.language
    options: dict[str, Any] = {
        "origin": origin,
        "app_key": PROFILE.app_key,
        "scene": PROFILE.scene,
        "locale": matched_locale,
    }
    options.update(overrides)
    return A0Profile.get_new(**options)


def get_env(profile: A0Profile | None = None) -> A0Environment:
    """按指定设备指纹生成 a0 环境；未传时使用配置指纹 PROFILE。"""
    p = profile or PROFILE
    values: dict[int, tuple[bytes, ...]] = {
        tag: tuple(bytes.fromhex(h) for h in items)
        for tag, items in _CAPTURED_HEX.items()
    }

    def put(tag: int, value: str | bytes) -> None:
        raw = value.encode() if isinstance(value, str) else value
        if tag in PLAIN_TAGS:
            raw = bytes(b ^ ENV_KEY for b in raw)
        values[tag] = (raw,)

    def put_suffix(tag: int, value: str | bytes) -> None:
        raw = value.encode() if isinstance(value, str) else value
        if tag in _KEEP_SUFFIX2:
            raw += values[tag][0][-2:]
        put(tag, raw)

    # UA / UA-CH
    put_suffix(0x03ED, p.ua)
    put(0x0869, p.ua)
    put(0x0882, p.app_version)
    put(0x0488, p.brands_string())
    put(0x0489, _j(p.ua_ch()))

    # navigator
    put_suffix(0x07DD, p.platform)
    put(0x0828, p.platform)
    put(0x0472, p.platform_name)
    put(0x0814, p.browser_name)
    put_suffix(0x0816, p.browser_name)
    put(0x0827, p.browser_name)
    put(0x0813, p.language)
    put_suffix(0x0835, p.language)
    put(0x047F, f"{p.timezone};{p.language};{p.calendar};{p.numbering_system};{p.hour_cycle}")
    put(0x0491, p.plugin_string())

    # screen / window / touch / iframe
    put(0x080B, _j(p.screen()))
    put(0x04A5, _j(p.window()))
    put(0x04A6, _j(p.touch()))
    put(0x04A0, _j(p.iframe()))

    # WebGL / PDF / 页面
    put_suffix(0x07F6, p.webgl_renderer)
    put(0x0496, ";".join(p.pdf_viewers))
    put_suffix(0x03F3, p.app_key)
    put_suffix(0x03F4, p.scene)
    put(0x0830, p.origin)

    # 能力 / 网络 / 自动化检测
    put(0x049A, _j(p.automation))
    put(0x0810, _j(p.battery))
    put(0x0821, f"{p.network_type};{p.network_downlink};{p.network_rtt}")
    put(0x0492, f"storage:{p.storage_bytes};limit:{p.storage_limit}")

    return A0Environment(key=ENV_KEY, base=dict(BASE), values=values)


def dump_readable() -> None:
    env = get_env()
    for tag in sorted(env.values):
        for index, raw in enumerate(env.values[tag]):
            try:
                text = raw.decode()
                if any(not c.isprintable() and c not in "\r\n\t" for c in text):
                    text = raw.hex()
            except UnicodeDecodeError:
                text = raw.hex()
            print(f"0x{tag:04X}[{index}] len={len(raw)} {text!r}")


# 抓包基线；未在 A0Profile 中映射的探测项保持这里不变。
_CAPTURED_HEX: dict[int, tuple[str, ...]] = {
    0x03ED: ('4d6f7a696c6c612f352e3020284d6163696e746f73683b20496e74656c204d6163204f5320582031305f31355f3729204170706c655765624b69742f3533372e333620284b48544d4c2c206c696b65204765636b6f29204368726f6d652f3135352e302e302e30205361666172692f3533372e33366872',),
    0x03EF: ('5b5d',),
    0x03F3: ('5365617263682e50436762',),
    0x03F4: ('637261776c65725f6974656d797a',),
    0x03F5: ('33',),
    0x03F7: ('39393977',),
    0x03FB: ('6878',),
    0x03FC: ('6472',),
    0x03FD: ('7362',),
    0x03FF: ('3939397f',),
    0x0403: ('0000000000000000',),
    0x0456: ('6e756c6c',),
    0x046B: ('',),
    0x046D: ('',),
    0x0470: ('',),
    0x0471: ('',),
    0x0472: ('6d61634f53',),
    0x0474: ('',),
    0x047B: ('66756e6374696f6e206765742829207b205b6e617469766520636f64655d207d',),
    0x047C: ('66756e6374696f6e206765742829207b205b6e617469766520636f64655d207d',),
    0x047F: ('417369612f5368616e676861693b7a682d434e3b677265676f72793b6c61746e3b683233',),
    0x0480: ('323430',),
    0x0482: ('74696d656f7574',),
    0x0483: ('6f67673a70726f6261626c793b6d7065673a70726f6261626c793b786d34613a6d617962653b6161633a70726f6261626c793b6d7034613a70726f6261626c793b784d70656755726c3a6d61796265',),
    0x0484: ('313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131',),
    0x0485: ('38633166666333373933343130613839393930306165636238653364303630396435633437636530',),
    0x0486: ('6e6f5f61646170746572',),
    0x0487: ('6e6f5f61646170746572',),
    0x0488: ('623a4368726f6d69756d2f3135352c476f6f676c65204368726f6d652f3135352c4e6f7428413a4272616e642f32347c663a4368726f6d69756d2f3135352e302e383035392e38352c476f6f676c65204368726f6d652f3135352e302e383035392e38352c4e6f7428413a4272616e642f32342e302e302e30',),
    0x0489: ('7b226d6f62696c65223a66616c73652c226d6f64656c223a22222c22706c6174666f726d223a226d61634f53222c22706c6174666f726d56657273696f6e223a2232362e362e32222c22617263686974656374757265223a2261726d222c226269746e657373223a223634222c22776f773634223a66616c73652c22756146756c6c56657273696f6e223a223135352e302e383035392e3835222c22666f726d466163746f7273223a5b224465736b746f70225d2c2274696d656f7574223a66616c73657d',),
    0x048A: ('77623a637c6373733a303030307c6a733a313131307c77696e3a3131317c6d3a2d312e343231343438387c646f633a31',),
    0x048B: ('6373692c206c6f616454696d65732c2072756e74696d652c206170707c62616452756e74696d653a313b686967684964783a30',),
    0x048C: ('32302d3231', '3135392d313630'),
    0x048D: ('68653a313b7072743a303b73703a3231',),
    0x048E: ('5b22584d4c48747470526571756573742e6f70656e222c22584d4c48747470526571756573742e73656e64222c226665746368225d',),
    0x048F: ('4379636c6963205f5f70726f746f5f5f2076616c7565',),
    0x0490: ('5b2266657463683a736f75726365225d',),
    0x0491: ('76643a476f6f676c6520496e632e3b61633a4d6f7a696c6c613b61763a352e3020284d6163696e746f73683b203b7064663a313b6a6176613a303b6f6e3a313b6c6c3a323b6d743a323b6269643a78',),
    0x0492: ('73746f726167653a31303733373431383234303b6c696d69743a31303733373431383234',),
    0x0494: ('6e6f6e65',),
    0x0496: ('4368726f6d6520504446205669657765723b4368726f6d69756d20504446205669657765723b4d6963726f736f6674204564676520504446205669657765723b504446205669657765723b5765624b6974206275696c742d696e20504446',),
    0x0497: ('312c312c312c312c31',),
    0x0498: ('6461726b3a303b726d3a303b66633a313b69633a313b70633a313b70663a313b68633a313b737267623a303b70333a31',),
    0x0499: ('7b22737461747573223a226e6f5f6e617669676174696f6e227d', '7b22737461747573223a226e6f5f6e617669676174696f6e227d'),
    0x049A: ('7b2263797072657373223a66616c73652c22706c6179777269676874496e697453637269707473223a66616c73652c22706c6179777269676874536e617073686f7453747265616d6572223a66616c73652c2267656e65726963496e697453637269707473223a66616c73652c22706572706c65786974794167656e74223a66616c73652c22636c617564654167656e74223a66616c73652c22636f6465784f7665726c6179223a66616c73652c226f706572614f70657261746f72223a66616c73652c22636f646578436f6d6d656e7473223a66616c73657d',),
    0x049B: ('7b226f776e537263646f63536574746572223a66616c73652c226368696c644973546f7057696e646f77223a66616c73652c2264656661756c74566965774d69736d61746368223a66616c73652c22737263646f6341737369676e6d656e745468726f7773223a66616c73652c22756e6578706563746564526f6f7448746d6c223a747275657d',),
    0x049C: ('7b226f776e557365724167656e74476574746572223a66616c73652c226f776e506c6174666f726d476574746572223a66616c73652c22756e646566696e65645765626472697665725769746844657363726970746f72223a66616c73652c226e6176696761746f7250726f746f747970654d69736d61746368223a66616c73652c226f776e476574746572223a66616c73652c226f776e4e6f6e46756e6374696f6e56616c7565223a66616c73652c2270726f746f747970654e6f6e46756e6374696f6e56616c7565223a66616c73657d',),
    0x049D: ('7b2272656665727265724765747465724e6f6e4e6174697665223a66616c73652c22636f6f6b69654765747465724e6f6e4e6174697665223a66616c73652c226f776e436f6f6b69654163636573736f724e6f6e4e6174697665223a66616c73657d',),
    0x049E: ('7b227065726d697373696f6e7351756572794e6f6e4e6174697665223a66616c73652c22676574557365724d65646961426f756e64223a66616c73652c2267657442617474657279426f756e64223a66616c73652c2274696d657a6f6e654f66667365744e6f6e4e6174697665223a66616c73652c226461746554696d65466f726d61744e6f6e4e6174697665223a66616c73652c2277696e646f774f70656e4e6f6e4e6174697665223a66616c73652c22626f756e64696e67436c69656e74526563744e6f6e4e6174697665223a66616c73652c22636c69656e7452656374734e6f6e4e6174697665223a66616c73652c22617474616368536861646f774e6f6e4e6174697665223a66616c73652c226576656e745461726765744164644576656e744c697374656e65724e6f6e4e6174697665223a66616c73652c22656c656d656e744164644576656e744c697374656e65724e6f6e4e6174697665223a66616c73652c22637265617465456c656d656e744e6f6e4e6174697665223a66616c73657d',),
    0x049F: ('7b226368726f6d65447269766572436f6f6b6965223a66616c73652c2272656c6174697665536f7572636555726c223a66616c73652c227075707065746565724d6f7573655374796c65223a66616c73652c22696672616d655265674578704d61726b6572223a66616c73657d',),
    0x04A0: ('7b22696672616d65506c6174666f726d223a224d6163496e74656c222c22696672616d6556656e646f72223a22476f6f676c6520496e632e222c22696672616d654465766963654d656d6f7279223a33322c22696672616d654861726477617265436f6e63757272656e6379223a31302c22696672616d65556144617461506c6174666f726d223a226d61634f53222c22696672616d655561446174614d6f62696c65223a307d',),
    0x04A1: ('00',),
    0x04A2: ('7b2268696464656e4d6f757365446f776e223a302c2268696464656e4d6f7573655570223a307d',),
    0x04A5: ('7b2273637265656e59223a3131312c2273637265656e58223a323035332c22646576696365506978656c526174696f223a322c22706978656c4465707468223a32342c22636f6c6f724465707468223a32342c22617661696c5769647468223a313932302c22617661696c486569676874223a313035302c2273637265656e5769647468223a313932302c2273637265656e486569676874223a313038302c226f757465725769647468223a313230302c226f75746572486569676874223a3936332c22696e6e65725769647468223a313230302c22696e6e6572486569676874223a3837362c227363726f6c6c58223a302c2270616765584f6666736574223a302c227363726f6c6c59223a302c2270616765594f6666736574223a307d',),
    0x04A6: ('7b22746f75636853636f7265223a322c226f6e746f7563687374617274223a66616c73652c22706f7369746976654d6178546f756368506f696e7473223a66616c73652c22636f61727365506f696e746572223a747275652c22616e79506f696e7465724e6f6e65223a747275652c22616e79486f7665724e6f6e65223a747275652c22646973706c617946756c6c73637265656e223a747275652c22646973706c61795374616e64616c6f6e65223a747275652c22646973706c61794d696e696d616c5569223a747275652c22646973706c617942726f77736572223a747275657d',),
    0x04A7: ('7b226368726f6d65223a747275652c22617070223a747275652c22637369223a747275652c2272756e74696d65223a747275652c226c6f616454696d6573223a747275652c2277656273746f7265223a66616c73652c2262656e63686d61726b696e67223a66616c73652c2273656e64223a66616c73652c22657874656e73696f6e223a66616c73652c22617070436f6e7374727563746f72536f757263654c656e677468223a33352c22637369436f6e7374727563746f72536f757263654c656e677468223a33372c2272756e74696d65436f6e7374727563746f72536f757263654c656e677468223a33352c226c6f616454696d6573436f6e7374727563746f72536f757263654c656e677468223a33372c2272756e74696d65496450726573656e74223a66616c73652c2273656e644d65737361676550726f746f74797065547275746879223a66616c73652c226368726f6d654964656e746974794d69736d61746368223a66616c73657d',),
    0x04A8: ('7b226368726f6d65457874656e73696f6e536372697074223a66616c73652c2266697265666f78457874656e73696f6e536372697074223a66616c73652c226368726f6d65457874656e73696f6e4c696e6b223a66616c73652c2266697265666f78457874656e73696f6e4c696e6b223a66616c73652c226368726f6d65457874656e73696f6e496672616d65223a66616c73652c2266697265666f78457874656e73696f6e496672616d65223a66616c73657d',),
    0x04A9: ('7b22676574496d61676544617461223a7b2263616c6c73223a302c226265666f72654669727374496e707574223a302c22647572696e6744726167223a302c2273796e635468726f7773223a307d2c22746f4461746155524c223a7b2263616c6c73223a302c226265666f72654669727374496e707574223a302c22647572696e6744726167223a302c2273796e635468726f7773223a307d2c22746f426c6f62223a7b2263616c6c73223a302c226265666f72654669727374496e707574223a302c22647572696e6744726167223a302c2273796e635468726f7773223a307d7d',),
    0x04AA: ('7b226461746554696d65537472696e67223a66616c73652c22776972656c65737344656976636573223a66616c73652c226d6f62696c654e6574776f726b48617368223a66616c73652c22726e64223a66616c73652c2276223a66616c73652c22726d6c223a66616c73652c226c6e223a66616c73657d',),
    0x04AB: ('7b226572726f72537461636b44657363726970746f72223a226e61222c226572726f724b65794f72646572223a22736d2f736d222c2266756e6374696f6e4b65794f72646572223a226c6e7075222c2270726f70657274794b6579546f5072696d6974697665436f756e74223a322c2272656c6174696f6e616c546f5072696d6974697665436f756e74223a322c227265674578704c6173744d617463685368617065223a2231303130227d',),
    0x04AC: ('7b2271756f74614c6f67324275636b6574223a33332c2275736167654c6f67324275636b6574223a302c22706572736973746564223a66616c73657d',),
    0x04B0: ('41637469766554657874',),
    0x04B2: ('00000000',),
    0x04B3: ('7b2261637475616c426f756e64696e67426f78417363656e744672616374696f6e616c223a66616c73652c2261637475616c426f756e64696e67426f7844657363656e744672616374696f6e616c223a66616c73652c2261637475616c426f756e64696e67426f784c6566744672616374696f6e616c223a66616c73652c2261637475616c426f756e64696e67426f7852696768744672616374696f6e616c223a66616c73652c22666f6e74426f756e64696e67426f78417363656e744672616374696f6e616c223a66616c73652c22666f6e74426f756e64696e67426f7844657363656e744672616374696f6e616c223a66616c73657d',),
    0x04B4: ('7b22676574496d61676544617461223a7b2263616c6c73223a302c226265666f72654669727374496e707574223a302c22647572696e6744726167223a302c2273796e635468726f7773223a307d2c22746f4461746155524c223a7b2263616c6c73223a302c226265666f72654669727374496e707574223a302c22647572696e6744726167223a302c2273796e635468726f7773223a307d2c22746f426c6f62223a7b2263616c6c73223a302c226265666f72654669727374496e707574223a302c22647572696e6744726167223a302c2273796e635468726f7773223a307d7d',),
    0x07D0: ('39',),
    0x07D1: ('5b5d',),
    0x07D4: ('00',),
    0x07D5: ('00',),
    0x07D6: ('39',),
    0x07DA: ('',),
    0x07DD: ('4d6163496e74656c7867',),
    0x07DF: ('5b5d',),
    0x07E0: ('38',),
    0x07E2: ('01',),
    0x07E4: ('5b5d',),
    0x07E5: ('39',),
    0x07E9: ('ff',),
    0x07EA: ('5b2236616332343435633663333164306632313661393365343135653666356131663266353762663232225d', '5b2236616332343435633663333164306632313661393365343135653666356131663266353762663232222c2236616332343435633663333164306632313661393365343135653666356131663266353762663232225d'),
    0x07EB: ('01',),
    0x07EC: ('6f67674f7075733a70726f6261626c793b6d70343a70726f6261626c793b7765626d3a70726f6261626c79',),
    0x07ED: ('0000007e',),
    0x07EE: ('03',),
    0x07F3: ('ff',),
    0x07F4: ('02',),
    0x07F6: ('414e474c4520284170706c652c20414e474c45204d6574616c2052656e64657265723a204170706c65204d312050726f2c20556e7370656369666965642056657273696f6e29746b',),
    0x07F7: ('00000048',),
    0x07F8: ('00000000',),
    0x07F9: ('3939',),
    0x07FC: ('39',),
    0x07FD: ('0000003d',),
    0x07FF: ('00000046',),
    0x0801: ('5b5d',),
    0x0805: ('73657454696d656f7574',),
    0x0808: ('39f1',),
    0x080A: ('01',),
    0x080B: ('7b227769647468223a313932302c22686569676874223a313038302c22636f6c6f724465707468223a32342c22706978656c4465707468223a32342c22617661696c5769647468223a313932302c22617661696c486569676874223a313035307d',),
    0x080C: ('5b5d',),
    0x080E: ('00000048',),
    0x0810: ('7b226368617267696e67223a747275652c226368617267696e6754696d65223a302c226469736368617267696e6754696d65223a6e756c6c2c226c6576656c223a312c226f6e6368617267696e676368616e6765223a6e756c6c2c226f6e6368617267696e6774696d656368616e6765223a6e756c6c2c226f6e6469736368617267696e6774696d656368616e6765223a6e756c6c2c226f6e6c6576656c6368616e6765223a6e756c6c7d',),
    0x0812: ('39396d68',),
    0x0813: ('7a682d434e',),
    0x0814: ('4368726f6d65',),
    0x0815: ('5b5d',),
    0x0816: ('4368726f6d657770',),
    0x0818: ('00',),
    0x0819: ('00000010',),
    0x081B: ('5b5d',),
    0x0820: ('0000000000000000',),
    0x0821: ('34673b31303b323530',),
    0x0822: ('5e5c4d7556575e6d56525c57175e5c4d6e5c5b6d56525c5719494b56494a195c54494d40',),
    0x0825: ('38',),
    0x0826: ('33',),
    0x0827: ('4368726f6d65',),
    0x0828: ('4d6163496e74656c',),
    0x082A: ('5b32355d', '5b32352c355d'),
    0x082C: ('7b2232303130223a226c6f636174696f6e20696e207869617069627579222c2232303932223a2272756e74696d655f74616d7065725f736f757263653a5b5b5c2266657463685c222c5c225c225d5d222c227a69223a2276227d',),
    0x082D: ('02',),
    0x0830: ('68747470733a2f2f69642e78696170696275792e636f6d',),
    0x0831: ('393939d4',),
    0x0832: ('01',),
    0x0833: ('5b5d',),
    0x0834: ('01',),
    0x0835: ('7a682d434e686a',),
    0x0836: ('00000014',),
    0x0837: ('36616332343435633663333164306632313661393365343135653666356131663266353762663232626e', '36616332343435633663333164306632313661393365343135653666356131663266353762663232626e'),
    0x0839: ('a1',),
    0x083A: ('0000000000000000',),
    0x083B: ('',),
    0x083E: ('00000062',),
    0x0842: ('01',),
    0x0843: ('38',),
    0x0846: ('00',),
    0x0847: ('00000000', '00000000'),
    0x0848: ('0000003b',),
    0x0849: ('66756e6374696f6e206765742069734163746976652829207b205b6e617469766520636f64655d207d',),
    0x084B: ('',),
    0x084C: ('00000020',),
    0x0850: ('5b5d',),
    0x0852: ('0000000000000000',),
    0x0856: ('',),
    0x0857: ('00',),
    0x085A: ('02',),
    0x085B: ('00000029',),
    0x085E: ('21',),
    0x0860: ('0000002b',),
    0x0862: ('01',),
    0x0864: ('225b5b3235352c32302c3134372c3235355d2c5b3132332c3130342c3233382c3235355d2c5b33322c3137382c3137302c3235355d2c5b3231382c3136352c33322c3235355d2c5b3133392c36392c31392c3235355d2c5b37352c302c3133302c3235355d5d22', '225b5b3235352c32302c3134372c3235355d2c5b3132332c3130342c3233382c3235355d2c5b33322c3137382c3137302c3235355d2c5b3231382c3136352c33322c3235355d2c5b3133392c36392c31392c3235355d2c5b37352c302c3133302c3235355d5d22'),
    0x0866: ('0000005a',),
    0x0869: ('4d6f7a696c6c612f352e3020284d6163696e746f73683b20496e74656c204d6163204f5320582031305f31355f3729204170706c655765624b69742f3533372e333620284b48544d4c2c206c696b65204765636b6f29204368726f6d652f3135352e302e302e30205361666172692f3533372e3336',),
    0x086C: ('00',),
    0x086E: ('73657454696d656f7574',),
    0x086F: ('38',),
    0x0870: ('3939',),
    0x0871: ('00',),
    0x0873: ('38',),
    0x0874: ('04',),
    0x0875: ('00000000',),
    0x0877: ('39',),
    0x0879: ('00',),
    0x087A: ('5b5d',),
    0x087B: ('01',),
    0x087C: ('19',),
    0x087D: ('39',),
    0x087E: ('01',),
    0x0880: ('7b22696e666f223a22222c22696e646578223a302c22746f74616c223a302c22637263223a302c226662223a2276227d',),
    0x0882: ('352e3020284d6163696e746f73683b20496e74656c204d6163204f5320582031305f31355f3729204170706c655765624b69742f3533372e333620284b48544d4c2c206c696b65204765636b6f29204368726f6d652f3135352e302e302e30205361666172692f3533372e3336',),
    0x0886: ('0000005f',),
    0x0888: ('00000000',),
    0x0889: ('02',),
    0x088B: ('5b5d',),
    0x088C: ('97',),
    0x088D: ('7b7d',),
    0x088E: ('39',),
    0x0892: ('00',),
    0x0894: ('3c',),
    0x0895: ('02',),
}


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="a0 环境值")
    parser.add_argument("--dump", action="store_true", help="打印所有 tag 的可读值")
    parser.add_argument("--new", action="store_true", help="生成一套新的浏览器指纹")
    parser.add_argument("--seed", type=int, default=None, help="固定随机种子，便于复现")
    parser.add_argument("--platform", choices=sorted(_PLATFORMS), default=None,
                        help="指定平台；默认随机")
    parser.add_argument("--chrome", default=_WIRE_CHROME_VERSION,
                        help="Chrome 完整版本，默认与 HTTP 指纹一致")
    parser.add_argument("--locale", default=None,
                        help="指定语言，如 zh-CN / en-US；默认继承 PROFILE")
    parser.add_argument("--width", type=int, default=None, help="屏幕宽度")
    parser.add_argument("--height", type=int, default=None, help="屏幕高度")
    args = parser.parse_args()

    if args.new:
        if (args.width is None) != (args.height is None):
            parser.error("--width 和 --height 必须同时给出")
        screen = (args.width, args.height) if args.width is not None else None
        profile = get_profile(
            True,
            platform=args.platform,
            chrome_version=args.chrome,
            locale=args.locale or PROFILE.language,
            screen=screen,
            seed=args.seed,
        )
        print(f"platform={profile.platform_name} chrome={profile.ua_full_version}")
        print(f"ua={profile.ua}")
        print(f"screen={profile.screen_width}x{profile.screen_height} "
              f"avail={profile.avail_width}x{profile.avail_height} dpr={profile.dpr}")
        print(f"window inner={profile.inner_width}x{profile.inner_height} "
              f"outer={profile.outer_width}x{profile.outer_height} "
              f"pos=({profile.screen_x},{profile.screen_y})")
        print(f"locale={profile.language} languages={profile.languages} "
              f"tz={profile.timezone}")
        print(f"cpu={profile.hardware_concurrency} mem={profile.device_memory} "
              f"touch={profile.max_touch_points}")
        print(f"webgl={profile.webgl_renderer}")
        print(f"accept-language={profile.accept_language}")
        env = get_env(profile)
    elif args.dump:
        dump_readable()
        raise SystemExit(0)
    else:
        env = get_env()
    print(f"key={env.key} tags={len(env.values)}")
    for tag in (0x03ED, 0x0869, 0x0488, 0x0489, 0x080B, 0x04A5,
                0x047F, 0x0491, 0x04A0):
        print(f"0x{tag:04X}: {env.values[tag][0].decode('utf-8', 'replace')}")
