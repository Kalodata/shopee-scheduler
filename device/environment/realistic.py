"""面向生产注册与请求链路的反聚类与真实设备动态化支持。

解决默认合成设备克隆抓包测试机个人痕迹（clash.meta、fcitx5、zh-rCN、adb、-dirty 内核、
Hook 注入 SO、ShadowHook/ByteHook RWX 内存段、114 DNS、固定时间戳）
以及跨设备多维字段静态一致的问题，同时保持 Android/Pixel 6 硬件与时间线物理自洽。
"""

from __future__ import annotations

import hashlib
import json
import random
import re

from device.apps.registry import (
    COMMON_ARM64_LIBS_LEGACY,
    NATIVE_LIBS_BR_6500,
    NATIVE_LIBS_ID_6500,
    NATIVE_LIBS_TH_VN_6500,
    NATIVE_LIBS_TW_6500,
    COMMON_ARM64_LIBS_6500,
)
from device.environment.layout import (
    REGION_WIFI_DNS,
    generate_frame_times_ns,
    generate_sensor_samples,
)
from service.models.app.device.RegionProfileModel import RegionProfile
from service.models.app.device.report.packages import InstalledPackage
from service.models.app.device.report.report_model import DeviceReport

# 以下各地区合法 SO 池与通用 SO 池统一派生自 device.apps.registry
CLEAN_SHOPEE_INJECTSO: tuple[str, ...] = COMMON_ARM64_LIBS_LEGACY

HOOK_RWX_PREFIXES = ("[anon:bytehook", "[anon:shadowhook", "[anon:dobby")

# 需清除的抓包测试机调试/翻墙包名
DEBUG_PACKAGE_NAMES = frozenset({
    "com.github.metacubex.clash.meta",
    "com.reqable.android",
    "app.greyshirts.sslcapture",
    "com.guoshi.httpcanary",
    "com.charlesproxy.companion",
})

# 目标地区真实手机 Locale / Resource Config / 时区分布（主语言 + 少量本地英文系统 + 地区真实多时区）
REGION_LOCALE_CHOICES: dict[str, tuple[tuple[str, str, str, int], ...]] = {
    "th": (
        ("th-TH", "th-rTH", "Asia/Bangkok", 85),
        ("en-US", "en-rUS", "Asia/Bangkok", 15),
    ),
    "tw": (
        ("zh-TW", "zh-rTW", "Asia/Taipei", 100),
    ),
    "br": (
        ("pt-BR", "pt-rBR", "America/Sao_Paulo", 75),
        ("pt-BR", "pt-rBR", "America/Fortaleza", 12),
        ("pt-BR", "pt-rBR", "America/Bahia", 8),
        ("pt-BR", "pt-rBR", "America/Manaus", 5),
    ),
    "vn": (
        ("vi-VN", "vi-rVN", "Asia/Ho_Chi_Minh", 90),
        ("en-US", "en-rUS", "Asia/Ho_Chi_Minh", 10),
    ),
    "id": (
        ("id-ID", "in-rID", "Asia/Jakarta", 75),
        ("id-ID", "in-rID", "Asia/Makassar", 15),
        ("en-US", "en-rUS", "Asia/Jakarta", 10),
    ),
}

# 各地区蜂窝网络制式权重（已插 SIM 卡正常驻网；依据 2025-2026 各国 5G 渗透率分化）
REGION_CELLULAR_NETWORK_TYPES: dict[str, tuple[tuple[str, int], ...]] = {
    "tw": (("LTE", 34), ("LTE_CA", 22), ("NR", 28), ("NR_NSA", 16)),
    "th": (("LTE", 36), ("LTE_CA", 22), ("NR", 26), ("NR_NSA", 16)),
    "br": (("LTE", 50), ("LTE_CA", 28), ("NR", 12), ("NR_NSA", 10)),
    "vn": (("LTE", 52), ("LTE_CA", 28), ("NR", 11), ("NR_NSA", 9)),
    "id": (("LTE", 54), ("LTE_CA", 28), ("NR", 10), ("NR_NSA", 8)),
}
CELLULAR_NETWORK_TYPES: tuple[tuple[str, int], ...] = (
    ("LTE", 44),
    ("LTE_CA", 26),
    ("NR", 20),
    ("NR_NSA", 10),
)
# 仅支持 4G LTE 基带的 SoC 前缀（绝对不可上报 5G NR / NR_NSA）
_FOUR_G_ONLY_SOCS: tuple[str, ...] = ("SM6225", "MT6789", "MT6785", "SM6115", "MT6769", "MT6768")

_REGION_FALLBACK_ACCEPT_LANGUAGE: dict[str, str] = {
    "th": "th-TH,th;q=0.9,en-US;q=0.8",
    "zh-Hant": "zh-TW,zh;q=0.9,en-US;q=0.8",
    "tw": "zh-TW,zh;q=0.9,en-US;q=0.8",
    "pt-BR": "pt-BR,pt;q=0.9,en-US;q=0.8",
    "br": "pt-BR,pt;q=0.9,en-US;q=0.8",
    "vi": "vi-VN,vi;q=0.9,en-US;q=0.8",
    "vn": "vi-VN,vi;q=0.9,en-US;q=0.8",
    "id": "id-ID,id;q=0.9,en-US;q=0.8",
}

# 与 Android Configuration locale 对应的内置显示名称（清除测试机“内置屏幕”中文残余）
LOCALE_DISPLAY_NAMES: dict[str, str] = {
    "th-rTH": "หน้าจอในตัว",
    "en-rUS": "Built-in Screen",
    "zh-rTW": "內建螢幕",
    "pt-rBR": "Tela integrada",
    "vi-rVN": "Màn hình tích hợp",
    "in-rID": "Layar bawaan",
}

# 按地区 APK 合法 arm64 SO 池（由 device.apps.registry 集中托管）
TH_APP_NATIVE_LIBS: tuple[str, ...] = COMMON_ARM64_LIBS_6500

REGION_APP_NATIVE_LIBS: dict[str, tuple[str, ...]] = {
    "tw": NATIVE_LIBS_TW_6500,
    "th": NATIVE_LIBS_TH_VN_6500,
    "vn": NATIVE_LIBS_TH_VN_6500,
    "id": NATIVE_LIBS_ID_6500,
    "br": NATIVE_LIBS_BR_6500,
}


def accept_language_header(locale_str: str | None, region_code: str | None = None) -> str:
    """按设备当前 Locale 与站点地区构造一致的 HTTP Accept-Language 请求头。"""
    loc = (locale_str or "").strip()
    if loc.startswith("th"):
        return "th-TH,th;q=0.9,en-US;q=0.8"
    if loc in ("zh-TW", "zh-Hant") or loc.startswith("zh-TW"):
        return "zh-TW,zh;q=0.9,en-US;q=0.8"
    if loc.startswith("pt"):
        return "pt-BR,pt;q=0.9,en-US;q=0.8"
    if loc.startswith("vi"):
        return "vi-VN,vi;q=0.9,en-US;q=0.8"
    if loc.startswith("id") or loc.startswith("in"):
        return "id-ID,id;q=0.9,en-US;q=0.8"
    if loc.startswith("en"):
        return "en-US,en;q=0.9"
    if region_code and region_code.lower() in _REGION_FALLBACK_ACCEPT_LANGUAGE:
        return _REGION_FALLBACK_ACCEPT_LANGUAGE[region_code.lower()]
    return "en-US,en;q=0.9"

# 高频用户包真实版本号阶梯池：(version_code, version_name, weight)，防止跨设备 100% 静态同版本聚类
_APP_VERSION_VARIANTS: dict[str, tuple[tuple[int, str, int], ...]] = {
    "com.google.android.youtube": (
        (1551392896, "20.11.39", 36),
        (1550842112, "20.08.37", 28),
        (1549110400, "19.47.53", 22),
        (1547205120, "19.39.36", 14),
    ),
    "com.whatsapp": (
        (250774000, "2.25.7.74", 38),
        (250581000, "2.25.5.81", 30),
        (250378000, "2.25.3.78", 20),
        (242577000, "2.24.25.77", 12),
    ),
    "com.instagram.android": (
        (371000010, "371.0.0.40.88", 35),
        (368000014, "368.0.0.44.96", 30),
        (364000008, "364.0.0.35.91", 22),
        (359000006, "359.0.0.51.89", 13),
    ),
    "com.facebook.katana": (
        (504000100, "504.0.0.10.100", 36),
        (501000112, "501.0.0.42.104", 30),
        (497000095, "497.0.0.38.98", 22),
        (491000080, "491.0.0.29.85", 12),
    ),
    "com.facebook.orca": (
        (502000100, "502.0.0.10.110", 38),
        (498000084, "498.0.0.31.102", 32),
        (493000072, "493.0.0.24.94", 30),
    ),
    "jp.naver.line.android": (
        (15020010, "15.2.0", 36),
        (15010022, "15.1.2", 34),
        (14210018, "14.21.1", 30),
    ),
    "com.grabtaxi.passenger": (
        (53470000, "5.347.0", 36),
        (53420000, "5.342.0", 34),
        (53360000, "5.336.0", 30),
    ),
    "com.zing.zalo": (
        (250201000, "25.02.01", 38),
        (250102000, "25.01.02", 34),
        (241103000, "24.11.03", 28),
    ),
    "com.nu.production": (
        (104310000, "10.43.10", 40),
        (104020000, "10.40.20", 34),
        (103610000, "10.36.10", 26),
    ),
    "com.mercadolibre": (
        (10410010, "10.410.0", 38),
        (10395012, "10.395.0", 34),
        (10372008, "10.372.0", 28),
    ),
    "br.com.brainweb.ifood": (
        (9421000, "9.421.0", 40),
        (9412000, "9.412.0", 35),
        (9398000, "9.398.0", 25),
    ),
    "com.gojek.app": (
        (50800000, "5.8.0", 38),
        (50600000, "5.6.0", 34),
        (50300000, "5.3.0", 28),
    ),
    "com.tokopedia.tkpd": (
        (33030010, "3.303.0", 38),
        (32980012, "3.298.0", 34),
        (32910008, "3.291.0", 28),
    ),
    "com.spotify.music": (
        (90240560, "9.0.24", 36),
        (90180492, "9.0.18", 34),
        (89980420, "8.9.98", 30),
    ),
    "com.lazada.android": (
        (60920000, "7.62.0", 38),
        (60850000, "7.58.0", 34),
        (60790000, "7.53.0", 28),
    ),
    "com.ss.android.ugc.trill": (
        (2038030200, "38.3.2", 38),
        (2037080400, "37.8.4", 34),
        (2036090300, "36.9.3", 28),
    ),
    "com.zhiliaoapp.musically": (
        (2038030200, "38.3.2", 38),
        (2037080400, "37.8.4", 34),
        (2036090300, "36.9.3", 28),
    ),
    "org.telegram.messenger": (
        (57409, "11.8.1", 40),
        (56902, "11.7.0", 34),
        (56105, "11.5.2", 26),
    ),
}

# Chrome 随 Android OS API 分代匹配表：(min_api, max_api, version_code, version_name, weight)
_CHROME_PACKAGE_VARIANTS: tuple[tuple[int, int, int, str, int], ...] = (
    (34, 40, 787106333, "150.0.7871.63", 18),
    (34, 40, 782411233, "149.0.7824.112", 14),
    (33, 40, 777809433, "148.0.7778.94", 13),
    (32, 40, 768017833, "146.0.7680.178", 12),
    (31, 40, 763215933, "145.0.7632.159", 11),
    (31, 40, 755913233, "144.0.7559.132", 10),
    (29, 36, 744417133, "142.0.7444.171", 9),
    (29, 35, 720417933, "138.0.7204.179", 8),
    (29, 34, 699813533, "134.0.6998.135", 7),
    (28, 33, 677820033, "131.0.6778.200", 6),
)


def _sample_user_pkg_version(
    pkg_name: str,
    default_vcode: int,
    default_vname: str,
    os_api: int,
    rng: random.Random,
) -> tuple[int, str]:
    """为第三方 App 按 OS API 与真实更新频率分布挑选版本，防止同质化聚簇。"""
    if pkg_name == "com.android.chrome":
        eligible = [row for row in _CHROME_PACKAGE_VARIANTS if row[0] <= os_api <= row[1]]
        if not eligible:
            eligible = list(_CHROME_PACKAGE_VARIANTS[-3:])
        weights = [row[4] for row in eligible]
        picked = rng.choices(eligible, weights=weights, k=1)[0]
        return picked[2], picked[3]
    variants = _APP_VERSION_VARIANTS.get(pkg_name)
    if variants:
        weights = [v[2] for v in variants]
        picked = rng.choices(variants, weights=weights, k=1)[0]
        return picked[0], picked[1]
    return default_vcode, default_vname


# 各地区常见合法用户第三方包（package_name, version_code, version_name），每台设备随机子集采样以防同区聚簇
REGION_USER_PACKAGES: dict[str, tuple[tuple[str, int, str], ...]] = {
    "th": (
        ("jp.naver.line.android", 15020010, "15.2.0"),
        ("com.grabtaxi.passenger", 53470000, "5.347.0"),
        ("com.android.chrome", 699808133, "134.0.6998.81"),
        ("com.google.android.youtube", 1551392896, "20.11.39"),
        ("com.facebook.orca", 502000100, "502.0.0.10.110"),
        ("com.whatsapp", 250774000, "2.25.7.74"),
        ("com.ss.android.ugc.trill", 2038030200, "38.3.2"),
        ("com.lazada.android", 60920000, "7.62.0"),
        ("com.facebook.katana", 504000100, "504.0.0.10.100"),
        ("com.kasikorn.retail.mbanking.wap", 50400100, "5.14.0"),
        ("com.scb.phone", 38100000, "3.81.0"),
        ("com.truedmp.app", 40820000, "4.82.0"),
        ("th.co.truemoney.wallet", 5540001, "5.54.0"),
        ("com.instagram.android", 371000010, "371.0.0.40.88"),
        ("com.spotify.music", 90240560, "9.0.24"),
        ("com.global.foodpanda.android", 25080010, "25.8.0"),
    ),
    "tw": (
        ("jp.naver.line.android", 15020010, "15.2.0"),
        ("com.android.chrome", 699808133, "134.0.6998.81"),
        ("com.google.android.youtube", 1551392896, "20.11.39"),
        ("com.instagram.android", 371000010, "371.0.0.40.88"),
        ("com.instagram.barcelona", 369000012, "369.0.0.42.104"),
        ("com.ubercab", 456110000, "4.561.10001"),
        ("com.global.foodpanda.android", 25080010, "25.8.0"),
        ("com.facebook.katana", 504000100, "504.0.0.10.100"),
        ("com.facebook.orca", 502000100, "502.0.0.10.110"),
        ("tw.com.off.whoscall", 43500100, "4.35.0"),
        ("com.momoshop.app", 5410020, "5.41.0"),
        ("com.pchome.ec", 6820010, "6.82.0"),
        ("com.cathaybk.mymobile.cube", 4120005, "4.12.0"),
        ("com.ctbc.android.homebank", 6180002, "6.18.0"),
        ("com.whatsapp", 250774000, "2.25.7.74"),
        ("org.telegram.messenger", 57409, "11.8.1"),
        ("com.spotify.music", 90240560, "9.0.24"),
    ),
    "br": (
        ("com.whatsapp", 250774000, "2.25.7.74"),
        ("com.nu.production", 104310000, "10.43.10"),
        ("com.instagram.android", 371000010, "371.0.0.40.88"),
        ("com.android.chrome", 699808133, "134.0.6998.81"),
        ("com.google.android.youtube", 1551392896, "20.11.39"),
        ("com.mercadolibre", 10410010, "10.410.0"),
        ("br.com.brainweb.ifood", 9421000, "9.421.0"),
        ("com.taxis99", 7260010, "7.26.0"),
        ("com.picpay", 12180010, "12.18.0"),
        ("com.itau", 10540010, "10.54.0"),
        ("com.facebook.katana", 504000100, "504.0.0.10.100"),
        ("com.zhiliaoapp.musically", 2038030200, "38.3.2"),
        ("com.spotify.music", 90240560, "9.0.24"),
        ("com.ubercab", 456110000, "4.561.10001"),
    ),
    "vn": (
        ("com.zing.zalo", 250201000, "25.02.01"),
        ("com.grabtaxi.passenger", 53470000, "5.347.0"),
        ("com.android.chrome", 699808133, "134.0.6998.81"),
        ("com.facebook.katana", 504000100, "504.0.0.10.100"),
        ("com.google.android.youtube", 1551392896, "20.11.39"),
        ("com.facebook.orca", 502000100, "502.0.0.10.110"),
        ("com.mservice.momotransfer", 41820010, "4.18.2"),
        ("xyz.be.customer", 4220010, "4.22.0"),
        ("com.ss.android.ugc.trill", 2038030200, "38.3.2"),
        ("com.instagram.android", 371000010, "371.0.0.40.88"),
        ("com.lazada.android", 60920000, "7.62.0"),
        ("com.MBBank", 60440010, "6.4.40"),
        ("com.spotify.music", 90240560, "9.0.24"),
    ),
    "id": (
        ("com.whatsapp", 250774000, "2.25.7.74"),
        ("com.gojek.app", 50800000, "5.8.0"),
        ("com.instagram.android", 371000010, "371.0.0.40.88"),
        ("com.android.chrome", 699808133, "134.0.6998.81"),
        ("com.google.android.youtube", 1551392896, "20.11.39"),
        ("com.tokopedia.tkpd", 33030010, "3.303.0"),
        ("com.grabtaxi.passenger", 53470000, "5.347.0"),
        ("id.dana", 2780010, "2.78.0"),
        ("ovo.id", 31180010, "3.118.0"),
        ("com.bca", 40640010, "4.6.4"),
        ("com.ss.android.ugc.trill", 2038030200, "38.3.2"),
        ("com.facebook.katana", 504000100, "504.0.0.10.100"),
        ("com.lazada.android", 60920000, "7.62.0"),
        ("com.spotify.music", 90240560, "9.0.24"),
    ),
}

# 各地区真机常用默认输入法及权重（package_name, default_component, weight），避免跨设备 100% 固定 Gboard
REGION_INPUT_METHODS: dict[str, tuple[tuple[str, str, int], ...]] = {
    "tw": (
        ("com.google.android.inputmethod.latin", "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME", 46),
        ("com.google.android.apps.inputmethod.zhuyin", "com.google.android.apps.inputmethod.zhuyin/.ZhuyinInputMethodService", 25),
        ("tw.chaozhuyin.inputmethod", "tw.chaozhuyin.inputmethod/.ChaoZhuyinIME", 18),
        ("com.touchtype.swiftkey", "com.touchtype.swiftkey/com.touchtype.KeyboardService", 11),
    ),
    "th": (
        ("com.google.android.inputmethod.latin", "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME", 74),
        ("com.touchtype.swiftkey", "com.touchtype.swiftkey/com.touchtype.KeyboardService", 26),
    ),
    "vn": (
        ("com.google.android.inputmethod.latin", "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME", 54),
        ("com.vng.inputmethod.labankey", "com.vng.inputmethod.labankey/.LatinIME", 34),
        ("com.touchtype.swiftkey", "com.touchtype.swiftkey/com.touchtype.KeyboardService", 12),
    ),
    "id": (
        ("com.google.android.inputmethod.latin", "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME", 74),
        ("com.touchtype.swiftkey", "com.touchtype.swiftkey/com.touchtype.KeyboardService", 26),
    ),
    "br": (
        ("com.google.android.inputmethod.latin", "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME", 78),
        ("com.touchtype.swiftkey", "com.touchtype.swiftkey/com.touchtype.KeyboardService", 22),
    ),
}

# 与 Pixel 6 (oriole) Android 16 物理一致的官方 Release ROM / 内核组合池（无 -dirty 标识）
PIXEL6_RELEASE_BUILDS: tuple[dict[str, str | int], ...] = (
    {
        "build_id": "BP4A.251205.006",
        "inc": "14401865",
        "build_sec": 1794800462,
        "baseband": "g5123b-145971-251030-B-14356419",
        "patch": "202504",
        "kernel_rel": "6.1.145-android14-11-g4e821c07b9a2-ab14401865",
        "kernel_ver": "#1 SMP PREEMPT Thu Nov 13 08:21:44 UTC 2026",
    },
    {
        "build_id": "BP4A.251105.015",
        "inc": "14290312",
        "build_sec": 1793512800,
        "baseband": "g5123b-143210-251011-B-14198204",
        "patch": "202503",
        "kernel_rel": "6.1.141-android14-11-g9b308e12c4d1-ab14290312",
        "kernel_ver": "#1 SMP PREEMPT Tue Oct 27 14:09:18 UTC 2026",
    },
    {
        "build_id": "BP3A.251005.004",
        "inc": "14118420",
        "build_sec": 1791264000,
        "baseband": "g5123b-140880-250918-B-14021900",
        "patch": "202502",
        "kernel_rel": "6.1.138-android14-11-g2d719f08a1b5-ab14118420",
        "kernel_ver": "#1 SMP PREEMPT Mon Oct 05 06:42:11 UTC 2026",
    },
)

STORAGE_VARIANTS: tuple[tuple[str, int, int, int], ...] = (
    # label, total_bytes, used_min_bytes, used_max_bytes
    ("128GB", 118_396_899_328, 12_000_000_000, 68_000_000_000),
    ("256GB", 246_415_360_000, 18_000_000_000, 140_000_000_000),
)


def choose_release_build(rng: random.Random, reference_ms: int) -> dict[str, str | int]:
    """选取构建时间早于当前采集时刻至少 1 分钟的官方 Release Build。"""
    eligible = [b for b in PIXEL6_RELEASE_BUILDS if reference_ms - int(b["build_sec"]) * 1000 >= 60_000]
    if not eligible:
        return dict(min(PIXEL6_RELEASE_BUILDS, key=lambda b: int(b["build_sec"])))
    return dict(rng.choice(eligible))


def apply_anti_cluster_profile(
    profile: DeviceReport,
    region: RegionProfile,
    phone: dict,
    rng: random.Random,
    *,
    reference_ms: int,
    device_profile: str | None = None,
) -> tuple[DeviceReport, dict]:
    """在内存副本上从多机型设备池抽样、清洗抓包机特征并注入合乎物理规律的个体差异。"""
    from device.pool import apply_external_device_spec, pick_device_spec

    p = profile.model_copy(deep=True)
    ph = dict(phone)

    spec = pick_device_spec(
        rng,
        device_profile=device_profile,
        reference_ms=reference_ms,
        region_code=region.code,
    )
    is_pixel = True
    if spec is not None:
        p, ph, is_pixel = apply_external_device_spec(p, ph, spec, rng)
    ph["is_pixel_device"] = is_pixel

    if is_pixel:
        ph["chipset_kind"] = "tensor"
        build = choose_release_build(rng, reference_ms)
        bid = str(build["build_id"])
        inc = str(build["inc"])
        bsec = int(build["build_sec"])
        baseband = str(build["baseband"])
        k_rel = str(build["kernel_rel"])
        k_ver = str(build["kernel_ver"])

        # 1. Pixel 6 ROM / 内核全链路对齐（清除 -dirty 自编译内核串，同步 fingerprint / UA / 56 / 819x / 41.N7）
        fingerprint_str = f"google/oriole/oriole:{p.field_12}/{bid}/{inc}:user/release-keys"
        p.field_17 = fingerprint_str
        p.field_47 = baseband
        p.field_48 = f"{bid} release-keys"
        p.field_49 = str(bsec)
        p.field_248 = f"Dalvik/2.1.0 (Linux; U; Android {p.field_12}; {p.field_10} Build/{bid})"
        p.field_252 = k_rel
        p.field_253 = k_ver
        p.field_41.N7 = f"Linux localhost {k_rel} {k_ver} aarch64 Toybox"
        p.field_8193 = bid
        p.field_8194 = inc
        p.field_8353 = str(build["patch"])
        px_digest = hashlib.sha256(f"pixel6:{bid}:{inc}".encode()).digest()
        if p.field_275:
            p.field_275.vs = f"19.5.0@{bid}"
            p.field_275.si = str(26000 + (px_digest[6] % 1500))
        if p.field_56:
            t14 = p.field_56[0].T14
            t14.S17 = fingerprint_str
            t14.S47 = baseband
            t14.S48 = f"{bid} release-keys"
            t14.S49 = str(bsec * 1000)
        px_inodes = {
            "/system/framework/arm64/boot.oat": 4200 + (int.from_bytes(px_digest[:2], "little") % 2400),
            "/system/framework/arm64/boot-framework.oat": 4300 + (int.from_bytes(px_digest[2:4], "little") % 2400),
            "/apex/com.android.art/lib64/libart.so": 95 + (px_digest[4] % 180),
        }
        if p.field_302 is not None:
            for attr_name in type(p.field_302).model_fields:
                loc = getattr(p.field_302, attr_name, None)
                if loc is not None and loc.path in px_inodes:
                    loc.inode = px_inodes[loc.path]
        if isinstance(p.field_382, str) and '"inode"' in p.field_382:
            try:
                items382 = json.loads(p.field_382)
                if isinstance(items382, list):
                    linker_inode = str(14 + (px_digest[5] % 90))
                    for item in items382:
                        if isinstance(item, dict) and "inode" in item:
                            item["inode"] = linker_inode
                    p.field_382 = json.dumps(items382, separators=(",", ":"))
            except Exception:
                pass
        px_receivers = [
            "com.android.packageinstaller",
            "com.android.permissioncontroller",
            "com.android.vending",
            "com.google.android.gms",
        ]
        if rng.random() < 0.55:
            px_receivers.append("com.android.musicfx")
        if rng.random() < 0.35:
            px_receivers.append("com.google.android.packageinstaller")
        rng.shuffle(px_receivers)
        p.field_287 = str(len(px_receivers))
        p.field_288 = px_receivers[-5:]
    else:
        bsec = int(p.field_49)

    # 2. 输入法与地区 Locale / 时区 / 运营商卡态对齐（有卡驻网 + 按地区输入法生态分化 + 清除 zh-rCN / fcitx5）
    ime_packages = ["com.google.android.inputmethod.latin", "com.google.android.tts"]
    if rng.random() < 0.45:
        ime_packages.append("com.google.android.as")
    if rng.random() < 0.30:
        ime_packages.append("com.google.android.googlequicksearchbox")
    ime_pool = REGION_INPUT_METHODS.get(region.code)
    if ime_pool:
        ime_weights = [item[2] for item in ime_pool]
        ime_pkg, default_ime, _ = rng.choices(ime_pool, weights=ime_weights, k=1)[0]
        if ime_pkg not in ime_packages:
            ime_packages.append(ime_pkg)
    else:
        default_ime = "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME"
    if str(p.field_52 or "").lower() == "samsung" and rng.random() < 0.55:
        sam_ime = "com.samsung.android.honeyboard"
        ime_packages.append(sam_ime)
        if rng.random() < 0.70:
            default_ime = "com.samsung.android.honeyboard/.service.HoneyBoardService"
    rng.shuffle(ime_packages)
    p.field_18.packages = ime_packages
    p.field_196 = default_ime

    loc_choices = REGION_LOCALE_CHOICES.get(region.code)
    if loc_choices:
        loc_weights = [item[3] for item in loc_choices]
        sys_locale, cfg_locale, chosen_tz, _ = rng.choices(loc_choices, weights=loc_weights, k=1)[0]
    else:
        sys_locale, cfg_locale, chosen_tz = p.field_68, "en-rUS", p.field_89
    p.field_68 = sys_locale
    p.field_89 = chosen_tz
    if p.field_337 and "config: " in p.field_337:
        p.field_337 = re.sub(
            r"(config:\s+)[a-zA-Z]{2}(?:-r[a-zA-Z]{2})?-",
            rf"\g<1>{cfg_locale}-",
            p.field_337,
        )
    display_label = LOCALE_DISPLAY_NAMES.get(cfg_locale, "Built-in Screen")
    for disp in p.field_213:
        if disp.name == "内置屏幕":
            disp.name = display_label

    # 2.1 正常手机 SIM 卡就绪、4G/5G 驻网（4G-only SoC 强制仅抽 LTE/LTE_CA）、Wi-Fi 在线与地区 ISO 国家一致
    p.field_27 = "LOADED"
    soc_upper_cur = str(p.field_185 or "").upper()
    os_api_cur = int(p.field_90 or "35")
    has_5g_modem = os_api_cur >= 30 and not any(tag in soc_upper_cur for tag in _FOUR_G_ONLY_SOCS)
    reg_net_pool = REGION_CELLULAR_NETWORK_TYPES.get(region.code, CELLULAR_NETWORK_TYPES)
    if not has_5g_modem:
        reg_net_pool = tuple(item for item in reg_net_pool if item[0].startswith("LTE")) or (("LTE", 65), ("LTE_CA", 35))
    net_types, net_weights = zip(*reg_net_pool)
    p.field_46 = rng.choices(net_types, weights=net_weights, k=1)[0]
    p.field_69 = region.code
    p.field_98 = "6"  # GPS enabled (2) | TYPE_WIFI connected (4)
    p.field_8295 = "1"

    # 3. 关闭开发者模式与 ADB USB 调试状态，随机化系统常规开关、锁屏生物识别态、无障碍数与 boot_count
    p.field_28 = "none"
    p.field_40 = "false"
    p.field_80 = rng.choices(("1", "0"), weights=(78, 22), k=1)[0]
    p.field_105 = rng.choices(("0_2", "0_3", "0_4", "0_5"), weights=(22, 42, 24, 12), k=1)[0]
    auto_tz = rng.choices(("1", "0"), weights=(94, 6), k=1)[0]
    p.field_172 = auto_tz
    p.field_195 = str(rng.randint(3, 45))
    p.field_209.wifi_on = "1"
    p.field_209.cell_on = "1"
    p.field_209.bluetooth_on = rng.choices(("1", "0"), weights=(68, 32), k=1)[0]
    p.field_209.development_settings_enabled = "0"
    p.field_209.adb_enabled = "0"
    p.field_209.adb_wifi_enabled = "0"
    p.field_209.auto_time_zone = auto_tz
    p.field_221 = rng.choices(
        ("1,1,1,1,0,0,0", "1,1,1,0,11,11,11", "0,0,1,0,11,11,11"),
        weights=(70, 15, 15),
        k=1,
    )[0]
    p.field_323 = "1"
    p.field_324 = "0"

    # 3.1 清理抓包机 Hook SO / RWX 跳板内存 / 静态 JIT & 114 DNS 残留
    if p.field_41.injectso:
        if region.sdk_version < 6500:
            so_pool = CLEAN_SHOPEE_INJECTSO
        else:
            so_pool = REGION_APP_NATIVE_LIBS.get(region.code, CLEAN_SHOPEE_INJECTSO)
        core_lib = "libGXAnalyzeDREAndroid.so"
        others = [lib for lib in so_pool if lib != core_lib]
        sampled_libs = ([core_lib] if core_lib in so_pool else []) + rng.sample(
            others, k=min(9 if core_lib in so_pool else 10, len(others))
        )
        rng.shuffle(sampled_libs)
        clean_map = {}
        for key in p.field_41.injectso:
            clean_map[key] = list(sampled_libs)
        p.field_41.injectso = clean_map
    if p.field_290:
        p.field_290 = [
            row for row in p.field_290
            if not any(row.startswith(prefix) for prefix in HOOK_RWX_PREFIXES)
        ]
    if p.field_41.magisk is not None:
        # 2026-12-16 TH 合规校验收紧：单进程 ART JIT 仅允许单一共享 memfd inode (jci=0,1 / jzci=0,1)
        # 且可执行段数 <=1（jce/jzce<=1）、总映射记录低位（jcc 1..3 / jzcc 1..2）；超限会被 /v3/shpsec/report 打标为 418 action=2
        jcc = rng.choices((1, 2, 3), weights=(15, 55, 30))[0]
        j_priv = 0
        j_shared = 1
        jce = 0 if jcc == 1 and rng.random() < 0.5 else (1 if rng.random() < 0.78 else 0)
        jzcc = rng.choices((1, 2), weights=(60, 40))[0]
        jz_priv = 0
        jz_shared = 1
        jzce = rng.choices((0, 1), weights=(35, 65))[0]
        p.field_41.magisk.selinux = "1"
        p.field_41.magisk.jci = f"{j_priv},{j_shared}"
        p.field_41.magisk.jcc = str(jcc)
        p.field_41.magisk.jce = str(jce)
        p.field_41.magisk.jzci = f"{jz_priv},{jz_shared}"
        p.field_41.magisk.jzcc = str(jzcc)
        p.field_41.magisk.jzce = str(jzce)
    if p.field_326:
        gw_placeholder = p.field_66 or "192.168.30.1"
        dns_choices = REGION_WIFI_DNS.get(region.code, REGION_WIFI_DNS["id"])
        dns_tpl = rng.choice(dns_choices)
        dns_str = ",".join("/" + item.format(gw=gw_placeholder) for item in dns_tpl)
        domain_val = rng.choices(("null", "lan", "home.arpa"), weights=(82, 12, 6))[0]
        mtu_val = rng.choices(("0", "1500", "1492"), weights=(70, 22, 8))[0]
        tcp_buf_val = rng.choice((
            "524288,2097152,8388608,262144,524288,4194304",
            "524288,1048576,4194304,524288,1048576,4194304",
            "524288,2097152,4194304,262144,524288,2097152",
        ))
        cleaned_lps = []
        for line in p.field_326:
            updated = re.sub(r"\s*,?\s*/114\.114\.114\.114\b", "", line)
            updated = re.sub(r"DnsAddresses:\s*\[[^\]]*\]", f"DnsAddresses: [ {dns_str} ]", updated)
            updated = re.sub(r"Domains:\s*\S+", f"Domains: {domain_val}", updated)
            updated = re.sub(r"\bMTU:\s*\d+", f"MTU: {mtu_val}", updated)
            updated = re.sub(r"TcpBufferSizes:\s*\S+", f"TcpBufferSizes: {tcp_buf_val}", updated)
            cleaned_lps.append(updated)
        p.field_326 = cleaned_lps

    # 4. 清除 clash.meta 等抓包/代理工具，替换成目标地区主流第三方正常 App
    kept = []
    removed_ordinary = 0
    removed_rounded = 0
    for entry in p.field_38.packages:
        if entry.package_name in DEBUG_PACKAGE_NAMES:
            if entry.first_install_ms % 1000 == 0:
                removed_rounded += 1
            else:
                removed_ordinary += 1
            continue
        kept.append(entry)

    candidates = list(REGION_USER_PACKAGES.get(region.code, REGION_USER_PACKAGES["id"]))
    rng.shuffle(candidates)
    min_user_apps = min(8, len(candidates))
    max_user_apps = min(12, len(candidates))
    chosen_apps = candidates[: rng.randint(min_user_apps, max_user_apps)]
    existing_names = {entry.package_name for entry in kept}
    added_ordinary = 0
    os_api_cur = int(p.field_90 or "35")
    safe_now_ceil = reference_ms - 60_000
    # 2026-12-17 TH 探针实锤：最近 24h 内哪怕仅安装 1 个第三方包即触发 +8B 惩罚 (rtlen 147->155)；
    # 强制全部第三方历史装机时间分布在 28h ~ 45d 之前，确保近 28h 内新装第三方包为 0
    recent_guard_ms = 28 * 3600_000
    hist_floor_ms = min(int(bsec) * 1000, safe_now_ceil - 30 * 86_400_000)
    hist_ceil_ms = max(hist_floor_ms, safe_now_ceil - recent_guard_ms)
    for pkg_name, vcode, vname in chosen_apps:
        if pkg_name in existing_names:
            continue
        existing_names.add(pkg_name)
        eff_vcode, eff_vname = _sample_user_pkg_version(pkg_name, vcode, vname, os_api_cur, rng)
        min_inst_ms = hist_floor_ms
        max_inst_ms = hist_ceil_ms
        ts_ms = rng.randint(min_inst_ms, max_inst_ms)
        # 保留毫秒尾数 != 0，归为普通第三方非整秒包且严格不超过当前参考时间
        if ts_ms % 1000 == 0:
            ts_ms = min(safe_now_ceil - 1, ts_ms + rng.randint(17, 983))
            if ts_ms % 1000 == 0:
                ts_ms -= 1
        max_upd_ms = max(ts_ms, min(ts_ms + 7 * 86_400_000, safe_now_ceil))
        upd_ms = rng.randint(ts_ms, max_upd_ms)
        kept.append(
            InstalledPackage(
                first_install_ms=ts_ms,
                package_name=pkg_name,
                label=" ",
                version_code=eff_vcode,
                version_name=eff_vname,
                last_update_ms=upd_ms,
                apk_inode=rng.randint(3000, 65000),
                is_system=False,
            )
        )
        added_ordinary += 1

    # 二次兜底：若模板自带留存非系统包或 shopee 落在近 28h 内，全部错开至 >28h 历史区间（避免任何 24h 装机惩罚）
    recent_entries = [
        entry for entry in kept
        if not entry.is_system and (safe_now_ceil - int(entry.first_install_ms)) < recent_guard_ms
    ]
    for stale_entry in recent_entries:
        old_ts = rng.randint(hist_floor_ms, hist_ceil_ms)
        if old_ts % 1000 == 0:
            old_ts = max(hist_floor_ms, old_ts - 17)
        stale_entry.first_install_ms = old_ts
        stale_entry.last_update_ms = max(old_ts, min(old_ts + 7 * 86_400_000, safe_now_ceil))

    listed_ordinary = sum(
        1 for entry in kept if not entry.is_system and entry.first_install_ms % 1000 != 0
    )
    listed_rounded = sum(
        1 for entry in kept if not entry.is_system and entry.first_install_ms % 1000 == 0
    )
    listed_system = sum(1 for entry in kept if entry.is_system)

    p.field_38.packages = kept
    # 2026-12-18 零邮箱二分与 131 账号实测实证：unlisted_ordinary（field_147[0] - field_38 非系统普通包数）>= 4
    # 将确定触发 +24B 惩罚（rtlen=159），>= 3 偶发触发；锁定在自然安全区间 [0, 2]（实测 0/60 命中 159）
    p.field_147.ordinary_non_system = listed_ordinary + rng.randint(0, 2)
    p.field_147.rounded_time_non_system = max(
        listed_rounded,
        p.field_147.rounded_time_non_system - removed_rounded,
    )
    p.field_147.system = max(listed_system, p.field_147.system + rng.randint(-6, 12))

    # 5. 硬件/分区/系统个体偏好合理差异化（Pixel 抽取 128/256GB 变体，其余机型保留真实容量并做用量微扰）
    if is_pixel:
        storage_label, total_bytes, used_min, used_max = rng.choice(STORAGE_VARIANTS)
        ph["storage_bytes"] = total_bytes
        ph["used_storage_min"] = used_min
        ph["used_storage_max"] = used_max
        _, fs_ident, *_ = p.field_36.split(",")
        p.field_36 = f"{storage_label},{fs_ident},{total_bytes}B,{rng.randint(used_min, used_max)}B"

    # EXT4（±24MB）与 EROFS（93%~99.9% 高填充只读区间微变体）均按 4096 块对齐分化，避免同型多机 field_37 撞车
    sys_type, sys_total_str, sys_used_str = p.field_37.split(",")
    sys_total = int(sys_total_str.removesuffix("B"))
    sys_used = int(sys_used_str.removesuffix("B"))
    if sys_type == "3774210530":
        delta_blocks = rng.randint(-3000, 3000) * 4096
        min_used = ((int(sys_total * 0.93)) // 4096) * 4096
        max_used = max(min_used, sys_total - 4096)
        new_sys_used = max(min_used, min(max_used, sys_used + delta_blocks))
    else:
        delta_blocks = rng.randint(-6000, 6000) * 4096
        new_sys_used = max(100_000_000, min(sys_total - 16_000_000, sys_used + delta_blocks))
    p.field_37 = f"{sys_type},{sys_total}B,{new_sys_used}B"

    # Vulkan / GPU 标识随机化（融入设备指纹与驱动版本，防止同种子不同硬件撞 UUID）
    vk_cache_salt = hashlib.sha256(
        f"vk-cache:{p.field_17}:{p.field_84}:{p.field_354}".encode() + rng.randbytes(16)
    ).digest()
    vk_dev_salt = hashlib.sha256(
        f"vk-dev:{p.field_17}:{p.field_84}".encode() + rng.randbytes(16)
    ).digest()
    vk_drv_salt = hashlib.sha256(
        f"vk-drv:{p.field_84}:{p.field_354}:{p.field_351}".encode() + rng.randbytes(16)
    ).digest()
    p.field_356 = f"00000{rng.randint(1, 9)}{vk_cache_salt[:13].hex()}"
    p.field_357 = vk_dev_salt[:16].hex()
    p.field_358 = vk_drv_salt[:16].hex()

    # build.prop 在 dm-verity 只读系统分区中按 ROM Build 保持固定字节数，非随机抖动
    if p.field_320.mtime_sec != 1230768000:
        p.field_320.mtime_sec = bsec
        p.field_320.ctime_sec = bsec
        p.field_320.atime_sec = bsec

    # 系统设置偏好（息屏超时、字体缩放保留上方 78/22 自动亮度权重，避免重复 50/50 覆盖）
    p.field_81 = rng.choice(("30000", "60000", "120000", "300000"))
    font_val = rng.choices(("0.85", "0.9", "1.0", "1.1", "1.15", "1.2"), weights=(10, 12, 42, 16, 12, 8), k=1)[0]
    p.field_211 = f'{{"font_scale": "{font_val}"}}'

    # 非 Pixel 设备消除 SELinux / Socket Peer / procfs 静态聚簇，并严格维持 SDK 合规不变量
    if not is_pixel:
        os_api_int = int(p.field_90 or "35")
        cat_a = rng.choice((128, 256, 512, 512))
        cat_b = cat_a + 256
        # Shopee App isolated/app_zygote peer 子进程固定属于 app_zygote 上下文（仅打散 MCS category）；
        # 绝不能随机降级为主进程 untrusted_app，避免与 field_380/383 隔离进程语义冲突
        if os_api_int >= 31:
            p.field_375 = f"u:r:app_zygote:s0:c{cat_a},c{cat_b}"
        else:
            p.field_375 = f"u:r:untrusted_app_29:s0:c{cat_a},c{cat_b}"
        core_peers = ["surfaceflinger", "system_server", "untrusted_app"]
        opt_peers = ["traced", "unlabeled", "webview_zygote", "audioserver", "netd"]
        if os_api_int <= 30:
            opt_peers = ["unlabeled", "audioserver", "mediaserver", "netd"]
        picked_peers = sorted(set(core_peers + rng.sample(opt_peers, k=rng.randint(1, min(3, len(opt_peers))))))
        p.field_383 = ",".join(picked_peers)
        # field_379 是 SELinux 观测位掩码（12575=0x311f 表示 /sys/fs/selinux、policy、enforce 存在可读且 enforcing=1），绝非 PID
        p.field_379 = "12575"
        if p.field_212 is not None:
            # 实测 /proc/self/mountinfo 与 /proc 虚拟设备次号为服务端强白名单检查：非 0:19（如 0:4/0:5/0:24）将直接拉长 riskToken 至 155 并首包弹码
            proc_minor = 19
            dev_cls = type(p.field_212.status)
            p.field_212.status = dev_cls(major=0, minor=proc_minor)
            p.field_212.maps = dev_cls(major=0, minor=proc_minor)
            p.field_212.mountinfo = dev_cls(major=0, minor=proc_minor)
            p.field_212.proc = dev_cls(major=0, minor=proc_minor)
            if proc_minor != 19 and p.field_292:
                p.field_292 = [
                    row.replace(" 0:19 ", f" 0:{proc_minor} ", 1)
                    if (" /proc " in row or " / /proc " in row)
                    else row
                    for row in p.field_292
                ]
    return p, ph


def evolve_environment(ac, delta_ms: int, rng: random.Random | None = None) -> None:
    """随真实经过时长演进动态状态（电量/电压/温度、内存、流量、传感器微扰、UI 帧间隔）。"""
    if delta_ms <= 0:
        return
    r = rng or random.Random()
    env = ac.environment
    obs = env.observation
    elapsed_sec = max(1.0, delta_ms / 1000.0)

    # 1. 电池电量与电压、温度连续演进（屏蔽 plugged="2" USB 调试连接惩罚）
    if obs.battery_plugged == "2":
        obs.battery_plugged = "1"
    minutes = elapsed_sec / 60.0
    if obs.battery_plugged != "0":
        step = int(minutes * r.uniform(0.3, 0.9))
        obs.battery_level = min(100, obs.battery_level + step)
        obs.battery_status = "5" if obs.battery_level >= 100 else "2"
        obs.battery_temperature = max(250, min(360, obs.battery_temperature + r.randint(-2, 4)))
    else:
        step = int(minutes * r.uniform(0.08, 0.25))
        obs.battery_level = max(10, obs.battery_level - step)
        obs.battery_status = "3"
        obs.battery_temperature = max(230, min(330, obs.battery_temperature + r.randint(-3, 2)))
    charge_boost = r.randint(40, 85) if obs.battery_plugged != "0" else 0
    obs.battery_voltage = max(3650, min(4420, 3650 + round(obs.battery_level * 6.8) + charge_boost + r.randint(-15, 15)))

    # 2. 可用内存微调与存储小幅增长
    total_mem = env.hardware.total_memory_bytes
    mem_delta = r.randint(-96, 96) * 1024 * 1024
    obs.available_memory_bytes = max(1_400 * 2**20, min(total_mem - 1_500 * 2**20, obs.available_memory_bytes + mem_delta))
    obs.used_storage_bytes = min(env.hardware.storage_bytes - 512 * 2**20, obs.used_storage_bytes + r.randint(4_096, 2_097_152))

    # 3. 流量单调累加（Wi-Fi 为主、蜂窝少量递增且严格 total >= mobile）
    add_total_rx = int(elapsed_sec * r.uniform(4_000, 35_000))
    add_total_tx = int(elapsed_sec * r.uniform(800, 7_000))
    obs.counter_101 += max(1024, add_total_rx)
    obs.counter_102 += max(512, add_total_tx)
    if obs.mobile_rx_bytes is not None:
        add_mob_rx = int(add_total_rx * r.uniform(0.0, 0.08))
        obs.mobile_rx_bytes = min(obs.counter_101, obs.mobile_rx_bytes + add_mob_rx)
    if obs.mobile_tx_bytes is not None:
        add_mob_tx = int(add_total_tx * r.uniform(0.0, 0.08))
        obs.mobile_tx_bytes = min(obs.counter_102, obs.mobile_tx_bytes + add_mob_tx)

    # 4. 刷新传感器采样（围绕当前姿态连续微噪声，保持原芯片 ADC LSB 与出厂零偏不退化）与 Choreographer 帧间隔
    sensor_names = " ".join(rec.name.lower() for rec in (obs.sensor_samples or []))
    soc_upper_ev = str(getattr(getattr(getattr(env, "rom", None), "observations", None), "field_185", "") or "").upper()
    inferred_chipset = (
        "qcom_bosch" if "bmi323" in sensor_names
        else "exynos_tdk" if "icm42607" in sensor_names
        else "qcom_st" if ("lsm6dso" in sensor_names and ("ak0991x" in sensor_names or "qmc6308" in sensor_names))
        else "exynos" if ("lsm6dso" in sensor_names or "ak09918c" in sensor_names)
        else "mtk_st" if ("lsm6dso" in sensor_names and "mmc5603x" in sensor_names)
        else "mtk" if ("bmi26x" in sensor_names or ("icm4x6xx" in sensor_names and "mmc5603x" in sensor_names) or (soc_upper_ev.startswith("MT") and "mmc5603x" in sensor_names))
        else "qcom" if ("icm4x6xx" in sensor_names or "ak0991x" in sensor_names or "qmc6308" in sensor_names)
        else "mtk" if "mmc5603x" in sensor_names
        else "tensor"
    )
    obs.sensor_samples = generate_sensor_samples(
        obs.sensor_samples,
        r.getrandbits(64),
        region_code=ac.region.code,
        chipset_kind=inferred_chipset,
        hw_bias_seed=env.session.random_word,
    )
    obs.frame_times_ns = generate_frame_times_ns(r, refresh_hz=float(env.rom.observations.field_82))
    obs.screen_brightness = max(18, min(235, int(obs.screen_brightness) + r.randint(-6, 6)))
    obs.java_cost_ms = r.randint(180, 420)
    obs.mini_cost_ms = r.randint(60, 140)
