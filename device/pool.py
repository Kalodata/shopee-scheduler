"""多机型真实设备配置池（从 data/devices/*.json 加载并对齐 Shopee 全链路设备指纹与硬件特征）。"""

from __future__ import annotations

import hashlib
import json
import random
import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from service.models.app.device.report.report_model import DeviceReport

_DEVICES_DIR = Path(__file__).resolve().parent / "profiles" / "data" / "devices"

# 高通 SM 系列 -> (Adreno GPU 型号, GPU 驱动描述, CPU 核心标识)
_QCOM_GPU_MAP: dict[str, tuple[str, str, str, str]] = {
    "SM8850": ("Adreno (TM) 830", "OpenGL ES 3.2 V@0800.0 (GIT@7a2d1b4, I91b8a01, 1756000000)", "oryon", "oryon"),
    "SM8845": ("Adreno (TM) 825", "OpenGL ES 3.2 V@0790.0 (GIT@4c90f12, I82d1b20, 1752000000)", "cortex-a720", "cortex-a520"),
    "SM8750": ("Adreno (TM) 830", "OpenGL ES 3.2 V@0785.0 (GIT@3f12a88, I78c4f10, 1748000000)", "oryon", "oryon"),
    "SM8650": ("Adreno (TM) 750", "OpenGL ES 3.2 V@0762.0 (GIT@5b88c01, I61a9e33, 1735000000)", "cortex-a720", "cortex-a520"),
    "SM8635": ("Adreno (TM) 735", "OpenGL ES 3.2 V@0744.0 (GIT@2e41d09, I55b0c12, 1728000000)", "cortex-a720", "cortex-a520"),
    "SM8550": ("Adreno (TM) 740", "OpenGL ES 3.2 V@0702.0 (GIT@9a11e30, I42d0a09, 1712000000)", "cortex-a715", "cortex-a510"),
    "SM8250": ("Adreno (TM) 650", "OpenGL ES 3.2 V@0530.0 (GIT@8b20c41, I30a7f01, 1690000000)", "kryo585", "kryo585"),
    "SM7550": ("Adreno (TM) 720", "OpenGL ES 3.2 V@0730.0 (GIT@1d34f92, I48c9a11, 1720000000)", "cortex-a715", "cortex-a510"),
    "SM7435": ("Adreno (TM) 710", "OpenGL ES 3.2 V@0676.0 (GIT@6c45a21, I38e2d04, 1708000000)", "cortex-a78", "cortex-a55"),
    "SM6375": ("Adreno (TM) 619", "OpenGL ES 3.2 V@0615.0 (GIT@4f21c88, I29b4d02, 1698000000)", "kryo660-gold", "kryo660-silver"),
    "SM6225": ("Adreno (TM) 610", "OpenGL ES 3.2 V@0530.0 (GIT@2a18f40, I19e8c11, 1682000000)", "kryo265-gold", "kryo265-silver"),
}

# 联发科天玑/Helio -> (Mali GPU 型号, GPU 驱动描述, CPU 核心标识)
_MTK_GPU_MAP: dict[str, tuple[str, str, str, str]] = {
    "MT6983": ("Mali-G710 MC10", "OpenGL ES 3.2 v1.r44p0-01eac0.b71e2a0c8d94f3e21107a645d281f90c", "cortex-a710", "cortex-a510"),
    "MT6897": ("Mali-G615 MC6", "OpenGL ES 3.2 v1.r48p0-01eac0.e12a9c4b7f0318a4d6e2c10b9a84f312", "cortex-a715", "cortex-a510"),
    "MT6896": ("Mali-G610 MC6", "OpenGL ES 3.2 v1.r48p0-01eac0.a89c3b11f207d44e1902b7a8c503e41a", "cortex-a78", "cortex-a55"),
    "MT6895": ("Mali-G610 MC6", "OpenGL ES 3.2 v1.r44p0-01eac0.c104e2a8d3f690b72214a9e1f03b8c6d", "cortex-a78", "cortex-a55"),
    "MT6878": ("Mali-G615 MC2", "OpenGL ES 3.2 v1.r49p0-01eac0.f219d0a4b68c11e37a45b2c0d891e7f2", "cortex-a78", "cortex-a55"),
    "MT6877": ("Mali-G68 MC4", "OpenGL ES 3.2 v1.r44p0-01eac0.b4e719c2a803d61e9f2c40a8e3b719d4", "cortex-a78", "cortex-a55"),
    "MT6835": ("Mali-G57 MC2", "OpenGL ES 3.2 v1.r44p0-01eac0.7d31e5a9c402b81f6e30a9d2c7f1408b", "cortex-a76", "cortex-a55"),
    "MT6789": ("Mali-G57 MC2", "OpenGL ES 3.2 v1.r44p0-01eac0.3a90c7e1b524d0f82c41e9a6b0d31f7e", "cortex-a76", "cortex-a55"),
    "MT6785": ("Mali-G76 MC4", "OpenGL ES 3.2 v1.r32p1-01eac0.d402a9b8c71e3f0592a1b4c6d8e0f123", "cortex-a76", "cortex-a55"),
}

# Samsung Exynos -> (GPU 型号, GPU 驱动描述, CPU 大核, CPU 小核)
_EXYNOS_GPU_MAP: dict[str, tuple[str, str, str, str]] = {
    "S5E9945": ("Samsung Xclipse 940", "OpenGL ES 3.2 ANGLE git-4f82e10a9b3c", "cortex-x4", "cortex-a520"),
    "S5E8845": ("Samsung Xclipse 530", "OpenGL ES 3.2 ANGLE git-2a91c7d48e10", "cortex-a78", "cortex-a55"),
    "S5E8835": ("Mali-G68 MP5", "OpenGL ES 3.2 v1.r44p0-01eac0.6e12a9b4c803f7d192e0b4a5d6c8123f", "cortex-a78", "cortex-a55"),
}

# 多供应链 IMU + 磁力计组合：(imu_prefix, imu_vendor, mag_prefix, mag_vendor, sensor_scale_key)
# 避免同一 SoC 平台 100% 聚死于单一传感器型号而被决策树按 sensor+soc 联立切分
_QCOM_SENSOR_COMBOS: tuple[tuple[str, str, str, str, str], ...] = (
    ("icm4x6xx", "QTI", "ak0991x", "AKM", "qcom"),
    ("lsm6dso", "STMicro", "ak0991x", "AKM", "qcom_st"),
    ("bmi323", "BOSCH", "mmc56x3x", "Memsic", "qcom_bosch"),
    ("icm4x6xx", "TDK", "qmc6308", "QST", "qcom"),
)
_MTK_SENSOR_COMBOS: tuple[tuple[str, str, str, str, str], ...] = (
    ("bmi26x", "BOSCH", "mmc5603x", "Memsic", "mtk"),
    ("lsm6dso", "STMicro", "ak09918c", "AKM", "mtk_st"),
    ("icm4x6xx", "TDK", "mmc5603x", "Memsic", "mtk"),
)
_EXYNOS_SENSOR_COMBOS: tuple[tuple[str, str, str, str, str], ...] = (
    ("lsm6dso", "Samsung", "ak09918c", "AKM", "exynos"),
    ("icm42607", "TDK", "mmc5633", "Memsic", "exynos_tdk"),
)

# 池内机型真实物理最大刷新率（Hz），用于对齐 field_82 / field_231 与 Choreographer 帧间隔
_DEVICE_MAX_REFRESH_HZ: tuple[tuple[str, int], ...] = (
    ("redmi_note11t_pro", 144),
    ("redmi_note8pro", 60),
    ("samsung_galaxy_a15", 90),
    ("oppo_a78", 90),
    ("vivo_y36", 90),
    ("pixel6", 90),
    ("samsung_galaxy_a55", 120),
    ("samsung_galaxy_a35", 120),
    ("samsung_galaxy_s24", 120),
    ("motorola_edge50_pro", 120),
    ("motorola_moto_g84", 120),
    ("oppo_reno11", 120),
    ("oppo_reno12", 120),
    ("oneplus_op5911", 120),
    ("realme_12_pro_plus", 120),
    ("realme_re", 120),
    ("poco_f6", 120),
    ("poco_x6_pro", 120),
    ("redmi_note13_pro", 120),
    ("redmi_note14", 120),
    ("redmi_k50_pro", 120),
    ("redmi_k70", 120),
    ("redmi_k80", 120),
    ("redmi_turbo3", 120),
    ("vivo_v30", 120),
    ("vivo_pd", 120),
    ("xiaomi_14t", 120),
    ("xiaomi_17", 120),
    ("xiaomi_mi10", 120),
)

_HEADPHONE_JACK_PREFIXES: tuple[str, ...] = (
    "samsung_galaxy_a15",
    "oppo_a78",
    "vivo_y36",
    "motorola_moto_g84",
    "redmi_note14_tanzanite",
    "redmi_note13_pro",
    "redmi_note11t_pro",
    "redmi_note8pro",
)


def _resolve_device_max_hz(spec: dict, os_api: int) -> int:
    pid = str(spec.get("profile_id") or "").lower()
    for prefix, hz in _DEVICE_MAX_REFRESH_HZ:
        if pid.startswith(prefix):
            return hz
    if os_api <= 30:
        return 60
    return 120 if os_api >= 34 else 90


_OEM_CERT_META: dict[str, tuple[str, str]] = {
    "samsung": ("KR", "Samsung Electronics Co., Ltd."),
    "xiaomi": ("CN", "Xiaomi Communications Co., Ltd."),
    "oppo": ("CN", "Guangdong OPPO Mobile Telecommunications Corp., Ltd."),
    "vivo": ("CN", "vivo Mobile Communication Co., Ltd."),
    "motorola": ("US", "Motorola Mobility LLC"),
}

_OEM_CORE_SYSTEM_PACKAGES: dict[str, tuple[str, ...]] = {
    "samsung": ("com.sec.android.app.launcher", "com.samsung.android.messaging"),
    "xiaomi": ("com.miui.home", "com.miui.securitycenter"),
    "oppo": ("com.android.launcher", "com.oplus.camera"),
    "vivo": ("com.bbk.launcher2", "com.vivo.permissionmanager"),
    "motorola": ("com.motorola.launcher3", "com.motorola.moto"),
}


@lru_cache(maxsize=16)
def _build_oem_platform_cert_der(oem_family: str) -> bytes:
    """按厂商身份确定性生成合法 X.509 v3 DER 平台签名证书（供 system_certificate_der_hex 与 MD5 使用）。"""
    fam = oem_family.strip().lower() or "android"
    country, org = _OEM_CERT_META.get(fam, ("US", fam.capitalize()))
    digest = hashlib.sha256(f"oem_platform_x509:{fam}".encode("utf-8")).digest()
    serial_int = int.from_bytes(digest[:16], "big") & ((1 << 127) - 1) or 1
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Android Platform"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Android"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial_int)
        .not_valid_before(datetime(2020, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2047, 12, 31, tzinfo=timezone.utc))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


@lru_cache(maxsize=1)
def load_device_pool() -> tuple[dict, ...]:
    """加载 device/profiles/data/devices/*.json 下全部设备主配置（按 profile_id 排序）。"""
    if not _DEVICES_DIR.is_dir():
        return ()
    specs: list[dict] = []
    for path in sorted(_DEVICES_DIR.glob("*.json")):
        if path.name.endswith("-camera.json"):
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        data["_file"] = path.name
        specs.append(data)
    specs.sort(key=lambda item: str(item.get("profile_id") or item["_file"]))
    return tuple(specs)


def list_device_profile_ids() -> list[str]:
    return [str(item.get("profile_id") or item["_file"]) for item in load_device_pool()]


def get_device_spec(profile_id: str) -> dict | None:
    """支持通过文件名、profile_id、device_model 或 market_name 检索设备池中指定机型。"""
    target = profile_id.strip().lower()
    for item in load_device_pool():
        pid = str(item.get("profile_id") or "").lower()
        fname = str(item.get("_file") or "").lower()
        dmodel = str(item.get("device_model") or "").lower()
        mname = str(item.get("market_name") or "").lower()
        if target in (pid, fname, fname.removesuffix(".json"), dmodel, mname):
            return item
    # 支持前/子串匹配便于按简称指定（如 "samsung-s24" / "redmi-k80"）
    for item in load_device_pool():
        fname = str(item.get("_file") or "").lower().removesuffix(".json")
        pid = str(item.get("profile_id") or "").lower()
        if target in fname or target in pid:
            return item
    return None


# 各站点目标市场真实 Android 品牌分布权重（参考 2025-2026 Counterpoint / Omdia / StatCounter 区域存量与出货份额）
_REGION_BRAND_WEIGHTS: dict[str, dict[str, float]] = {
    "br": {
        "samsung": 4.2,
        "motorola": 1.6,
        "xiaomi": 2.4,
        "oppo": 1.4,
        "vivo": 1.0,
        "realme": 0.45,
        "google": 0.45,
    },
    "th": {
        "oppo": 3.2,
        "samsung": 3.2,
        "xiaomi": 2.1,
        "vivo": 1.8,
        "google": 0.85,
        "realme": 0.35,
        "motorola": 0.06,
    },
    "vn": {
        "samsung": 3.6,
        "xiaomi": 2.7,
        "oppo": 2.6,
        "vivo": 1.1,
        "google": 0.45,
        "realme": 0.45,
        "motorola": 0.04,
    },
    "id": {
        "oppo": 2.9,
        "xiaomi": 2.6,
        "vivo": 2.3,
        "samsung": 2.4,
        "realme": 0.65,
        "google": 0.35,
        "motorola": 0.06,
    },
    "tw": {
        "oppo": 3.0,
        "google": 2.6,
        "xiaomi": 2.4,
        "vivo": 2.0,
        "samsung": 0.0,
        "realme": 0.0,
        "motorola": 0.0,
    },
}

# 按多轮合规实测单号均值分层的机型系数：仅保留高权重主流一线 Global 机型，彻底清零低寿/4G低端/国内专版模型
_MODEL_TIER_WEIGHT_FACTORS: dict[str, float] = {
    "SM-S921B": 3.2,
    "PIXEL 6": 2.6,
    "CPH2625": 2.2,
    "V2318": 1.6,
    "2312DRA50G": 1.5,
    "24117RN76G": 1.4,
    # 实测长期处于低寿/惩罚区间的模型与低端 4G 老机：权重清零从默认随机池彻底剔除
    "CPH2599": 0.0,
    "2406APNFAG": 0.0,
    "SM-A356E": 0.0,
    "SM-A556E": 0.0,
    "SM-A155F": 0.0,
    "RMX3840": 0.0,
    "24069PC21G": 0.0,
    "2311DRK48G": 0.0,
    "CPH2565": 0.0,
    "V2247": 0.0,
    "MOTOROLA EDGE 50 PRO": 0.0,
    "MOTO G84 5G": 0.0,
    "REDMI NOTE 8 PRO": 0.0,
    "V2203A": 0.0,
    "V2203": 0.0,
    "V2314A": 0.0,
    "V2361A": 0.0,
    "PGZ110": 0.0,
    "RMX3372": 0.0,
    "RMX8899": 0.0,
}


def _canonical_brand_group(spec: dict) -> str:
    brand = str(spec.get("device_brand") or "").strip().lower()
    if brand in ("xiaomi", "redmi", "poco"):
        return "xiaomi"
    if brand in ("vivo", "iqoo"):
        return "vivo"
    if brand in ("oppo", "oneplus"):
        return "oppo"
    return brand


def _is_china_domestic_spec(spec: dict) -> bool:
    """识别仅面向中国大陆发售的专版机型或 CNXM 固件。"""
    if str(spec.get("market_region") or "").strip().lower() == "global":
        return False
    if _is_pixel_spec(spec):
        return False
    fp = str(spec.get("build_fingerprint") or "")
    model = str(spec.get("device_model") or "").strip().upper()
    lc = spec.get("local_configuration") or {}
    np = lc.get("native_properties") or {}
    display_id = str(np.get("ro.build.display.id") or "")
    if any(tag in fp for tag in ("MIXM", "TWXM", "THXM", "IDXM", "BRXM", "EEAXM", "_EX")):
        return False
    brand = str(spec.get("device_brand") or "").strip().lower()
    if brand in ("samsung", "motorola"):
        return False
    if "CNXM" in fp or "(CN" in display_id:
        return True
    # 识别小米/vivo/realme/OnePlus 国内型号尾缀（如 24117RK2CC, V2203A, PGZ110, RMX3372）
    if model.endswith("C") or (brand in ("vivo", "iqoo") and model.endswith("A")):
        return True
    if model in ("PGZ110", "RMX3372", "RMX8899"):
        return True
    return False


def _spec_region_weight(spec: dict, region_code: str | None) -> float:
    """按目标市场真实品牌格局、海外 Global SKU 与 OS API 生命周期精确加权。"""
    os_api = int(spec.get("os_api") or 34)
    lc = spec.get("local_configuration") or {}
    uts_rel = str((lc.get("uts_name") or {}).get("release") or "")
    brand_group = _canonical_brand_group(spec)
    rc = (region_code or "").strip().lower()

    is_cn_sku = _is_china_domestic_spec(spec)
    if is_cn_sku:
        # 彻底剔除中国内地专版固件，避免参与海外站点随机抽样
        return 0.0

    model_upper = str(spec.get("device_model") or "").strip().upper()
    if rc == "tw" and model_upper == "SM-S921B":
        # 实测 TW 市场欧版 Exynos SM-S921B 13/13 触发 @0 弹码，TW 默认池剔除该型号
        return 0.0

    base_weight = _REGION_BRAND_WEIGHTS.get(rc, {}).get(brand_group, 1.0) if rc else 1.0
    if base_weight <= 0.0:
        return 0.0

    # 按 2025-2026 全球在网 Android API 活跃大盘调节权重
    if os_api >= 37:
        api_factor = 0.06
    elif os_api == 36:
        api_factor = 1.05
    elif os_api == 35:
        api_factor = 1.25
    elif os_api == 34:
        api_factor = 0.95
    elif os_api == 33:
        api_factor = 0.42
    elif os_api <= 32:
        return 0.0
    else:
        api_factor = 0.70

    weight = base_weight * api_factor
    model_upper = str(spec.get("device_model") or "").strip().upper()
    tier_factor = _MODEL_TIER_WEIGHT_FACTORS.get(model_upper, 1.0)
    if tier_factor <= 0.0:
        return 0.0
    weight *= tier_factor
    if "-dirty" in uts_rel:
        weight *= 0.25
    return max(0.01, weight)


def pick_device_spec(
    rng: random.Random,
    *,
    device_profile: str | None = None,
    reference_ms: int | None = None,
    min_api: int = 29,
    region_code: str | None = None,
) -> dict | None:
    """从设备池中选择或按地区权重抽取一台满足构建时间与 API 要求的真实机型配置。"""
    pool = load_device_pool()
    if not pool:
        return None
    if device_profile and device_profile.lower() != "random":
        matched = get_device_spec(device_profile)
        if matched is None:
            raise ValueError(f"未在设备池中找到指定设备配置：{device_profile}")
        return matched
    candidates = [
        item for item in pool
        if int(item.get("os_api") or 0) >= min_api
        and (
            reference_ms is None
            or reference_ms - int(item.get("build_date_utc") or 0) * 1000 >= 60_000
        )
    ]
    if not candidates:
        candidates = [item for item in pool if int(item.get("os_api") or 0) >= min_api] or list(pool)
    if region_code is not None:
        rc = region_code.strip().lower()
        brand_targets = _REGION_BRAND_WEIGHTS.get(rc)
        if brand_targets:
            # 按品牌组严格归一化，消除池内各品牌 SKU 数量不等带来的占比倾斜
            raw_weights = [_spec_region_weight(item, region_code) for item in candidates]
            group_sums: dict[str, float] = {}
            for item, raw_w in zip(candidates, raw_weights):
                if raw_w > 0.0:
                    bg = _canonical_brand_group(item)
                    group_sums[bg] = group_sums.get(bg, 0.0) + raw_w
            weights = []
            for item, raw_w in zip(candidates, raw_weights):
                if raw_w <= 0.0:
                    weights.append(0.0)
                else:
                    bg = _canonical_brand_group(item)
                    target = brand_targets.get(bg, 1.0)
                    gsum = group_sums.get(bg) or 1.0
                    weights.append(target * (raw_w / gsum))
            if sum(weights) <= 0.0:
                weights = [1.0] * len(candidates)
            return rng.choices(candidates, weights=weights, k=1)[0]
        weights = [_spec_region_weight(item, region_code) for item in candidates]
        if sum(weights) <= 0.0:
            weights = [1.0] * len(candidates)
        return rng.choices(candidates, weights=weights, k=1)[0]
    active_global = [item for item in candidates if _spec_region_weight(item, None) > 0.0]
    return rng.choice(active_global or candidates)


def _is_pixel_spec(spec: dict) -> bool:
    brand = str(spec.get("device_brand") or "").strip().lower()
    model = str(spec.get("device_model") or "").strip().lower()
    return brand == "google" or model.startswith("pixel")


def _parse_build_fields(spec: dict) -> tuple[str, str, int, str, str]:
    lc = spec.get("local_configuration") or {}
    native_props = lc.get("native_properties") or {}
    fp = str(spec.get("build_fingerprint") or "")
    fp_parts = fp.split("/")
    # brand/product/device:ver/build_id/incremental:user/tags
    fp_build_id = ""
    fp_inc = ""
    if len(fp_parts) >= 5:
        fp_build_id = fp_parts[3]
        fp_inc = fp_parts[4].split(":")[0]
    build_id = str(native_props.get("ro.build.id") or fp_build_id or "AP3A.240905.015")
    inc = str(native_props.get("ro.build.version.incremental") or fp_inc or "1")
    build_sec = int(spec.get("build_date_utc") or native_props.get("ro.build.date.utc") or 1750000000)
    raw_patch = str(native_props.get("ro.build.version.security_patch") or "2025-10-05")
    digits = re.sub(r"[^0-9]", "", raw_patch)
    patch_ym = digits[:6] if len(digits) >= 6 else "202510"
    tags = str(spec.get("build_tags") or "release-keys").split()[0]
    return build_id, inc, build_sec, patch_ym, tags


def _resolve_soc_hardware(spec: dict) -> tuple[str, str, str, str, str, str, str, str, str]:
    """返回 (soc_name, chipset_kind, gpu_vendor, gpu_renderer, gpu_gl, cpu_big, cpu_little, ufs_dev, codec_prefix)."""
    lc = spec.get("local_configuration") or {}
    np = lc.get("native_properties") or {}
    soc = str(np.get("ro.soc.model") or spec.get("platform") or spec.get("hardware") or "").strip()
    hw = str(spec.get("hardware") or spec.get("build_platform") or "").strip().lower()
    soc_upper = soc.upper()

    if hw == "qcom" or soc_upper.startswith("SM") or soc_upper.startswith("QCM"):
        for prefix, info in _QCOM_GPU_MAP.items():
            if prefix in soc_upper:
                return (soc or prefix, "qcom", "Qualcomm", info[0], info[1], info[2], info[3], "1d84000.ufshc", "qti")
        return (soc or "SM8550", "qcom", "Qualcomm", "Adreno (TM) 740",
                "OpenGL ES 3.2 V@0702.0 (GIT@9a11e30, I42d0a09, 1712000000)", "cortex-a715", "cortex-a510", "1d84000.ufshc", "qti")

    if "mt" in hw or soc_upper.startswith("MT"):
        for prefix, info in _MTK_GPU_MAP.items():
            if prefix in soc_upper or prefix.lower() in hw:
                return (soc or prefix, "mtk", "ARM", info[0], info[1], info[2], info[3], "11270000.ufshci", "mtk")
        if int(spec.get("os_api") or 34) <= 30:
            info = _MTK_GPU_MAP["MT6785"]
            return (soc or "MT6785", "mtk", "ARM", info[0], info[1], info[2], info[3], "11270000.msdc0", "mtk")
        info = _MTK_GPU_MAP["MT6895"]
        return (soc or hw.upper() or "MT6895", "mtk", "ARM", info[0], info[1], info[2], info[3], "11270000.ufshci", "mtk")

    if hw.startswith("s5e") or soc_upper.startswith("S5E"):
        for prefix, info in _EXYNOS_GPU_MAP.items():
            if prefix in soc_upper or prefix.lower() in hw:
                # S5E8835 (Exynos 1380) 实为 ARM Mali-G68，其余 8845/9945 为 Samsung Xclipse RDNA
                is_mali_exynos = (prefix == "S5E8835")
                gpu_vendor_name = "ARM" if is_mali_exynos else "Samsung"
                vk_chip = "exynos_mali" if is_mali_exynos else "exynos"
                return (soc or prefix, vk_chip, gpu_vendor_name, info[0], info[1], info[2], info[3], "13120000.ufs", "exynos")
        info = _EXYNOS_GPU_MAP["S5E8845"]
        return (soc or "s5e8845", "exynos", "Samsung", info[0], info[1], info[2], info[3], "13120000.ufs", "exynos")

    # Pixel / Tensor 或其他 fallback
    return (soc or "Tensor", "tensor", "ARM", "Mali-G78",
            "OpenGL ES 3.2 v1.r54p1-12eac0.e731c59c197b2708130dcb68dd864b44",
            "cortex-a55", "cortex-a53", "14700000.ufs", "exynos")


# 未带 -camera.json 的全球主力机型按档位匹配的常见真实传感器尺寸
_FALLBACK_CAMERA_SPECS: dict[str, tuple[tuple[int, int], tuple[int, int]]] = {
    "samsung_galaxy_s24_s921b_api36": ((4000, 3000), (4000, 3000)),
    "samsung_galaxy_a55_a556e_api35": ((4080, 3060), (6560, 4928)),
    "samsung_galaxy_a35_a356e_global_api35": ((4080, 3060), (4160, 3120)),
    "samsung_galaxy_a15_a155f_global_api34": ((4080, 3060), (4160, 3120)),
    "motorola_edge50_pro_global_api35": ((4096, 3072), (8192, 6144)),
    "motorola_moto_g84_global_api34": ((4096, 3072), (4608, 3456)),
    "oppo_a78_cph2565_global_api34": ((4080, 3060), (3264, 2448)),
    "realme_12_pro_plus_rmx3840_global_api35": ((4096, 3072), (6528, 4896)),
    "redmi_note14_tanzanite_global_api35": ((4000, 3000), (5184, 3888)),
    "vivo_y36_pd2278f_global_api34": ((4080, 3060), (4608, 3456)),
    "xiaomi_14t_degas_global_api35": ((4096, 3072), (6528, 4896)),
    "poco_f6_peridot_global_api35": ((4096, 3072), (5184, 3888)),
    "oppo_reno12_cph2625_global_api35": ((4096, 3072), (6528, 4896)),
    "oppo_reno11_cph2599_global_api35": ((4096, 3072), (6528, 4896)),
    "vivo_v30_pd2323f_global_api35": ((4096, 3072), (8192, 6144)),
    "poco_x6_pro_duchamp_global_api35": ((4624, 3468), (4608, 3456)),
}


def _update_camera_records(p: DeviceReport, spec: dict) -> None:
    cam_file = spec.get("camera_profile_file")
    pid = str(spec.get("profile_id") or "").lower()
    if not cam_file:
        if pid in _FALLBACK_CAMERA_SPECS and len(p.field_86) >= 2:
            (back_w, back_h), (front_w, front_h) = _FALLBACK_CAMERA_SPECS[pid]
            p.field_86[0].width = back_w
            p.field_86[0].height = back_h
            p.field_86[1].width = front_w
            p.field_86[1].height = front_h
        return
    cam_path = _DEVICES_DIR / str(cam_file)
    if not cam_path.is_file():
        return
    try:
        cam_data = json.loads(cam_path.read_text(encoding="utf-8"))
    except Exception:
        return
    cameras = cam_data.get("cameras") or {}
    streams = cam_data.get("camera_streams") or {}
    back_w, back_h = 4080, 3072
    front_w, front_h = 3280, 2464
    found_back = False
    found_front = False
    for cid, meta in cameras.items():
        facing = meta.get("LENS_FACING")
        sizes_dict = (streams.get(cid) or {}).get("sizes") or {}
        all_sizes = sizes_dict.get("256") or sizes_dict.get("32") or []
        best_wh = None
        best_area = 0
        for s in all_sizes:
            if isinstance(s, str) and "x" in s:
                try:
                    sw, sh = map(int, s.lower().split("x", 1))
                    if sw * sh > best_area:
                        best_area = sw * sh
                        best_wh = (sw, sh)
                except ValueError:
                    pass
        if facing == 1 and not found_back and best_wh:
            back_w, back_h = best_wh
            found_back = True
        elif facing == 0 and not found_front and best_wh:
            front_w, front_h = best_wh
            found_front = True
    if len(p.field_86) >= 2:
        p.field_86[0].width = back_w
        p.field_86[0].height = back_h
        p.field_86[1].width = front_w
        p.field_86[1].height = front_h


def apply_external_device_spec(
    p: DeviceReport,
    ph: dict,
    spec: dict,
    rng: random.Random,
) -> tuple[DeviceReport, dict, bool]:
    """把真实采集设备 spec 全套映射进 DeviceReport 与 hardware dict，返回 (profile, phone, is_pixel)。"""
    is_pixel = _is_pixel_spec(spec)
    if is_pixel:
        return p, ph, True

    build_id, inc, build_sec, patch_ym, tags = _parse_build_fields(spec)
    brand = str(spec.get("device_brand") or "Xiaomi")
    manufacturer = str(spec.get("device_manufacturer") or brand)
    model = str(spec.get("device_model") or "Redmi")
    b_device = str(spec.get("build_device") or spec.get("build_product") or model)
    b_product = str(spec.get("build_product") or b_device)
    b_board = str(spec.get("build_board") or b_device)
    b_platform = str(spec.get("build_platform") or "").strip()
    raw_hw = str(spec.get("hardware") or b_platform or b_board).strip() or b_board
    # 防止同系 MTK 模板混贴导致 ro.hardware 与 ro.build.board/platform 冲突（如 CPH2599 mt6878 vs k6877v1_64）
    if b_platform.lower().startswith("mt") and raw_hw.lower().startswith("mt") and raw_hw.lower() != b_platform.lower():
        b_hardware = b_platform
    else:
        b_hardware = raw_hw
    os_ver = str(spec.get("os_version") or "15")
    os_api = int(spec.get("os_api") or 35)
    first_api = str(spec.get("first_api_level") or max(29, os_api - 2))
    fp_str = str(spec.get("build_fingerprint") or f"{brand}/{b_device}/{b_device}:{os_ver}/{build_id}/{inc}:user/{tags}")

    lc = spec.get("local_configuration") or {}
    uts = lc.get("uts_name") or {}
    raw_krel = str(uts.get("release") or "5.15.167-android14-8-g0000000")
    k_rel = re.sub(r"-dirty$", "", raw_krel)
    k_ver = str(uts.get("version") or "#1 SMP PREEMPT Mon Jan 12 08:00:00 UTC 2026")

    # 1. 品牌 / 机型 / ROM / 内核（清除 Pixel 残留基带与编译主机）
    brand_lower = brand.lower()
    oem_family = (
        "xiaomi" if brand_lower in ("xiaomi", "redmi", "poco")
        else "oppo" if brand_lower in ("oneplus", "realme", "oppo")
        else "vivo" if brand_lower in ("vivo", "iqoo")
        else "samsung" if brand_lower == "samsung"
        else "motorola" if brand_lower == "motorola"
        else brand_lower
    )
    build_digest = hashlib.sha256(f"{brand}:{model}:{build_id}:{os_api}".encode()).digest()
    p.field_9 = manufacturer
    p.field_10 = model
    p.field_214 = model
    p.field_12 = os_ver
    p.field_90 = str(os_api)
    p.field_17 = fp_str
    p.field_47 = "unknown"
    # 按 Android OS API 与 OEM ROM 分化 libc environ 变量键名（摆脱 36 台全池一字不差撞串）
    if isinstance(p.field_154, str) and p.field_154:
        env_keys = [k for k in p.field_154.split(",") if k]
        if os_api <= 29:
            env_keys = [
                k for k in env_keys
                if k not in ("ANDROID_I18N_ROOT", "ANDROID_ART_ROOT", "ANDROID_SOCKET_usap_pool_primary")
            ]
            if "ANDROID_RUNTIME_ROOT" not in env_keys:
                env_keys.append("ANDROID_RUNTIME_ROOT")
        else:
            # 并非所有 OEM ROM / 启动阶段均默认开启或保留 usap_pool_primary
            if oem_family in ("samsung", "oppo", "vivo", "motorola") and (build_digest[27] % 3 != 0):
                env_keys = [k for k in env_keys if k != "ANDROID_SOCKET_usap_pool_primary"]
            elif oem_family == "xiaomi" and (build_digest[27] & 1):
                env_keys = [k for k in env_keys if k != "ANDROID_SOCKET_usap_pool_primary"]
            # 不同 OEM init.environ.rc 常见标准只读根路径环境变量
            oem_extra_env = {
                "samsung": ("ANDROID_STORAGE", "ANDROID_DATA", "ANDROID_ROOT"),
                "xiaomi": ("ANDROID_STORAGE", "ANDROID_ROOT"),
                "oppo": ("ANDROID_STORAGE", "ANDROID_DATA"),
                "vivo": ("ANDROID_STORAGE", "ANDROID_DATA"),
                "motorola": ("ANDROID_ROOT",),
            }.get(oem_family, ())
            for ek in oem_extra_env:
                if (build_digest[28] ^ sum(ord(c) for c in ek)) % 2 == 0 and ek not in env_keys:
                    env_keys.append(ek)
        p.field_154 = ",".join(env_keys)
    p.field_48 = f"{build_id} {tags}"
    p.field_49 = str(build_sec)
    p.field_50 = tags
    p.field_51 = b_hardware
    p.field_52 = brand
    p.field_53 = b_product
    p.field_59 = b_board
    p.field_60 = b_device
    p.field_248 = f"Dalvik/2.1.0 (Linux; U; Android {os_ver}; {model} Build/{build_id})"
    p.field_252 = k_rel
    p.field_253 = k_ver
    if p.field_41:
        p.field_41.N7 = f"Linux localhost {k_rel} {k_ver} aarch64 Toybox"
    p.field_8192 = b_product
    p.field_8193 = build_id
    p.field_8194 = inc
    p.field_8195 = "user"
    p.field_8267 = f"{brand.lower()}-build"
    p.field_8268 = "ubuntu"
    p.field_8269 = f"{b_device}-user"
    p.field_8322 = manufacturer
    p.field_8350 = first_api
    p.field_8352 = first_api
    p.field_8353 = patch_ym

    if p.field_56:
        t14 = p.field_56[0].T14
        t14.S9 = manufacturer
        t14.S10 = model
        t14.S12 = os_ver
        t14.S17 = fp_str
        t14.S47 = "unknown"
        t14.S48 = f"{build_id} {tags}"
        t14.S49 = str(build_sec * 1000)
        t14.S50 = tags
        t14.S51 = b_hardware
        t14.S52 = brand
        t14.S53 = b_product
        t14.S59 = b_board
        t14.S60 = b_device
        t14.S89 = str(os_api)

    # 2. SoC / GPU / Codec / UFS / Sensors
    soc_name, chipset_kind, gpu_vendor, gpu_renderer, gpu_gl, cpu_big, cpu_little, ufs_dev, codec_prefix = _resolve_soc_hardware(spec)
    base_chipset_kind = "exynos" if chipset_kind == "exynos_mali" else chipset_kind
    ph["chipset_kind"] = base_chipset_kind
    cores = int(spec.get("cpu_cores") or 8)
    p.field_21 = str(cores)
    p.field_322 = str(cores)
    p.field_333 = f"0-{max(0, cores - 1)}"
    if p.field_56:
        p.field_56[0].T14.S21 = str(cores)
    p.field_185 = soc_name
    p.field_8323 = soc_name
    p.field_83 = gpu_vendor
    p.field_84 = gpu_renderer
    p.field_85 = gpu_gl
    p.field_8286 = cpu_big
    p.field_8287 = cpu_little
    p.field_8296 = ufs_dev
    p.field_8297 = ufs_dev

    if p.field_276:
        codec_cls = type(p.field_276[0])
        # 严格对齐客户端 field_276 过滤规则（docs/device/br/BR_3.85.37_report字段来源详表.md）：
        # 仅保留 !isEncoder、非 c2.android./OMX.google. 前缀、非 .secure 后缀、
        # 且名称匹配 (h264|h263|vp8|vp9|hevc) 的硬件视频解码器（严禁出现 encoder / c2.android.* / avc / av1 / aac / opus）
        if codec_prefix == "exynos":
            codec_names = (
                "c2.exynos.h263.decoder",
                "c2.exynos.h264.decoder",
                "c2.exynos.hevc.decoder",
                "c2.exynos.vp8.decoder",
                "c2.exynos.vp9.decoder",
            )
        elif codec_prefix == "mtk":
            codec_names = (
                "c2.mtk.hevc.decoder",
                "c2.mtk.vp9.decoder",
                "c2.mtk.vp8.decoder",
            )
        else:
            codec_names = (
                f"c2.{codec_prefix}.hevc.decoder",
                f"c2.{codec_prefix}.vp9.decoder",
                f"c2.{codec_prefix}.vp8.decoder",
            )
        p.field_276 = [
            codec_cls(name=cname, hardware_accelerated=True, vendor=True)
            for cname in codec_names
        ]

    # 2.1 对齐真实 SoC 制造商、合法手机基带版本 (47 / T14.S47) 与厂商 ROM 构建主机 (8267 / 8268)
    prop_digest = hashlib.sha256(f"{brand}:{model}:{build_id}:{inc}:{os_api}".encode()).digest()
    native_props = lc.get("native_properties") or {}
    raw_baseband = str(spec.get("baseband") or native_props.get("gsm.version.baseband") or "").strip()
    if raw_baseband and raw_baseband.lower() != "unknown":
        baseband_str = raw_baseband
    elif oem_family == "samsung" or base_chipset_kind == "exynos":
        bb_prefix = inc[:5] if len(inc) >= 5 else re.sub(r"[^A-Z0-9]", "", model.upper().replace("SM-", ""))[:5]
        baseband_str = f"{bb_prefix}XXU{prop_digest[0] % 7 + 1}{prop_digest[1:4].hex().upper()}"
    elif base_chipset_kind == "qcom":
        if os_api >= 34:
            baseband_str = (
                f"MPSS.DE.3.0-0{1200 + int.from_bytes(prop_digest[0:2], 'little') % 8000}"
                f"-{prop_digest[2:5].hex().upper()}"
            )
        else:
            baseband_str = f"MPSS.HI.4.3.c2-00{100 + prop_digest[0] % 800}-TH_{prop_digest[1] % 9 + 1:02d}"
    elif base_chipset_kind == "mtk":
        soc_upper_bb = soc_name.upper()
        is_4g_mtk = os_api <= 30 or soc_upper_bb.startswith("MT67") or ("mt67" in b_hardware.lower())
        if is_4g_mtk:
            baseband_str = f"MOLY.LR13.R1.TC8.SP.V2.P{12 + prop_digest[0] % 55}"
        else:
            baseband_str = f"MOLY.NR17.R1.TC8.PR2.SP.V2.P{10 + prop_digest[0] % 60}"
    else:
        baseband_str = f"g5123b-{140000 + prop_digest[0] * 30}"

    p.field_47 = baseband_str
    if p.field_56:
        p.field_56[0].T14.S47 = baseband_str

    # 正常量产手机常规冷启动 ro.bootmode 为 normal（三星部分固件或 Pixel 亦可见 unknown）
    if oem_family == "samsung":
        p.field_8298 = "normal" if (prop_digest[8] % 3 != 0) else "unknown"
    else:
        p.field_8298 = "normal"

    p.field_8322 = (
        "Qualcomm" if base_chipset_kind == "qcom"
        else "Mediatek" if base_chipset_kind == "mtk"
        else "Samsung" if base_chipset_kind == "exynos"
        else "Google"
    )
    if oem_family == "xiaomi":
        p.field_8267 = "builder"
        p.field_8268 = (
            f"pangu-build-component-system-{110000 + int.from_bytes(prop_digest[3:5], 'little') % 90000}"
            f"-{prop_digest[5:7].hex()}"
        )
    elif oem_family == "oppo":
        p.field_8267 = "root"
        p.field_8268 = f"dg02-pool{10 + prop_digest[3] % 40}-kvm{10 + prop_digest[4] % 80}"
    elif oem_family == "vivo":
        p.field_8267 = "compiler"
        p.field_8268 = f"compiler-{10 + prop_digest[3] % 20}{10 + prop_digest[4] % 80}"
    elif oem_family == "samsung":
        p.field_8267 = "dpi"
        p.field_8268 = f"SWDD{1000 + int.from_bytes(prop_digest[3:5], 'little') % 9000}"
    elif oem_family == "motorola":
        p.field_8267 = "hudsoncm"
        p.field_8268 = f"ilclbld{10 + prop_digest[3] % 80}"

    if base_chipset_kind == "qcom":
        imu_name, imu_vendor, mag_name, mag_vendor, sensor_scale_key = rng.choice(_QCOM_SENSOR_COMBOS)
    elif base_chipset_kind == "mtk":
        imu_name, imu_vendor, mag_name, mag_vendor, sensor_scale_key = rng.choice(_MTK_SENSOR_COMBOS)
    elif base_chipset_kind == "exynos":
        imu_name, imu_vendor, mag_name, mag_vendor, sensor_scale_key = rng.choice(_EXYNOS_SENSOR_COMBOS)
    else:
        imu_name, imu_vendor, mag_name, mag_vendor, sensor_scale_key = (
            "LSM6DSR", "STMicro", "MMC56X3X", "Memsic", "tensor"
        )
    ph["chipset_kind"] = sensor_scale_key

    pid_lower = str(spec.get("profile_id") or "").lower()
    ph["has_headphone_jack"] = any(pid_lower.startswith(pref) for pref in _HEADPHONE_JACK_PREFIXES)

    if p.field_24 and getattr(p.field_24, "sensors", None):
        group_cls = type(p.field_24.sensors[0])
        extra_aux = rng.choice(([1, 4, 16, 35], [1, 4, 6, 16, 35], [1, 4, 16, 18, 19, 35]))
        if base_chipset_kind == "qcom":
            qti_types = [1, 2, 4, 5, 8, 9, 10, 11, 14, 15, 16, 17, 18, 19, 20, 65536]
            if rng.random() < 0.35:
                qti_types = [t for t in qti_types if t != 20]
            groups = [
                group_cls(vendor="QTI", types=qti_types),
                group_cls(vendor=mag_vendor, types=[2, 14]),
                group_cls(vendor=imu_vendor, types=extra_aux) if imu_vendor != "QTI" else group_cls(vendor="BOSCH", types=extra_aux),
                group_cls(vendor="Sensortek", types=[5, 8]),
            ]
            p.field_24.sensors = groups
        elif base_chipset_kind == "mtk":
            p.field_24.sensors = [
                group_cls(vendor="MTK", types=[1, 2, 4, 5, 8, 9, 10, 11, 14, 15, 16, 17, 18, 19, 20]),
                group_cls(vendor=imu_vendor, types=extra_aux),
                group_cls(vendor=mag_vendor, types=[2, 14]),
                group_cls(vendor="Sensortek", types=[5, 8]),
            ]
        elif base_chipset_kind == "exynos":
            p.field_24.sensors = [
                group_cls(vendor="Samsung", types=[1, 2, 4, 5, 8, 9, 10, 11, 14, 15, 16, 17, 18, 19, 20]),
                group_cls(vendor=imu_vendor, types=extra_aux),
                group_cls(vendor=mag_vendor, types=[2, 14]),
                group_cls(vendor="Capella", types=[5, 8]),
            ]

    # 传感器命名同步（多供应链动态组合并与 ADC 量子化步长联动，去掉单一芯片标签集群）
    if p.field_245 and len(p.field_245) >= 3:
        p.field_245[0].name = f"{imu_name} Accelerometer"
        p.field_245[1].name = f"{mag_name} Magnetometer"
        p.field_245[2].name = f"{imu_name} Gyroscope"

    # 3. 屏幕 / 分辨率 / DPI / 刷新率 / WindowMetrics / ResourceConfig / ABI / 内存 / 存储
    w = int(spec.get("resolution_width") or 1080)
    h = int(spec.get("resolution_height") or 2400)
    dpi = int(spec.get("density_dpi") or 420)
    p.field_23 = f"{w},{h},{dpi}"
    p.field_243 = [f"{w},{h}"]
    density_f = dpi / 160.0
    # 严格对齐 WindowMetrics density 固定 3 位小数格式（如 3.000 / 2.625 / 2.812）
    density_str = f"{density_f:.3f}"
    p.field_368 = f"0,0,{w},{h},{w},{h},{density_str}"
    p.field_369 = f"0,0,{w},{h},{w},{h},{density_str}"

    # 显示 HDR 能力随机型屏幕硬件定位匹配（入门/LCD 机型无 HDR 支持）
    is_budget_lcd = os_api <= 30 or any(k in soc_name.upper() for k in ("SM6225", "SM6375", "MT6789", "MT6785", "MT6835"))
    if p.field_213:
        p.field_213[0].hdr_supported = not is_budget_lcd

    # 刷新率与机型真实屏幕上限严格对齐（支持高刷/省电 60Hz 自然比例并联动 Choreographer 帧间隔）
    max_hz = _resolve_device_max_hz(spec, os_api)
    if max_hz >= 144:
        p.field_82 = rng.choices(("144.0", "120.0", "60.0"), weights=(55, 28, 17), k=1)[0]
        p.field_231 = "60.0,90.0,120.0,144.0"
    elif max_hz >= 120:
        p.field_82 = rng.choices(("120.0", "60.0"), weights=(84, 16), k=1)[0]
        p.field_231 = "60.0,90.0,120.0" if (prop_digest[9] & 1) else "60.0,120.0"
    elif max_hz >= 90:
        p.field_82 = rng.choices(("90.0", "60.0"), weights=(82, 18), k=1)[0]
        p.field_231 = "60.0,90.0"
    else:
        p.field_82 = "60.0"
        p.field_231 = "60.0"

    res_cfg = lc.get("resource_configuration") or {}
    sw_dp = int(res_cfg.get("smallest_width_dp") or round(w * 160 / dpi))
    w_dp = int(res_cfg.get("width_dp") or sw_dp)
    h_dp = int(res_cfg.get("height_dp") or round(h * 160 / dpi))
    p.field_297 = f"{sw_dp},{max(640, h_dp - 80)},{sw_dp}"

    sup_abis = list(spec.get("supported_abis") or ["arm64-v8a", "armeabi-v7a", "armeabi"])
    abis = ",".join(sup_abis)
    if "armeabi-v7a" not in sup_abis:
        # 纯 64 位新机（arm64-v8a only）无 32 位 ARM Zygote / ISA 属性
        p.field_8285 = ""
        p.field_8287 = ""
    if p.field_56:
        t14 = p.field_56[0].T14
        t14.S20 = "armeabi-v7a" if "armeabi-v7a" in sup_abis else "arm64-v8a"
    if p.field_337:
        p.field_337 = re.sub(r"sw\d+dp-w\d+dp-h\d+dp", f"sw{sw_dp}dp-w{w_dp}dp-h{h_dp}dp", p.field_337)
        p.field_337 = re.sub(r"-\d+dpi-", f"-{dpi}dpi-", p.field_337)
        p.field_337 = re.sub(r"-\d+x\d+-v\d+", f"-{h}x{w}-v{os_api}", p.field_337)
        if is_budget_lcd:
            p.field_337 = p.field_337.replace("-widecg-highdr-", "-nowidecg-lowdr-")
        p.field_337 = re.sub(r"abi:\s*.+", f"abi: {abis}", p.field_337)

    ram_bytes = int(spec.get("total_ram_bytes") or 8 * 1024**3)
    ram_gb = max(4, round(ram_bytes / (1000**3)))
    ram_avail = rng.randint(int(ram_bytes * 0.30), int(ram_bytes * 0.62))
    ph["total_memory_bytes"] = ram_bytes
    ph["available_memory_bytes"] = ram_avail
    p.field_35 = f"{ram_gb}GB,{ram_bytes}B,{ram_avail}B"

    stor_bytes = int(spec.get("internal_storage_total_bytes") or 128 * 1000**3)
    stor_gb = max(64, round(stor_bytes / (1000**3)))
    stor_gb = 64 if stor_gb < 96 else (128 if stor_gb < 192 else (256 if stor_gb < 384 else 512))
    used_min = int(stor_bytes * 0.10)
    used_max = int(stor_bytes * 0.55)
    ph["storage_bytes"] = stor_bytes
    ph["used_storage_min"] = used_min
    ph["used_storage_max"] = used_max
    _, fs_ident, *_ = p.field_36.split(",")
    p.field_36 = f"{stor_gb}GB,{fs_ident},{stor_bytes}B,{rng.randint(used_min, used_max)}B"

    # 3.1 按真机实测 filesystems、厂商与 Build 确定性分化 /system 分区与 build.prop 尺寸（联动 292 挂载表）
    raw_filesystems = lc.get("filesystems") or {}
    root_fs_meta = raw_filesystems.get("/") if isinstance(raw_filesystems, dict) else None
    raw_root_type = str(root_fs_meta.get("type") or "").strip().lower() if isinstance(root_fs_meta, dict) else ""
    if raw_root_type == "erofs":
        use_erofs = True
    elif raw_root_type == "ext4":
        use_erofs = False
    else:
        use_erofs = (
            os_api >= 33
            and oem_family in ("xiaomi", "oppo", "vivo", "motorola")
            and (build_digest[29] % 3 != 0)
        )
    sys_type = "3774210530" if use_erofs else "61267"
    sys_base_mb = (1792 if use_erofs else 2048) + max(0, os_api - 29) * 192 + (int.from_bytes(build_digest[:2], "little") % 768)
    sys_total = ((sys_base_mb * 1024 * 1024) // 4096) * 4096
    fill_ratio = (0.95 + (build_digest[2] % 5) * 0.008) if use_erofs else (0.86 + (build_digest[2] % 9) * 0.01)
    sys_used = ((int(sys_total * fill_ratio)) // 4096) * 4096
    p.field_37 = f"{sys_type},{sys_total}B,{sys_used}B"
    if p.field_320 is not None:
        p.field_320.size = 3800 + (int.from_bytes(build_digest[3:5], "little") % 3800)

    bat_cap = int(spec.get("battery_capacity") or 5000)
    p.field_55.capacity = f"{bat_cap:.2f}"

    # 4. 清理 Google Pixel / Exynos 专属系统挂载与虚拟生物识别路径，按 OS API 对齐分区/APEX 年代并清除 Keystore 硬件残影
    _pixel_mount_markers = [
        "com.google.pixel.",
        "/mnt/vendor/efs",
        "/mnt/vendor/efs_backup",
        "/mnt/vendor/modem_userdata",
        "biometrics.fingerprint.virtual",
        "biometrics.face.virtual",
    ]
    if oem_family != "samsung":
        _pixel_mount_markers.append("/mnt/vendor/modem_img")
    if os_api < 34:
        _pixel_mount_markers.append("/mnt/vm")
    if os_api <= 30:
        _pixel_mount_markers.extend([
            " /vendor_dlkm ",
            "/bootstrap-apex",
        ])
    if os_api <= 29:
        _pixel_mount_markers.extend([
            " /system_ext ",
            "/data_mirror",
            "/linkerconfig",
            "/apex/com.android.art",
            "/apex/com.android.i18n",
            "/apex/com.android.permission",
        ])
    _high_api_apex_markers = (
        "com.android.adservices",
        "com.android.uwb",
        "com.android.virt",
        "com.android.compos",
        "com.android.profiling",
        "com.android.uprobestats",
        "com.android.ondevicepersonalization",
        "com.android.healthfitness",
        "com.android.devicelock",
        "com.android.telephonycore",
        "com.android.rkpd",
        "com.android.nfcservices",
    )
    _api30_exclude_apex_markers = (
        "com.android.appsearch",
        "com.android.scheduling",
        "com.android.crashrecovery",
        "com.android.btservices",
        "com.android.bt",
        "com.android.tethering",
        "com.android.cellbroadcast",
        "com.android.mediaprovider",
    )
    # Mainline APEX 按 Android OS API 与 ROM Build 生成真实月度版本号（如 @351120000），供 292 挂载表与 38 系统包共用
    apex_month = 2 + (build_digest[30] % 11)
    apex_patch = 10000 + (int.from_bytes(build_digest[30:32], "little") % 80000)
    apex_version_num = int(f"{os_api}{apex_month:02d}{apex_patch:05d}")
    apex_tag = f"@{apex_version_num}"
    if p.field_292:
        wv_apex_ver = (
            "150010100" if os_api <= 29
            else "160020100" if os_api <= 32
            else "170030200" if os_api == 33
            else "180040300" if os_api == 34
            else "190250226"
        )
        filtered_mounts = []
        for row in p.field_292:
            if any(m in row for m in _pixel_mount_markers):
                continue
            if os_api < 34 and any(m in row for m in _high_api_apex_markers):
                continue
            if os_api <= 30 and any(m in row for m in _api30_exclude_apex_markers):
                continue
            row = row.replace("@361099999", apex_tag)
            row = row.replace("@190250226", f"@{wv_apex_ver}")
            if use_erofs and " - ext4 " in row and any(mp in row for mp in (" / / ", " /system_ext ", " /product ", " /vendor ", " /vendor_dlkm ")):
                row = row.replace(" - ext4 ", " - erofs ", 1)
            filtered_mounts.append(row)
        p.field_292 = filtered_mounts
    p.field_247 = None

    # 4.1 同步 Vulkan GPU 型号、vendorID/driverID/deviceID、扩展集合、内存堆与系统包 APK 版本
    p.field_346 = gpu_renderer
    p.field_353 = gpu_renderer
    vk_api_int = 4206592 if os_api >= 34 else 4198400  # Vulkan 1.3.0 / 1.1.0
    base_vk_exts = [
        e for e in (p.field_344.split(",") if p.field_344 else [])
        if e and e != "VK_GOOGLE_surfaceless_query"
    ]
    soc_u_vk = soc_name.upper()
    is_uma_single_heap = (
        chipset_kind in ("mtk", "exynos_mali")
        and (ram_gb <= 6 or any(k in soc_u_vk for k in ("MT6789", "MT6835", "MT6785", "S5E8835")))
    )
    if is_uma_single_heap:
        p.field_359 = "1"
        p.field_360 = json.dumps([f"{ram_bytes},1"])
        p.field_361 = "3"
        p.field_362 = json.dumps(["0,1", "0,7", "0,11"])
    else:
        p.field_359 = "2"
        ion_heap_bytes = rng.choice((104857600, 134217728, 268435456))
        p.field_360 = json.dumps([f"{ram_bytes},1", f"{ion_heap_bytes},1"])
        if chipset_kind == "qcom":
            mem_types = rng.choice((["0,7", "0,11", "0,17", "1,33"], ["0,1", "0,7", "0,11", "0,17", "1,33"]))
        else:
            mem_types = rng.choice((["0,1", "0,7", "0,11", "1,33"], ["0,7", "0,11", "0,17", "1,33"]))
        p.field_361 = str(len(mem_types))
        p.field_362 = json.dumps(mem_types)

    if chipset_kind == "qcom":
        m_v = re.search(r"V@0?(\d+)\.(\d+)", gpu_gl)
        vk_mid = int(m_v.group(1)) if m_v else 740
        vk_low = int(m_v.group(2)) if m_v else 0
        p.field_354 = f"512.{vk_mid}.{vk_low}"
        p.field_355 = "1.3.128" if os_api >= 34 else "1.1.128"
        p.field_348 = "20803"  # 0x5143 Qualcomm
        p.field_352 = "8"      # VK_DRIVER_ID_QUALCOMM_PROPRIETARY
        p.field_342 = str(vk_api_int)
        p.field_350 = str(vk_api_int + 128)
        p.field_347 = str(0x06000000 + (int.from_bytes(build_digest[7:10], "little") & 0x00FFFFFF))
        p.field_351 = str((512 << 22) | (vk_mid << 12) | vk_low)
        qcom_extras = ["VK_QCOM_render_pass_transform", "VK_EXT_fragment_density_map"] if os_api >= 34 else ["VK_QCOM_render_pass_transform"]
        exts = list(dict.fromkeys(base_vk_exts + qcom_extras))
        p.field_344 = ",".join(exts)
        p.field_343 = str(len(exts))
    elif chipset_kind in ("mtk", "exynos_mali"):
        gl_ver = gpu_gl.replace("OpenGL ES 3.2 ", "").strip()
        p.field_354 = gl_ver
        p.field_355 = "1.3.231" if os_api >= 34 else "1.1.177"
        p.field_348 = "5045"   # 0x13B5 ARM Mali
        p.field_352 = "9"      # VK_DRIVER_ID_ARM_PROPRIETARY
        p.field_342 = str(vk_api_int)
        p.field_350 = str(vk_api_int + 231)
        p.field_347 = str(0x90000000 + (int.from_bytes(build_digest[7:10], "little") & 0x00FFFFFF))
        p.field_351 = str(180000000 + (int.from_bytes(build_digest[10:12], "little") * 1024))
        mali_extras = ["VK_ARM_rasterization_order_attachment_access"] if os_api >= 33 else []
        exts = list(dict.fromkeys(base_vk_exts + mali_extras))
        p.field_344 = ",".join(exts)
        p.field_343 = str(len(exts))
    elif chipset_kind == "exynos":
        p.field_354 = "24.2.0" if "940" in gpu_renderer else "23.4.0"
        p.field_355 = "1.3.268" if os_api >= 34 else "1.1.210"
        p.field_348 = "5197"   # 0x144D Samsung Electronics
        p.field_352 = "25"     # VK_DRIVER_ID_SAMSUNG_PROPRIETARY
        p.field_342 = str(vk_api_int)
        p.field_350 = str(vk_api_int + 268)
        p.field_347 = str(0x73000000 + (int.from_bytes(build_digest[7:10], "little") & 0x00FFFFFF))
        p.field_351 = str((24 << 22) | (2 << 12) if "940" in gpu_renderer else (23 << 22) | (4 << 12))
        xclipse_extras = ["VK_KHR_shader_float16_int8", "VK_EXT_fragment_density_map"]
        exts = list(dict.fromkeys(base_vk_exts + xclipse_extras))
        p.field_344 = ",".join(exts)
        p.field_343 = str(len(exts))

    # 4.2 厂商系统包签名 MD5 / 系统组件版本号 / 安装包版本号与目标 ROM 对齐（去 Pixel platform key 撞库）
    oem_cert_der = _build_oem_platform_cert_der(oem_family)
    ph["system_certificate_der_hex"] = oem_cert_der.hex()
    oem_cert_md5 = hashlib.md5(oem_cert_der).hexdigest()
    p.field_201 = oem_cert_md5
    p.field_235 = oem_cert_md5
    sys_base_ts = int(build_sec) * 1000 + (int.from_bytes(build_digest[12:14], "little") % 600_000)
    if p.field_338 is not None:
        p.field_338.certificate_md5 = oem_cert_md5
        p.field_338.version_name = os_ver
        p.field_338.version_code = os_api
        p.field_338.apk_size = 32_000_000 + (int.from_bytes(build_digest[14:18], "little") % 18_000_000)
        p.field_338.inode = 1800 + (build_digest[0] * 11)
        p.field_338.first_install_ms = sys_base_ts
    if p.field_340 is not None:
        p.field_340.certificate_md5 = oem_cert_md5
        p.field_340.version_name = os_ver
        p.field_340.version_code = os_api
        p.field_340.apk_size = 30_000_000 + (int.from_bytes(build_digest[16:20], "little") % 16_000_000)
        p.field_340.inode = 1100 + (build_digest[1] * 9)
        p.field_340.first_install_ms = sys_base_ts - 140
    if isinstance(p.field_339, str) and "," in p.field_339:
        parts339 = p.field_339.split(",")
        if len(parts339) >= 6:
            # 严格对齐 field_339 格式：32位证书MD5小写hex + 十进制 apk_size（不可拼 hex 字母）
            settings_apk_size = 76_000_000 + (int.from_bytes(build_digest[18:22], "little") % 22_000_000)
            parts339[0] = f"{oem_cert_md5}{settings_apk_size}"
            parts339[1] = os_ver
            parts339[2] = str(os_api)
            parts339[3] = str(sys_base_ts + 85)
            parts339[5] = str(1900 + (build_digest[2] * 13))
            p.field_339 = ",".join(parts339)

    if p.field_38 and p.field_38.packages:
        _high_api_sys_pkgs = frozenset({
            "com.android.federatedcompute.services",
            "com.android.ondevicepersonalization.services",
            "com.android.compos.payload",
            "com.android.uwb.resources",
            "com.android.rkpdapp",
            "com.android.adservices.api",
            "com.android.sdksandbox",
            "com.android.safetycenter.resources",
        })
        _api30_exclude_sys_pkgs = frozenset({
            "com.android.wifi.dialog",
            "com.android.connectivity.resources",
            "com.android.wifi.resources",
            "com.android.appsearch.apk",
            "com.android.hotspot2.osulogin",
            "com.android.server.deviceconfig.resources",
        })
        filtered_pkgs = []
        removed_sys_count = 0
        sys_cursor_ms = sys_base_ts
        used_sys_inodes: set[int] = set()

        def _next_sys_inode(pkg_name_key: str, base_min: int = 12, span: int = 2400) -> int:
            h = hashlib.sha256(f"sys-ino:{brand}:{build_id}:{pkg_name_key}".encode()).digest()
            cand = base_min + (int.from_bytes(h[:4], "little") % span)
            while cand in used_sys_inodes:
                cand += 1
            used_sys_inodes.add(cand)
            return cand

        def _next_sys_ts(pkg_name_key: str) -> int:
            nonlocal sys_cursor_ms
            h = hashlib.sha256(f"sys-ts:{brand}:{build_id}:{pkg_name_key}".encode()).digest()
            step_ms = 1 + (h[0] % 9)  # 真实 /system 预装包安装时间呈 1~9ms 非等差递增
            sys_cursor_ms += step_ms
            return sys_cursor_ms

        for pkg in p.field_38.packages:
            if pkg.is_system:
                if pkg.package_name == "com.android.uwb.resources":
                    removed_sys_count += 1
                    continue
                if os_api < 34 and pkg.package_name in _high_api_sys_pkgs:
                    removed_sys_count += 1
                    continue
                if os_api <= 30 and pkg.package_name in _api30_exclude_sys_pkgs:
                    removed_sys_count += 1
                    continue
                if pkg.package_name == "com.android.permissioncontroller" and os_api < 33:
                    pkg.version_code = os_api
                    pkg.version_name = os_ver
                elif pkg.package_name == "android.ext.services" and os_api <= 29:
                    pkg.version_code = os_api
                    pkg.version_name = os_ver
                elif pkg.version_code in (36, 361099999) or pkg.version_name == "16":
                    pkg.version_code = os_api if pkg.version_code == 36 else apex_version_num
                    pkg.version_name = os_ver
                pkg.apk_inode = _next_sys_inode(pkg.package_name, 14, 180)
                pkg.first_install_ms = _next_sys_ts(pkg.package_name)
                pkg.last_update_ms = pkg.first_install_ms
            filtered_pkgs.append(pkg)
        existing_sys_names = {pkg.package_name for pkg in filtered_pkgs}
        oem_core_pkgs = _OEM_CORE_SYSTEM_PACKAGES.get(oem_family, ())
        added_sys_count = 0
        if filtered_pkgs and oem_core_pkgs:
            pkg_cls = type(filtered_pkgs[0])
            for o_pkg in oem_core_pkgs:
                if o_pkg in existing_sys_names:
                    continue
                existing_sys_names.add(o_pkg)
                o_ts = _next_sys_ts(o_pkg)
                o_hash = hashlib.sha256(f"oem-ver:{brand}:{build_id}:{os_api}:{o_pkg}".encode()).digest()
                oem_vcode = (os_api * 10_000_000) + ((o_hash[0] % 9) * 100_000) + (o_hash[1] % 90)
                oem_vname = f"{os_ver}.{o_hash[2] % 6}.{1 + (o_hash[3] % 40):02d}"
                filtered_pkgs.append(pkg_cls(
                    first_install_ms=o_ts,
                    package_name=o_pkg,
                    label=" ",
                    version_code=oem_vcode,
                    version_name=oem_vname,
                    last_update_ms=o_ts,
                    apk_inode=_next_sys_inode(o_pkg, 420, 2200),
                    is_system=True,
                ))
                added_sys_count += 1
        p.field_38.packages = filtered_pkgs
        if p.field_147 is not None:
            p.field_147.system = max(
                sum(1 for pkg in filtered_pkgs if pkg.is_system),
                p.field_147.system - removed_sys_count + added_sys_count,
            )

    # 4.3 厂商输入设备、铃声、麦克风物理位置、系统特征与字体源差异化（联动 67/138/266/277/261）
    if oem_family == "xiaomi":
        inp_list = ["Virtual", "xiaomi-tp" if os_api >= 34 else "fts_ts", "goodix_fp" if os_api >= 33 else "uinput-goodix", "gpio-keys"]
        p.field_261 = {"0": "-39?title=MiRemix&canonical=1", "1": "-252?title=Droplets&canonical=1", "2": "-122?title=Dewdrops&canonical=1", "3": ""}
        ph["vendor_font"] = ("MiSansVF.ttf" if os_api >= 33 else "Roboto-Regular.ttf", 1900 + (build_digest[3] % 400))
    elif oem_family == "oppo":
        inp_list = ["Virtual", "oplus_touchscreen", "goodix_optical_fingerprint" if os_api >= 34 else "silead_fp", "gpio_keys"]
        ring_main = "OnePlusTune" if brand.lower() == "oneplus" else "OPPO_Tune"
        p.field_261 = {"0": f"-39?title={ring_main}&canonical=1", "1": "-252?title=Meet&canonical=1", "2": "-122?title=Gentle&canonical=1", "3": ""}
        ph["vendor_font"] = ("OPPOSans-En.ttf", 2100 + (build_digest[3] % 400))
    elif oem_family == "samsung":
        inp_list = ["Virtual", "sec_touchscreen", "gpio_keys", "uinput-sec-fp"]
        p.field_261 = {"0": "-39?title=Over_the_Horizon&canonical=1", "1": "-252?title=Spaceline&canonical=1", "2": "-122?title=Skyline&canonical=1", "3": ""}
        ph["vendor_font"] = ("SamsungOneUI-Regular.ttf", 2200 + (build_digest[3] % 400))
    elif oem_family == "motorola":
        inp_list = ["Virtual", "goodix_ts", "chipone_fp", "gpio-keys"]
        p.field_261 = {"0": "-39?title=HelloMoto&canonical=1", "1": "-252?title=Moto&canonical=1", "2": "-122?title=Chime&canonical=1", "3": ""}
        ph["vendor_font"] = ("Roboto-Regular.ttf", 2050 + (build_digest[3] % 400))
    else:
        inp_list = ["Virtual", "vivo_ts", "goodix_fp", "gpio-keys"]
        p.field_261 = {"0": "-39?title=Blue&canonical=1", "1": "-252?title=Origin&canonical=1", "2": "-122?title=Bubble&canonical=1", "3": ""}
        ph["vendor_font"] = ("vivoSansExpVF.ttf", 2300 + (build_digest[3] % 400))
    p.field_137 = ",".join(inp_list)
    p.field_138 = hashlib.md5(p.field_137.encode()).hexdigest()
    ph["input_device_names"] = inp_list

    if p.field_277 and len(p.field_277) >= 2:
        # 麦克风底噪/饱和值按单机出厂校准公差微偏，不按型号聚成一团
        min_spl = round(23.5 + (build_digest[4] % 70) * 0.1 + rng.uniform(-0.8, 0.8), 1)
        max_spl = round(127.5 + (build_digest[5] % 85) * 0.1 + rng.uniform(-1.2, 1.2), 1)
        for idx_m in range(min(2, len(p.field_277))):
            rec = p.field_277[idx_m]
            if getattr(rec, "min_spl", None) is not None:
                rec.min_spl = min_spl
            if getattr(rec, "max_spl", None) is not None:
                rec.max_spl = max_spl

    raw_sf = spec.get("system_features")
    if isinstance(raw_sf, str) and raw_sf.strip():
        lines = [
            ln.strip().removeprefix("feature:")
            for ln in raw_sf.splitlines()
            if ln.strip() and "cn.google.services" not in ln and "region_domestic" not in ln
        ]
        ph["feature_text"] = ",".join(lines)
    elif isinstance(raw_sf, list) and raw_sf:
        ph["feature_text"] = ",".join(
            str(x).strip().removeprefix("feature:")
            for x in raw_sf
            if str(x).strip() and "cn.google.services" not in str(x) and "region_domestic" not in str(x)
        )
    else:
        vk_ver = "4206592" if os_api >= 34 else "4198400"
        base_features = [
            "reqGlEsVersion=0x30002",
            "android.hardware.audio.low_latency",
            "android.hardware.audio.output",
            "android.hardware.bluetooth",
            "android.hardware.bluetooth_le",
            "android.hardware.camera",
            "android.hardware.camera.any",
            "android.hardware.camera.autofocus",
            "android.hardware.camera.flash",
            "android.hardware.camera.front",
            "android.hardware.camera.level.full",
            "android.hardware.faketouch",
            "android.hardware.fingerprint",
            "android.hardware.keystore.app_attest_key",
            "android.hardware.location",
            "android.hardware.location.gps",
            "android.hardware.location.network",
            "android.hardware.microphone",
            "android.hardware.nfc",
            "android.hardware.nfc.hce",
            "android.hardware.opengles.aep",
            "android.hardware.ram.normal",
            "android.hardware.screen.landscape",
            "android.hardware.screen.portrait",
            "android.hardware.sensor.accelerometer",
            "android.hardware.sensor.compass",
            "android.hardware.sensor.gyroscope",
            "android.hardware.sensor.light",
            "android.hardware.sensor.proximity",
            "android.hardware.telephony",
            "android.hardware.telephony.data",
            "android.hardware.telephony.gsm",
            "android.hardware.telephony.ims",
            "android.hardware.touchscreen",
            "android.hardware.touchscreen.multitouch.distinct",
            "android.hardware.usb.accessory",
            "android.hardware.usb.host",
            "android.hardware.vulkan.compute",
            "android.hardware.vulkan.level=1",
            f"android.hardware.vulkan.version={vk_ver}",
            "android.hardware.wifi",
            "android.hardware.wifi.direct",
            "android.software.activities_on_secondary_displays",
            "android.software.app_enumeration",
            "android.software.app_widgets",
            "android.software.autofill",
            "android.software.backup",
            "android.software.file_based_encryption",
            "android.software.home_screen",
            "android.software.input_methods",
            "android.software.picture_in_picture",
            "android.software.secure_lock_screen",
            "android.software.telecom",
            "android.software.verified_boot",
            "android.software.webview",
            "android.software.window_magnification",
            "com.google.android.feature.GLOBAL",
        ]
        if oem_family == "samsung":
            base_features.extend(["com.samsung.feature.samsung_experience_mobile", "com.samsung.feature.galaxy_theme"])
        elif oem_family == "xiaomi":
            base_features.extend(["com.xiaomi.feature.global_rom", "com.miui.feature.hyperos"])
        elif oem_family == "oppo":
            base_features.append("oplus.software.base")
        elif oem_family == "vivo":
            base_features.append("vivo.software.global")
        elif oem_family == "motorola":
            base_features.extend(["com.motorola.hardware.motodisplay", "com.motorola.software.global"])
        ph["feature_text"] = ",".join(base_features)

    # 5. 相机分辨率匹配真实 camera JSON
    _update_camera_records(p, spec)

    # 6. Widevine 驱动与 Android API / 机型同步（System ID 加入单机随机微扰避免同型号 100% 撞号）
    if p.field_275:
        wv_ver = (
            "15.0.0" if os_api <= 29
            else "16.0.0" if os_api <= 32
            else "17.0.0" if os_api == 33
            else "18.0.0" if os_api == 34
            else "19.0.0"
        )
        p.field_275.vs = f"{wv_ver}@{build_id}"
        p.field_275.si = str(12000 + (int.from_bytes(build_digest[5:7], "little") % 20000) + rng.randint(0, 4500))

    # 7. PACKAGE_ADDED 广播接收器、系统能力位串 (233) 与 ROM ART/linker64 (302/366/381/382) 按厂商/ROM 分化
    base_receivers = [
        "com.android.vending",
        "com.google.android.gms",
        "com.android.packageinstaller",
        "com.android.permissioncontroller",
    ]
    if oem_family == "xiaomi":
        oem_receivers = ["com.miui.packageinstaller", "com.miui.securitycenter", "com.xiaomi.market", "com.xiaomi.discover"]
    elif oem_family == "oppo":
        oem_receivers = ["com.oplus.appdetail", "com.heytap.market", "com.coloros.safecenter"]
    elif oem_family == "samsung":
        oem_receivers = ["com.sec.android.app.samsungapps", "com.samsung.android.lool", "com.samsung.android.forest"]
    elif oem_family == "motorola":
        oem_receivers = ["com.motorola.ccc.ota", "com.motorola.moto", "com.motorola.actions"]
    else:
        oem_receivers = ["com.bbk.appstore", "com.iqoo.secure", "com.vivo.permissionmanager"]
    extra_r = rng.sample(oem_receivers, k=rng.randint(1, min(3, len(oem_receivers))))
    if rng.random() < 0.45:
        extra_r.append("com.android.musicfx")
    # 严格对齐 field_287/288 客户端规则：287 为总接收器数，288 size<=5 全输出、size>5 仅保留最后 5 个
    combined_receivers = list(dict.fromkeys(base_receivers + extra_r))
    p.field_287 = str(len(combined_receivers))
    p.field_288 = combined_receivers[-5:]

    if isinstance(p.field_233, str) and len(p.field_233) == 33:
        cap_bits = list(p.field_233)
        if os_api <= 30:
            cap_bits[1] = "0"
            cap_bits[31] = "0"
        elif build_digest[19] & 1:
            cap_bits[4] = "1"
        if chipset_kind == "mtk" and os_api < 34:
            cap_bits[30] = "0"
        p.field_233 = "".join(cap_bits)

    libart_path = "/apex/com.android.runtime/lib64/libart.so" if os_api <= 29 else "/apex/com.android.art/lib64/libart.so"
    libart_inode = 80 + (build_digest[24] % 320) + rng.randint(0, 48)
    rom_inodes = {
        "/system/framework/arm64/boot.oat": 3100 + (int.from_bytes(build_digest[20:22], "little") % 4000) + rng.randint(0, 120),
        "/system/framework/arm64/boot-framework.oat": 3200 + (int.from_bytes(build_digest[22:24], "little") % 4000) + rng.randint(0, 120),
        "/apex/com.android.art/lib64/libart.so": libart_inode,
        "/apex/com.android.runtime/lib64/libart.so": libart_inode,
    }
    if p.field_302 is not None:
        for attr_name in type(p.field_302).model_fields:
            loc = getattr(p.field_302, attr_name, None)
            if loc is not None:
                if loc.path == "/apex/com.android.art/lib64/libart.so":
                    loc.path = libart_path
                if loc.path in rom_inodes:
                    loc.inode = rom_inodes[loc.path]

    # linker64 dlactivity 指令对（366/381 必须严格相等以证明无 Hook）：
    # 仅支持 ARMv8.5+/v9 PAC/BTI 硬件核的大核且 API>=34 时使用 BTI/PAC 序言；老 ARMv8.2 核严格使用标准 RET/NOP
    _PAC_BTI_CORES = ("cortex-x2", "cortex-x3", "cortex-x4", "cortex-x925", "cortex-a710", "cortex-a715", "cortex-a720", "cortex-a725", "oryon")
    supports_pac_bti = os_api >= 34 and any(tag in str(cpu_big).lower() for tag in _PAC_BTI_CORES)
    if supports_pac_bti and (build_digest[26] % 3 != 0):
        dl_pair = "0xD503245F,0xD65F03C0" if (build_digest[26] & 1) else "0xD503233F,0xD65F03C0"
    else:
        dl_pair = "0xD65F03C0,0xD503201F" if (build_digest[26] & 1) else "0xD65F03C0,0x00000000"
    p.field_366 = dl_pair
    p.field_381 = dl_pair

    if isinstance(p.field_382, str) and '"inode"' in p.field_382:
        try:
            items382 = json.loads(p.field_382)
            if isinstance(items382, list):
                linker_inode = str(12 + (build_digest[25] % 180) + rng.randint(0, 40))
                size_delta_pages = (build_digest[27] % 24) - 8
                for item in items382:
                    if isinstance(item, dict):
                        if "inode" in item:
                            item["inode"] = linker_inode
                        if "fileSize" in item and isinstance(item["fileSize"], str):
                            base_fsz = int(item["fileSize"], 16)
                            new_fsz = max(0x1e0000, base_fsz + size_delta_pages * 4096)
                            item["fileSize"] = hex(new_fsz)
                        if "ranges" in item and isinstance(item["ranges"], list) and len(item["ranges"]) >= 3:
                            # 按 ROM/API 对 linker64 映射分段做合法页对齐微调，并同步平移 367 r_brk 确保仍在 r-xp 段内
                            ro_pad = ((build_digest[28] % 7) - 3) * 0x1000
                            r0_end = max(0x38000, int(item["ranges"][0][1], 16) + ro_pad)
                            actual_ro_pad = r0_end - int(item["ranges"][0][1], 16)
                            item["ranges"][0][1] = hex(r0_end)
                            cur = r0_end
                            for seg in item["ranges"][1:]:
                                seg[0] = hex(cur)
                                cur += int(seg[1], 16)
                            if "mappedSize" in item:
                                item["mappedSize"] = hex(max(0x180000, (cur + 0xffff) & ~0xffff))
                            if item.get("active") and actual_ro_pad and isinstance(p.field_367, str) and "," in p.field_367:
                                p.field_367 = ",".join(
                                    hex(int(ptr, 16) + actual_ro_pad)
                                    for ptr in p.field_367.split(",")
                                )
                p.field_382 = json.dumps(items382, separators=(",", ":"))
        except Exception:
            pass

    return p, ph, False


def pool_catalog() -> list[dict[str, str | int]]:
    """返回设备池内全部可用真实机型摘要清单（profile_id / 品牌 / 型号 / 系统 API）。"""
    rows: list[dict[str, str | int]] = []
    for item in load_device_pool():
        rows.append({
            "profile_id": str(item.get("profile_id") or item.get("_file") or ""),
            "brand": str(item.get("device_brand") or ""),
            "model": str(item.get("device_model") or ""),
            "os_api": int(item.get("os_api") or 0),
        })
    return rows
