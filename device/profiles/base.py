"""设备基础骨架、共享只读运行时资产与区域 APK 静态参数装配模块。

将平台无关的共享骨架（assets/report_skeleton.json、assets/rom_sources.json）
与设备池硬件 spec（data/devices/*.json）以及区域 APK 发布规格（device.apps.registry）
清晰解耦，不再为单一机型或单一地区维护静态副本。
"""

from __future__ import annotations

from functools import lru_cache
import json
from pathlib import Path

from algorithm.ciphers.primitives import salt_mask
from device.apps.registry import get_region_catalog, resolve_release_for_region
from device.apps.specs import ApkReleaseSpec, RegionLocaleSpec
from device.profiles.cleanup import attestation_packages, clean_model_profile
from service.models.app.device.RegionProfileModel import RegionProfile
from service.models.app.device.report.report_model import DeviceReport

_ASSETS_DIR = Path(__file__).resolve().parent / "data" / "assets"
_SKELETON_PATH = _ASSETS_DIR / "report_skeleton.json"
_SOURCES_PATH = _ASSETS_DIR / "rom_sources.json"

# 历史基线实例目录随机令牌与通用占位令牌
_BASE_SOURCE_TOKEN = "dF9wZwzg8l1JMqALji4GiQ=="
_BASE_DIR_TOKEN = "iQ1hz331tw-QhJKs1CBHjw=="
_PLACEHOLDER_DIR_TOKEN = "AAAAAAAAAAAAAAAAAAAAAA=="

# 旧版 SDK 5940（如 ID 3.70.28）协议报文不包含的后续高版本探测字段编号
_SDK5940_OMIT_FIELDS: tuple[str, ...] = (
    "field_39", "field_177", "field_218", "field_219", "field_255", "field_257",
    *(f"field_{idx}" for idx in range(342, 364)),
    *(f"field_{idx}" for idx in range(366, 376)),
    *(f"field_{idx}" for idx in range(378, 384)),
)


@lru_cache(maxsize=1)
def _load_sources_bundle() -> dict:
    """加载共享只读硬件基线、签名证书与字体特征资产集合。"""
    return json.loads(_SOURCES_PATH.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _load_raw_skeleton_report() -> dict:
    """加载通用 316 字段 Android ARM64 基础观测骨架结构。"""
    return json.loads(_SKELETON_PATH.read_text(encoding="utf-8"))


def runtime_assets_dir() -> Path:
    """返回设备共享只读 ELF 前缀与证书资产目录路径（data/assets）。"""
    return _ASSETS_DIR


def hardware_inputs() -> dict:
    """返回默认内存容量、内部存储容量与原生安全库路径后缀。"""
    return dict(_load_sources_bundle()["hardware_inputs"])


def source_inputs() -> dict:
    """返回证书 DER、系统证书 DER、字体 inode 清单、系统特性串与初始 JNI 偏移输入。"""
    data = _load_sources_bundle()["source_inputs"]
    return {
        key: (list(value) if isinstance(value, list) else value)
        for key, value in data.items()
    }


def load_base_device(*, legacy_sdk5940: bool = False) -> DeviceReport:
    """返回通用报告字段基线结构副本；当 legacy_sdk5940=True 时自动裁剪高版本专属字段。"""
    report = DeviceReport.model_validate(_load_raw_skeleton_report())
    if legacy_sdk5940:
        for attr_name in _SDK5940_OMIT_FIELDS:
            if hasattr(report, attr_name):
                setattr(report, attr_name, None)
        report.field_28 = "none"
        report.field_40 = "false"
        report.field_291 = "{}"
        report.field_309 = "5940"
        report.field_207 = "472_0_9"
        old_mask, new_mask = salt_mask(6410), salt_mask(5940)
        if report.field_303:
            report.field_303 = str((int(report.field_303) ^ old_mask) ^ new_mask)
        if report.field_304:
            report.field_304 = bytes(b ^ old_mask ^ new_mask for b in bytes.fromhex(report.field_304)).hex().upper()
        if report.field_305:
            report.field_305 = bytes(b ^ old_mask ^ new_mask for b in bytes.fromhex(report.field_305)).hex().upper()
    return report


def bind_region_apk(
    base_report: DeviceReport,
    region: RegionProfile,
    *,
    release: ApkReleaseSpec | None = None,
    locale: RegionLocaleSpec | None = None,
) -> DeviceReport:
    """将指定地区与版本的 APK 静态参数及区域 Locale 绑定到报告模板上。"""
    catalog = get_region_catalog(region.code)
    spec = release or resolve_release_for_region(region)
    target_locale = locale or catalog.default_locale

    profile = base_report.model_copy(deep=True)
    source_pkg = profile.field_76

    # BR 3.85.37 本机抓包实例保留既有随机安装令牌与外部服务探测字段；其余地区及高版本统一脱敏净化
    keep_raw_br_instance = (region.code == "br" and region.sdk_version == 6410)

    def _rewrite_install_path(text: str) -> str:
        if keep_raw_br_instance or not isinstance(text, str):
            return text
        updated = text.replace(
            f"{source_pkg}-{_BASE_DIR_TOKEN}",
            f"{region.package_name}-{_PLACEHOLDER_DIR_TOKEN}",
        ).replace(
            f"~~{_BASE_SOURCE_TOKEN}",
            f"~~{_PLACEHOLDER_DIR_TOKEN}",
        )
        if source_pkg and source_pkg != region.package_name:
            updated = updated.replace(source_pkg, region.package_name)
        return updated

    profile.field_13 = spec.app_label
    profile.field_14 = region.app_version_name
    profile.field_42 = profile.field_42.model_copy(
        update={
            "package_name": region.package_name,
            "label": spec.app_label,
            "version_code": region.app_version,
            "version_name": region.app_version_name,
        },
        deep=True,
    )
    profile.field_38.packages = [
        entry.model_copy(
            update={
                "package_name": region.package_name,
                "version_code": region.app_version,
                "version_name": region.app_version_name,
            },
            deep=True,
        ) if entry.package_name == source_pkg else entry
        for entry in profile.field_38.packages
    ]

    if profile.field_41 and getattr(profile.field_41, "injectso", None):
        profile.field_41.injectso = {
            _rewrite_install_path(path_key): libs
            for path_key, libs in profile.field_41.injectso.items()
        }

    profile.field_68 = target_locale.system_locale
    profile.field_69 = target_locale.iso_country
    profile.field_76 = region.package_name
    profile.field_89 = target_locale.timezone
    profile.field_96 = region.package_name
    if profile.field_117:
        profile.field_117 = _rewrite_install_path(profile.field_117)
    profile.field_129 = list(spec.metadata_keys)
    profile.field_205 = spec.maps_api_key
    profile.field_206 = f"https://{region.df_host}"
    profile.field_207 = spec.java_sdk_versions

    # 若目标 SDK 版本与当前模板不同，按 JNI 指针盐算法重掩 303/304/305 槽位
    source_sdk = int(profile.field_309 or 6410)
    if source_sdk != region.sdk_version:
        old_mask = salt_mask(source_sdk)
        new_mask = salt_mask(region.sdk_version)
        if profile.field_303:
            profile.field_303 = str((int(profile.field_303) ^ old_mask) ^ new_mask)
        if profile.field_304:
            profile.field_304 = bytes(
                b ^ old_mask ^ new_mask for b in bytes.fromhex(profile.field_304)
            ).hex().upper()
        if profile.field_305:
            profile.field_305 = bytes(
                b ^ old_mask ^ new_mask for b in bytes.fromhex(profile.field_305)
            ).hex().upper()
    profile.field_309 = str(region.sdk_version)

    if profile.field_292 and source_pkg != region.package_name:
        profile.field_292 = [row.replace(source_pkg, region.package_name) for row in profile.field_292]

    if not keep_raw_br_instance:
        profile.field_313 = _PLACEHOLDER_DIR_TOKEN
        # 非 BR 本机抓取实例：剥离外部服务/硬件证书残留并重置冷启动 Mini 计数
        profile.field_244 = None
        profile.field_247 = None
        profile.field_255 = None
        profile.field_257 = None
        if profile.field_268 and getattr(profile.field_268, "payload", None):
            mini_payload = profile.field_268.payload
            mini_payload.execCount = "1"
            mini_payload.reqCount = "1"
            mini_payload.respCount = "0"
            mini_payload.respCount_dfp = "0"
            mini_payload.respCount_af_cb = "0"

    if spec.base_apk_size is not None:
        profile.field_318 = str(spec.base_apk_size)
    if spec.app_component_factory is not None:
        profile.field_165 = spec.app_component_factory

    clean_model_profile(profile)
    return profile


def load_region_base_report(region: RegionProfile) -> DeviceReport:
    """按 RegionProfile 装配对应版本的基础报告结构模板（通用硬件层随后由 device.pool 覆盖）。"""
    base = load_base_device(legacy_sdk5940=(region.sdk_version == 5940))
    return bind_region_apk(base, region)


__all__ = [
    "attestation_packages",
    "bind_region_apk",
    "clean_model_profile",
    "hardware_inputs",
    "load_base_device",
    "load_region_base_report",
    "runtime_assets_dir",
    "source_inputs",
]
