"""多地区 Shopee APK 发布版本与站点参数注册表。

该注册表为全项目的唯一区域/版本参数事实来源，涵盖 TW / TH / VN / ID / BR 的
宿主网络配置、Native SO 池、APK Manifest 静态值、SDK 签名槽位常量与 RN 清单。
后续升级任意国家/地区的新版客户端，只需在此注册一条 ApkReleaseSpec 并切换 default_version。
"""

from __future__ import annotations

from device.apps.specs import ApkReleaseSpec, RegionCatalog, RegionLocaleSpec
from service.models.app.device.RegionProfileModel import RegionProfile

# 默认应用签名证书 DER MD5（Shopee Android 主线发布版通用签名指纹）
SHOPEE_SIGNING_CERT_MD5 = "0efde111a560f04fb73e18fd00cc8afa"

# 3.86.40 / 3.87.12 主线包内置 af-ac-cli-id 常量
AF_AC_CLI_ID_387 = "34b3055fd7b9089bae7b8f6ac2f26ca6"

# SEA 各国高版本共用 Google Maps API Key 与 TW 3.85 / BR 3.85 旧版 Key
MAPS_API_KEY_SEA = "AIzaSyDzbRLKcy4_d72nhjHOsRaf1kwXfvwfX-w"
MAPS_API_KEY_LEGACY = "AIzaSyBPZs4RQqz12lGz9VC3SHDYeSj60NIP4I8"

COMPONENT_FACTORY_387 = "androidx.core.app.CoreComponentFactory"
COMPONENT_FACTORY_LEGACY = "com.shopee.app.asm.anr.launch.ShopeeAppComponentFactory"

# Manifest meta-data 过滤后保留键集合（按不同区域集成的 SDK 组件分化）
_META_KEYS_TW: tuple[str, ...] = (
    "google_analytics_automatic_screen_reporting_enabled",
    "com.migoo.migootracker.android.MainProcessName",
    "google_analytics_deferred_deep_link_enabled",
)

_META_KEYS_TH_BR: tuple[str, ...] = (
    "google_analytics_automatic_screen_reporting_enabled",
    "com.migoo.migootracker.android.MainProcessName",
    "huawei_module_scankit_sdk_version",
    "huawei_module_scankit_local",
    "google_analytics_deferred_deep_link_enabled",
)

_META_KEYS_VN_ID: tuple[str, ...] = (
    "google_analytics_automatic_screen_reporting_enabled",
    "com.migoo.migootracker.android.MainProcessName",
    "huawei_module_scankit_sdk_version",
    "huawei_module_scankit_local",
    "spay_sdk_api_level",
    "google_analytics_deferred_deep_link_enabled",
)

_META_KEYS_ID_37028: tuple[str, ...] = (
    "google_analytics_automatic_screen_reporting_enabled",
    "huawei_module_scankit_sdk_version",
    "huawei_module_scankit_local",
    "google_analytics_deferred_deep_link_enabled",
)

# 业务请求（OkHttp 拦截器）26 号槽真机脱敏 ART 调用栈模板
STACK_BUSINESS_SDK6500 = (
    "115\n"
    "#srd(us:12)\n"
    "#srd(us:0)\n"
    "com.shopee.app.biz.security.impl.SecuritySdkServiceImpl.requestDefense(sf:5)\n"
    "com.shopee.app.application.launch.business.NetworkInterceptorValveRegister$a.requestDefense(sf:13)\n"
    "#abi(sf:344)\n"
    "#icp(sf:15)\n"
    "#icp(sf:1)\n"
    "#org(sf:119)\n"
    "#oce(sf:16)\n"
    "#onr(sf:48)\n"
    "com.shopee.app.infra.utils.f0$a.run(sf:38)\n"
    "#ter(te:1154)\n"
    "#tew(te:652)\n"
    "#jtr(td:1563)"
)

STACK_BUSINESS_SDK6410 = (
    "103\n"
    "#srd(us:12)\n"
    "#abi(sf:298)\n"
    "#icp(sf:15)\n"
    "#icp(sf:1)\n"
    "#nai(sf:454)\n"
    "#icp(sf:15)\n"
    "#icp(sf:1)\n"
    "#org(sf:119)\n"
    "#oce(sf:16)\n"
    "#onr(sf:48)\n"
    "com.shopee.app.util.g1$a.run(sf:38)\n"
    "#ter(te:1154)\n"
    "#tew(te:652)\n"
    "#jtr(td:1563)"
)

STACK_BUSINESS_SDK5940 = (
    "103\n"
    "#srd(us:12)\n"
    "com.shopee.app.network.antifraud.d.intercept(sf:372)\n"
    "#icp(sf:19)\n"
    "#icp(sf:1)\n"
    "#abi(sf:64)\n"
    "#icp(sf:19)\n"
    "#icp(sf:1)\n"
    "#org(sf:119)\n"
    "#oce(sf:14)\n"
    "#onr(sf:48)\n"
    "#sau$a.run(sf:38)\n"
    "#ter(te:1154)\n"
    "#tew(te:652)\n"
    "#jtr(td:1563)"
)

STACK_REPORT_SDK5940 = (
    "243\n"
    "#srd(us:12)\n"
    "com.shopee.app.d.d.k(sf:5)\n"
    "#abi(sf:208)\n"
    "com.shopee.shpssdk.d.h(sf:14)\n"
    "com.shopee.shpssdk.d.i(sf:1)\n"
    "com.shopee.shpssdk.d.j(sf:1)\n"
    "#rli(sf:17)\n"
    "com.shopee.app.d.d.j(sf:12)\n"
    "#org(sf:151)\n"
    "com.shopee.app.d.d.d(sf:1)\n"
    "#oce(sf:13)\n"
    "#onr(sf:17)\n"
    "#sau$a.run(sf:4)\n"
    "#ter(te:1154)\n"
    "#tew(te:652)\n"
    "#jtr(td:1563)\n"
    "0"
)

# 干净非插桩原包 arm64-v8a 合法业务 SO 清单（用于 41.injectso / 内存映射基线）
COMMON_ARM64_LIBS_LEGACY: tuple[str, ...] = (
    "libGXAnalyzeDREAndroid.so",
    "libNornTarget.so",
    "libaffinity.so",
    "libalc_minimp4_muxer.so",
    "libavif_android.so",
    "libbinder_call.so",
    "libcpu.so",
    "libcronet.102.0.5005.61.so",
    "libeuler_engine_jni.so",
    "libfabricjni.so",
    "libfolly_runtime.so",
    "libglog_v2.so",
    "libmedia_common.so",
    "libspxlog.so",
)

COMMON_ARM64_LIBS_6500: tuple[str, ...] = (
    "libGXAnalyzeDREAndroid.so",
    "libNornTarget.so",
    "libaffinity.so",
    "libalc_minimp4_muxer.so",
    "libavif_android.so",
    "libbinder_call.so",
    "libcpu.so",
    "libcronet.102.0.5005.61.so",
    "libeuler_engine_jni.so",
    "libfabricjni.so",
    "libfbjni.so",
    "libfolly_runtime.so",
    "libglog_v2.so",
    "libjsi.so",
    "libmedia_common.so",
    "libmmkv.so",
    "libnative-crash.so",
    "libscannative.so",
    "libspxlog.so",
    "libyoga_v2.so",
)

NATIVE_LIBS_TW_6500: tuple[str, ...] = tuple(x for x in COMMON_ARM64_LIBS_6500 if x != "libscannative.so") + ("libndkcamera.so",)
NATIVE_LIBS_TH_VN_6500: tuple[str, ...] = COMMON_ARM64_LIBS_6500 + ("libndkcamera.so",)
NATIVE_LIBS_ID_6500: tuple[str, ...] = COMMON_ARM64_LIBS_6500 + ("libHashSecurity.so", "libsdkutils.so", "libshpssdk_bank.so")
# 实测 BR 3.87.12 包含 COMMON_ARM64_LIBS_6500 全量 20 个库（含 libscannative.so，不含 libndkcamera.so 与 ID 金融安全库）
NATIVE_LIBS_BR_6500: tuple[str, ...] = COMMON_ARM64_LIBS_6500

# 线上 3.87.12 共用 RN 清单版本（2026-12-15 实采自 meta-manifest.9.json）
_RN_7276 = dict(rn_version=1797320612, rn_bundle_version="7027006", rn_client_version="7.27.6")


REGION_CATALOGS: dict[str, RegionCatalog] = {
    "tw": RegionCatalog(
        code="tw",
        country="TW",
        lang="zh-Hant",
        package_name="com.shopee.tw",
        web_host="shopee.tw",
        mall_host="mall.shopee.tw",
        df_host="df.infra.shopee.tw",
        tcp_host="api.shopee.tw",
        tcp_port=20443,
        check_email_has_input=False,
        default_locale=RegionLocaleSpec(system_locale="zh-TW", iso_country="tw", timezone="Asia/Taipei"),
        default_version="3.87.12",
        releases={
            "3.87.12": ApkReleaseSpec(
                app_version=38712,
                app_version_name="3.87.12",
                sdk_version=6500,
                body_sdk_version=6500,
                java_sdk_versions="500_0_11",
                app_label="蝦皮購物",
                maps_api_key=MAPS_API_KEY_SEA,
                metadata_keys=_META_KEYS_TW,
                base_apk_size=70667987,
                app_component_factory=COMPONENT_FACTORY_387,
                arm64_native_libs=NATIVE_LIBS_TW_6500,
                af_ac_cli_id=AF_AC_CLI_ID_387,
                business_stack_trace=STACK_BUSINESS_SDK6500,
                signing_cert_md5=SHOPEE_SIGNING_CERT_MD5,
                **_RN_7276,
            ),
            "3.85.27": ApkReleaseSpec(
                app_version=38527,
                app_version_name="3.85.27",
                sdk_version=6410,
                body_sdk_version=6410,
                java_sdk_versions="493_1_11",
                app_label="蝦皮購物",
                maps_api_key=MAPS_API_KEY_LEGACY,
                metadata_keys=_META_KEYS_TW,
                base_apk_size=72732030,
                app_component_factory=COMPONENT_FACTORY_LEGACY,
                arm64_native_libs=NATIVE_LIBS_TW_6500,
                af_ac_cli_id="",
                business_stack_trace=STACK_BUSINESS_SDK6410,
                signing_cert_md5=SHOPEE_SIGNING_CERT_MD5,
                rn_version=0,
                rn_bundle_version="0",
                rn_client_version="",
            ),
        },
    ),
    "th": RegionCatalog(
        code="th",
        country="TH",
        lang="th",
        package_name="com.shopee.th",
        web_host="shopee.co.th",
        mall_host="mall.shopee.co.th",
        df_host="df.infra.sz.shopee.co.th",
        tcp_host="api.shopee.co.th",
        tcp_port=20443,
        check_email_has_input=False,
        default_locale=RegionLocaleSpec(system_locale="th-TH", iso_country="th", timezone="Asia/Bangkok"),
        default_version="3.87.12",
        releases={
            "3.87.12": ApkReleaseSpec(
                app_version=38712,
                app_version_name="3.87.12",
                sdk_version=6500,
                body_sdk_version=6500,
                java_sdk_versions="500_0_11",
                app_label="Shopee",
                maps_api_key=MAPS_API_KEY_SEA,
                metadata_keys=_META_KEYS_TH_BR,
                base_apk_size=73497026,
                app_component_factory=COMPONENT_FACTORY_387,
                arm64_native_libs=NATIVE_LIBS_TH_VN_6500,
                af_ac_cli_id=AF_AC_CLI_ID_387,
                business_stack_trace=STACK_BUSINESS_SDK6500,
                signing_cert_md5=SHOPEE_SIGNING_CERT_MD5,
                **_RN_7276,
            ),
            "3.86.40": ApkReleaseSpec(
                app_version=38640,
                app_version_name="3.86.40",
                sdk_version=6500,
                body_sdk_version=6500,
                java_sdk_versions="500_0_11",
                app_label="Shopee",
                maps_api_key=MAPS_API_KEY_SEA,
                metadata_keys=_META_KEYS_TH_BR,
                base_apk_size=73117755,
                app_component_factory=COMPONENT_FACTORY_387,
                arm64_native_libs=NATIVE_LIBS_TH_VN_6500,
                af_ac_cli_id=AF_AC_CLI_ID_387,
                business_stack_trace=STACK_BUSINESS_SDK6500,
                signing_cert_md5=SHOPEE_SIGNING_CERT_MD5,
                rn_version=1796897538,
                rn_bundle_version="7027003",
                rn_client_version="7.27.3",
            ),
            "3.85.27": ApkReleaseSpec(
                app_version=38527,
                app_version_name="3.85.27",
                sdk_version=6410,
                body_sdk_version=6410,
                java_sdk_versions="493_1_11",
                app_label="Shopee",
                maps_api_key=MAPS_API_KEY_SEA,
                metadata_keys=_META_KEYS_TH_BR,
                base_apk_size=72732030,
                app_component_factory=COMPONENT_FACTORY_LEGACY,
                arm64_native_libs=NATIVE_LIBS_TH_VN_6500,
                af_ac_cli_id="",
                business_stack_trace=STACK_BUSINESS_SDK6410,
                signing_cert_md5=SHOPEE_SIGNING_CERT_MD5,
                rn_version=0,
                rn_bundle_version="0",
                rn_client_version="",
            ),
        },
    ),
    "vn": RegionCatalog(
        code="vn",
        country="VN",
        lang="vi",
        package_name="com.shopee.vn",
        web_host="shopee.vn",
        mall_host="mall.shopee.vn",
        df_host="df.infra.sz.shopee.vn",
        tcp_host="api.shopee.vn",
        tcp_port=20443,
        check_email_has_input=False,
        default_locale=RegionLocaleSpec(system_locale="vi-VN", iso_country="vn", timezone="Asia/Ho_Chi_Minh"),
        default_version="3.87.12",
        releases={
            "3.87.12": ApkReleaseSpec(
                app_version=38712,
                app_version_name="3.87.12",
                sdk_version=6500,
                body_sdk_version=6500,
                java_sdk_versions="500_0_11",
                app_label="Shopee",
                maps_api_key=MAPS_API_KEY_SEA,
                metadata_keys=_META_KEYS_VN_ID,
                base_apk_size=75331121,
                app_component_factory=COMPONENT_FACTORY_387,
                arm64_native_libs=NATIVE_LIBS_TH_VN_6500,
                af_ac_cli_id=AF_AC_CLI_ID_387,
                business_stack_trace=STACK_BUSINESS_SDK6500,
                signing_cert_md5=SHOPEE_SIGNING_CERT_MD5,
                **_RN_7276,
            ),
            "3.85.27": ApkReleaseSpec(
                app_version=38527,
                app_version_name="3.85.27",
                sdk_version=6410,
                body_sdk_version=6410,
                java_sdk_versions="493_1_11",
                app_label="Shopee",
                maps_api_key=MAPS_API_KEY_SEA,
                metadata_keys=_META_KEYS_VN_ID,
                base_apk_size=72732030,
                app_component_factory=COMPONENT_FACTORY_LEGACY,
                arm64_native_libs=NATIVE_LIBS_TH_VN_6500,
                af_ac_cli_id="",
                business_stack_trace=STACK_BUSINESS_SDK6410,
                signing_cert_md5=SHOPEE_SIGNING_CERT_MD5,
                rn_version=1796637280,
                rn_bundle_version="7027003",
                rn_client_version="7.27.3",
            ),
        },
    ),
    "id": RegionCatalog(
        code="id",
        country="ID",
        lang="id",
        package_name="com.shopee.id",
        web_host="shopee.co.id",
        mall_host="mall.shopee.co.id",
        df_host="df.infra.sz.shopee.co.id",
        tcp_host="api.shopee.co.id",
        tcp_port=20443,
        check_email_has_input=True,
        default_locale=RegionLocaleSpec(system_locale="id-ID", iso_country="id", timezone="Asia/Jakarta"),
        default_version="3.87.12",
        releases={
            "3.87.12": ApkReleaseSpec(
                app_version=38712,
                app_version_name="3.87.12",
                sdk_version=6500,
                body_sdk_version=6500,
                java_sdk_versions="500_0_11",
                app_label="Shopee",
                maps_api_key=MAPS_API_KEY_SEA,
                metadata_keys=_META_KEYS_VN_ID,
                base_apk_size=77257804,
                app_component_factory=COMPONENT_FACTORY_387,
                arm64_native_libs=NATIVE_LIBS_ID_6500,
                af_ac_cli_id=AF_AC_CLI_ID_387,
                business_stack_trace=STACK_BUSINESS_SDK6500,
                signing_cert_md5=SHOPEE_SIGNING_CERT_MD5,
                **_RN_7276,
            ),
            "3.85.37": ApkReleaseSpec(
                app_version=38537,
                app_version_name="3.85.37",
                sdk_version=6410,
                body_sdk_version=6410,
                java_sdk_versions="493_1_11",
                app_label="Shopee",
                maps_api_key=MAPS_API_KEY_SEA,
                metadata_keys=_META_KEYS_VN_ID,
                base_apk_size=76989756,
                app_component_factory=COMPONENT_FACTORY_LEGACY,
                arm64_native_libs=NATIVE_LIBS_ID_6500,
                af_ac_cli_id="",
                business_stack_trace=STACK_BUSINESS_SDK6410,
                signing_cert_md5=SHOPEE_SIGNING_CERT_MD5,
                rn_version=0,
                rn_bundle_version="0",
                rn_client_version="",
                use_br_json_order=True,
            ),
            "3.70.28": ApkReleaseSpec(
                app_version=37028,
                app_version_name="3.70.28",
                sdk_version=5940,
                body_sdk_version=5940,
                java_sdk_versions="472_0_9",
                app_label="Shopee",
                maps_api_key=MAPS_API_KEY_SEA,
                metadata_keys=_META_KEYS_ID_37028,
                base_apk_size=76462147,
                app_component_factory=COMPONENT_FACTORY_LEGACY,
                arm64_native_libs=COMMON_ARM64_LIBS_LEGACY,
                af_ac_cli_id="",
                business_stack_trace=STACK_BUSINESS_SDK5940,
                report_stack_trace=STACK_REPORT_SDK5940,
                signing_cert_md5=SHOPEE_SIGNING_CERT_MD5,
                rn_version=1794390466,
                rn_bundle_version="7024009",
                rn_client_version="6.95.5",
            ),
        },
    ),
    "br": RegionCatalog(
        code="br",
        country="BR",
        lang="pt-BR",
        package_name="com.shopee.br",
        web_host="shopee.com.br",
        mall_host="mall.shopee.com.br",
        df_host="df.infra.shopee.com.br",
        tcp_host="api.shopee.com.br",
        tcp_port=20443,
        check_email_has_input=False,
        default_locale=RegionLocaleSpec(system_locale="pt-BR", iso_country="br", timezone="America/Sao_Paulo"),
        default_version="3.87.12",
        releases={
            "3.87.12": ApkReleaseSpec(
                app_version=38712,
                app_version_name="3.87.12",
                sdk_version=6500,
                body_sdk_version=6500,
                java_sdk_versions="500_0_11",
                app_label="Shopee",
                maps_api_key=MAPS_API_KEY_SEA,
                metadata_keys=_META_KEYS_TH_BR,
                base_apk_size=72711417,
                app_component_factory=COMPONENT_FACTORY_387,
                arm64_native_libs=NATIVE_LIBS_BR_6500,
                af_ac_cli_id=AF_AC_CLI_ID_387,
                business_stack_trace=STACK_BUSINESS_SDK6500,
                signing_cert_md5=SHOPEE_SIGNING_CERT_MD5,
                **_RN_7276,
                use_br_json_order=False,
            ),
            "3.85.37": ApkReleaseSpec(
                app_version=38537,
                app_version_name="3.85.37",
                sdk_version=6410,
                body_sdk_version=6410,
                java_sdk_versions="493_1_11",
                app_label="Shopee",
                maps_api_key=MAPS_API_KEY_LEGACY,
                metadata_keys=_META_KEYS_TH_BR,
                base_apk_size=72732030,
                app_component_factory=COMPONENT_FACTORY_LEGACY,
                arm64_native_libs=COMMON_ARM64_LIBS_LEGACY,
                af_ac_cli_id="",
                business_stack_trace=STACK_BUSINESS_SDK6410,
                signing_cert_md5=SHOPEE_SIGNING_CERT_MD5,
                rn_version=1795167183,
                rn_bundle_version="7025002",
                rn_client_version="7.25.2",
                use_br_json_order=True,
            ),
        },
    ),
}

_PACKAGE_TO_REGION: dict[str, str] = {catalog.package_name: code for code, catalog in REGION_CATALOGS.items()}


def get_region_catalog(code: str) -> RegionCatalog:
    """按地区简写（id / br / tw / th / vn）返回地区发布目录。"""
    normalized = (code or "").strip().lower()
    if normalized not in REGION_CATALOGS:
        raise ValueError(f"未适配地区：{code}")
    return REGION_CATALOGS[normalized]


def get_region_catalog_by_package(package_name: str) -> RegionCatalog:
    """按 Android 包名（例如 com.shopee.th）查找对应地区发布目录。"""
    code = _PACKAGE_TO_REGION.get(package_name)
    if code is None:
        raise ValueError(f"未适配包名：{package_name}")
    return REGION_CATALOGS[code]


def get_apk_release(code: str, version_name: str | None = None) -> ApkReleaseSpec:
    """获取指定地区与版本的 APK 静态规格；version_name 为空时返回默认最新主线版本。"""
    catalog = get_region_catalog(code)
    target_version = version_name or catalog.default_version
    if target_version in catalog.releases:
        return catalog.releases[target_version]
    raise ValueError(f"地区 {code} 尚未登记版本 {target_version}，可选：{list(catalog.releases)}")


def resolve_release_for_region(region: RegionProfile) -> ApkReleaseSpec:
    """根据运行期 RegionProfile 匹配最精确的 ApkReleaseSpec；未匹配精确版本号时按 SDK 档位回退。"""
    catalog = get_region_catalog(region.code)
    if region.app_version_name in catalog.releases:
        return catalog.releases[region.app_version_name]
    for spec in catalog.releases.values():
        if spec.sdk_version == region.sdk_version:
            return spec
    return catalog.releases[catalog.default_version]


def load_region_profile(code: str, version_name: str | None = None) -> RegionProfile:
    """从注册中心构造不可变 RegionProfile 实例，供签名、网络与设备生成全链路共享。"""
    catalog = get_region_catalog(code)
    release = get_apk_release(code, version_name)
    return RegionProfile(
        platform=catalog.platform,
        code=catalog.code,
        country=catalog.country,
        lang=catalog.lang,
        package_name=catalog.package_name,
        app_version=release.app_version,
        app_version_name=release.app_version_name,
        sdk_version=release.sdk_version,
        body_sdk_version=release.body_sdk_version,
        web_host=catalog.web_host,
        check_email_has_input=catalog.check_email_has_input,
        mall_host=catalog.mall_host,
        df_host=catalog.df_host,
        tcp_host=catalog.tcp_host,
        tcp_port=catalog.tcp_port,
        rn_version=release.rn_version,
        rn_bundle_version=release.rn_bundle_version,
        rn_client_version=release.rn_client_version,
    )


def list_supported_versions(code: str) -> list[str]:
    """返回指定地区当前已登记的所有 APK 版本名列表。"""
    return list(get_region_catalog(code).releases.keys())


def is_valid_sdk_device_combo(package_name: str, sdk_version: int, app_version_name: str, java_sdk_versions: str) -> bool:
    """校验包名、原生 SDK 版本、App 版本号与 Java SDK 三段版本号是否符合已登记实包组合。"""
    catalog = _PACKAGE_TO_REGION.get(package_name)
    if catalog is None:
        return False
    for release in REGION_CATALOGS[catalog].releases.values():
        if (release.sdk_version, release.app_version_name, release.java_sdk_versions) == (
            sdk_version,
            app_version_name,
            java_sdk_versions,
        ):
            return True
    return False
