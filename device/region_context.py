"""地区身份检查和历史残留清理；业务入口在发请求前显式调用 prepare_device_context()。"""
from copy import deepcopy

from algorithm.app.device.signature import check_sdk6410_device
from algorithm.app.device.state import SIGNATURE_STATE
from device.apps.registry import REGION_CATALOGS, load_region_profile
from device.profiles.cleanup import clean_model_profile
from device.regions import load_region
from service.models.app.device.AppContextModel import AppContext
from service.models.app.device.RegionProfileModel import RegionProfile
from service.models.app.signature.SignatureDeviceModel import SignatureDevice

# 这些字段决定"这是哪个地区的哪个App版本"，必须和标准地区配置完全一致。
REGION_IDENTITY_FIELDS = ('platform', 'country', 'lang', 'package_name', 'app_version',
                          'app_version_name', 'sdk_version', 'body_sdk_version', 'check_email_has_input')


def expected_region(code: str, *, app_version: str | None = None,
                    sdk_version: int | None = None) -> RegionProfile:
    """按地区简写与历史版本号从发布注册中心返回标准配置。"""
    catalog = REGION_CATALOGS.get(code)
    if catalog is not None and app_version and app_version in catalog.releases:
        release = catalog.releases[app_version]
        if sdk_version is None or release.sdk_version == sdk_version:
            return load_region_profile(code, app_version)
    return load_region(code)


def is_region_host(host: str, domain: str) -> bool:
    return host == domain or host.endswith('.' + domain)


def check_region(region: RegionProfile) -> None:
    expected = expected_region(region.code, app_version=region.app_version_name, sdk_version=region.sdk_version)
    if any(getattr(region, key) != getattr(expected, key) for key in REGION_IDENTITY_FIELDS):
        raise ValueError(f'{region.code.upper()}地区的平台、国家、语言或App/SDK身份不一致')
    hosts = (region.web_host, region.mall_host, region.df_host, region.tcp_host)
    if not all(is_region_host(host, expected.web_host) for host in hosts):
        raise ValueError(f'{region.code.upper()}地区配置必须使用对应地区域名')


def check_device_region(ac: AppContext, *, region_code: str | None = None) -> None:
    """发请求前的唯一地区检查：地区配置、签名明文、report、Cookie 必须属于同一个地区和版本。"""
    if region_code is not None and ac.region.code != region_code:
        raise ValueError(f'入口地区{region_code}与设备上下文地区{ac.region.code}不一致')
    check_region(ac.region)
    site, wire = ac.region, ac.fingerprint
    name = site.code.upper()
    if site.sdk_version in (6410, 6500):
        check_sdk6410_device(ac.algorithm)
        check_sdk6410_device(ac.report_signature.plain)
        if not ac.report_signature.outer_fields:
            raise ValueError(f'{name}缺少report签名外层状态')
    for package in (wire.field_76, wire.field_96, wire.field_42.package_name,
                    ac.environment.installation.package.package_name,
                    ac.algorithm.package_name_19, ac.report_signature.plain.package_name_19):
        if package != site.package_name:
            raise ValueError(f'{name}设备包含不匹配的自身包名')
    for plain in (ac.algorithm, ac.report_signature.plain):
        if (plain.sdk_version_1, plain.app_version_3, plain.java_sdk_versions_30) != (
                site.sdk_version, site.app_version_name, wire.field_207):
            raise ValueError(f'{name}签名与report的版本/SDK不一致')
        if plain.vm_constant_4 != 64:
            raise ValueError('当前设备模型只适配Android ARM64')
    if (wire.field_14, wire.field_309, wire.field_206, wire.field_11) != (
            site.app_version_name, str(site.sdk_version), 'https://' + site.df_host, site.platform):
        raise ValueError(f'{name}report与地区版本、SDK、域名或平台不一致')
    if (ac.cookie.language, ac.cookie.shopee_app_version, ac.cookie.SPC_RNBV) != (
            site.lang, str(site.app_version), site.rn_bundle_version):
        raise ValueError(f'{name}Cookie与地区语言/版本不一致')
    if (ac.cookie.shopee_rn_version, ac.cookie.shopee_rn_bundle_version) != (
            str(site.rn_version), site.rn_bundle_version):
        raise ValueError(f'{name}Cookie与显式RN运行版本不一致')
    if wire.field_19 != 'arm64-v8a':
        raise ValueError('当前设备report只适配arm64-v8a')
    if (wire.field_42.version_code, wire.field_42.version_name) != (site.app_version, site.app_version_name):
        raise ValueError(f'{name}自身安装包版本不一致')
    if (wire.field_268.payload.pkgname, wire.field_268.payload.appVer) != (site.package_name, site.app_version_name):
        raise ValueError(f'{name}最终Mini自身身份不一致')
    for row in ac.report_signature.outer_fields:
        if row['tag'] == 47044 and bytes.fromhex(row['hex']) != site.package_name.encode():
            raise ValueError(f'{name}report外层包名不一致')


def prepare_device_context(ac: AppContext, *, region_code: str | None = None) -> AppContext:
    """先拒绝地区错配，再清理旧版本留下的残留；不换设备标识、token或计数。原地修改并返回同一个ac。"""
    check_device_region(ac, region_code=region_code)
    observation = ac.environment.rom.observations
    if (observation.field_268.payload.pkgname, observation.field_268.payload.appVer) != (
            ac.region.package_name, ac.region.app_version_name):
        observation.field_268 = ac.fingerprint.field_268.model_copy(deep=True)
    clean_model_profile(observation)
    clean_model_profile(ac.fingerprint)
    ac.environment.installation.packages = [
        entry for entry in ac.environment.installation.packages
        if not entry.package_name.startswith('com.shopee.') or entry.package_name == ac.region.package_name]
    if ac.region.sdk_version in (6410, 6500):
        # SDK6410/6500 没有采集到report栈；旧上下文里沿用的ID 5940栈要清空。
        historical = SignatureDevice.model_validate(SIGNATURE_STATE['plain']).stack_trace_26
        if ac.report_signature.plain.stack_trace_26 == historical:
            ac.report_signature.plain.stack_trace_26 = ''
            for row in ac.report_signature.outer_fields:
                if row['tag'] == 32455 and bytes.fromhex(row['hex']) == historical.encode():
                    row['hex'] = ''
    return ac


def prepare_device_payload(region_code: str, payload: dict) -> dict:
    ac = AppContext.model_validate(deepcopy(payload))
    prepare_device_context(ac, region_code=region_code)
    normalized = ac.model_dump(mode='json')
    # 只迁移残留，不把模型补入的默认值回写成新的会话、凭据或运行计数。
    for key in ('cookie', 'server', 'collect', 'transport', 'headers', 'algorithm'):
        if key in payload:
            normalized[key] = deepcopy(payload[key])
    for key in ('identity', 'session'):
        if key in payload.get('environment', {}):
            normalized['environment'][key] = deepcopy(payload['environment'][key])
    return normalized


_ACCEPT_LANGUAGES = {
    'th': 'th-TH,th;q=0.9,en-US;q=0.8',
    'tw': 'zh-TW,zh;q=0.9,en-US;q=0.8',
    'br': 'pt-BR,pt;q=0.9,en-US;q=0.8',
    'vn': 'vi-VN,vi;q=0.9,en-US;q=0.8',
    'id': 'id-ID,id;q=0.9,en-US;q=0.8',
}


def accept_language_for_context(ac: AppContext) -> str:
    """生成与设备当前系统语言一致的 HTTP Accept-Language 头，避免硬编码 zh-CN。"""
    locale = (ac.fingerprint.field_68 or '').strip()
    if locale.lower() == 'en-us':
        return 'en-US,en;q=0.9'
    if locale.lower() in ('in-id', 'id-id'):
        return 'id-ID,id;q=0.9,en-US;q=0.8'
    if ac.region.code in _ACCEPT_LANGUAGES:
        return _ACCEPT_LANGUAGES[ac.region.code]
    lang = (ac.region.lang or 'en').strip()
    return f'{locale},{lang};q=0.9' if locale else lang
