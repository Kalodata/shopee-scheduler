import random
import secrets
from urllib.parse import quote

from algorithm.app.device.generated.generate_report_data import generate_report_data
from algorithm.app.device.report_helper import ReportHelper
from algorithm.app.device.report_layout import report_order
from algorithm.app.device.state import SIGNATURE_STATE
from algorithm.app.signature.flatbuffer import STRINGS
from clients.tls.rust_client import DEFAULT_TLS_MODE, choose_device_profile, parse_permute_flag
from device.apps.registry import resolve_release_for_region
from device.environment.layout import compute_sdk_bitmap
from device.generated.generate_environment import generate_environment
from device.regions import load_region
from device.region_context import check_region
from service.models.app.device.AppContextModel import (
    AppContext, AppCookie, AppHeaders, ReportSignatureState,
)
from service.models.app.device.report.config_model import ConfigPlaintext
from service.models.app.device.RegionProfileModel import RegionProfile
from service.models.app.signature.SignatureDeviceModel import SignatureDevice, SignatureStats


# WebView Chromium 内核版本分层表：(min_api, max_api, version_str, weight)
_WEBVIEW_CHROME_VERSIONS: tuple[tuple[int, int, str, int], ...] = (
    (34, 40, "150.0.7871.63", 18),
    (34, 40, "149.0.7824.112", 14),
    (33, 40, "148.0.7778.94", 13),
    (32, 40, "146.0.7680.178", 12),
    (31, 40, "145.0.7632.159", 11),
    (31, 40, "144.0.7559.132", 10),
    (29, 36, "142.0.7444.171", 9),
    (29, 35, "138.0.7204.179", 8),
    (29, 34, "134.0.6998.135", 7),
    (28, 33, "131.0.6778.200", 6),
)


def _choose_webview_chrome_version(
    *,
    rng: random.Random,
    anti_cluster: bool | None,
    os_api: int = 35,
    installed_chrome_version: str | None = None,
) -> str:
    """按 Android OS API 年代与设备已装 Chrome 版本对齐抽取 WebView Chromium 内核版本号。"""
    use_ac = True if anti_cluster is None else bool(anti_cluster)
    if not use_ac:
        return "150.0.7871.63" if os_api >= 34 else "134.0.6998.135"
    if installed_chrome_version and installed_chrome_version.strip():
        return installed_chrome_version.strip()
    eligible = [row for row in _WEBVIEW_CHROME_VERSIONS if row[0] <= os_api <= row[1]]
    if not eligible:
        eligible = list(_WEBVIEW_CHROME_VERSIONS[-3:])
    versions = [row[2] for row in eligible]
    weights = [row[3] for row in eligible]
    return rng.choices(versions, weights=weights, k=1)[0]


def default_business_stack(region: RegionProfile) -> str:
    """按地区与 APK 版本从发布注册中心获取业务请求 26 号槽调用栈模板。"""
    return resolve_release_for_region(region).business_stack_trace


def default_report_stack(region: RegionProfile) -> str:
    """从发布注册中心获取上报请求 26 号槽调用栈模板（高版本默认留空）。"""
    return resolve_release_for_region(region).report_stack_trace


def generate_app_context(*, region_code: str = "id", seed: int | None = None,
                         now_ms: int | None = None, field_inputs: dict | None = None,
                         region_profile: RegionProfile | None = None,
                         anti_cluster: bool | None = None,
                         device_profile: str | None = None) -> AppContext:
    if region_profile is None:
        region = load_region(region_code)
    elif region_profile.code != region_code:
        raise ValueError("地区代码与显式地区配置不一致")
    else:
        region = region_profile
    check_region(region)
    environment = generate_environment(
        region, seed=seed, now_ms=now_ms, field_inputs=field_inputs,
        anti_cluster=anti_cluster, device_profile=device_profile,
    )
    fingerprint = generate_report_data(ReportHelper(environment, region))
    sdk_bitmap = compute_sdk_bitmap(fingerprint)
    bitmap_int = int.from_bytes(bytes.fromhex(sdk_bitmap), "little")
    business_stack = environment.session.business_stack_trace
    # SDK >= 6410 全地区：context/环境里可能残留旧样本（含明文 antifraud 帧或空串），一律换成对应地区真机栈模板
    if business_stack is None or (region.sdk_version >= 6410 and
                                  (not business_stack or "antifraud" in business_stack)):
        business_stack = default_business_stack(region)
    is_br_6410 = (region.code == "br" and region.sdk_version == 6410)
    algorithm = SignatureDevice(
        short_dfp_0="", sdk_version_1=region.sdk_version,
        app_label_2=fingerprint.field_13, app_version_3=region.app_version_name,
        vm_constant_4=64, sdk_bitmap_5=sdk_bitmap, request_count_7=0,
        session_uuid_8=environment.session.session_uuid, ri_hash_9=None,
        android_id_10=fingerprint.field_1, sdk_byte_state_11=255,
        certificate_md5_13=fingerprint.field_61, sdk_boolean_14=False,
        elapsed_seconds_15=0, stats_16=SignatureStats(),
        persistent_uuid_17=fingerprint.field_92, config_timestamp_18=0,
        package_name_19=region.package_name, vm_zero_20=0, sdk_status_word_21=int(fingerprint.field_173),
        # BR 3.85.37 (SDK6410): 6/4/388/2/1；TW/TH/VN/ID/BR 3.87.12 (SDK6500) 及 3.86.40 均对齐为 1/1/0/0/1。
        state_load_result_22=6 if is_br_6410 else 1,
        state_count_23=4 if is_br_6410 else 1,
        state_value_24=388 if is_br_6410 else 0,
        metric_32_25=2 if is_br_6410 else 0,
        stack_trace_26=business_stack,
        window_count_27=1 if region.sdk_version >= 6410 else 0,
        proof_nonce_28=0, proof_elapsed_ms_29=0, java_sdk_versions_30=fingerprint.field_207,
        mini_uuid_31=fingerprint.field_267, sdk_text_a8_32="null",
        advertising_id_33=fingerprint.field_45, sdk_text_d8_34="",
        brand_35=fingerprint.field_52, model_36=fingerprint.field_10,
        mmp_id_37=fingerprint.field_270, referrer_38="",
        jni_pointer_distance_39=int(fingerprint.field_303), find_class_pointer_40=fingerprint.field_304,
        request_class_handle_41=fingerprint.field_305, sdk_text_240_42="",
        android_api_43=environment.rom.android_api,
    )
    report_plain = algorithm.model_copy(deep=True)
    report_stack = environment.session.report_stack_trace
    if report_stack is None:
        report_stack = default_report_stack(region)
    report_plain.stack_trace_26 = report_stack
    report_plain.string_slots = sorted(set(report_order(bitmap_int)) & STRINGS)
    report_plain.vector_present = False
    values = {
        1231: b"\x01", 53768: bytes(8),
        15174: report_plain.sdk_status_word_21.to_bytes(8, "little"),
        32455: report_plain.stack_trace_26.encode(), 26972: report_plain.brand_35.encode(),
        13021: report_plain.certificate_md5_13.encode(), 47044: region.package_name.encode(),
        31071: report_plain.mini_uuid_31.encode(), 39906: (1).to_bytes(4, "little"),
        51767: report_plain.persistent_uuid_17.encode(), 3604: report_plain.advertising_id_33.encode(),
        51921: bytes(4), 51190: (64).to_bytes(4, "little"), 41993: bytes(4),
        13039: bytes(8), 61592: bytes(4), 62399: b"",
        13857: report_plain.app_label_2.encode(), 17371: report_plain.model_36.encode(),
        1321: (1).to_bytes(4, "little"),
    }
    report_signature = ReportSignatureState(
        plain=report_plain,
        outer_fields=[{"tag": tag, "hex": value.hex()} for tag, value in values.items()],
    )
    csrf = secrets.token_hex(16)
    short_build = (environment.rom.build_id or "").split()[0] or "BP4A.251205.006"
    installed_chrome = next(
        (
            pkg.version_name
            for pkg in (environment.installation.packages or [])
            if pkg.package_name == "com.android.chrome" and pkg.version_name
        ),
        None,
    )
    wv_rng = random.Random(f"webview:{seed}:{environment.identity.android_id}") if seed is not None else random.Random()
    chrome_ver = _choose_webview_chrome_version(
        rng=wv_rng,
        anti_cluster=anti_cluster,
        os_api=int(environment.rom.android_api),
        installed_chrome_version=installed_chrome,
    )
    webview_ua = (
        f"Mozilla/5.0 (Linux; Android {environment.rom.android_version}; {environment.hardware.model} "
        f"Build/{short_build}; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 "
        f"Chrome/{chrome_ver} Mobile Safari/537.36 Shopee Beeshop locale/{region.lang} "
        f"version={region.app_version} appver={region.app_version} rnver={region.rn_version} "
        f"app_type=1 platform=web_android os_ver={environment.rom.android_api}"
    )
    cookie = AppCookie(
        UA=quote(webview_ua, safe=""),
        SPC_AFTID=fingerprint.field_45, language=region.lang, SPC_RNBV=region.rn_bundle_version,
        shopee_app_version=str(region.app_version), shopee_rn_version=str(region.rn_version),
        shopee_rn_bundle_version=region.rn_bundle_version, csrftoken=csrf,
        SPC_DID=environment.installation.device_id, SPC_F=fingerprint.field_1 + "_unknown",
    )
    import os
    tls_mode = os.getenv("SHOPEE_TLS_MODE", "").strip()
    use_ac = True if anti_cluster is None else bool(anti_cluster)
    default_mode = "sticky" if (not tls_mode and use_ac) else (DEFAULT_TLS_MODE or "fixed")
    eff_tls_mode = (tls_mode or default_mode).strip().lower()
    tls_perm = parse_permute_flag(os.getenv("SHOPEE_TLS_PERMUTE"))
    if eff_tls_mode == "fixed" and tls_perm is None:
        tls_perm = False
    return AppContext(
        region=region, environment=environment, fingerprint=fingerprint,
        config_plaintext=ConfigPlaintext(device_model=fingerprint.field_10, brand=fingerprint.field_52),
        algorithm=algorithm, report_signature=report_signature, cookie=cookie,
        tls_profile=choose_device_profile(
            environment.installation.device_id,
            mode=eff_tls_mode,
            os_api=int(environment.rom.android_api),
        ),
        tls_mode=tls_mode or eff_tls_mode,
        tls_permute=tls_perm,
        headers=AppHeaders(
            client_timezone=environment.user_network.timezone, x_csrftoken=csrf,
            user_agent=f"okhttp/3.12.4 app_type=1 platform=native_android os_ver={environment.rom.android_api} appver={region.app_version}",
        ),
    )
