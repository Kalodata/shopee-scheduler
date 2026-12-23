"""先生成生命周期事实，再构造 report；手机虚拟布局统一收口在 device/environment/layout.py。"""
import base64
import random
import time
import uuid
from pathlib import Path

from algorithm.app.device.fields import MAP_FILTERS
from device.environment.layout import (
    build_filesystem_layout,
    build_package_layout,
    generate_audio_streams,
    generate_battery_observation,
    generate_frame_times_ns,
    generate_jni_class_handle,
    generate_lan_network,
    generate_peer_check_durations_ns,
    generate_sensor_samples,
)
from device.environment.realistic import apply_anti_cluster_profile
from device.profiles import hardware_inputs, load_region_base_report, runtime_assets_dir, source_inputs
from device.region_context import check_region
from service.models.app.device.RegionProfileModel import RegionProfile
from service.models.app.device.DeviceEnvironmentModel import (
    DeviceEnvironment, FilesystemState, HardwareProfile, IdentityState,
    InstallationState, ObservationState, ProbeState, ProfileInputs, RomProfile, SessionState, UserNetworkState,
)
from service.models.app.device.report.packages import OwnPackage
from service.models.app.device.report.report_model import DeviceReport


_CARRIERS_BY_REGION: dict[str, tuple[tuple[str, int], ...]] = {
    "th": (("AIS", 46), ("TrueMove H", 32), ("dtac", 22)),
    "br": (("VIVO", 38), ("Claro BR", 32), ("TIM Brasil", 27), ("Oi", 3)),
    "id": (("Telkomsel", 44), ("Indosat Ooredoo", 25), ("XL", 19), ("3", 12)),
    "tw": (("Chunghwa Telecom", 39), ("Taiwan Mobile", 31), ("Far EasTone", 30)),
    "vn": (("Viettel", 52), ("VinaPhone", 26), ("MobiFone", 22)),
}


def _derive_carrier(region_code: str, sim_state: str, android_id: str) -> str:
    if sim_state != "LOADED":
        return ""
    choices = _CARRIERS_BY_REGION.get(region_code)
    if not choices:
        return ""
    names, weights = zip(*choices)
    return random.Random(f"carrier:{region_code}:{android_id}").choices(names, weights=weights, k=1)[0]


def load_phone_model(region: RegionProfile) -> DeviceReport:
    """按地区配置装配纯硬件基线与对应版本 APK 静态结构。"""
    return load_region_base_report(region)


def generate_environment(region: RegionProfile, *, seed: int | None = None,
                         now_ms: int | None = None, field_inputs: dict | None = None,
                         anti_cluster: bool | None = None,
                         device_profile: str | None = None) -> DeviceEnvironment:
    check_region(region)
    rng = random.Random(seed)
    profile = load_phone_model(region)
    sources = source_inputs()
    phone = hardware_inputs()
    reference = int(time.time() * 1000) if now_ms is None else now_ms
    # 默认全量从 devices/ 设备池随机抽取（或按 device_profile 精确指定），仅显式 anti_cluster=False 且未指定机型时停用防聚类扰动
    use_anti_cluster = True if anti_cluster is None else bool(anti_cluster)
    if use_anti_cluster or (device_profile is not None and device_profile.lower() != "random"):
        profile, phone = apply_anti_cluster_profile(
            profile, region, phone, rng, reference_ms=reference,
            device_profile=device_profile,
        )
    if region.sdk_version in (6410, 6500):
        salt = (7 - 19 * region.sdk_version) & 255
        sources["find_class_pointer"] = int(bytes(v ^ salt for v in bytes.fromhex(profile.field_304)), 16)
        sources["jni_address_distance"] = int(profile.field_303) ^ salt
        phone["native_suffix"] = "lib/arm64/libshpssdk.so"
    if use_anti_cluster:
        if phone.get("feature_text"):
            sources["feature_text"] = str(phone["feature_text"])
        if phone.get("input_device_names"):
            sources["input_device_names"] = list(phone["input_device_names"])
        if phone.get("system_certificate_der_hex"):
            sources["system_certificate_der_hex"] = str(phone["system_certificate_der_hex"])
        if phone.get("vendor_font"):
            fname, fino = phone["vendor_font"]
            entries = [list(e) for e in sources.get("font_entries") or []]
            entries.append([fname, int(fino)])
            sources["font_entries"] = entries
        if phone.get("is_pixel_device") is False:
            # 非 Pixel 机型按 (厂商, Android API, Build) 合法分散 ART FindClass 基址与 JNI 地址距离，
            # 摆脱全设备共享固定 jni_distance=2500896 的强聚类特征。
            import hashlib as _hashlib
            rom_tag = f"{profile.field_52}:{profile.field_90}:{profile.field_48}".encode("utf-8")
            dig = _hashlib.sha256(rom_tag).digest()
            base_delta = (((int.from_bytes(dig[:4], "little") % 0x6000) - 0x3000) * 0x1000)
            sources["find_class_pointer"] = int(sources["find_class_pointer"]) + base_delta
            dist_offset = ((int.from_bytes(dig[4:6], "little") % 0x800) - 0x400) * 16
            sources["jni_address_distance"] = max(120_000, int(sources["jni_address_distance"]) + dist_offset)

    def new_uuid() -> str:
        return str(uuid.UUID(int=rng.getrandbits(128), version=4))

    def token() -> str:
        return base64.urlsafe_b64encode(rng.randbytes(16)).decode("ascii")

    # 基础硬件/ROM 配置从 device.profiles 统一加载。
    width, height, dpi = map(int, profile.field_23.split(","))
    hardware = HardwareProfile(
        manufacturer=profile.field_9, brand=profile.field_52, model=profile.field_10,
        total_memory_bytes=phone["total_memory_bytes"], storage_bytes=phone["storage_bytes"],
        screen_width=width, screen_height=height, density_dpi=dpi, density=dpi / 160,
        battery_capacity=profile.field_55.capacity,
    )
    rom = RomProfile(
        android_version=profile.field_12, android_api=int(profile.field_90),
        build_id=profile.field_48, build_time_ms=int(profile.field_49) * 1000,
        timezone=profile.field_89,
        native_suffix=phone["native_suffix"],
        find_class=sources["find_class_pointer"], jni_distance=sources["jni_address_distance"],
        inputs=ProfileInputs.model_validate(sources), observations=profile,
    )

    # 一次开机 / 安装 / 采集共享的时间轴：ROM构建 <= 首次开机(data) <= 本次boot < 安装 < 采集。
    if reference - rom.build_time_ms < 60_000:
        raise ValueError("采集时间必须晚于 ROM 构建时间至少一分钟")
    collect = reference
    native_duration = rng.randint(1100, 1400)
    native_end = collect - rng.randint(20, 50)
    check_end = native_end - rng.randrange(2)
    native_start = check_end - native_duration
    max_uptime_limit = 7 * 86_400_000 if use_anti_cluster else 3 * 86_400_000
    max_uptime = min(max_uptime_limit, native_start - rom.build_time_ms)
    if max_uptime <= 0:
        raise ValueError("采集时间早于 ROM 构建时间，无法构造开机时长")
    min_uptime = min(15 * 60_000 if use_anti_cluster else 45 * 60_000, max_uptime)
    boot = native_start - rng.randint(min_uptime, max_uptime)
    # 首次用户数据创建（首次开机）不早于ROM构建；在可行窗口内避免紧贴当下新刷机态（至少距今 >= 4 天）
    span = min(60 * 86_400_000, boot - rom.build_time_ms)
    min_age_offset = min(span, 4 * 86_400_000) if span > 4 * 86_400_000 else 0
    data = boot - rng.randint(min_age_offset, span)
    latest_install = native_start - rng.randint(5_000, 20_000)
    install_ceiling = max(data + 1800 * 1000, min(latest_install, native_start - 36 * 3600_000))
    installed = min(data + rng.randint(600, 1800) * 1000 + rng.randint(1, 999), install_ceiling)
    if installed <= data:
        raise ValueError("首次开机到本次采集的间隔不足以完成应用安装")
    java_clock = native_start + native_duration // 3
    native_clock = java_clock + rng.randint(25, 40)
    mini_time = java_clock + 10

    identity = IdentityState(
        android_id=f"{rng.getrandbits(64):016x}", advertising_id=new_uuid(),
        drm_id=rng.randbytes(32).hex(), keystore_id=rng.randbytes(32).hex(), app_set_id=new_uuid(),
    )
    if region.sdk_version in (6410, 6500):
        identity.vulkan_device_uuid = profile.field_356
    directory, source_token = token(), token()
    device_id = bytearray()
    for _ in range(4):
        value = rng.getrandbits(128)
        value = (value >> 64) ^ (value & 0xffffffffffffffff)
        if value & (1 << 63):
            value = (1 << 64) - value
        device_id.extend(value.to_bytes(8, "big"))
    package = OwnPackage(
        first_install_ms=installed, last_update_ms=installed,
        package_name=region.package_name, label=profile.field_13,
        version_code=region.app_version, version_name=region.app_version_name,
        apk_inode=rng.randint(46000, 65000), is_system=False,
    )
    packages, unlisted, (apk_atime_ms, apk_ctime_ms, apk_mtime_ms) = build_package_layout(
        profile, region, data_ms=data, install_ms=installed,
        native_start_ms=native_start, own_package=package, rng=rng,
    )
    mini_uuid_ms = mini_time - 200
    mmp_id_ms = mini_uuid_ms + rng.randint(3, 45)
    installation = InstallationState(
        packages=packages, unlisted_package_counts=unlisted,
        package=package, directory_token=directory, source_token=source_token,
        native_library=f"/data/app/~~{source_token}/{region.package_name}-{directory}/{rom.native_suffix}",
        persistent_uuid=new_uuid(), mini_uuid=f"{mini_uuid_ms}-{new_uuid()}",
        mmp_id=f"{new_uuid()}-{mmp_id_ms}",
        media_store_version=f"1602:{new_uuid()}" if region.sdk_version == 5940 else f"{rng.getrandbits(64):016x}",
        device_id=base64.b64encode(device_id).decode("ascii"),
        apk_atime_ms=apk_atime_ms, apk_ctime_ms=apk_ctime_ms, apk_mtime_ms=apk_mtime_ms,
    )
    if region.sdk_version in (6410, 6500):
        installation.vending_directory_token = token()
        installation.gms_directory_token = token()
    maps = [(0x7600000000 + i * 0x1000000 + rng.randrange(256) * 4096, name)
            for i, name in enumerate(MAP_FILTERS)]
    # 合成输入共用页对齐位移；164 独立构造、302 按库独立页对齐偏移。
    map_delta = rng.randrange(-0x4000, 0x4000) * 0x1000
    maps = [(start + map_delta, name) for start, name in maps]
    uptime_span = java_clock - boot
    if use_anti_cluster:
        sleep_ratio = rng.uniform(0.18, 0.62) if uptime_span > 3_600_000 else rng.uniform(0.0, 0.22)
        suspend_ms = min(native_clock - boot, int(uptime_span * sleep_ratio))
    else:
        suspend_ms = rng.randint(0, min(5 * 60_000, uptime_span))
    session = SessionState(
        session_uuid=new_uuid(), report_uuid=new_uuid(), boot_ms=boot, data_ms=data,
        install_ms=installed, collect_ms=collect, native_start_ms=native_start,
        native_end_ms=native_end, native_check_end_ms=check_end, java_clock_ms=java_clock,
        native_clock_ms=native_clock, java_payload_ms=native_start + 100, mini_request_ms=mini_time,
        suspend_ms=suspend_ms,
        native_boot_jitter_ms=rng.choice((0, 0, 1, 1, -1, 2)),
        map_delta=map_delta,
        request_class_handle=generate_jni_class_handle(rng),
        random_word=rng.randrange(-(1 << 63), 1 << 63),
        maps164=maps,
    )

    lan = generate_lan_network(
        rng,
        region_code=region.code,
        os_api=int(rom.android_api),
        oem_brand=str(hardware.brand),
    )
    network = UserNetworkState(
        language=region.lang, timezone=rom.timezone,
        ipv4=lan["ipv4"], gateway=lan["gateway"], netmask=lan["netmask"],
        ipv6=lan["ipv6"], mac=lan["mac"],
        bluetooth_on=profile.field_209.bluetooth_on if use_anti_cluster else str(rng.randrange(2)),
        input_methods=list(profile.field_18.packages), default_input_method=profile.field_196,
        usb_state=profile.field_28, adbd_running=profile.field_28 == "adb",
        settings=profile.field_209.model_dump(),
        carrier=_derive_carrier(region.code, profile.field_27, identity.android_id),
    )
    frame_times = generate_frame_times_ns(rng, refresh_hz=float(profile.field_82))
    sensor_samples = generate_sensor_samples(
        profile.field_245,
        session.random_word,
        region_code=region.code if use_anti_cluster else None,
        chipset_kind=phone.get("chipset_kind") if use_anti_cluster else None,
        hw_bias_seed=session.random_word if use_anti_cluster else None,
    )
    battery = generate_battery_observation(rng)
    total_rx = rng.randint(300_000_000, 2_000_000_000)
    total_tx = rng.randint(100_000_000, 900_000_000)
    mobile_rx = max(256_000, int(total_rx * rng.uniform(0.06, 0.28))) if use_anti_cluster else None
    mobile_tx = max(64_000, int(total_tx * rng.uniform(0.06, 0.28))) if use_anti_cluster else None
    avail_mem = phone.get("available_memory_bytes")
    if avail_mem is None:
        avail_mem = max(
            hardware.total_memory_bytes // 4,
            hardware.total_memory_bytes - rng.randint(1500, 4500) * 2**20,
        )
    observation = ObservationState(
        available_memory_bytes=avail_mem,
        used_storage_bytes=rng.randint(
            phone.get("used_storage_min", 800 * 2**20),
            phone.get("used_storage_max", 9000 * 2**20),
        ),
        **battery, java_cost_ms=rng.randint(180, 420),
        sensor_samples=sensor_samples,
        mini_cost_ms=rng.randint(60, 140), screen_brightness=rng.randint(20, 220),
        counter_101=total_rx, counter_102=total_tx,
        mobile_rx_bytes=mobile_rx, mobile_tx_bytes=mobile_tx,
        counter_195=int(profile.field_195) if use_anti_cluster else rng.randint(1, 40),
        frame_times_ns=frame_times,
        audio_streams=generate_audio_streams(
            profile.field_262,
            rng,
            oem_brand=str(hardware.brand),
            has_headphone_jack=bool(phone.get("has_headphone_jack", False)),
        ),
    )
    if region.sdk_version in (6410, 6500):
        observation.peer_check_durations_ns = generate_peer_check_durations_ns(session.random_word ^ 0x517cc1b7)
    fs_layout = build_filesystem_layout(
        profile, data_ms=data, boot_ms=boot, install_ms=installed,
        native_start_ms=native_start, rng=rng,
    )
    assets = runtime_assets_dir()
    system_type, system_total, system_used = profile.field_37.split(",")
    filesystem = FilesystemState(
        system_fs_type=int(system_type), system_total_bytes=int(system_total.removesuffix("B")),
        system_available_bytes=int(system_total.removesuffix("B")) - int(system_used.removesuffix("B")),
        probe_files={"/system/lib64/libc.so": str(assets / "libc.so"),
                     "/system/framework/arm64/boot-framework.oat": str(assets / "boot-framework.oat")},
        library_prefixes={"/system/lib64/libandroid.so": str(assets / "libandroid.prefix.bin"),
                          "/system/lib64/libandroid_runtime.so": str(assets / "libandroid_runtime.prefix.bin")},
        **fs_layout,
    )
    permission_word = int(profile.field_371 or "0")
    accepted_word = int(profile.field_372 or "0")
    error_word = int(profile.field_373 or "0")
    probes = ProbeState(
        selinux_access_results=[(permission_word >> (62 - 2 * i)) & 3 for i in range(8)],
        accepted_contexts=[bool(accepted_word & (1 << i)) for i in range(8)],
        error_bits=[i for i in range(13) if error_word & (1 << i)],
        thread_context=profile.field_375 or "", bind_attempted=profile.field_380 == "1",
        socket_peer_contexts=[f"u:r:{name}:s0" for name in (profile.field_383 or "").split(",") if name],
        code_differences={},
    )
    if field_inputs is not None:
        models = {"identity": IdentityState, "hardware": HardwareProfile, "rom": RomProfile,
                  "installation": InstallationState, "session": SessionState, "user_network": UserNetworkState,
                  "observation": ObservationState, "filesystem": FilesystemState}
        for name, values in field_inputs.items():
            if name not in models or not isinstance(values, dict):
                raise ValueError(f"未知或无效的字段输入分组：{name}")
            if values.keys() - models[name].model_fields.keys():
                raise ValueError(f"字段输入包含未知成员：{name}")
        if field_inputs.get("identity"):
            identity = IdentityState(**{**identity.model_dump(), **field_inputs["identity"]})
        if field_inputs.get("hardware"):
            hardware = HardwareProfile(**{**hardware.model_dump(), **field_inputs["hardware"]})
        if field_inputs.get("rom"):
            rom = RomProfile(**{**rom.model_dump(), **field_inputs["rom"]})
        installation = InstallationState(**{**installation.model_dump(), **field_inputs.get("installation", {})})
        session = SessionState(**{**session.model_dump(), **field_inputs.get("session", {})})
        network = UserNetworkState(**{**network.model_dump(), **field_inputs.get("user_network", {})})
        observation = ObservationState(**{**observation.model_dump(), **field_inputs.get("observation", {})})
        filesystem = FilesystemState(**{**filesystem.model_dump(), **field_inputs.get("filesystem", {})})
    return DeviceEnvironment(
        probes=probes,
        hardware=hardware, rom=rom, identity=identity, installation=installation,
        session=session, user_network=network, observation=observation, filesystem=filesystem,
    )
