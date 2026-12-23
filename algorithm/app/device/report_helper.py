"""ReportHelper：字段来源在 getter 中明确展开，不修改配置或最终 report。"""
import re
import json
import hashlib
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from algorithm.app.device import fields
from algorithm.ciphers.primitives import float32
from device.environment.layout import LINKER64_PATH, clean_link_properties, library_map_delta
from service.models.app.device.RegionProfileModel import RegionProfile
from service.models.app.device.DeviceEnvironmentModel import DeviceEnvironment
from service.models.app.device.report.hardware import BatteryInfo
from service.models.app.device.report.packages import InstalledPackages, InstalledPackageCounts, GooglePackageMarkers, InstallUpdateTimes
from service.models.app.device.report.runtime_info import UptimeInfo, ArtMethodMappings
from service.models.app.device.report.system_info import (
    BuildPropStat, FilesystemIdentity, GlobalSettingStates, DirectoryStat, StatFailure, FilesystemProbeResults,
)
from service.models.app.device.report.java_payload import AppendingData
from service.models.app.device.report.mini import MiniReport268, MiniPayload268


_ASSETS_DIR = Path(__file__).resolve().parents[3] / "device" / "profiles" / "data" / "assets"


def _resolve_asset_file(raw_path: str) -> Path:
    candidate = Path(raw_path)
    if candidate.exists():
        return candidate
    fallback = _ASSETS_DIR / candidate.name
    if fallback.is_file():
        return fallback
    return candidate


class ReportHelper:
    def __init__(self, environment: DeviceEnvironment, region: RegionProfile):
        self.environment = environment
        self.region = region

    def get_android_id(self) -> str:
        return self.environment.identity.android_id

    def get_model(self) -> str:
        return self.environment.hardware.model

    def get_brand(self) -> str:
        return self.environment.hardware.brand

    def get_advertising_id(self) -> str:
        return self.environment.identity.advertising_id

    def get_data_system_digest(self) -> str:
        env = self.environment
        return fields.stat_md5("/data/system/", env.filesystem.stats["/data/system/"], env.user_network.timezone)

    def get_memory(self) -> str:
        env = self.environment
        return fields.field35(env.hardware.total_memory_bytes, env.observation.available_memory_bytes)

    def get_installed_packages(self) -> InstalledPackages:
        packages = [entry.model_copy(deep=True) for entry in self.environment.installation.packages]
        if self.environment.installation.apk_fstat_hex is not None:
            inode = fields.arm64_stat(bytes.fromhex(self.environment.installation.apk_fstat_hex))["inode"]
            for entry in packages:
                if entry.package_name == self.environment.installation.package.package_name:
                    entry.apk_inode = inode
        return InstalledPackages(packages=packages)

    def get_risk_checks(self):
        value = self.environment.rom.observations.field_41.model_copy(deep=True)
        own_key = next(key for key in value.injectso if key.startswith(self.region.package_name + "-"))
        key = self.region.package_name + "-" + self.environment.installation.directory_token
        value.injectso = {key if name == own_key else name: list(libraries)
                          for name, libraries in value.injectso.items()}
        return value

    def get_battery(self) -> BatteryInfo:
        obs = self.environment.observation
        # 55.status是BATTERY_CHANGED的独立extra；显式输入优先，缺省才按plugged/level推导。
        status = obs.battery_status
        if status is None:
            status = "3" if obs.battery_plugged == "0" else "5" if obs.battery_level == 100 else "2"
        return BatteryInfo(
            capacity=self.environment.hardware.battery_capacity, level=str(obs.battery_level),
            voltage=str(obs.battery_voltage), status=status, plugged=obs.battery_plugged,
            temperature=str(obs.battery_temperature), count=str(obs.battery_count),
        )

    def get_java_payload(self):
        env = self.environment
        payload = env.rom.observations.field_56[0]
        details = payload.T14.model_copy(update={
            "gaid": self.get_advertising_id(), "S29": str(env.session.java_payload_ms),
            "S40": str(self.get_settings_int("adb_enabled") > 0).lower(), "S61": self.get_certificate_md5(),
            "S9": env.hardware.manufacturer, "S10": env.hardware.model,
            "S52": env.hardware.brand, "S89": str(env.rom.android_api), "S12": env.rom.android_version,
        }, deep=True)
        return [payload.model_copy(update={"T14": details}, deep=True)]

    def get_certificate_md5(self) -> str:
        return fields.md5_hex(bytes.fromhex(self.environment.rom.inputs.shopee_certificate_der_hex))

    def get_system_certificate_md5(self) -> str:
        return fields.md5_hex(bytes.fromhex(self.environment.rom.inputs.system_certificate_der_hex))

    def device_offset(self, index: int, low: int, high: int) -> int:
        """按本设备的随机字派生独立偏移，避免多台设备共享同一真机绝对时间。"""
        spread = high - low + 1
        return low + ((abs(self.environment.session.random_word) >> (index * 11)) % spread)

    def get_system_package(self, package, index: int = 0):
        # 338/340各自来自该包PackageInfo：证书/版本/inode是ROM常量，时间按本设备首次开机锚定。
        return package.model_copy(update={
            "certificate_md5": self.get_system_certificate_md5(),
            "first_install_ms": self.environment.session.data_ms + self.device_offset(index, 0, 120_000),
            "update_delta_ms": 0,
        }, deep=True)

    def get_directory_stats(self):
        inputs = self.environment.filesystem.directory_stat_inputs
        if inputs is not None:
            values = {}
            for key, path in (("m1", "/data"), ("m2", "/cache"),
                              ("m3", "/storage/emulated"), ("n0", "/data/user")):
                if path not in inputs:
                    raise ValueError(f"缺少目录 lstat 输入：{path}")
                value = inputs[path]
                if isinstance(value, int):
                    if value <= 0:
                        raise ValueError("lstat errno 必须大于 0")
                    values[key] = StatFailure(errno=value)
                else:
                    stat = fields.arm64_stat(bytes.fromhex(value))
                    values[key] = DirectoryStat(**{name: stat[name] for name in DirectoryStat.model_fields})
            return FilesystemProbeResults(**values)
        return self.environment.filesystem.directory_stats.model_copy(deep=True)

    def _rom_library_salt(self) -> bytes:
        """非 Pixel 机型的 ROM 专属库指纹演化盐；保留 Pixel 6 与显式校验文件测试的原始逐字节摘要。"""
        brand = (self.environment.hardware.brand or "").strip().lower()
        if brand == "google" or self.environment.filesystem.probe_file_sha256 or self.environment.filesystem.probe_build_id is not None:
            return b""
        rom = self.environment.rom
        return f"|oem_rom:{brand}:{rom.android_api}:{rom.build_id}".encode("utf-8")

    def get_filesystem_hash(self) -> str:
        # environment 与声明的文件都可变，跨调用缓存会让 175/236 使用旧输入。
        fs = self.environment.filesystem
        rom_salt = self._rom_library_salt()
        libraries = {}
        for path, file in fs.library_prefixes.items():
            with _resolve_asset_file(file).open("rb") as stream:
                raw = stream.read(524288)
            libraries[path] = raw if not rom_salt else hashlib.sha256(raw + path.encode("utf-8") + rom_salt).digest() * 4
        return str(fields.field175(libraries, fs.stats175))

    def get_filesystem_identity(self) -> FilesystemIdentity:
        fs = self.environment.filesystem
        return FilesystemIdentity(**fields.field236(int(self.get_filesystem_hash()), fs.stats175, fs.stats236))

    def get_settings(self) -> GlobalSettingStates:
        values = dict(self.environment.user_network.settings)
        values["bluetooth_on"] = self.environment.user_network.bluetooth_on
        return GlobalSettingStates(**values)

    def get_settings_int(self, name: str) -> int:
        """Settings.Global.getInt语义：解析失败按默认0处理，不因单个设置中断采集。"""
        try:
            return int(self.environment.user_network.settings.get(name, "0"))
        except (TypeError, ValueError):
            return 0

    def get_mini_report(self) -> MiniReport268:
        env = self.environment
        session = env.session
        package = env.installation.package

        def counter(value: int | None) -> str:
            return str(0 if value is None else value)

        # 仅 BR 3.85.37 (SDK6410) 历史真机抓包样本默认从 2 起步；全地区 3.87.12 / 6500 冷启动首次执行按 1 起步。
        default_count = 2 if (self.region.code == "br" and self.region.sdk_version == 6410) else 1
        exec_count = default_count if session.mini_exec_count is None else session.mini_exec_count
        req_count = default_count if session.mini_req_count is None else session.mini_req_count
        return MiniReport268(header_hex="0100000002", payload=MiniPayload268(
            adLimit="0", initStatus="3", mod=self.get_model(), insSource="",
            costTime=str(env.observation.mini_cost_ms), pkgname=self.region.package_name,
            reqCount=counter(req_count), appVer=self.region.app_version_name, spdf=self.get_android_id() + "_unknown",
            adTimeout="2", insTime=str(package.first_install_ms), aid=self.get_android_id(),
            upgTime=str(package.last_update_ms - package.first_install_ms),
            respCount_af_cb=counter(session.mini_resp_count_af_cb), bra=self.get_brand(),
            execCount=counter(exec_count), reqTime=str(env.session.mini_request_ms),
            adid=self.get_advertising_id(), miniUuid=env.installation.mini_uuid,
            respCount=counter(session.mini_resp_count),
            reportScene=session.mini_report_scene if session.mini_report_scene is not None else "2",
            respCount_dfp=counter(session.mini_resp_count_dfp), adState="0", version="3",
        ))

    def get_mappings(self):
        env = self.environment
        if env.session.method_entries is not None:
            if env.session.process_maps is None:
                raise ValueError("ART 入口必须与本次 process_maps 一起提供")
            records = fields.proc_maps(env.session.process_maps)
            mappings = {}
            for name, (entry, prefix) in env.session.method_entries.items():
                if name not in ArtMethodMappings.model_fields:
                    raise ValueError(f"当前 BR 方法表没有该键：{name}")
                mapping = next((row for row in records if row["start"] <= entry < row["end"]), None)
                if mapping is None:
                    raise ValueError(f"ART 入口不在本次 maps 中：{name}")
                if len(prefix) != 16 or len(bytes.fromhex(prefix)) != 8:
                    raise ValueError("ART 入口必须提供前 8 字节")
                mappings[name] = dict(entry_address=hex(entry), mapping_start=hex(mapping["start"]),
                    mapping_end=hex(mapping["end"]), permissions=mapping["permissions"],
                    file_offset=mapping["file_offset"], device=mapping["device"],
                    inode=mapping["inode"], path=mapping["path"], instruction_prefix_hex=prefix.lower())
            return ArtMethodMappings(**mappings)
        if env.session.process_maps is not None:
            raise ValueError("已提供 process_maps，但缺少本次 ART 入口；无入口时显式传 {}")
        value = env.rom.observations.field_302
        mappings = {}
        for name, location in value.__dict__.items():
            if location is None:
                continue
            delta = library_map_delta(env.session.random_word, env.session.map_delta, location.path)
            mappings[name] = location.model_copy(update={
                "entry_address": hex(int(location.entry_address, 16) + delta),
                "mapping_start": hex(int(location.mapping_start, 16) + delta),
                "mapping_end": hex(int(location.mapping_end, 16) + delta),
            })
        return type(value)(**mappings)

    def get_link_properties(self) -> list[str]:
        env = self.environment
        if env.user_network.link_properties is not None:
            return list(env.user_network.link_properties)
        # 未提供当前记录时沿用历史样本并按 39 的代理状态同步清洗；空列表表示明确无记录。
        old = env.rom.observations
        return clean_link_properties(
            old.field_326,
            old_ipv4=old.field_64, old_gateway=old.field_66,
            ipv4=env.user_network.ipv4, gateway=env.user_network.gateway,
            ipv6=env.user_network.ipv6, proxy_desc=self.get_field_39(),
        )

    def get_probe_digest(self, path: str):
        fs = self.environment.filesystem
        if fs.probe_build_id is not None and fs.probe_build_id != self.environment.rom.build_id:
            raise ValueError("素材声明的 ROM build_id 与当前模型不一致")
        data = _resolve_asset_file(fs.probe_files[path]).read_bytes()
        if fs.probe_file_sha256:
            expected = fs.probe_file_sha256.get(path)
            if expected is None or hashlib.sha256(data).hexdigest() != expected.lower():
                raise ValueError(f"素材 SHA-256 不匹配或未声明：{path}")
        rom_salt = self._rom_library_salt()
        if rom_salt:
            # field228_229 按整 8192 字节块计算 CRC32；在首个 8KB 块前注入 ROM 专属摘要块确保不同机型/版本摘要独立
            header_block = hashlib.sha256(path.encode("utf-8") + rom_salt).digest() * 256  # 8192 bytes
            data = header_block + data
        return fields.field228_229(data)

    def get_integrity_pair(self):
        observation = self.environment.observation
        if observation.integrity_enabled is None:
            # 兼容调用者直接提供的外部 Pair；该模式不声称复现 SDK 缓存。
            if not observation.integrity_token or not observation.integrity_token.strip() or observation.integrity_received_at_ms is None:
                return None
            return observation.integrity_token, str(observation.integrity_received_at_ms)
        if not observation.integrity_enabled:
            return None
        if self.region.sdk_version not in (6410, 6500):
            raise ValueError("Integrity 缓存选择规则仅适配已核对的SDK6410地区；token仍需外部输入")
        if any(value is None for value in (observation.integrity_current_eligible,
                                          observation.integrity_request_in_flight, observation.integrity_cache_ttl_ms)):
            raise ValueError("缺少 Integrity 当前结果可用状态、请求状态或配置68")
        ttl = max(60_000, min(observation.integrity_cache_ttl_ms, 1_800_000))
        candidates = []
        if observation.integrity_current_eligible and not observation.integrity_request_in_flight:
            candidates.append((observation.integrity_token, observation.integrity_received_at_ms,
                               observation.integrity_current_lookup_ms))
        candidates.append((observation.integrity_cached_token, observation.integrity_cached_received_at_ms,
                           observation.integrity_cached_lookup_ms))
        for token, received, lookup in candidates:
            if token is None:
                raise ValueError("缺少 Integrity 当前或持久缓存的实际内容；明确为空时传空串")
            if token:
                if received is None or lookup is None:
                    raise ValueError("非空 Integrity 结果必须有回调时间及本次缓存读取时间")
                if abs(lookup - received) <= ttl:
                    return token, str(received)
        return None

    def get_attestation_text(self) -> str | None:
        env = self.environment
        text = env.rom.observations.field_247
        if text is None:
            return None
        delta = env.session.collect_ms - int(env.rom.observations.field_29)
        text = re.sub(r"DateTime\((\d{13})\)", lambda m: f"DateTime({int(m[1]) if m[1] == '2461449600000' else int(m[1]) + delta})", text)
        challenge_ms = int(re.search(r"CERTIFICATE_NOT_BEFORE, value: DateTime\((\d+)\)", env.rom.observations.field_247)[1])
        dt = datetime.fromtimestamp((challenge_ms + delta) / 1000, ZoneInfo(env.user_network.timezone))
        weekday = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")[dt.weekday()]
        month = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")[dt.month - 1]
        offset = dt.strftime("%z")
        challenge = f"{weekday} {month} {dt.day:02} {dt:%H:%M:%S} GMT{offset[:3]}:{offset[3:]} {dt.year}"
        return re.sub(r"(ATTESTATION_CHALLENGE, value: Blob\(\[)[^]]+(\]\))",
                      lambda m: m[1] + ", ".join(map(str, challenge.encode())) + m[2], text)

    def get_frame_rates(self) -> str:
        frames = self.environment.observation.frame_times_ns
        rates = [format(float32(float32(1e9) / float32(b - a)), ".8g") for a, b in zip(frames, frames[1:])]
        return ",".join(rate if "." in rate else rate + ".0" for rate in rates)

    def get_field_1(self):
        return self.get_android_id()

    def get_field_4(self):
        # 纯协议每台设备都是新的虚拟开机，boot_id取本设备独立随机值，不跨设备复用。
        return self.environment.session.report_uuid

    def get_field_5(self):
        return self.get_data_system_digest()

    def get_field_6(self):
        env = self.environment
        stat = env.filesystem.stats.get("/system/build.prop")
        if stat is not None:
            return fields.stat_md5("/system/build.prop", stat, env.user_network.timezone)
        return env.rom.observations.field_6

    def get_field_7(self):
        env = self.environment
        stat = env.filesystem.stats.get("/vendor/lib/")
        if stat is not None:
            return fields.stat_md5("/vendor/lib/", stat, env.user_network.timezone)
        return env.rom.observations.field_7

    def get_field_8(self):
        return str(self.environment.session.boot_ms)

    def get_field_9(self):
        return self.environment.hardware.manufacturer

    def get_field_10(self):
        return self.get_model()

    def get_field_11(self):
        return self.environment.rom.observations.field_11

    def get_field_12(self):
        return self.environment.rom.android_version

    def get_field_13(self):
        return self.environment.rom.observations.field_13

    def get_field_14(self):
        return self.region.app_version_name

    def get_field_15(self):
        return self.environment.rom.observations.field_15

    def get_field_16(self):
        return self.environment.rom.observations.field_16

    def get_field_17(self):
        return self.environment.rom.observations.field_17

    def get_field_18(self):
        return self.environment.rom.observations.field_18

    def get_field_19(self):
        return self.environment.rom.observations.field_19

    def get_field_20(self):
        return self.environment.rom.observations.field_20

    def get_field_21(self):
        return self.environment.rom.observations.field_21

    def get_field_22(self):
        return self.environment.rom.observations.field_22

    def get_field_23(self):
        return f"{self.environment.hardware.screen_width},{self.environment.hardware.screen_height},{self.environment.hardware.density_dpi}"

    def get_field_24(self):
        return self.environment.rom.observations.field_24.model_copy(deep=True)

    def get_field_25(self):
        return self.environment.rom.observations.field_25

    def get_field_27(self):
        return self.environment.rom.observations.field_27

    def get_field_28(self):
        return self.environment.user_network.usb_state

    def get_field_29(self):
        return str(self.environment.session.collect_ms)

    def get_field_30(self):
        return self.environment.rom.observations.field_30

    def get_field_31(self):
        return self.environment.rom.observations.field_31

    def get_field_32(self):
        return self.environment.rom.observations.field_32

    def get_field_34(self):
        return self.environment.rom.observations.field_34

    def get_field_35(self):
        return self.get_memory()

    def get_field_36(self):
        capacity, identifier, *_ = self.environment.rom.observations.field_36.split(",")
        return f"{capacity},{identifier},{self.environment.hardware.storage_bytes}B,{self.environment.observation.used_storage_bytes}B"

    def get_field_37(self):
        fs = self.environment.filesystem
        return f"{fs.system_fs_type},{fs.system_total_bytes}B,{fs.system_total_bytes - fs.system_available_bytes}B"

    def get_field_38(self):
        return self.get_installed_packages()

    def get_field_40(self):
        state = self.environment.user_network
        return str(state.adbd_running or state.settings["adb_enabled"] == "1").lower()

    def get_field_41(self):
        return self.get_risk_checks()

    def get_field_42(self):
        package = self.environment.installation.package.model_copy(deep=True)
        if self.environment.installation.apk_fstat_hex is not None:
            package.apk_inode = fields.arm64_stat(bytes.fromhex(self.environment.installation.apk_fstat_hex))["inode"]
        return package

    def get_field_43(self):
        return self.environment.rom.observations.field_43

    def get_field_45(self):
        return self.get_advertising_id()

    def get_field_46(self):
        return self.environment.rom.observations.field_46

    def get_field_47(self):
        return self.environment.rom.observations.field_47

    def get_field_48(self):
        return self.environment.rom.observations.field_48

    def get_field_49(self):
        return str(self.environment.rom.build_time_ms // 1000)

    def get_field_50(self):
        return self.environment.rom.observations.field_50

    def get_field_51(self):
        return self.environment.rom.observations.field_51

    def get_field_52(self):
        return self.get_brand()

    def get_field_53(self):
        return self.environment.rom.observations.field_53

    def get_field_54(self):
        return self.environment.rom.observations.field_54

    def get_field_55(self):
        return self.get_battery()

    def get_field_56(self):
        return self.get_java_payload()

    def get_field_57(self):
        return self.environment.identity.drm_id

    def get_field_59(self):
        return self.environment.rom.observations.field_59

    def get_field_60(self):
        return self.environment.rom.observations.field_60

    def get_field_61(self):
        return self.get_certificate_md5()

    def get_field_63(self):
        return self.environment.user_network.netmask

    def get_field_64(self):
        return self.environment.user_network.ipv4

    def get_field_66(self):
        return self.environment.user_network.gateway

    def get_field_67(self):
        return fields.font_md5(self.environment.rom.inputs.font_entries)

    def get_field_68(self):
        return self.environment.rom.observations.field_68

    def get_field_69(self):
        return self.environment.rom.observations.field_69

    def get_field_70(self):
        return self.environment.rom.observations.field_70

    def get_field_73(self):
        return self.environment.rom.observations.field_73

    def get_field_74(self):
        return self.environment.rom.observations.field_74

    def get_field_75(self):
        return self.environment.rom.observations.field_75

    def get_field_76(self):
        return self.region.package_name

    def get_field_77(self):
        return self.environment.rom.observations.field_77

    def get_field_79(self):
        return str(self.environment.observation.screen_brightness)

    def get_field_80(self):
        return self.environment.rom.observations.field_80

    def get_field_81(self):
        return self.environment.rom.observations.field_81

    def get_field_82(self):
        return self.environment.rom.observations.field_82

    def get_field_83(self):
        return self.environment.rom.observations.field_83

    def get_field_84(self):
        return self.environment.rom.observations.field_84

    def get_field_85(self):
        return self.environment.rom.observations.field_85

    def get_field_86(self):
        return self.environment.rom.observations.field_86

    def get_field_89(self):
        return self.environment.user_network.timezone

    def get_field_90(self):
        return str(self.environment.rom.android_api)

    def get_field_91(self):
        return self.environment.session.session_uuid

    def get_field_92(self):
        return self.environment.installation.persistent_uuid

    def get_field_93(self):
        return self.environment.rom.observations.field_93

    def get_field_95(self):
        return self.environment.rom.observations.field_95

    def get_field_96(self):
        return self.environment.rom.observations.field_96

    def get_field_97(self):
        return self.environment.rom.observations.field_97

    def get_field_98(self):
        return self.environment.rom.observations.field_98

    def get_field_99(self):
        value = self.environment.observation.mobile_rx_bytes
        if value is not None:
            return str(value)
        return self.environment.rom.observations.field_99

    def get_field_100(self):
        value = self.environment.observation.mobile_tx_bytes
        if value is not None:
            return str(value)
        return self.environment.rom.observations.field_100

    def get_field_101(self):
        return str(self.environment.observation.counter_101)

    def get_field_102(self):
        return str(self.environment.observation.counter_102)

    def get_field_103(self):
        return self.environment.rom.observations.field_103

    def get_field_104(self):
        return self.environment.rom.observations.field_104

    def get_field_105(self):
        return self.environment.rom.observations.field_105

    def get_field_106(self):
        return self.environment.rom.observations.field_106

    def get_field_108(self):
        return self.environment.rom.observations.field_108

    def get_field_109(self):
        return self.environment.rom.observations.field_109

    def get_field_111(self):
        return self.environment.rom.observations.field_111

    def get_field_112(self):
        return self.environment.rom.observations.field_112

    def get_field_113(self):
        return self.environment.rom.observations.field_113

    def get_field_115(self):
        return self.environment.rom.observations.field_115

    def get_field_117(self):
        return self.environment.installation.native_library

    def get_field_119(self):
        return self.environment.rom.observations.field_119

    def get_field_120(self):
        return self.environment.rom.observations.field_120

    def get_field_121(self):
        return self.environment.rom.observations.field_121

    def get_field_122(self):
        return self.environment.rom.observations.field_122

    def get_field_123(self):
        return str(self.environment.observation.java_cost_ms)

    def get_field_124(self):
        return str(self.environment.session.native_check_end_ms - self.environment.session.native_start_ms)

    def get_field_126(self):
        return self.environment.rom.observations.field_126

    def get_field_127(self):
        return self.environment.rom.observations.field_127

    def get_field_128(self):
        return self.environment.rom.observations.field_128

    def get_field_129(self):
        return self.environment.rom.observations.field_129

    def get_field_137(self):
        # DEX 4233/4234：跳过空名、保留重复，按Java String.compareTo排序后逗号连接。
        names = [name for name in self.environment.rom.inputs.input_device_names if name]
        names.sort(key=lambda name: name.encode("utf-16-be", "surrogatepass"))
        return ",".join(names)

    def get_field_138(self):
        return fields.md5_hex(self.get_field_137().encode())

    def get_field_142(self):
        return self.environment.rom.observations.field_142

    def get_field_144(self):
        return self.environment.rom.observations.field_144

    def get_field_145(self):
        return UptimeInfo(elapsed_realtime=str(self.environment.session.java_clock_ms - self.environment.session.boot_ms), uptime=str(self.environment.session.java_clock_ms - self.environment.session.boot_ms - self.environment.session.suspend_ms))

    def get_field_146(self):
        # report成功回调写入sz-time，下次采集读取后清空；无缓存时不提交。
        return self.environment.session.sz_time_hex

    def get_field_147(self):
        state = self.environment.installation
        counts = list(map(int, fields.field147([(int(entry.is_system), entry.first_install_ms)
                                                for entry in state.packages]).split("_")))
        remainder = state.unlisted_package_counts
        return InstalledPackageCounts(
            ordinary_non_system=counts[0] + remainder.ordinary_non_system,
            rounded_time_non_system=counts[1] + remainder.rounded_time_non_system,
            system=counts[2] + remainder.system,
        )

    def get_field_148(self):
        return str(self.environment.session.native_start_ms)

    def get_field_149(self):
        return str(self.environment.session.native_end_ms)

    def get_field_150(self):
        return self.environment.rom.observations.field_150

    def get_field_151(self):
        return self.environment.rom.observations.field_151

    def get_field_152(self):
        return self.environment.rom.observations.field_152

    def get_field_153(self):
        return self.environment.rom.observations.field_153

    def get_field_154(self):
        return self.environment.rom.observations.field_154

    def get_field_155(self):
        return self.environment.rom.observations.field_155

    def get_field_157(self):
        return self.environment.rom.observations.field_157

    def get_field_161(self):
        return self.environment.rom.observations.field_161

    def get_field_162(self):
        return self.environment.rom.observations.field_162

    def get_field_163(self):
        return str(self.environment.session.random_word)

    def get_field_164(self):
        if self.environment.session.process_maps is not None:
            records = fields.proc_maps(self.environment.session.process_maps)
            return fields.field164((row["start"], row["path"]) for row in records)
        return fields.field164(self.environment.session.maps164)

    def get_field_165(self):
        return self.environment.rom.observations.field_165

    def get_field_166(self):
        return self.environment.rom.observations.field_166

    def get_field_169(self):
        return str(self.environment.session.boot_ms + self.environment.session.native_boot_jitter_ms)

    def get_field_170(self):
        return self.environment.rom.observations.field_170

    def get_field_171(self):
        return self.environment.rom.observations.field_171

    def get_field_172(self):
        return self.environment.rom.observations.field_172

    def get_field_173(self):
        return self.environment.rom.observations.field_173

    def get_field_174(self):
        return self.get_directory_stats()

    def get_field_175(self):
        return self.get_filesystem_hash()

    def get_field_176(self):
        return self.environment.rom.observations.field_176

    def get_field_178(self):
        return self.environment.rom.observations.field_178

    def get_field_181(self):
        return self.environment.rom.observations.field_181

    def get_field_182(self):
        return self.get_certificate_md5()

    def get_field_183(self):
        return self.environment.rom.observations.field_183

    def get_field_185(self):
        return self.environment.rom.observations.field_185

    def get_field_188(self):
        return str(len(self.get_risk_checks().injectso))

    def get_field_189(self):
        return self.environment.rom.observations.field_189

    def get_field_190(self):
        return self.environment.rom.observations.field_190

    def get_field_191(self):
        return self.environment.rom.observations.field_191

    def get_field_192(self):
        return self.environment.rom.observations.field_192

    def get_field_193(self):
        return self.environment.rom.observations.field_193

    def get_field_194(self):
        return self.environment.rom.observations.field_194

    def get_field_195(self):
        return str(self.environment.observation.counter_195)

    def get_field_196(self):
        return self.environment.user_network.default_input_method

    def get_field_199(self):
        return self.environment.rom.observations.field_199

    def get_field_200(self):
        return self.environment.rom.observations.field_200

    def get_field_201(self):
        return self.get_system_certificate_md5()

    def get_field_202(self):
        # callback51按各自PackageInfo取值；每台设备按自己的首次开机重新锚定，
        # 不沿用同一份真机绝对安装时间（跨设备相同时间会成为聚类特征）。
        data = self.environment.session.data_ms
        latest = self.environment.session.native_start_ms - 60_000
        vending_first = data + self.device_offset(1, 30_000, 240_000)
        gms_first = data + self.device_offset(2, 30_000, 300_000)

        def update_delta(first_ms: int, token: str | None, slot: int) -> int:
            # 有 /data/app/ 安装目录后缀（218/219）说明包在首次开机后更新过，update_delta 不能为 0。
            if not token or latest <= first_ms + 60_000:
                return 0
            return self.device_offset(slot, 60_000, latest - first_ms)

        inst = self.environment.installation
        return GooglePackageMarkers(
            vending=InstallUpdateTimes(
                first_install_ms=vending_first,
                update_delta_ms=update_delta(vending_first, inst.vending_directory_token, 6),
            ),
            gms=InstallUpdateTimes(
                first_install_ms=gms_first,
                update_delta_ms=update_delta(gms_first, inst.gms_directory_token, 7),
            ),
        )

    def get_field_204(self):
        return self.environment.rom.observations.field_204

    def get_field_205(self):
        return self.environment.rom.observations.field_205

    def get_field_206(self):
        return self.environment.rom.observations.field_206

    def get_field_207(self):
        return self.environment.rom.observations.field_207

    def get_field_209(self):
        return self.get_settings()

    def get_field_210(self):
        return self.environment.rom.observations.field_210

    def get_field_211(self):
        return self.environment.rom.observations.field_211

    def get_field_212(self):
        return self.environment.rom.observations.field_212

    def get_field_213(self):
        return self.environment.rom.observations.field_213

    def get_field_214(self):
        return self.environment.rom.observations.field_214

    def get_field_220(self):
        return str(self.environment.session.native_clock_ms // 1000 - (self.environment.session.native_clock_ms - self.environment.session.boot_ms + 999) // 1000)

    def get_field_221(self):
        return self.environment.rom.observations.field_221

    def get_field_224(self):
        return self.environment.rom.observations.field_224

    def get_field_225(self):
        return self.environment.rom.observations.field_225

    def get_field_226(self):
        return self.environment.rom.observations.field_226

    def get_field_227(self):
        return self.environment.rom.observations.field_227

    def get_field_228(self):
        return self.get_probe_digest("/system/lib64/libc.so")

    def get_field_229(self):
        return self.get_probe_digest("/system/framework/arm64/boot-framework.oat")

    def get_field_230(self):
        return self.environment.rom.observations.field_230

    def get_field_231(self):
        return self.environment.rom.observations.field_231

    def get_field_233(self):
        return self.environment.rom.observations.field_233

    def get_field_234(self):
        return self.environment.rom.observations.field_234

    def get_field_235(self):
        return self.get_system_certificate_md5()

    def get_field_236(self):
        return self.get_filesystem_identity()

    def get_field_241(self):
        return self.environment.rom.observations.field_241

    def get_field_243(self):
        return self.environment.rom.observations.field_243

    def get_field_245(self):
        return [record.model_copy(deep=True) for record in self.environment.observation.sensor_samples]

    def get_field_246(self):
        return self.environment.rom.observations.field_246

    def get_field_247(self):
        return self.get_attestation_text()

    def get_field_248(self):
        return self.environment.rom.observations.field_248

    def get_field_250(self):
        return self.environment.rom.observations.field_250

    def get_field_251(self):
        return self.environment.rom.observations.field_251

    def get_field_252(self):
        return self.environment.rom.observations.field_252

    def get_field_253(self):
        return self.environment.rom.observations.field_253

    def get_field_254(self):
        return self.environment.rom.observations.field_254

    def get_field_256(self):
        return AppendingData(afName="", mmpName="", sdf=self.get_android_id() + "_unknown")

    def get_field_258(self):
        return self.environment.identity.keystore_id

    def get_field_259(self):
        return self.environment.rom.observations.field_259

    def get_field_261(self):
        return self.environment.rom.observations.field_261

    def get_field_262(self):
        if self.environment.observation.audio_streams is not None:
            return self.environment.observation.audio_streams.model_copy(deep=True)
        return self.environment.rom.observations.field_262

    def get_field_266(self):
        return fields.md5_hex(self.environment.rom.inputs.feature_text.encode())

    def get_field_267(self):
        return self.environment.installation.mini_uuid

    def get_field_268(self):
        return self.get_mini_report()

    def get_field_270(self):
        return self.environment.installation.mmp_id

    def get_field_271(self):
        return self.environment.rom.observations.field_271

    def get_field_272(self):
        return self.environment.rom.observations.field_272

    def get_field_273(self):
        return self.environment.rom.observations.field_273

    def get_field_274(self):
        return self.get_frame_rates()

    def get_field_275(self):
        return self.environment.rom.observations.field_275

    def get_field_276(self):
        return self.environment.rom.observations.field_276

    def get_field_277(self):
        return self.environment.rom.observations.field_277

    def get_field_280(self):
        return self.environment.rom.observations.field_280

    def get_field_281(self):
        return self.environment.installation.media_store_version

    def get_field_285(self):
        return self.environment.rom.observations.field_285

    def get_field_286(self):
        return self.environment.rom.observations.field_286

    def get_field_287(self):
        return self.environment.rom.observations.field_287

    def get_field_288(self):
        return self.environment.rom.observations.field_288

    def get_field_289(self):
        return self.environment.rom.observations.field_289

    def get_field_290(self):
        return self.environment.rom.observations.field_290

    def get_field_291(self):
        return self.environment.rom.observations.field_291

    def get_field_292(self):
        return list(self.environment.filesystem.mount_rows)

    def get_field_295(self):
        fs = self.environment.filesystem
        matched = any(int(row.split()[0]) == fs.fdinfo_mount_id for row in fs.mount_rows)
        return f"{int(matched)},{fs.fdinfo_mount_id}"

    def get_field_296(self):
        return self.environment.user_network.ipv6

    def get_field_297(self):
        return self.environment.rom.observations.field_297

    def get_field_301(self):
        return self.environment.rom.observations.field_301

    def get_field_302(self):
        return self.get_mappings()

    def get_field_303(self):
        session = self.environment.session
        if session.find_class is not None or session.define_class is not None:
            if session.find_class is None or session.define_class is None:
                raise ValueError("JNI FindClass/DefineClass 必须来自同一次输入")
            return fields.jni_distance(session.find_class, session.define_class, self.region.sdk_version)
        return fields.jni_distance(self.environment.rom.find_class, self.environment.rom.find_class - self.environment.rom.jni_distance, self.region.sdk_version)

    def get_field_304(self):
        session = self.environment.session
        if session.find_class is not None or session.define_class is not None:
            if session.find_class is None or session.define_class is None:
                raise ValueError("JNI FindClass/DefineClass 必须来自同一次输入")
            return fields.jni_pointer(session.find_class, self.region.sdk_version)
        return fields.jni_pointer(self.environment.rom.find_class + self.environment.session.map_delta, self.region.sdk_version)

    def get_field_305(self):
        return fields.jni_pointer(self.environment.session.request_class_handle, self.region.sdk_version)

    def get_field_307(self):
        return self.environment.identity.app_set_id

    def get_field_308(self):
        return self.environment.rom.observations.field_308

    def get_field_309(self):
        return str(self.region.sdk_version)

    def get_field_310(self):
        return self.environment.rom.observations.field_310

    def get_field_311(self):
        return str(self.environment.session.native_clock_ms - self.environment.session.boot_ms)

    def get_field_312(self):
        return str(self.environment.session.native_clock_ms - self.environment.session.boot_ms - self.environment.session.suspend_ms)

    def get_field_313(self):
        return self.environment.installation.directory_token

    def get_field_314(self):
        if self.environment.installation.apk_fstat_hex is not None:
            return str(fields.arm64_stat(bytes.fromhex(self.environment.installation.apk_fstat_hex))["inode"])
        return str(self.environment.installation.package.apk_inode)

    def get_field_315(self):
        if self.environment.installation.apk_lstat_hex is not None:
            raw = bytes.fromhex(self.environment.installation.apk_lstat_hex)
            fields.arm64_stat(raw)
            return fields.apk_stat_times(raw)[0]
        value = self.environment.installation.apk_atime_ms
        return str(value) if value is not None else None

    def get_field_316(self):
        if self.environment.installation.apk_lstat_hex is not None:
            raw = bytes.fromhex(self.environment.installation.apk_lstat_hex)
            fields.arm64_stat(raw)
            return fields.apk_stat_times(raw)[1]
        value = self.environment.installation.apk_ctime_ms
        return str(value) if value is not None else None

    def get_field_317(self):
        if self.environment.installation.apk_lstat_hex is not None:
            raw = bytes.fromhex(self.environment.installation.apk_lstat_hex)
            fields.arm64_stat(raw)
            return fields.apk_stat_times(raw)[2]
        value = self.environment.installation.apk_mtime_ms
        return str(value) if value is not None else None

    def get_field_318(self):
        if self.environment.installation.apk_fstat_hex is not None:
            return str(fields.arm64_stat(bytes.fromhex(self.environment.installation.apk_fstat_hex))["size"])
        return self.environment.rom.observations.field_318

    def get_field_319(self):
        return self.environment.rom.observations.field_319

    def get_field_320(self):
        stat = self.environment.filesystem.stats.get("/system/build.prop")
        if stat is not None:
            return BuildPropStat(
                inode=stat["ino"], mode=stat["mode"], uid=stat["uid"], gid=stat["gid"],
                size=stat["size"], atime_sec=stat["atime_sec"],
                ctime_sec=stat["ctime_sec"], mtime_sec=stat["mtime_sec"],
            )
        return self.environment.rom.observations.field_320

    def get_field_321(self):
        return fields.md5_hex((self.get_field_320().to_text() + self.get_field_6()).encode())

    def get_field_322(self):
        return self.environment.rom.observations.field_322

    def get_field_323(self):
        return self.environment.rom.observations.field_323

    def get_field_324(self):
        return self.environment.rom.observations.field_324

    def get_field_326(self):
        return self.get_link_properties()

    def get_field_327(self):
        return self.environment.rom.observations.field_327

    def get_field_332(self):
        return self.environment.rom.observations.field_332

    def get_field_333(self):
        return self.environment.rom.observations.field_333

    def get_field_335(self):
        return self.environment.rom.observations.field_335

    def get_field_336(self):
        return self.environment.rom.observations.field_336

    def get_field_337(self):
        return self.environment.rom.observations.field_337

    def get_field_338(self):
        return self.get_system_package(self.environment.rom.observations.field_338, 3)

    def get_field_339(self):
        # com.android.settings：保留profile的签名/文件/版本，时间按本设备首次开机重锚定。
        head = self.environment.rom.observations.field_339.split(",")
        if len(head) < 6:
            return self.environment.rom.observations.field_339
        head[3] = str(self.environment.session.data_ms + self.device_offset(4, 0, 120_000))
        head[4] = "0"
        return ",".join(head)

    def get_field_340(self):
        return self.get_system_package(self.environment.rom.observations.field_340, 5)

    def get_field_8192(self):
        return self.environment.rom.observations.field_8192

    def get_field_8193(self):
        return self.environment.rom.observations.field_8193

    def get_field_8194(self):
        return self.environment.rom.observations.field_8194

    def get_field_8195(self):
        return self.environment.rom.observations.field_8195

    def get_field_8205(self):
        return self.environment.rom.observations.field_8205

    def get_field_8267(self):
        return self.environment.rom.observations.field_8267

    def get_field_8268(self):
        return self.environment.rom.observations.field_8268

    def get_field_8269(self):
        return self.environment.rom.observations.field_8269

    def get_field_8284(self):
        return self.environment.rom.observations.field_8284

    def get_field_8285(self):
        return self.environment.rom.observations.field_8285

    def get_field_8286(self):
        return self.environment.rom.observations.field_8286

    def get_field_8287(self):
        return self.environment.rom.observations.field_8287

    def get_field_8295(self):
        return self.environment.rom.observations.field_8295

    def get_field_8296(self):
        return self.environment.rom.observations.field_8296

    def get_field_8297(self):
        return self.environment.rom.observations.field_8297

    def get_field_8298(self):
        return self.environment.rom.observations.field_8298

    def get_field_8322(self):
        return self.environment.rom.observations.field_8322

    def get_field_8323(self):
        return self.environment.rom.observations.field_8323

    def get_field_8350(self):
        return self.environment.rom.observations.field_8350

    def get_field_8352(self):
        return self.environment.rom.observations.field_8352

    def get_field_8353(self):
        return self.environment.rom.observations.field_8353

    def get_field_39(self):
        network = self.environment.user_network
        if network.vpn_active is None and network.http_proxy_host is None and network.http_proxy_port is None:
            return network.proxy_description
        if network.vpn_active is None or network.http_proxy_host is None:
            raise ValueError("VPN 状态和系统代理 host 必须明确提供；无代理时 host 传空串")
        values = ["vpn"] if network.vpn_active else []
        if network.http_proxy_host:
            if network.http_proxy_port is None:
                raise ValueError("系统代理非空时必须提供原始 proxyPort")
            values.append(network.http_proxy_host + ":" + network.http_proxy_port)
        return ",".join(values) or None

    def get_field_177(self):
        differences = self.environment.probes.code_differences
        return json.dumps(differences) if differences else None

    def get_field_218(self):
        token = self.environment.installation.vending_directory_token
        if not token or self.get_field_202().vending.update_delta_ms <= 0:
            return None
        return token

    def get_field_219(self):
        token = self.environment.installation.gms_directory_token
        if not token or self.get_field_202().gms.update_delta_ms <= 0:
            return None
        return token

    def get_field_255(self):
        pair = self.get_integrity_pair()
        return pair[0] if pair is not None else None

    def get_field_257(self):
        pair = self.get_integrity_pair()
        return pair[1] if pair is not None else None

    def get_field_342(self):
        return self.environment.rom.observations.field_342

    def get_field_343(self):
        return self.environment.rom.observations.field_343

    def get_field_344(self):
        return self.environment.rom.observations.field_344

    def get_field_345(self):
        return self.environment.rom.observations.field_345

    def get_field_346(self):
        return self.environment.rom.observations.field_346

    def get_field_347(self):
        return self.environment.rom.observations.field_347

    def get_field_348(self):
        return self.environment.rom.observations.field_348

    def get_field_349(self):
        return self.environment.rom.observations.field_349

    def get_field_350(self):
        return self.environment.rom.observations.field_350

    def get_field_351(self):
        return self.environment.rom.observations.field_351

    def get_field_352(self):
        return self.environment.rom.observations.field_352

    def get_field_353(self):
        return self.environment.rom.observations.field_353

    def get_field_354(self):
        return self.environment.rom.observations.field_354

    def get_field_355(self):
        return self.environment.rom.observations.field_355

    def get_field_356(self):
        return self.environment.identity.vulkan_device_uuid

    def get_field_357(self):
        return self.environment.rom.observations.field_357

    def get_field_358(self):
        return self.environment.rom.observations.field_358

    def get_field_359(self):
        return self.environment.rom.observations.field_359

    def get_field_360(self):
        return self.environment.rom.observations.field_360

    def get_field_361(self):
        return self.environment.rom.observations.field_361

    def get_field_362(self):
        return self.environment.rom.observations.field_362

    def get_field_363(self):
        return self.environment.rom.observations.field_363

    def get_field_366(self):
        return self.environment.rom.observations.field_366

    def get_field_367(self):
        value = self.environment.rom.observations.field_367
        if value is None:
            return None
        delta = library_map_delta(
            self.environment.session.random_word, self.environment.session.map_delta, LINKER64_PATH,
        )
        return ",".join(hex(int(pointer, 16) + delta) for pointer in value.split(","))

    def get_field_368(self):
        return self.environment.rom.observations.field_368

    def get_field_369(self):
        return self.environment.rom.observations.field_369

    def get_field_370(self):
        return self.environment.rom.observations.field_370

    def get_field_371(self):
        return str(sum(result << (62 - 2 * index)
                       for index, result in enumerate(self.environment.probes.selinux_access_results)))

    def get_field_372(self):
        return str(sum(1 << index for index, accepted in enumerate(self.environment.probes.accepted_contexts)
                       if accepted))

    def get_field_373(self):
        return str(sum(1 << bit for bit in set(self.environment.probes.error_bits)))

    def get_field_374(self):
        durations = self.environment.observation.peer_check_durations_ns
        return str(sum(duration // 1_000_000 for duration in durations)) if durations is not None else None

    def get_field_375(self):
        return self.environment.probes.thread_context.rstrip("\n\0")

    def get_field_378(self):
        packages = ("de.robv.android.xposed.installer", "com.topjohnwu.magisk",
                    "io.github.huskydg.magisk", "io.github.huskydg.magisk.lite", "org.lsposed.manager",
                    "me.weishu.kernelsu", "me.bmax.apatch", "com.rifsxd.ksunext", "com.tsng.hidemyapplist")
        visible = set(self.environment.installation.launcher_packages)
        return "".join(str(int(name in visible)) for name in reversed(packages))

    def get_field_379(self):
        return self.environment.rom.observations.field_379

    def get_field_380(self):
        return str(int(self.environment.probes.bind_attempted))

    def get_field_381(self):
        return self.environment.rom.observations.field_381

    def get_field_382(self):
        value = self.environment.rom.observations.field_382
        if value is None:
            return None
        mappings = json.loads(value)
        for mapping in mappings:
            path = mapping.get("path") or LINKER64_PATH
            delta = library_map_delta(
                self.environment.session.random_word, self.environment.session.map_delta, path,
            )
            mapping["base"] = hex(int(mapping["base"], 16) + delta)
        return json.dumps(mappings, ensure_ascii=False, separators=(",", ":"))

    def get_field_383(self):
        types = {parts[2] for value in self.environment.probes.socket_peer_contexts
                 if len(parts := value.split(":")) >= 4 and parts[2]}
        return ",".join(sorted(types))
