"""虚拟设备的硬件、文件系统、网络、时钟与传感器布局。"""
from dataclasses import dataclass
import hashlib
import ipaddress
import math
import random
import re
import time

from algorithm.app.device.fields import STAT_PATHS, TIME_PATHS, java_float_text
from algorithm.ciphers.primitives import float32
from device.apps.registry import (
    STACK_BUSINESS_SDK5940,
    STACK_BUSINESS_SDK6410,
    STACK_BUSINESS_SDK6500,
)
from service.models.app.device.report.audio import AUDIO_SETTING_NAMES, AudioStreams
from service.models.app.device.report.hardware import SensorRecord, SensorSample
from service.models.app.device.report.packages import InstalledPackage, InstalledPackageCounts, OwnPackage
from service.models.app.signature.SignRequestModel import SignatureRuntime

ACCEL_LSB = float32(0.004785645)  # Pixel 6 LSM6DSR 加速度计实测步进
MAG_LSB = float32(0.0244)         # Pixel 6 MMC56X3X 磁力计实测步进
GYRO_LSB = float32(1.5271631e-4)  # 0.00875°/s；真机 15/15 样本都是它的整数倍
LINKER64_PATH = "/apex/com.android.runtime/bin/linker64"

# 真机业务请求（OkHttp 拦截器）26 号槽调用栈模板，统一托管于 device.apps.registry。
BUSINESS_STACK_TRACES = {
    "id": STACK_BUSINESS_SDK5940,
    "br": STACK_BUSINESS_SDK6410,
    "th": STACK_BUSINESS_SDK6500,
}


def st_dev(major: int, minor: int) -> int:
    return (minor & 0xff) | (major << 8) | ((minor & ~0xff) << 12)


@dataclass
class Mount:
    mnt_id: int
    parent_id: int
    dev: str
    root: str
    point: str
    options: str
    optional: list[str]
    tail: str
    raw: str = ""

    def to_row(self, limit: int = 80) -> str:
        head = " ".join([str(self.mnt_id), str(self.parent_id), self.dev,
                         self.root, self.point, self.options, *self.optional])
        return (f"{head} {self.tail}" if self.tail else head)[:limit]


@dataclass
class DeviceLayout:
    mounts: list[Mount]
    verbatim: bool = True

    def rows(self) -> list[str]:
        return [mount.raw if self.verbatim else mount.to_row() for mount in self.mounts]

    def mount_of(self, path: str) -> Mount:
        matches = [mount for mount in self.mounts
                   if path == mount.point or path.startswith(mount.point.rstrip("/") + "/")]
        if not matches:
            raise ValueError(f"no mount covers {path!r}")
        return max(matches, key=lambda mount: len(mount.point))

    def dev_of(self, path: str) -> int:
        major, minor = map(int, self.mount_of(path).dev.split(":"))
        return st_dev(major, minor)

    def mount_id_of(self, path: str) -> int:
        return self.mount_of(path).mnt_id

    def renumbered(self, rng: random.Random) -> "DeviceLayout":
        if not self.mounts:
            return DeviceLayout([], verbatim=False)
        min_id = min(min(mount.mnt_id, mount.parent_id) for mount in self.mounts)
        low = max(-400, 100 - min_id)
        offset = rng.randrange(low, 401)
        return DeviceLayout([
            Mount(mnt_id=mount.mnt_id + offset, parent_id=mount.parent_id + offset,
                  dev=mount.dev, root=mount.root, point=mount.point, options=mount.options,
                  optional=list(mount.optional), tail=mount.tail)
            for mount in self.mounts
        ], verbatim=False)


def from_captured(rows: list[str]) -> DeviceLayout:
    mounts = []
    for row in rows:
        columns = row.split(" ")
        columns += [""] * (6 - len(columns))
        tail_at = row.find(" -")
        tail = row[tail_at + 1:] if tail_at >= 0 else ""
        optional = []
        for value in columns[6:]:
            if value.startswith("-"):
                break
            if value:
                optional.append(value)
        mounts.append(Mount(
            mnt_id=int(columns[0]), parent_id=int(columns[1]), dev=columns[2],
            root=columns[3], point=columns[4], options=columns[5],
            optional=optional, tail=tail, raw=row,
        ))
    return DeviceLayout(mounts)


def build_package_layout(
    profile, region, *, data_ms: int, install_ms: int, native_start_ms: int,
    own_package: OwnPackage, rng: random.Random,
) -> tuple[list[InstalledPackage], InstalledPackageCounts, tuple[int, int, int]]:
    """按首次开机/安装时间线构造 38、147 与 315/316/317。"""
    latest_package = native_start_ms - 1_000
    if data_ms >= latest_package:
        raise ValueError("首次开机到本次采集的间隔不足")

    def place_package(original_ms: int, lower_ms: int = data_ms) -> int:
        """把包安装时间收进区间；按整秒调整以保留 147 尾数分类。"""
        if original_ms < lower_ms:
            return original_ms + ((lower_ms - original_ms + 999) // 1000) * 1000
        if original_ms > latest_package:
            return original_ms - ((original_ms - latest_package + 999) // 1000) * 1000
        return original_ms

    system_entries = [entry for entry in profile.field_38.packages if entry.is_system]
    earliest_system_ms = min((entry.first_install_ms for entry in system_entries), default=data_ms)
    # 系统包锚定到首次开机 data 后几秒内，整秒平移保持 147 尾数分类。
    system_base_ms = data_ms + rng.randint(8, 25) * 1000
    system_shift = ((system_base_ms - earliest_system_ms) // 1000) * 1000

    packages = []
    for entry in profile.field_38.packages:
        if entry.package_name == region.package_name:
            # 38 中自身记录必须与 42 的 PackageInfo 时间与 inode 完全一致。
            packages.append(entry.model_copy(update={
                "first_install_ms": install_ms, "last_update_ms": install_ms,
                "apk_inode": own_package.apk_inode,
            }, deep=True))
            continue
        if entry.is_system:
            shifted = entry.first_install_ms + system_shift
            placed = place_package(shifted)
            adjust = placed - shifted
            packages.append(entry.model_copy(update={
                "first_install_ms": placed,
                "last_update_ms": entry.last_update_ms + system_shift + adjust,
            }, deep=True))
        else:
            # 其他第三方包独立抽样安装时刻与 inode，保证落在采集前 >52h 历史窗口，绝不落入近 48h 新装机敏感区。
            tail = entry.first_install_ms % 1000
            safe_hist_ceil = max(data_ms + 60_000, min(latest_package, native_start_ms - 52 * 3600_000))
            low = min(data_ms + 60_000, safe_hist_ceil)
            target = rng.randint(low, safe_hist_ceil)
            placed = place_package((target // 1000) * 1000 + tail, lower_ms=low)
            if placed > safe_hist_ceil:
                placed = max(low, ((safe_hist_ceil // 1000) * 1000) + tail)
                if placed > safe_hist_ceil:
                    placed -= 1000
            delta = max(0, entry.last_update_ms - entry.first_install_ms)
            upd_ceil = min(latest_package, native_start_ms - 4 * 3600_000)
            capped_upd = min(max(placed, upd_ceil), placed + delta)
            # 防止多款三方应用统一撞在 upd_ceil 同毫秒上产生人为聚簇（在合法 [placed, capped_upd] 内独立退让）
            if capped_upd == upd_ceil and capped_upd > placed + 60_000:
                backoff_max = min(capped_upd - placed, 24 * 3600_000)
                last_upd = capped_upd - rng.randint(1_000, backoff_max)
            else:
                last_upd = capped_upd
            packages.append(entry.model_copy(update={
                "first_install_ms": placed,
                "last_update_ms": max(placed, last_upd),
                "apk_inode": rng.randint(3000, 65000),
            }, deep=True))

    listed_counts = [0, 0, 0]
    for entry in packages:
        category = 2 if entry.is_system else 1 if entry.first_install_ms % 1000 == 0 else 0
        listed_counts[category] += 1
    captured_counts = profile.field_147
    unlisted = InstalledPackageCounts(
        ordinary_non_system=max(0, min(2, captured_counts.ordinary_non_system - listed_counts[0])),
        rounded_time_non_system=max(0, captured_counts.rounded_time_non_system - listed_counts[1]),
        system=max(0, captured_counts.system - listed_counts[2]),
    )
    apk_mtime_ms = install_ms - rng.randint(1500, 6000)
    apk_atime_ms = apk_mtime_ms - rng.randint(500, 3500)
    apk_ctime_ms = install_ms + rng.randint(0, 15)
    return packages, unlisted, (apk_atime_ms, apk_ctime_ms, apk_mtime_ms)


def build_filesystem_layout(
    profile, *, data_ms: int, boot_ms: int, install_ms: int, native_start_ms: int, rng: random.Random,
) -> dict:
    """统一构造虚拟挂载表、目录 lstat、build.prop/vendor stat 与 175/236/295 输入。"""
    layout = from_captured(profile.field_292).renumbered(rng)
    seconds = data_ms // 1000
    boot_sec = boot_ms // 1000
    native_start_sec = native_start_ms // 1000

    system_atime_sec = seconds + rng.randint(1, 20)
    system_atime_nsec = rng.randrange(1_000_000_000)
    system_mtime_nsec = rng.randrange(1_000_000_000)
    system_stat = dict(
        dev=layout.dev_of("/data/system/"), ino=rng.randint(200, 4999), mode=0o40755,
        nlink=4, uid=1000, gid=1000, rdev=0, size=4096, blocks=8,
        atime_sec=system_atime_sec, atime_nsec=system_atime_nsec,
        mtime_sec=install_ms // 1000, mtime_nsec=system_mtime_nsec,
        ctime_sec=install_ms // 1000, ctime_nsec=system_mtime_nsec,
        uid_name="system", gid_name="system",
    )
    build_prop_size = profile.field_320.size
    build_prop_stat = dict(
        dev=layout.dev_of("/"), ino=rng.randint(300, 2000), mode=profile.field_320.mode,
        nlink=1, uid=profile.field_320.uid, gid=profile.field_320.gid, rdev=0,
        size=build_prop_size, blocks=((build_prop_size + 511) // 512 + 7) // 8 * 8,
        atime_sec=profile.field_320.atime_sec, atime_nsec=0,
        mtime_sec=profile.field_320.mtime_sec, mtime_nsec=0,
        ctime_sec=profile.field_320.ctime_sec, ctime_nsec=0,
        uid_name="root", gid_name="root",
    )
    vendor_lib_stat = dict(
        dev=layout.dev_of("/vendor"), ino=rng.randint(100, 4000), mode=0o40755,
        nlink=rng.randint(4, 12), uid=0, gid=2000, rdev=0, size=4096, blocks=8,
        atime_sec=1230768000, atime_nsec=0,
        mtime_sec=1230768000, mtime_nsec=0,
        ctime_sec=1230768000, ctime_nsec=0,
        uid_name="root", gid_name="shell",
    )
    stats175 = {
        path: (rng.randint(2000, 45000), seconds + rng.randint(0, 60), rng.randrange(1_000_000_000))
        for path in STAT_PATHS
    }
    stats175["/data/system"] = (system_stat["ino"], system_stat["atime_sec"], system_stat["atime_nsec"])
    stats236 = {
        path: stats175.get(path, (rng.randint(100, 45000), seconds + rng.randint(0, 60), rng.randrange(1_000_000_000)))
        for path in TIME_PATHS
    }

    directory_stats = profile.field_174.model_copy(deep=True)
    directory_stats.m1.dev = layout.dev_of("/data")
    directory_stats.m1.atime_sec = min(seconds + rng.randint(1, 30), boot_sec)
    m1_mtime = min(boot_sec + rng.randint(10, 60), native_start_sec)
    directory_stats.m1.mtime_sec = m1_mtime
    directory_stats.m1.ctime_sec = m1_mtime

    directory_stats.m3.dev = layout.dev_of("/storage/emulated")
    directory_stats.m3.atime_sec = min(seconds + rng.randint(2, 35), boot_sec)
    m3_mtime = min(seconds + rng.randint(30, 90), native_start_sec)
    directory_stats.m3.mtime_sec = m3_mtime
    directory_stats.m3.ctime_sec = m3_mtime

    directory_stats.n0.dev = layout.dev_of("/data/user")
    directory_stats.n0.atime_sec = native_start_sec
    directory_stats.n0.mtime_sec = native_start_sec
    directory_stats.n0.ctime_sec = native_start_sec

    return dict(
        directory_stats=directory_stats,
        mount_rows=layout.rows(),
        stats={
            "/data/system/": system_stat,
            "/system/build.prop": build_prop_stat,
            "/vendor/lib/": vendor_lib_stat,
        },
        stats175=stats175,
        stats236=stats236,
        framework_mount_id=layout.mount_id_of("/system/framework/framework.jar"),
        # 实测 /v3/shpsec/report 服务端对未命中 mountinfo 的 fdinfo_mount_id > 900 直接追加风控标签（rtlen 跳升 155），约束至 520..840 真实低风险区间
        fdinfo_mount_id=rng.randint(520, 840),
    )


# 各地区典型 Wi-Fi DNS 候选（当地路由器网关 + 主流 ISP DNS / 公共 DNS）
REGION_WIFI_DNS: dict[str, tuple[tuple[str, ...], ...]] = {
    "th": (
        ("{gw}", "8.8.8.8"),
        ("{gw}", "1.1.1.1"),
        ("{gw}", "203.144.207.29"),
        ("{gw}", "203.144.207.49"),
        ("{gw}", "110.164.252.222"),
        ("{gw}", "115.178.58.10"),
        ("{gw}",),
    ),
    "tw": (
        ("{gw}", "168.95.1.1"),
        ("{gw}", "168.95.192.1"),
        ("{gw}", "168.95.1.1", "8.8.8.8"),
        ("{gw}", "8.8.8.8"),
        ("{gw}", "1.1.1.1"),
        ("{gw}", "9.9.9.9"),
        ("{gw}",),
    ),
    "br": (
        ("{gw}", "8.8.8.8"),
        ("{gw}", "1.1.1.1"),
        ("{gw}", "200.221.11.100"),
        ("{gw}", "189.38.95.95"),
        ("{gw}",),
    ),
    "vn": (
        ("{gw}", "203.113.131.1"),
        ("{gw}", "210.245.24.20"),
        ("{gw}", "8.8.8.8"),
        ("{gw}", "1.1.1.1"),
        ("{gw}",),
    ),
    "id": (
        ("{gw}", "202.134.1.10"),
        ("{gw}", "202.134.0.155"),
        ("{gw}", "8.8.8.8"),
        ("{gw}", "1.1.1.1"),
        ("{gw}",),
    ),
}

# 各地区常见家用 / 办公 Wi-Fi 路由器私网网段与网关（含高占比 192.168.0/1 与多样子网）
WIFI_SUBNET_POOL: tuple[tuple[str, str], ...] = (
    ("192.168.1", "255.255.255.0"),
    ("192.168.1", "255.255.255.0"),
    ("192.168.0", "255.255.255.0"),
    ("192.168.0", "255.255.255.0"),
    ("192.168.2", "255.255.255.0"),
    ("192.168.3", "255.255.255.0"),
    ("192.168.10", "255.255.255.0"),
    ("192.168.11", "255.255.255.0"),
    ("192.168.31", "255.255.255.0"),
    ("192.168.50", "255.255.255.0"),
    ("192.168.68", "255.255.255.0"),
    ("192.168.100", "255.255.255.0"),
    ("192.168.101", "255.255.255.0"),
    ("10.0.0", "255.255.255.0"),
    ("172.16.1", "255.255.255.0"),
)

# 各目标国家地球物理参考值：(总地磁场强度 uT, 磁倾角 deg [北半球向下为正])
REGION_GEOMAGNETIC_FIELD: dict[str, tuple[float, float]] = {
    "th": (41.5, 14.0),   # Bangkok ~13.7N
    "tw": (45.2, 36.0),   # Taipei ~25.0N
    "vn": (42.5, 20.0),   # HCMC/Hanoi ~10-21N
    "id": (41.0, -32.0),  # Jakarta ~6.2S
    "br": (23.0, -37.0),  # Sao Paulo ~23.5S (South Atlantic Anomaly)
}


# 各目标国家设备出厂 Wi-Fi 模块/网卡合法 IEEE OUI（高字节 bit1=0 全局单播，用于关闭随机 MAC 或老系统机型）
_GLOBAL_WIFI_OUIS_BY_BRAND: dict[str, tuple[tuple[int, int, int], ...]] = {
    "samsung": ((0x24, 0x4b, 0x81), (0x8c, 0x77, 0x12), (0xd0, 0x22, 0xbe), (0x5c, 0x3c, 0x27)),
    "xiaomi": ((0x64, 0xcc, 0x2e), (0x74, 0x23, 0x44), (0xa4, 0x50, 0x46), (0xf4, 0x8b, 0x32)),
    "redmi": ((0x64, 0xcc, 0x2e), (0x74, 0x23, 0x44), (0xa4, 0x50, 0x46), (0xf4, 0x8b, 0x32)),
    "poco": ((0x64, 0xcc, 0x2e), (0x74, 0x23, 0x44), (0xa4, 0x50, 0x46)),
    "oppo": ((0xa0, 0x91, 0x69), (0xc8, 0x14, 0x79), (0xe4, 0x40, 0xe2)),
    "realme": ((0xa0, 0x91, 0x69), (0xc8, 0x14, 0x79), (0x4c, 0x6f, 0x9c)),
    "vivo": ((0x48, 0x9d, 0x24), (0x98, 0x54, 0x1b), (0xc0, 0x87, 0xeb)),
    "motorola": ((0x68, 0xc4, 0x4d), (0xb4, 0xef, 0xfa), (0xf4, 0xf5, 0x24)),
    "google": ((0x3c, 0x5a, 0xb4), (0xf4, 0xf5, 0xd8), (0xd8, 0x6c, 0x63)),
}
_DEFAULT_WIFI_OUIS: tuple[tuple[int, int, int], ...] = (
    (0x00, 0x0a, 0xf5),  # Qualcomm Atheros / WCN
    (0x00, 0x0c, 0xe7),  # MediaTek
    (0x48, 0x2c, 0xa0),  # Mobile Wi-Fi generic
)


def generate_lan_network(
    rng: random.Random,
    *,
    region_code: str = "id",
    os_api: int = 35,
    oem_brand: str = "",
) -> dict:
    """生成当地家用/办公 Wi-Fi 局域网 IPv4/网关/DNS/MAC 与对应 EUI-64 link-local IPv6。"""
    if rng.random() < 0.72:
        subnet_prefix, netmask = rng.choice(WIFI_SUBNET_POOL)
    else:
        subnet_prefix = f"192.168.{rng.randint(1, 250)}"
        netmask = "255.255.255.0"
    gateway = f"{subnet_prefix}.1"
    ipv4 = f"{subnet_prefix}.{rng.randint(15, 240)}"
    # Android 10+ (API >= 29) 约 86% 启用 Per-SSID 随机 LAA MAC (bit1=1)，约 14% 或老系统采用 OEM 真实全局 OUI (bit1=0)
    use_randomized_mac = os_api >= 29 and rng.random() < 0.86
    if use_randomized_mac:
        first_byte = (rng.randrange(0x14, 256) | 0x02) & 0xfe
        mac = bytes([
            first_byte,
            rng.randrange(0x10, 256),
            rng.randrange(0x10, 256),
            rng.randrange(0x10, 256),
            rng.randrange(0x10, 256),
            rng.randrange(0x10, 256),
        ])
    else:
        oui_pool = _GLOBAL_WIFI_OUIS_BY_BRAND.get(oem_brand.strip().lower(), _DEFAULT_WIFI_OUIS)
        non_zero_oui = [o for o in oui_pool if (o[0] & 0xfc) ^ 2 >= 0x10 and o[1] >= 0x10 and o[2] >= 0x10] or oui_pool
        oui = rng.choice(non_zero_oui)
        mac = bytes([
            oui[0] & 0xfc,
            max(0x10, oui[1]),
            max(0x10, oui[2]),
            rng.randrange(0x10, 256),
            rng.randrange(0x10, 256),
            rng.randrange(0x10, 256),
        ])
    eui = bytes([mac[0] ^ 2, *mac[1:3], 255, 254, *mac[3:]])
    dns_choices = REGION_WIFI_DNS.get(region_code, REGION_WIFI_DNS["id"])
    dns_tpl = rng.choice(dns_choices)
    dns_list = [entry.format(gw=gateway) for entry in dns_tpl]
    domains = rng.choices((None, "lan", "home.arpa"), weights=(82, 12, 6))[0]
    return dict(
        ipv4=ipv4,
        gateway=gateway,
        netmask=netmask,
        prefix_len=24,
        dns=dns_list,
        domains=domains,
        ipv6=str(ipaddress.IPv6Address((0xfe80 << 112) | int.from_bytes(eui, "big"))),
        mac=mac.hex(":"),
    )


def generate_battery_observation(rng: random.Random) -> dict[str, int | str]:
    """按锂电池电量-电压曲线生成一致的电池观测值（贴近未插电/AC充日常态，规避 USB plugged=2 调试连接惩罚）。"""
    level = rng.randint(25, 100)
    plugged = rng.choices(("0", "1"), weights=(82, 18), k=1)[0]
    base_mv = 3650 + round(level * 6.8)
    charge_boost = rng.randint(40, 90) if plugged != "0" else 0
    voltage = max(3700, min(4420, base_mv + charge_boost + rng.randint(-35, 35)))
    temperature = rng.randint(260, 330) if plugged != "0" else rng.randint(240, 310)
    return dict(
        battery_level=level,
        battery_plugged=plugged,
        battery_voltage=voltage,
        battery_temperature=temperature,
        battery_count=rng.randint(10, 60),
    )


def generate_frame_times_ns(rng: random.Random, refresh_hz: float = 90.0) -> list[int]:
    """模拟 Choreographer 相邻 5 帧时间戳（区分高刷屏与 60Hz 屏 VSync 周期与微小掉帧概率）。"""
    period = 1e9 / refresh_hz
    frame_times = [0]
    first_cycles = rng.choices((1, 2, 4, 6, 8, 10, 12), weights=(1, 2, 2, 2, 2, 2, 1))[0]
    first_dt = round(period * first_cycles + rng.uniform(-0.18, 0.22) * period)
    frame_times.append(max(5_000_000, first_dt))
    cycle_weights = (7, 3) if refresh_hz >= 90.0 else (85, 15)
    for _ in range(3):
        cycles = rng.choices((1, 2), weights=cycle_weights)[0]
        jitter_ns = rng.randint(-34_000, 34_000)
        frame_times.append(frame_times[-1] + round(period * cycles) + jitter_ns)
    return frame_times


def _rotate_enu_to_phone(vec: tuple[float, float, float], yaw: float, pitch: float, roll: float) -> tuple[float, float, float]:
    """把 ENU(东-北-天) 世界矢量经手机姿态角(弧度)转入 Android 设备坐标系(X右/Y上/Z屏外)。"""
    vx, vy, vz = vec
    cy, sy = math.cos(yaw), math.sin(yaw)
    cp, sp = math.cos(pitch), math.sin(pitch)
    cr, sr = math.cos(roll), math.sin(roll)
    # 1. 绕天轴 yaw（顺时针方位角）
    x1 = vx * cy - vy * sy
    y1 = vx * sy + vy * cy
    z1 = vz
    # 2. 绕机右 X 轴 pitch（抬起手机顶部）
    x2 = x1
    y2 = y1 * cp + z1 * sp
    z2 = -y1 * sp + z1 * cp
    # 3. 绕机上 Y 轴 roll（左右倾斜）
    x3 = x2 * cr - z2 * sr
    y3 = y2
    z3 = x2 * sr + z2 * cr
    return (x3, y3, z3)


_CHIPSET_SENSOR_SCALES: dict[str, dict[int, tuple[float, float, float, float]]] = {
    # (随机零偏范围, 热噪声sigma, 出厂固有零偏标准差, ADC量化LSB)
    "tensor": {
        1: (0.12, 0.004, 0.030, float32(ACCEL_LSB)),
        2: (4.0, 0.9, 1.8, float32(MAG_LSB)),
        4: (0.002, 3e-4, 0.0018, float32(GYRO_LSB)),
    },
    # Qualcomm icm4x6xx (±8g, ±1000°/s) + ak0991x (0.15 µT/LSB)
    "qcom": {
        1: (0.12, 0.0054, 0.038, float32(0.0023942017)),
        2: (4.2, 0.85, 2.2, float32(0.15)),
        4: (0.0022, 4.2e-4, 0.0025, float32(5.326322e-4)),
    },
    # MediaTek bmi26x (±8g, ±1000°/s) + mmc5603x (0.00625/0.025 µT/LSB)
    "mtk": {
        1: (0.13, 0.0052, 0.036, float32(0.0023928226)),
        2: (4.1, 0.92, 2.0, float32(0.025)),
        4: (0.0021, 3.8e-4, 0.0023, float32(5.3211258e-4)),
    },
    # Samsung Exynos lsm6dso (±8g, ±1000°/s) + ak09918c (0.15 µT/LSB)
    "exynos": {
        1: (0.11, 0.0052, 0.034, float32(0.0023942017)),
        2: (3.9, 0.88, 1.9, float32(0.15)),
        4: (0.0020, 4.0e-4, 0.0022, float32(5.326322e-4)),
    },
    # Qualcomm + STMicro lsm6dso + ak0991x
    "qcom_st": {
        1: (0.11, 0.0050, 0.035, float32(0.0023942017)),
        2: (4.1, 0.86, 2.1, float32(0.15)),
        4: (0.0020, 4.0e-4, 0.0022, float32(5.326322e-4)),
    },
    # Qualcomm + Bosch bmi323 (±8g, ±1000°/s) + mmc56x3x
    "qcom_bosch": {
        1: (0.12, 0.0052, 0.036, float32(0.0023928226)),
        2: (4.0, 0.90, 2.0, float32(0.0244)),
        4: (0.0021, 3.9e-4, 0.0023, float32(5.3211258e-4)),
    },
    # MediaTek + STMicro lsm6dso + ak09918c
    "mtk_st": {
        1: (0.12, 0.0051, 0.035, float32(0.0023942017)),
        2: (4.0, 0.89, 2.0, float32(0.15)),
        4: (0.0020, 4.0e-4, 0.0022, float32(5.326322e-4)),
    },
    # Samsung Exynos + TDK icm42607 + Memsic mmc5633
    "exynos_tdk": {
        1: (0.11, 0.0053, 0.035, float32(0.0023942017)),
        2: (4.0, 0.90, 2.0, float32(0.025)),
        4: (0.0021, 4.1e-4, 0.0023, float32(5.326322e-4)),
    },
}


def generate_sensor_samples(
    records: list[SensorRecord],
    seed: int,
    *,
    region_code: str | None = None,
    chipset_kind: str | None = None,
    hw_bias_seed: int | None = None,
) -> list[SensorRecord]:
    """按芯片阵营 ADC 步进与出厂零偏合成真实朝向、地区地磁耦合的静置/持握样本。"""
    sensor_rng = random.Random(seed)
    bias_rng = random.Random(hw_bias_seed if hw_bias_seed is not None else seed ^ 0x5A17B1A5)
    scales = _CHIPSET_SENSOR_SCALES.get(chipset_kind or "tensor", _CHIPSET_SENSOR_SCALES["tensor"])

    regional_centers: dict[int, list[float]] = {}
    if region_code and region_code in REGION_GEOMAGNETIC_FIELD:
        total_ut, inc_deg = REGION_GEOMAGNETIC_FIELD[region_code]
        total_ut *= sensor_rng.uniform(0.92, 1.08)  # 室内铁磁建筑微调
        inc_rad = math.radians(inc_deg + sensor_rng.uniform(-4.0, 4.0))
        yaw = sensor_rng.uniform(0.0, 2.0 * math.pi)
        # 典型持机或桌面摆放俯仰（多为轻微仰角 2°~42°）与横滚（-10°~10°）
        pitch = math.radians(sensor_rng.uniform(2.0, 42.0))
        roll = math.radians(sensor_rng.uniform(-10.0, 10.0))
        g_world = (0.0, 0.0, 9.806)
        b_world = (0.0, total_ut * math.cos(inc_rad), -total_ut * math.sin(inc_rad))
        regional_centers[1] = list(_rotate_enu_to_phone(g_world, yaw, pitch, roll))
        regional_centers[2] = list(_rotate_enu_to_phone(b_world, yaw, pitch, roll))
        regional_centers[4] = [0.0, 0.0, 0.0]

    sensor_samples = []
    for record in records:
        bias_scale, noise_scale, mfg_sigma, lsb = scales[record.type_code]
        hw_bias = [bias_rng.gauss(0.0, mfg_sigma) for _ in range(3)]
        if record.type_code in regional_centers:
            base_center = regional_centers[record.type_code]
            center = [base_center[i] + hw_bias[i] for i in range(3)]
        else:
            center = [
                sum(float(getattr(value, axis)) for value in record.values) / len(record.values)
                + sensor_rng.uniform(-bias_scale * 0.45, bias_scale * 0.45)
                + hw_bias[i] * 0.2
                for i, axis in enumerate(("x", "y", "z"))
            ]

        def sample_text(index: int) -> str:
            raw = center[index] + sensor_rng.gauss(0, noise_scale)
            raw = float32(round(raw / lsb) * lsb)
            return java_float_text(raw)

        samples = [
            SensorSample(**{axis: sample_text(index) for index, axis in enumerate(("x", "y", "z"))})
            for _ in record.values
        ]
        sensor_samples.append(SensorRecord(type_code=record.type_code, name=record.name, values=samples))
    return sensor_samples


def generate_audio_streams(
    streams: AudioStreams,
    rng: random.Random,
    *,
    oem_brand: str = "",
    has_headphone_jack: bool = False,
) -> AudioStreams:
    """按各音频流合法区间轻微扰动音量，清除固定 USB 耳机残影并区分厂商媒体阶梯及 3.5mm 耳机孔约束。"""
    updated = streams.model_copy(deep=True)
    brand_lower = oem_brand.strip().lower()
    if brand_lower == "samsung" and updated.music.levels is not None:
        updated.music.levels.maximum = 15
    for field_name in ("voice", "system", "ring", "music", "alarm", "notification"):
        stream = getattr(updated, field_name)
        if stream.levels is None:
            continue
        low, high = stream.levels.minimum, stream.levels.maximum
        current = rng.randint(low, high)
        stream.levels.current = current
        setting_key = AUDIO_SETTING_NAMES[stream.stream_type][0]
        if setting_key in stream.settings and stream.settings[setting_key] >= 0:
            stream.settings[setting_key] = current
    # 无 3.5mm 耳机孔设备强制清理有线耳机残影
    if not has_headphone_jack:
        for stream_name, key in (
            ("voice", "volume_voice_headphone"),
            ("ring", "volume_ring_headphone"),
            ("music", "volume_music_headphone"),
            ("notification", "volume_notification_headphone"),
        ):
            st = getattr(updated, stream_name, None)
            if st is not None and key in st.settings:
                st.settings[key] = -1
    # 清除 Pixel 样本插着 USB-C 耳机遗留的 volume_music_usb_headset=6
    if "volume_music_usb_headset" in updated.music.settings:
        if rng.random() < 0.10:
            mmax = updated.music.levels.maximum if updated.music.levels else 15
            updated.music.settings["volume_music_usb_headset"] = rng.randint(3, max(4, mmax // 2))
        else:
            updated.music.settings["volume_music_usb_headset"] = -1
    if "volume_music_speaker" in updated.music.settings and updated.music.levels is not None:
        if rng.random() < 0.15:
            updated.music.settings["volume_music_speaker"] = updated.music.levels.current
    return updated


def library_map_delta(random_word: int, base_delta: int, path: str) -> int:
    """为 302/367/382 各库分配页对齐 ASLR 偏移；libart.so 与 304 共用 base_delta。"""
    if path.endswith("/libart.so"):
        return base_delta
    digest = hashlib.sha256(f"{random_word}:{path}".encode()).digest()
    pages = int.from_bytes(digest[:4], "little") % 0x8000 - 0x4000
    return pages * 0x1000


def generate_jni_class_handle(rng: random.Random) -> int:
    """生成 ART IndirectReferenceTable 全局引用格式的 jclass 句柄（末字节 0x09）。"""
    return (rng.randrange(0x74000000, 0x7e000000) << 8) | 0x09


def generate_peer_check_durations_ns(seed: int) -> tuple[int, int]:
    """生成 BR peer 子进程两段检查耗时，确保整除毫秒求和恒 >= 2ms。"""
    peer_rng = random.Random(seed)
    return (peer_rng.randint(1_000_000, 5_000_000), peer_rng.randint(1_000_000, 5_000_000))


def clean_link_properties(
    lines: list[str], *, old_ipv4: str, old_gateway: str,
    ipv4: str, gateway: str, ipv6: str, proxy_desc: str | None = None,
    prefix_len: int = 24, dns_addresses: list[str] | None = None,
    domains: str | None = None,
) -> list[str]:
    """按虚拟局域网地址重写 326，并与 39 的代理状态、当地 Wi-Fi DNS 保持一致。"""
    old_net = old_ipv4.rsplit(".", 1)[0] + ".0"
    new_net = ipv4.rsplit(".", 1)[0] + ".0"
    replacements = {
        old_ipv4: ipv4,
        old_gateway: gateway,
        old_net: new_net,
    }
    proxy_host = proxy_port = None
    if proxy_desc:
        for item in proxy_desc.split(","):
            if item and item != "vpn" and ":" in item:
                proxy_host, proxy_port = item.rsplit(":", 1)
                break
    result = []
    for line in lines:
        updated = re.sub(r"fe80::[0-9a-f:]+", ipv6, line)
        updated = re.sub(r"\b\d+\.\d+\.\d+\.\d+\b", lambda match: replacements.get(match[0], match[0]), updated)
        # 清除抓包母体残留的中国公共 DNS 114.114.114.114
        updated = re.sub(r"\s*,?\s*/114\.114\.114\.114\b", "", updated)
        if dns_addresses:
            dns_text = ",".join(f"/{ip}" for ip in dns_addresses)
            updated = re.sub(r"DnsAddresses:\s*\[[^\]]*\]", f"DnsAddresses: [ {dns_text} ]", updated)
        if prefix_len != 24:
            updated = updated.replace(f"{ipv4}/24", f"{ipv4}/{prefix_len}").replace(f"{new_net}/24", f"{new_net}/{prefix_len}")
        if domains is not None:
            updated = re.sub(r"Domains:\s*\S+", f"Domains: {domains}", updated)
        updated = re.sub(r"\s*HttpProxy:\s*\[[^\]]*\]\s*\d+\s*xl=", "", updated)
        if proxy_host and proxy_port:
            updated = updated[:-1] + f" HttpProxy: [{proxy_host}] {proxy_port} xl=}}" if updated.endswith("}") else updated
        result.append(updated)
    return result


def compute_sdk_bitmap(fingerprint) -> str:
    """按设备实际环境计算签名槽 5 条件位图（8 字节小端 hex）。

    bit6:  report 39 == 'vpn'（VPN 隧道）
    bit7:  report 39 非空且 != 'vpn'（系统 HTTP 代理）
    bit8:  report 40 == 'true'（ADB 开启）
    bit23: report 41.injectso 非空
    bit63: 采集流程通用 setter
    """
    bits = 1 << 63
    if fingerprint.field_39 == "vpn":
        bits |= 1 << 6
    elif fingerprint.field_39:
        bits |= 1 << 7
    if fingerprint.field_40 == "true":
        bits |= 1 << 8
    if fingerprint.field_41.injectso:
        bits |= 1 << 23
    return bits.to_bytes(8, "little").hex()


def build_signature_runtime(session, *, now_ns: int | None = None,
                            rng: random.Random | None = None) -> SignatureRuntime:
    """按虚拟设备的开机时长派生签名 CLOCK_MONOTONIC，避免泄露宿主机时钟。"""
    now_ns = time.time_ns() if now_ns is None else now_ns
    rng = rng or random.Random()
    now_ms = now_ns // 1_000_000
    uptime_ms = max(1, now_ms - session.boot_ms - session.suspend_ms)
    base_ns = uptime_ms * 1_000_000 + (now_ns % 1_000_000)
    ri_ns = base_ns
    control_ns = ri_ns + rng.randint(25_000, 120_000)
    word_ns = control_ns + rng.randint(25_000, 120_000)
    suffix_ns = word_ns + rng.randint(25_000, 120_000)
    return SignatureRuntime(
        seconds=now_ns // 1_000_000_000,
        ri_ns=ri_ns,
        control_us=now_ns // 1_000,
        control_ns=control_ns,
        word_ns=word_ns,
        suffix_ns=suffix_ns,
        elapsed_ms=rng.randint(3, 12),
    )
