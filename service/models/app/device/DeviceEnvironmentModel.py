"""设备动态生命周期与虚拟硬件环境模型。

以九个正交状态分区完整描述单台模拟设备在初始化与演进过程中的静态硬件、
系统 ROM 观测、随机身份 ID、应用安装痕迹、运行时会话状态、网络状态、
传感器动态观测、文件系统与底层探针结果。
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from service.models.app.device.report.audio import AudioStreams
from service.models.app.device.report.hardware import SensorRecord
from service.models.app.device.report.packages import InstalledPackage, InstalledPackageCounts, OwnPackage
from service.models.app.device.report.report_model import DeviceReport
from service.models.app.device.report.system_info import FilesystemProbeResults


class HardwareProfile(BaseModel):
    """设备静态硬件与屏幕物理参数。"""

    manufacturer: str = Field(description="设备制造商名称（Build.MANUFACTURER），如 Xiaomi / Google / Samsung")
    brand: str = Field(description="设备品牌标识（Build.BRAND）")
    model: str = Field(description="具体设备型号（Build.MODEL）")
    total_memory_bytes: int = Field(description="物理运行内存 RAM 总字节数")
    storage_bytes: int = Field(description="内置内部存储总容量字节数")
    screen_width: int = Field(description="主屏幕横向像素宽度（px）")
    screen_height: int = Field(description="主屏幕纵向像素高度（px）")
    density_dpi: int = Field(description="屏幕显示密度（DPI）")
    density: float = Field(description="屏幕逻辑像素倍率（density_dpi / 160）")
    battery_capacity: str = Field(description="额定电池容量字符串（mAh）")


class ProfileInputs(BaseModel):
    """不随单机随机化的 ROM 原始静态二进制/特征基线集合。"""

    shopee_certificate_der_hex: str = Field(description="目标宿主 APK 签名证书 DER 原始十六进制内容")
    system_certificate_der_hex: str = Field(description="设备厂商系统平台证书 DER 原始十六进制内容")
    font_entries: list[tuple[str, int]] = Field(description="系统 /system/fonts 字体文件名与 inode 编号元组列表")
    feature_text: str = Field(description="PackageManager getSystemAvailableFeatures 汇总串")
    input_device_names: list[str] = Field(description="/dev/input 输入事件设备名称清单")


class RomProfile(BaseModel):
    """目标设备操作系统、Build 编译属性及系统级历史观测容器。"""

    android_version: str = Field(description="Android 主版本字符串，如 14 / 15 / 16")
    android_api: int = Field(description="Android SDK API 整数级别，如 35 / 36")
    build_id: str = Field(description="系统 Build.DISPLAY / 编译标识")
    build_time_ms: int = Field(description="ROM 构建时间戳（毫秒）")
    timezone: str = Field(description="系统预设默认 IANA 时区")
    native_suffix: str = Field(description="原生安全库 libshpssdk.so 所在相对路径后缀")
    find_class: int = Field(description="ART 运行时 FindClass 函数地址基准值")
    jni_distance: int = Field(description="ART FindClass 与 DefineClass 之间的指针地址差")
    inputs: ProfileInputs = Field(description="ROM 附带的静态证书、字体与特性清单")
    observations: DeviceReport = Field(description="随基底模板继承而来的原始全量系统观测结构")


class IdentityState(BaseModel):
    """每台模拟设备独立持有的系统级硬件与广告唯一身份标识。"""

    android_id: str = Field(description="16 位十六进制 Settings.Secure.ANDROID_ID")
    advertising_id: str = Field(description="36 位标准格式 Google 广告 ID（GAID / UUIDv4）")
    drm_id: str = Field(description="Widevine MediaDrm 设备唯一标识（64 位 Hex）")
    keystore_id: str = Field(description="Android Keystore 生成的应用级设备标识 UUID")
    app_set_id: str = Field(description="Google Play AppSet 开发者级设备标识 UUID")
    vulkan_device_uuid: str | None = Field(default=None, description="Vulkan 物理设备 deviceUUID 字符串")


class InstallationState(BaseModel):
    """宿主与周边第三方应用的安装信息及沙盒随机路径状态。"""

    package: OwnPackage = Field(description="当前宿主应用包详情（安装时刻、版本号、inode 等）")
    directory_token: str = Field(description="/data/app 宿主随机目录尾部令牌（Base64URL 等长）")
    source_token: str = Field(description="/data/app 父目录 ~~随机源令牌")
    native_library: str = Field(description="当前进程实际加载的 libshpssdk.so 完整路径")
    persistent_uuid: str = Field(description="持久化于 SharedPreferences 的应用长生命周期 UUID（槽 17）")
    mini_uuid: str = Field(description="Mini SDK 维护的随机识别标识（槽 31）")
    mmp_id: str = Field(description="内部归因追踪 MMP ID（槽 37）")
    media_store_version: str = Field(description="系统 MediaStore 媒体库内容版本串")
    device_id: str = Field(description="业务侧持久化生成的 64 位 Hex SPC_DID")
    packages: list[InstalledPackage] = Field(default_factory=list, description="设备上已安装的第三方与系统包清单（字段 38）")
    unlisted_package_counts: InstalledPackageCounts = Field(description="未在明文清单展开的系统包与第三方包统计数（字段 147）")
    launcher_packages: list[str] = Field(default_factory=list, description="系统可见的桌面及主要浏览器包名清单")
    vending_directory_token: str | None = Field(default=None, description="Google Play 商店安装路径目录令牌")
    gms_directory_token: str | None = Field(default=None, description="GMS 核心服务安装路径目录令牌")
    apk_atime_ms: int | None = Field(default=None, strict=True, description="base.apk 访问时间戳（毫秒）")
    apk_ctime_ms: int | None = Field(default=None, strict=True, description="base.apk 状态变更时间戳（毫秒）")
    apk_mtime_ms: int | None = Field(default=None, strict=True, description="base.apk 内容修改时间戳（毫秒）")
    apk_lstat_hex: str | None = Field(default=None, description="lstat 系统调用返回的 base.apk 原始结构体字节 hex")
    apk_fstat_hex: str | None = Field(default=None, description="fstat 系统调用返回的 base.apk 原始结构体字节 hex")


class SessionState(BaseModel):
    """单次应用进程运行生命周期内的单调时钟、随机态与临时输入凭证。"""

    session_uuid: str = Field(description="原生安全库初始化时创建的本次会话 UUIDv4（槽 8）")
    report_uuid: str = Field(description="单次 device report 上报生成的事件 UUID（字段 4）")
    boot_ms: int = Field(description="本次系统开机时间戳（毫秒）")
    data_ms: int = Field(description="首次初始化激活或 /data 首次开机时间戳（毫秒）")
    install_ms: int = Field(description="宿主应用安装时刻（毫秒）")
    collect_ms: int = Field(description="指纹采集基准绝对时刻（毫秒）")
    native_start_ms: int = Field(description="原生指纹采集例程进入时刻（毫秒）")
    native_end_ms: int = Field(description="原生指纹采集例程结束时刻（毫秒）")
    native_check_end_ms: int = Field(description="后台补充探针线程完成时刻（毫秒）")
    java_clock_ms: int = Field(description="Java 层指纹组装参考时刻（毫秒）")
    native_clock_ms: int = Field(description="原生 C/JNI 层时间戳偏移基准（毫秒）")
    java_payload_ms: int = Field(description="Java 内嵌负载 T14.S29 时间戳（毫秒）")
    mini_request_ms: int = Field(description="Mini 上报内部记录的请求触发时刻（毫秒）")
    suspend_ms: int = Field(description="系统深度休眠累计耗时（毫秒，uptime_ms <= realtime_ms）")
    native_boot_jitter_ms: int = Field(default=0, description="原生层获取开机时间时的微秒/毫秒抖动补偿")
    map_delta: int = Field(description="内存映射区间相对波动字节数")
    request_class_handle: int = Field(description="Java Request 类在当前 ART 进程的 JNI 句柄值")
    random_word: int = Field(description="本会话派生确定性伪随机数的 64 位整数种子")
    maps164: list[tuple[int, str]] = Field(description="关键 SO 内存映射基址快照列表")
    sz_time_hex: str | None = Field(default=None, description="report 成功后缓存并在下一次消费清空的 sz-time 原文 Hex")
    mini_exec_count: int | None = Field(default=None, description="Mini 上报模块累计执行计数")
    mini_req_count: int | None = Field(default=None, description="Mini 模块发起网络上报总计数")
    mini_report_scene: str | None = Field(default=None, description="当前触发 Mini 上报的业务场景代码")
    mini_resp_count: int | None = Field(default=None, description="Mini 模块累计收到的通用回执数")
    mini_resp_count_dfp: int | None = Field(default=None, description="Mini 模块累计收到的 DFP 回执数")
    mini_resp_count_af_cb: int | None = Field(default=None, description="Mini 模块累计收到的 AppsFlyer 回调计数")
    business_stack_trace: str | None = Field(default=None, description="业务签名 26 号槽自定义 ART 调用栈文本")
    report_stack_trace: str | None = Field(default=None, description="report 上报 26 号槽自定义调用栈文本")
    process_maps: list[str] | None = Field(default=None, description="显式注入的进程 /proc/self/maps 原文行列表")
    method_entries: dict[str, tuple[int, str]] | None = Field(default=None, description="显式注入的 ART 方法入口地址与前 8 字节码流")
    find_class: int | None = Field(default=None, description="覆盖默认 ART FindClass 地址的自定义值")
    define_class: int | None = Field(default=None, description="覆盖默认 ART DefineClass 地址的自定义值")


class UserNetworkState(BaseModel):
    """设备的本地网络接口、DNS/网关、Wi-Fi、系统语言与输入法现场状态。"""

    language: str = Field(default="id", description="业务语言编码")
    timezone: str = Field(default="Asia/Shanghai", description="设备当前 IANA 时区")
    ipv4: str = Field(description="局域网内网 IPv4 地址（wlan0）")
    gateway: str = Field(description="局域网默认网关 IPv4 地址")
    netmask: str = Field(default="255.255.255.0", description="局域网子网掩码")
    ipv6: str = Field(description="局域网链路本地 IPv6 地址（fe80::）")
    mac: str = Field(description="伪随机或脱敏 BSSID/Wi-Fi MAC 地址")
    bluetooth_on: str = Field(description="蓝牙开关状态字（'0' / '1'）")
    input_methods: list[str] = Field(description="系统已启用的输入法包名列表（字段 18）")
    default_input_method: str = Field(description="当前激活默认输入法服务组件全名（字段 196）")
    usb_state: str = Field(description="USB 调试及连接模式（如 none / charging / adb）")
    adbd_running: bool = Field(description="系统守护进程 adbd 是否正在运行")
    settings: dict[str, str] = Field(description="Global/System 关键系统配置键值字典（字段 209）")
    proxy_description: str | None = Field(default=None, description="系统网络代理描述文本")
    link_properties: list[str] | None = Field(default=None, description="网卡 LinkProperties（含 DNS / 路由 / MTU）清单")
    vpn_active: bool | None = Field(default=None, description="VPN 隧道是否处于活跃状态")
    http_proxy_host: str | None = Field(default=None, description="Android 全局 HTTP 代理主机名")
    http_proxy_port: str | None = Field(default=None, description="Android 全局 HTTP 代理端口")
    carrier: str | None = Field(default=None, description="SIM 卡归属运营商显示名称")


class ObservationState(BaseModel):
    """会随设备自然使用与耗时连续演变的动态观测状态（电池、内存、存储、流量与传感采样）。"""

    available_memory_bytes: int = Field(description="系统当前可用空闲 RAM 字节数")
    used_storage_bytes: int = Field(description="内置存储空间已使用字节数")
    battery_level: int = Field(description="当前电池电量百分比（0..100）")
    battery_plugged: str = Field(description="充电电源接入方式（0 断开 / 1 AC / 2 USB）")
    battery_status: str | None = Field(default=None, description="BATTERY_CHANGED 广播电池状态码")
    battery_voltage: int = Field(description="当前电池毫伏电压（mV）")
    battery_temperature: int = Field(description="当前电池温度十分之一摄氏度整数（如 295 表示 29.5℃）")
    battery_count: int = Field(description="电池充放电状态变化累计计数")
    java_cost_ms: int = Field(description="Java 层安全指纹采集累计耗时（毫秒）")
    mini_cost_ms: int = Field(description="Mini 模块执行耗时（毫秒）")
    screen_brightness: int = Field(description="屏幕当前背光亮度值（0..255）")
    sensor_samples: list[SensorRecord] = Field(description="加速度计、磁力计与陀螺仪瞬时三维采样序列")
    counter_101: int = Field(description="全网卡累计接收总字节数（TrafficStats.getTotalRxBytes）")
    counter_102: int = Field(description="全网卡累计发送总字节数（TrafficStats.getTotalTxBytes）")
    mobile_rx_bytes: int | None = Field(default=None, description="蜂窝移动网络累计接收字节数")
    mobile_tx_bytes: int | None = Field(default=None, description="蜂窝移动网络累计发送字节数")
    counter_195: int = Field(description="系统内部事件变化累计数（字段 195）")
    frame_times_ns: list[int] = Field(description="Choreographer 最近渲染帧耗时纳秒序列")
    audio_streams: AudioStreams | None = Field(default=None, description="各系统音频通道实时音量与上限规格")
    peer_check_durations_ns: tuple[int, int] | None = Field(default=None, description="隔离进程 SELinux 对端检查两段微耗时（毫秒/纳秒级整数）")
    integrity_token: str | None = Field(default=None, description="Play Integrity 标准或经典令牌")
    integrity_received_at_ms: int | None = Field(default=None, strict=True, ge=0, description="Play Integrity 令牌成功返回时间戳")
    integrity_enabled: bool | None = Field(default=None, description="Play Integrity 策略是否启用")
    integrity_current_eligible: bool | None = Field(default=None, description="当前请求是否满足触发新 Integrity 校验条件")
    integrity_request_in_flight: bool | None = Field(default=None, description="是否存在正在进行中的 Integrity 请求")
    integrity_cache_ttl_ms: int | None = Field(default=None, description="Integrity 令牌缓存有效期（毫秒）")
    integrity_current_lookup_ms: int | None = Field(default=None, strict=True, ge=0, description="本次查询当前 Integrity 状态的时刻")
    integrity_cached_lookup_ms: int | None = Field(default=None, strict=True, ge=0, description="上次写入缓存时的查询时刻")
    integrity_cached_token: str | None = Field(default=None, description="缓存中的旧 Play Integrity 令牌")
    integrity_cached_received_at_ms: int | None = Field(default=None, strict=True, ge=0, description="缓存令牌接收时刻")


class FilesystemState(BaseModel):
    """设备关键系统目录挂载节点、stat 探测数据与原生文件前缀摘要。"""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    directory_stats: FilesystemProbeResults = Field(description="/data/system 等目录结构与文件元数据探测对象")
    directory_stat_inputs: dict[str, str | int] | None = Field(default=None, description="ARM64 原始 directory_stat 字节或错误码输入")
    mount_rows: list[str] = Field(description="/proc/self/mountinfo 挂载点原始文本行列表")
    stats: dict[str, dict] = Field(default_factory=dict, description="关键目录扩展 stat 元数据映射")
    stats175: dict[str, tuple[int, int, int]] = Field(default_factory=dict, description="系统库 SO 文件 stat 摘要元组映射（size/mtime/ctime）")
    stats236: dict[str, tuple[int, int, int]] = Field(default_factory=dict, description="补充文件 stat 摘要元组映射")
    library_prefixes: dict[str, str] = Field(default_factory=dict, description="关键系统 SO ELF 前缀样本文件路径映射")
    probe_files: dict[str, str] = Field(default_factory=dict, description="用于校验只读分区完整性的文件映射")
    probe_file_sha256: dict[str, str] = Field(default_factory=dict, description="系统只读关键库 SHA256 哈希缓存")
    probe_build_id: str | None = Field(default=None, description="关键系统库 ELF Build-ID 串")
    system_fs_type: int = Field(description="/system 分区文件系统魔法数（statfs f_type）")
    system_total_bytes: int = Field(description="/system 分区总字节容量")
    system_available_bytes: int = Field(description="/system 分区可用剩余字节数")
    framework_mount_id: int = Field(description="/system/framework 所在挂载 ID")
    fdinfo_mount_id: int = Field(description="/proc/self/fdinfo 所在挂载 ID")


class ProbeState(BaseModel):
    """底层安全探针采集到的 SELinux 访问权限、上下文集合及内存代码段校验状态。"""

    selinux_access_results: list[int] = Field(min_length=8, max_length=8, description="八项 SELinux 上下文权限检测状态码")
    accepted_contexts: list[bool] = Field(min_length=8, max_length=8, description="八种预期 SELinux 上下文通过情况布尔列表")
    error_bits: list[int] = Field(description="peer 安全探测异常位号列表")
    thread_context: str = Field(description="当前工作线程读取到的 SELinux 上下文串")
    bind_attempted: bool = Field(description="是否已尝试绑定隔离 peer 安全探测服务")
    socket_peer_contexts: list[str] = Field(description="当前进程已连接 Socket 对端进程 SELinux 类型去重集合")
    code_differences: dict[str, dict[str, list[int]]] = Field(description="SO 文件内存节与磁盘文件只读段差异比对明细")


class DeviceEnvironment(BaseModel):
    """完整虚拟手机软件运行与硬件隔离环境模型。"""

    probes: ProbeState = Field(description="底层 SELinux 与 ELF 段安全探针状态")
    hardware: HardwareProfile = Field(description="物理硬件与屏幕规格")
    rom: RomProfile = Field(description="系统版本、ROM 属性及原始观测模板")
    identity: IdentityState = Field(description="系统级硬件/广告唯一标识")
    installation: InstallationState = Field(description="宿主及三方应用安装状态与随机路径")
    session: SessionState = Field(description="本次运行会话的单调时钟、随机数与缓存状态")
    user_network: UserNetworkState = Field(description="网络接口、时区、语言与系统设置")
    observation: ObservationState = Field(description="随会话自然变化的动态运行观测量")
    filesystem: FilesystemState = Field(description="虚拟文件系统目录、stat 与挂载状态")
