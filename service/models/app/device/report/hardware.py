"""硬件、屏幕、传感器、电池、相机、编解码器和麦克风。 字段定义与来源注释随模块保存。"""

from pydantic import BaseModel, Field, field_validator, model_serializer, model_validator

from service.models.app.device.report.report_common import ReportObject, TupleRecord


class SensorGroup(BaseModel):
    """同一原始vendor的传感器类型；保留类型顺序和重复项。"""
    vendor: str = Field(description='Sensor.getVendor()原文')
    types: list[int] = Field(description='Sensor.getType()列表')


class SensorManager(BaseModel):
    """24：结构化传感器分组，JSON导出为[\"vendor,type,type\"]。"""
    sensors: list[SensorGroup] = Field(description='按厂商分组的设备传感器列表')

    @model_serializer(when_used='json')
    def serialize(self) -> list[str]:
        groups: dict[str, list[int]] = {}
        for sensor in self.sensors:
            groups.setdefault(sensor.vendor, []).extend(sensor.types)
        # 先统一小写编码排序再拼接，保证 JSON 反序列化后再序列化顺序严格幂等
        return [
            (vendor + ',' + ','.join(map(str, groups[vendor]))).encode().lower().decode()
            for vendor in sorted(groups, key=lambda name: (name.encode().lower(), name.encode()))
        ]


class BatteryInfo(BaseModel):
    """55：PowerProfile设计容量和BATTERY_CHANGED广播的六个成员。

    全部保留报告中的字符串类型；容量为两台共同模板值，其余按采集时状态填写。
    """
    capacity: str = Field(
        description='PowerProfile(Context).getBatteryCapacity()设计容量，mAh，两位小数字符串',
    )
    level: str = Field(description='BATTERY_CHANGED.getIntExtra("level", -1)，原始电量值转十进制字符串')
    voltage: str = Field(description='BATTERY_CHANGED.getIntExtra("voltage", -1)，电压mV转字符串')
    status: str = Field(description='广播status：1未知、2充电、3放电、4未充电、5充满，保留整数字符串')
    plugged: str = Field(description='广播plugged充电连接类型/位掩码；0未连接，保留整数字符串')
    temperature: str = Field(description='广播temperature，单位0.1°C，保留原整数文本，不除以10')
    count: str = Field(description='SDK36广播android.os.extra.CYCLE_COUNT循环次数，不是charge_counter')


class CameraRecord(TupleRecord):
    """86：LENS_FACING、光圈、焦距和JPEG所选尺寸的五列记录。"""
    lens_facing: int = Field(description='CameraCharacteristics.LENS_FACING；未知为-1')
    apertures: str = Field(description='AVAILABLE_APERTURES按一位小数以&连接，保留原文本')
    focal_length: str = Field(description='AVAILABLE_FOCAL_LENGTHS首项的一位小数文本')
    width: int = Field(description='JPEG输出尺寸首/末项比较后选中项的宽度')
    height: int = Field(description='与所选width同一Size的高度')


class DisplayRecord(TupleRecord):
    name: str = Field(description='显示器显示名称（Display.getName）')
    owner_package: str = Field(description='Display.getOwnerPackageName()；null编码为空串')
    type_code: int = Field(description='显示器类型枚举值（Display.getType）')
    flags: int = Field(description='Display.getFlags()原始位组合')
    state: int = Field(description='显示器电源状态（Display.getState）')
    hdr_supported: bool = Field(description='Display.isHdr()，导出0/1')


class DisplaySize(TupleRecord):
    width: int = Field(description='内置显示器宽度')
    height: int = Field(description='同一显示器高度')


class SensorSample(TupleRecord):
    """保留整个 values 数组的原文本；兼容原有 x/y/z 三轴构造。"""
    x: str = Field(default='', description='SensorEvent.values[0]原文本')
    y: str = Field(default='', description='SensorEvent.values[1]原文本')
    z: str = Field(default='', description='SensorEvent.values[2]原文本')
    components: list[str] | None = Field(default=None, description='非三轴传感器样本的原始分量文本数组')

    @model_validator(mode='before')
    @classmethod
    def parse_text(cls, value):
        if isinstance(value, str):
            parts = value.split(',') if value else []
            if len(parts) == 3:
                return dict(zip(('x', 'y', 'z'), parts))
            return dict(x=parts[0] if parts else '', y=parts[1] if len(parts) > 1 else '',
                        z=parts[2] if len(parts) > 2 else '', components=parts)
        return value

    def to_text(self) -> str:
        return ','.join(self.components if self.components is not None else [self.x, self.y, self.z])


class SensorRecord(ReportObject):
    values: list[SensorSample] = Field(max_length=5, description='最多五条按原采样顺序保存的完整 values 数组')
    type_code: int = Field(alias='type', description='Sensor.getType()；当前采集类型1/2/4')
    name: str = Field(description='传感器硬件名称（Sensor.getName）')


class CodecRecord(TupleRecord):
    name: str = Field(description='MediaCodecInfo.getName()，已排除encoder/软件前缀/secure等')
    hardware_accelerated: bool = Field( description='isHardwareAccelerated，报告0/1')
    vendor: bool = Field( description='isVendor，报告0/1')


class MicrophoneRecord(TupleRecord):
    type_code: int = Field(description='麦克风设备类型枚举（MicrophoneInfo.getType）')
    microphone_id: int = Field(description='麦克风设备ID（MicrophoneInfo.getId）')
    description: str = Field(description='麦克风硬件描述名称（MicrophoneInfo.getDescription）')
    location: int = Field(description='麦克风所在机身方位枚举（MicrophoneInfo.getLocation）')
    directionality: int = Field(description='麦克风指向性枚举（MicrophoneInfo.getDirectionality）')
    min_spl: float | None = Field(description='getMinSpl；报告-1分支用None，正常导出两位小数')
    max_spl: float | None = Field(description='getMaxSpl；报告-1分支用None，正常导出两位小数')

    @field_validator('min_spl', 'max_spl', mode='before')
    @classmethod
    def parse_unknown_spl(cls, value):
        return None if value in ('-1', -1) else value

    def to_text(self) -> str:
        spl = ['-1' if value is None else f'{value:.2f}' for value in (self.min_spl, self.max_spl)]
        return ','.join(map(str, [self.type_code, self.microphone_id, self.description,
                                  self.location, self.directionality, *spl]))


class HardwareFields(BaseModel):
    """硬件、屏幕、传感器、电池、相机、编解码器和麦克风。"""
    # 原SO经__system_property_get("ro.product.manufacturer")读取原字符串后提交。
    field_9: str = Field(description='原生系统属性 ro.product.manufacturer')

    # 设备型号；初始化经__system_property_get("ro.product.model")读入缓存4106，缓存373a80调用193268裁两端ASCII空白；report非空才提交10；config缓存为空会重读原属性且仍提交空串，不回退
    field_10: str = Field(description='设备型号初始化缓存 __system_property_get("ro.product.model")')

    field_19: str = Field(description='原生系统属性 ro.product.cpu.abi')
    field_20: str = Field(description='SO原生固定字符串 arm')

    # 0x2b50c8读取/sys/devices/system/cpu/possible，解析CPU编号范围，返回最大编号+1；正式possible=0-7源自present/online与Runtime核数推断，尚非独立真机possible节点捕获。
    field_21: str = Field(description='CPU possible最大编号加一')

    # WindowManager.getDefaultDisplay().getRealSize(Point)的x/y，加Resources.getSystem().getDisplayMetrics().densityDpi，以逗号拼接三个十进制数；不是application Resources或Display.getMetrics的宽高密度；两组相互不同输入→1080,2400,661与1234,2345,777。
    field_23: str = Field(description='屏幕真实宽高及系统资源密度')

    # SensorManager.getSensorList(-1)逐项取getVendor/getType，以原vendor大小写敏感分组并按UTF-8字节词典顺序输出；组内类型保留出现顺序及重复；拼vendor与逗号类型串后对ASCII字母小写，AVendor与avendor不会先合并，vendor内逗号不转义；没有去重type。
    field_24: SensorManager = Field(description='按原vendor分组的传感器类型串')

    # ActivityManager.getMemoryInfo：totalMem和availMem为原long，第三列严格totalMem-availMem，advertisedMem不使用；标签原2b82f0：totalMem/1048576截断为MiB，再250ceil(MiB/250)；桶<=750时映射128/256/512/768 MB阈值，0桶保留0.000000MB；>750以float32桶/1000，<=16映射上界1/2/3/4/6/8/10/12/16 GB，>16以ceil(2g)/2的六位小数GB；原SO边界：1e9→1GB，2^30-1→2GB，5GiB→6GB，128MiB→256MB，20GiB→20.500000GB；后二列追加B，用逗号拼接；有档位取整/浮点和减法，不能直接除GiB。
    field_35: str = Field(description='物理内存档位、totalMem、已用内存')

    # 来源：__system_property_get("gsm.version.baseband")
    # 规则：原SO经__system_property_get("gsm.version.baseband")读取原字符串后提交。
    field_47: str = Field(description='原生系统属性 gsm.version.baseband')

    # 来源：__system_property_get("ro.hardware")
    # 规则：原SO经__system_property_get("ro.hardware")读取原字符串后提交。
    field_51: str = Field(description='原生系统属性 ro.hardware')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：品牌；初始化经2bb32c读取ro.product.brand，原串为空才经51bc68读取Java
    # Build.BRAND，随后缓存4148经373a80→193268裁两端ASCII空白；report使用非空缓存；config缓存为空会重读原属性，不再回退/裁剪且保留空串；先前“原字符串直接提交”的说明已由阶段38补全；见docs/config明文来源对照表.md。
    field_52: str = Field(description='品牌初始化缓存（原生属性及Java回退）')

    # 来源：__system_property_get("ro.product.name")
    # 规则：原SO经__system_property_get("ro.product.name")读取原字符串后提交。
    field_53: str = Field(description='原生系统属性 ro.product.name')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：容量为new
    # com.android.internal.os.PowerProfile(Context).getBatteryCapacity()D，按两位小数字符串capacity；registerReceiver(null,IntentFilter(ACTION_BATTERY_CHANGED))取得sticky
    # Intent，再getIntExtra(key,-1)依次level、voltage、status、plugged、temperature；count454是循环次数，不是charge_counter。
    field_55: BatteryInfo = Field(description='电池容量及BATTERY_CHANGED广播成员')

    # 来源：__system_property_get("ro.product.board")
    # 规则：原SO经__system_property_get("ro.product.board")读取原字符串后提交。
    field_59: str = Field(description='原生系统属性 ro.product.board')

    # 来源：__system_property_get("ro.product.device")
    # 规则：原SO经__system_property_get("ro.product.device")读取原字符串后提交。
    field_60: str = Field(description='原生系统属性 ro.product.device')

    # 来源：Settings.System.getInt(...,"screen_brightness",...)
    # 规则：Settings.System.getInt(...,"screen_brightness",...)。
    field_79: str = Field(description='系统当前屏幕亮度值（Settings.System screen_brightness）')

    # 来源：Settings.System.getInt(...,"screen_brightness_mode",...)
    # 规则：Settings.System.getInt(...,"screen_brightness_mode",...)。
    field_80: str = Field(description='屏幕自动亮度模式开关（Settings.System screen_brightness_mode）')

    # 来源：Settings.System.getInt(...,"screen_off_timeout",...)
    # 规则：Settings.System.getInt(...,"screen_off_timeout",...)。
    field_81: str = Field(description='屏幕自动息屏超时毫秒数（Settings.System screen_off_timeout）')

    # 来源：WindowManager.getDefaultDisplay()
    # 规则：WindowManager.getDefaultDisplay().getRefreshRate()F原始float转文本；不同于Choreographer四个实测帧间隔FPS。
    field_82: str = Field(description='默认显示器刷新率')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：uvuvwvwwu.wwvwvvwwu创建EGL14 ES2上下文并取glGetString(GL_VENDOR=7936)→返回数组[0]→setter；另有SDK/机型兼容回退分支。
    field_83: str = Field(description='OpenGL GPU厂商字符串（GL_VENDOR=7936）')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：uvuvwvwwu.wwvwvvwwu创建EGL14 ES2上下文并取glGetString(GL_RENDERER=7937)→返回数组[1]→setter；另有SDK/机型兼容回退分支。
    field_84: str = Field(description='OpenGL GPU渲染器型号（GL_RENDERER=7937）')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：uvuvwvwwu.wwvwvvwwu创建EGL14 ES2上下文并取glGetString(GL_VERSION=7938)→返回数组[2]→setter；另有SDK/机型兼容回退分支。
    field_85: str = Field(description='OpenGL ES版本与驱动详情（GL_VERSION=7938）')

    # 来源：CameraManager.getCameraIdList
    # 规则：原DEX
    # CameraManager.getCameraIdList顺序；每个CameraCharacteristics.LENS_FACING；LENS_INFO_AVAILABLE_APERTURES各float用Locale.ENGLISH
    # %.1f并以&连接；LENS_INFO_AVAILABLE_FOCAL_LENGTHS仅第一项同格式；SCALER_STREAM_CONFIGURATION_MAP.getOutputSizes(256)，null再试1144402265，比较首尾size的width，仅首项width更大才取首项，否则取尾项，并输出所选width/height；不扫描最大面积；五列用逗号，非空记录组成JSON数组→command4182；变量在相机循环外初始化，异常/null路径依原DEX保留既有变量；不补造统一硬件默认值；当前SO回放捕获setter，未执行Java相机线程。
    field_86: list[CameraRecord] = Field(
        description='摄像头参数五列记录数组',
        
    )

    # 来源：__system_property_get("ro.soc.model")
    # 规则：原SO经__system_property_get("ro.soc.model")读取原字符串后提交。
    field_185: str = Field(description='原生系统属性 ro.soc.model')

    # 来源：WindowManager.getDefaultDisplay
    # 规则：WindowManager.getDefaultDisplay返回对象的getName/getOwnerPackageName/getType/getFlags/getState/isHdr()，依次拼六列，HDR布尔编码0/1，组成JSON数组；最后一列是isHdr，不是displayId/isValid。
    field_213: list[DisplayRecord] = Field(
        description='默认显示设备六列记录',
        
    )

    # 来源：Settings.Global.getString(...,"device_name")
    # 规则：系统设备名称；Settings.Global.getString(...,"device_name")，不是Build.MODEL。
    field_214: str = Field(description='用户设置的设备名称')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：七项依次为KeyguardManager.isKeyguardSecure、isDeviceSecure、FingerprintManager.isHardwareDetected、hasEnrolledFingerprints（各0/1），BiometricManager.canAuthenticate(15)、canAuthenticate(255)、canAuthenticate(32768)的原始int状态码。
    field_221: str = Field(description='锁屏/指纹与三种authenticator结果')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：同213的显示对象；仅type==1时getSupportedModes，按输入顺序取refreshRate
    # float32，原生一位小数格式化后去重，再逗号拼接；75.54/75.51/75.54→75.5只有一项；90.25→90.2，不能用Java Formatter半入规则代替原生格式化。
    field_231: str = Field(description='内置显示器去重刷新率串')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：按左起0基下标逐位拼接0/1；29项hasSystemFeature加Configuration
    # HDR/广色域、Vibrator.hasVibrator、传感器列表是否非空；6组唯一位模式验证了33项映射；第12位=HDR，第13位=广色域，与二者调用顺序相反。
    field_233: str = Field(description='33项能力检测位串')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：同231仅type==1，遍历getSupportedModes，把width,height的十进制二元组按首次出现去重，组成JSON字符串数组；不是每个mode一条重复尺寸；300x600/200x400/300x600→两条；type2不提交。
    field_243: list[DisplaySize] = Field(
        description='内置显示器去重分辨率列表',
        
    )

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：uwwwvvuuw以sensor
    # type1/2/4初始化配置，getDefaultSensor/registerListener，在onSensorChanged中复制SensorEvent.values并存入每类队列，最多5条，5秒超时结束；uvuwvwuwv按容器遍历为每类构造name/type/values
    # DTO；values每条为float逐项拼接的逗号串，最终command4341；迭代容器为ConcurrentHashMap，不能任意强制按传感器type排序。
    field_245: list[SensorRecord] = Field(
        description='三类SensorEvent样本的序列化列表',
    )

    # 来源：System.getProperty("http.agent")
    # 规则：System.getProperty("http.agent")原字符串；不从WebView UA或HTTP真实请求反取。
    field_248: str = Field(description='Java http.agent系统属性')

    # 来源：popen("pm list features","r")
    # 规则：原SO 0x2d1280 popen("pm list features","r") → fgets → sscanf格式feature:%n%*[^\n]%n，截取feature:之后、换行之前的内容
    # → 按命令输出原顺序以逗号连接，保留重复项，不排序 → 非空时0x192c34→0x192b28→0x661648 MD5 → lowercase hex；两组完整摘要输入均由内存导出并独立复算。
    field_266: str = Field(description='pm list features名称拼接串的MD5')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：MediaCodecList(ALL_CODECS=1).getCodecInfos；仅!isEncoder，名称排除前缀c2.android./OMX.google.及后缀.secure，再匹配(h264|h263|vp8|vp9|hevc)；每项name,isHardwareAccelerated?1:0,isVendor?1:0；原SO0x2c0764。
    field_276: list[CodecRecord] = Field(
        description='筛选后视频解码器及硬件/厂商标志',
        
    )

    # 来源：AudioManager.getMicrophones
    # 规则：AudioManager.getMicrophones，逐项getType/getId/getDescription/getLocation/getDirectionality/getMinSpl/getMaxSpl，逗号连接；Min/Max
    # SPL正常值保留两位小数，-Float.MAX_VALUE哨兵输出-1；0x2c1af4。
    field_277: list[MicrophoneRecord] = Field(
        description='MicrophoneInfo七项记录列表',
        
    )

    # 来源：Resources.getSystem()
    # 规则：Resources.getSystem().getConfiguration()的screenWidthDp、screenHeightDp、smallestScreenWidthDp三个int，按该顺序十进制逗号拼接。
    field_297: str = Field(description='系统Resources的三项dp配置')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：尝试bindService(action=com.tencent.soter.soterserver.ISoterService,package=com.tencent.soter.soterserver)；绑定false记录失败枚举101001；具体command4397提交由状态管理器和bind异常处理触发，成功绑定则沿Soter
    # Binder另收集298..300；当前301=101001不是位图，其十进制外形不能拆成六个bool。
    field_301: str = Field(description='Soter服务失败状态/异常文本')

    # 来源：Runtime.availableProcessors()
    # 规则：Runtime.availableProcessors()。
    field_322: str = Field(description='Java层可用逻辑CPU核心数（Runtime.availableProcessors）')

    # 来源：PowerManager.isInteractive()
    # 规则：PowerManager.isInteractive() → 0/1。
    field_323: str = Field(description='交互状态（0/1文本）')

    # 来源：PowerManager.isDeviceIdleMode()
    # 规则：PowerManager.isDeviceIdleMode() → 0/1。
    field_324: str = Field(description='DeviceIdle状态（0/1文本）')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原SO构造Intent
    # action=org.ifaa.aidl.manager.IfaaManagerService、package=org.ifaa.aidl.manager，加入SHPSC=65487，交callback80(CmdBindService)；原DEX
    # case49移除SHPSC并Context.bindService(intent,new wvvvuwwu$1(65487),1)，false返回String 0，true返回String
    # 1；参数缺失为-2、code<=0为-3,code，异常转错误文本；当前目标包在保存列表中不存在，模拟走false，最终327原样0。
    field_327: str = Field(description='IFAA绑定尝试返回文本')

    # 来源：/proc/self/exe
    # 规则：原SO helper RVA0x5e9ba8：open("/proc/self/exe",O_RDONLY) → 读取ELF magic/class与头部 →
    # e_machine（文件偏移0x12，uint16）→ 十进制文本；固定ARM64 ELF输出183；独立ELF64 e_machine4660输出4660；ELF32
    # e_machine40输出40；默认路径无可读文件，open失败而返回-1。
    field_335: str = Field(description='当前进程可执行文件ELF头的e_machine')
