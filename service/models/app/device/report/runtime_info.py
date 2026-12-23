"""时钟、进程和ART/JNI运行现场。 字段定义与来源注释随模块保存。"""

from pydantic import BaseModel, Field, model_validator, model_serializer

from service.models.app.device.report.report_common import DeviceNumber, ReportObject, TupleRecord


class UptimeInfo(ReportObject):
    """145：两种Java时钟独立读取，单位毫秒，不因值相同而合并。"""
    elapsed_realtime: str = Field(alias='elapsedRealtime', description='系统开机总耗时含休眠毫秒（SystemClock.elapsedRealtime）')
    uptime: str = Field(description='系统开机运行时间不含休眠毫秒（SystemClock.uptimeMillis）')


class ArtMethodLocation(TupleRecord):
    """302每个目标的入口和映射；地址/偏移保留0x等原文字面格式。"""
    entry_address: str = Field(description='ART quick-entry地址，不是稳定设备ID')
    mapping_start: str = Field(description='包含入口的maps记录起始地址')
    mapping_end: str = Field(description='同一maps记录结束地址')
    permissions: str = Field(description='maps权限原文')
    file_offset: str = Field(description='maps文件偏移，保留0或0x前缀形式')
    device: DeviceNumber = Field(description='maps设备主号/次号')
    inode: int = Field(description='内存映射文件索引节点号（maps inode）')
    path: str = Field(description='maps路径，不按路径判断Hook')
    instruction_prefix_hex: str = Field(description='入口前8字节小写hex，不是哈希')

    @model_validator(mode='before')
    @classmethod
    def parse_text(cls, value):
        if isinstance(value, str):
            head, prefix = value.rsplit(',', 1)
            parts = head.split(',', 7) + [prefix]
            if len(parts) != 9:
                raise ValueError('ART映射需要9列')
            return dict(zip(cls.model_fields, parts))
        return value


class ArtMethodMappings(ReportObject):
    """BR 18 个候选；只导出实际采到的项，允许原 SO 的空对象结果。"""
    t_gst: ArtMethodLocation | None = Field(default=None, description='异常堆栈方法入口（Throwable.getStackTrace）')
    d_idc: ArtMethodLocation | None = Field(default=None, description='调试器连接检测方法入口（Debug.isDebuggerConnected）')
    c_fn: ArtMethodLocation | None = Field(default=None, description='类加载方法入口（Class.forName）')
    c_gc: ArtMethodLocation | None = Field(default=None, description='获取运行时类方法入口（Object.getClass）')
    s_gp2: ArtMethodLocation | None = Field(default=None, description='带默认值读取系统属性入口（System.getProperty双参）')
    lc_gl: ArtMethodLocation | None = Field(default=None, description='获取纬度方法入口（Location.getLatitude）')
    lc_glkl: ArtMethodLocation | None = Field(default=None, description='获取最后已知位置入口（LocationManager.getLastKnownLocation）')
    c_gcl: ArtMethodLocation | None = Field(default=None, description='获取类加载器入口（LoadedApk.getClassLoader）')
    cm_spt: ArtMethodLocation | None = Field(default=None, description='相机设置预览纹理入口（Camera.setPreviewTexture）')
    cm_oc: ArtMethodLocation | None = Field(default=None, description='打开相机方法入口（CameraManager.openCamera）')
    cm_o: ArtMethodLocation | None = Field(default=None, description='旧版打开相机入口（Camera.open）')
    pm_sig: ArtMethodLocation | None = Field(default=None, description='应用签名导出字节入口（Signature.toByteArray）')
    pm_gpi: ArtMethodLocation | None = Field(default=None, description='获取包信息方法入口（ApplicationPackageManager.getPackageInfo）')
    s_gp: ArtMethodLocation | None = Field(default=None, description='读取系统属性入口（System.getProperty单参）')
    ka_gkp: ArtMethodLocation | None = Field(default=None, description='生成密钥对方法入口（KeyPairGenerator.generateKeyPair）')
    ka_egcc2: ArtMethodLocation | None = Field(default=None, description='获取硬件证书链二号入口（AndroidKeyStoreSpi.engineGetCertificateChain）')
    ka_egcc: ArtMethodLocation | None = Field(default=None, description='获取硬件证书链入口（AndroidKeyStoreSpi.engineGetCertificateChain）')
    ka_sac: ArtMethodLocation | None = Field(default=None, description='设置密钥认证挑战值入口（KeyGenParameterSpec.Builder.setAttestationChallenge）')

    @model_serializer(mode='wrap')
    def serialize(self, handler):
        return {key: value for key, value in handler(self).items() if value is not None}


class RuntimeFields(BaseModel):
    """时钟、进程和ART/JNI运行现场。"""
    field_4: str = Field(description='Boot ID：读取/proc/sys/kernel/random/boot_id并去掉行结束符。')

    # System.currentTimeMillis()减SystemClock.elapsedRealtime()，结果为十进制epoch毫秒；两次实际JNI返回独立相减与字段逐字一致；它不是安装时间，与169的native接口链分开。
    field_8: str = Field(description='Java开机epoch估计')

    # command65535的0x35abb4调用链以0x681ed8读取CLOCK_REALTIME，再秒*1000+纳秒/1000000截断，%lld格式化后直接插入字段29；不是Java setter或初始化时刻。
    field_29: str = Field(description='组装本次报告时的epoch毫秒')

    # 来源：ActivityManager.getRunningTasks(50)
    # 规则：原DEX
    # uvuvwvwwu.vvwwuvwvv：ActivityManager.getRunningTasks(50)，按输入顺序读取topActivity.getPackageName，跳过空名称；StringBuilder.indexOf(name)<0才追加，逗号连接，收够5个就停；是子串抑制，并非Set去重；command4192→96；原SO测试回放捕获setter，没有声称重新枚举手机任务。
    field_96: str = Field(description='运行任务顶部包名串')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：wwuvwuwvw.vvwwuuuwu启动JO/DR/RC三个collector前保存elapsedRealtime起点及AtomicLong，每个任务完成更新AtomicLong，await结束后wwuuuvuuw=AtomicLong.get()-起点；InterruptedException分支把AtomicLong设为起点+配置超时；worker读wwwwvvvvw()→command4219，不是三个耗时的求和。
    field_123: str = Field(description='Java三个collector的完成时间差')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：0x681f6c以CLOCK_MONOTONIC读取起止；0x21a828对纳秒timepoint求差，0x3b3884除1e9转double秒，再*1000转无符号整数，%lu输出；两次完整timepoint相减/浮点转换均独立复算，与124一致；不是最后完成任务的Java123。
    field_124: str = Field(description='native检查块单调时钟耗时')

    # 来源：SystemClock.elapsedRealtime()
    # 规则：SystemClock.elapsedRealtime()J和SystemClock.uptimeMillis()J分别返回long，经十进制字符串进入elapsedRealtime/uptime；两次实际JNI返回直接与对应成员比对；前者包含休眠，后者不包含，两次读取不要求相等。
    field_145: UptimeInfo = Field(
        description='Java两种开机时长的毫秒对象',
    )

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：process_type采集开始读取CLOCK_REALTIME，经chrono微秒/1000截断，%lld缓存4244；与149分别读取，不固定等同其他SDK时间。
    field_148: str = Field(description='native采集开始的epoch毫秒')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：process_type采集结束读取CLOCK_REALTIME，经chrono微秒/1000截断，%lld缓存4245；与148差值可能受两时钟读取边界影响，不强制等于124。
    field_149: str = Field(description='native采集结束的epoch毫秒')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原SO实际调用ThreadLocalRandom.current().nextLong()J，返回signed long，转十进制文本后command4259提交；当前观察器由宿主JDK
    # ThreadLocalRandom实现该JNI。
    field_163: str = Field(description='ThreadLocalRandom.nextLong产生的随机long')

    # 来源：/proc/self/maps
    # 规则：原SO0x38ef90读取/proc/self/maps解析出的有序记录；外层依次遍历["/libc.so", "/libbinder.so", "/libutils.so", "/libgui.so",
    # "/libandroid_runtime.so",
    # "/libcutils.so"]，每个筛选串按大小写敏感的子串匹配遍历映射路径，选中该串的第一条匹配记录，最多各取一条；按筛选串顺序拼接十进制uint64映射起始地址+"|"，最后一项也有分隔符，对全部ASCII做SHA-1→40位lowerhex；不按地址排序，不去重，不要求路径以.so结尾；.so.marker后缀也匹配；没有任何匹配时不提交164；内存ctx+0x260为24字节字符串vector，ctx+0x108为64字节映射记录vector；记录+0为起始地址、+0x28为路径SSO；六个解密后字符串位于本SO
    # RVA0x7d3996/0x7d399f/0x7d39ad/0x7d39ba/0x7d39c5/0x7d39dc；空匹配不生成值。
    field_164: str | None = Field(default=None, description='按六项筛选串选取首个映射起始地址的SHA-1')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：结果=wall_sec*1000+wall_usec/1000 - boot_sec*1000 -
    # boot_nsec/1000000，逐项截断；clock_gettime失败返回-1；两次原始结构独立复算，不把它当安装时间。
    field_169: str = Field(description='native开机epoch估计')

    # 来源：/proc/stat；fopen("/proc/stat")
    # 规则：原SO0x2b97b8通过access/fopen("/proc/stat")读取文本，逐行fgets+sscanf查找btime。返回匹配到的十进制值；缺少该行时返回-1。必须采集真实/proc/stat，不使用模拟器内置文件的数字。
    field_170: str = Field(description='/proc/stat 的btime秒值')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原SO函数0x2b0d4c调用sysinfo；返回0时计算time(NULL)−sysinfo.uptime；任一步失败返回-1；本机ARM64框架没有syscall179分支，实际X0仍为传入的缓冲区地址，原SO视为失败，故-1；不能把它解释为真实uptime=-1。
    field_220: str = Field(description='由sysinfo.uptime和time推算的启动epoch秒')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：FrameCallback传入frameTimeNanos，第一帧只保存时间，之后float32(1e9f/float32(now-prev))，按Float字符串以逗号追加四项，再command4370；原DEX常量286b6e4e
    # little-endian是float1e9，反编译Java的1315859240是位模式误显示。
    field_274: str = Field(description='Choreographer相邻帧的4个FPS值')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：0x3112d8构造18条128字节key/class/method/JNI签名/mode记录；0x5240bc利用Executable.artMethod及Throwable构造器有序地址差求当前SDK36入口槽，目标ArtMethod+(步长-8)返回后由0x313dc8读8字节入口；查包含该地址的maps记录，再读取入口前8字节，拼九列；倒序构造器18项均空串；D有16条，ka_egcc、ka_sac缺失原因未有同次现场，不猜成类不存在。
    field_302: ArtMethodMappings = Field(
        description='18个目标方法的ART入口/映射诊断',
    )

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：d=abs(JNIEnv函数表FindClass−DefineClass)；只把d最低字节XOR43，其余字节保留，最后十进制文本；43=(7−19×5940)&255；原SO在OnLoad保存RVA0x8235b8=FindClass、0x8235c0=DefineClass、0x8235c8=Request类引用，25a0b4初始化器实际读取并编码。
    field_303: str = Field(description='JNI FindClass/DefineClass函数地址差的编码')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：FindClass函数指针 → lowercase hex ASCII（不含0x）→ 每字节XOR43 → uppercase
    # hex；43=(7−19×5940)&255；原SO在OnLoad保存RVA0x8235b8=FindClass、0x8235c0=DefineClass、0x8235c8=Request类引用，25a0b4初始化器实际读取并编码。
    field_304: str = Field(description='JNI FindClass函数地址的编码')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：com/shopee/shpssdk/wvvvuvvv的JNI类引用句柄 → lowercase hex ASCII（不含0x）→ 每字节XOR43 → uppercase
    # hex；43=(7−19×5940)&255；原SO在OnLoad保存RVA0x8235b8=FindClass、0x8235c0=DefineClass、0x8235c8=Request类引用，25a0b4初始化器实际读取并编码。
    field_305: str = Field(description='Request类JNI引用句柄的编码')

    # 来源：clock_gettime(CLOCK_BOOTTIME=7)。
    # 规则：timespec.tv_sec*1000+tv_nsec/1000000截断为毫秒十进制。与312的CLOCK_MONOTONIC独立读取，不因当前数值相等而合并。
    field_311: str = Field(description='CLOCK_BOOTTIME毫秒')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原SO调用clock_gettime(CLOCK_MONOTONIC=1)，将timespec.tv_sec*1000+tv_nsec/1000000截断为毫秒十进制。
    field_312: str = Field(description='CLOCK_MONOTONIC毫秒')

    # 来源：/proc/self/status
    # 规则：原SO读取/proc/self/status并提取Cpus_allowed_list；默认环境的openat返回-2，故未得到该成员而提交-2；不能把-2当真实CPU号或TracerPid。
    field_333: str = Field(description='/proc/self/status 的Cpus_allowed_list')
