"""App/系统包信息、安装元数据、证书和应用配置。 字段定义与来源注释随模块保存。"""

from typing import ClassVar
from pydantic import BaseModel, Field, model_serializer, model_validator

from service.models.app.device.report.report_common import ReportObject, TupleRecord


class InstalledPackage(BaseModel):
    """38/42共用的八列记录输入；包名和时间保持原始含义，导出时才转换。"""
    first_install_ms: int = Field(description='首次安装时间，epoch毫秒')
    package_name: str = Field(description='原始完整包名')
    label: str = Field(description='应用标签；未采集时传单个空格')
    version_code: int = Field(description='应用版本号长整数（getLongVersionCode）')
    version_name: str = Field(description='版本名称')
    last_update_ms: int = Field(description='最后更新时间，epoch毫秒')
    apk_inode: int = Field(description='sourceDir对应APK的inode；读取失败可为-1')
    is_system: bool = Field( description='ApplicationInfo.flags & 1是否非零')

    def to_record(self) -> str:
        package = self.package_name
        if package.startswith('com.'):
            package = package.replace('com.', '-')
        return ','.join(map(str, [
            self.first_install_ms, package, self.label.replace(',', ''),
            self.version_code, self.version_name.replace(',', ''),
            self.last_update_ms - self.first_install_ms, self.apk_inode,
            int(not self.is_system),
        ]))


class OwnPackage(InstalledPackage):
    """42：自身应用信息；共有项带模板默认值，安装时间和inode按实际填写。"""
    package_name: str = Field( description='自身应用原始包名')
    label: str = Field( description='自身应用标签；导出时去逗号')
    version_code: int = Field( description='自身应用getLongVersionCode()')
    version_name: str = Field( description='自身应用版本名称；导出时去逗号')


class InstalledPackages(BaseModel):
    """38：按安装时间降序，先非系统最多30项，再系统最多20项。"""
    packages: list[InstalledPackage] = Field(default_factory=list, description='已安装应用记录列表')

    @model_serializer(when_used='json')
    def serialize(self) -> list[str]:
        packages = sorted(self.packages, key=lambda app: app.first_install_ms, reverse=True)
        normal = [app for app in packages if not app.is_system][:30]
        system = [app for app in packages if app.is_system][:20]
        return [app.to_record() for app in normal + system]


class InstalledPackageCounts(TupleRecord):
    """147：成功转换的PackageInfo按system位及安装时间尾数计数。"""
    separator: ClassVar[str] = '_'  # 分隔符
    ordinary_non_system: int = Field(description='非系统且firstInstallTime十进制不以000结尾')
    rounded_time_non_system: int = Field( description='非系统且安装时间以000结尾，不是flags&128')
    system: int = Field( description='ApplicationInfo.flags&1非零的包数；当前两机模板')


class InstallUpdateTimes(TupleRecord):
    separator: ClassVar[str] = '_'  # 分隔符
    first_install_ms: int = Field(description='应用首次安装时间戳（PackageInfo.firstInstallTime，毫秒）')
    update_delta_ms: int = Field(description='lastUpdateTime-firstInstallTime，可为0或负数')


class GooglePackageMarkers(ReportObject):
    vending: InstallUpdateTimes = Field(alias='com.android.vending', description='Google Play商店包安装信息')
    gms: InstallUpdateTimes = Field(alias='com.google.android.gms', description='Google服务包安装信息')


class SystemPackageInfo(ReportObject):
    """338/340：证书MD5与APK大小直接相接，其后五列以逗号分隔。"""
    certificate_md5: str = Field( description='签名证书DER的MD5')
    apk_size: int = Field(description='lstat APK的st_size，失败时0')
    version_name: str = Field( description='系统包版本名（PackageInfo.versionName）')
    version_code: int = Field( description='getLongVersionCode()，不截断32位')
    first_install_ms: int = Field(description='系统包首次安装时间戳（PackageInfo.firstInstallTime，毫秒）')
    update_delta_ms: int = Field( description='最后更新时间与首次安装时间差（lastUpdateTime-firstInstallTime，毫秒）')
    inode: int | None = Field(description='APK inode；stat失败时None，导出末尾空列')

    @model_validator(mode='before')
    @classmethod
    def parse_text(cls, value):
        if isinstance(value, str):
            head, name, version, first, delta, inode = value.split(',')
            return dict(certificate_md5=head[:32], apk_size=int(head[32:]), version_name=name,
                        version_code=int(version), first_install_ms=int(first), update_delta_ms=int(delta),
                        inode=int(inode) if inode else None)
        return value

    @model_serializer(when_used='json')
    def serialize(self) -> str:
        return ','.join(map(str, [self.certificate_md5 + str(self.apk_size), self.version_name,
                                  self.version_code, self.first_install_ms, self.update_delta_ms,
                                  '' if self.inode is None else self.inode]))


class SystemUiPackageInfo(SystemPackageInfo):
    apk_size: int = Field( description='当前两机SystemUI APK大小模板')
    inode: int | None = Field( description='当前两机SystemUI APK inode模板')


class AndroidPackageInfo(SystemPackageInfo):
    apk_size: int = Field( description='当前两机android框架APK大小模板')
    inode: int | None = Field( description='当前两机android框架APK inode模板')


class PackageFields(BaseModel):
    """App/系统包信息、安装元数据、证书和应用配置。"""
    # 条件字段：未采集时None。示范值仅来自实际提交的真机，不用历史模拟值补缺。
    # 来源：getInstalledPackages(128)，从较早安装的非系统候选中按既定规则筛够5个包；
    # 排序/筛选/包名替换后，以firstInstallTime_(lastUpdateTime-firstInstallTime)为值组成JSON文本。
    field_159: str | None = Field(default=None, description='较早安装的非系统应用时间标记JSON文本；仅第二台提交')

    # 来源：SDK36分支PackageManager.getInstallSourceInfo(自身包).getInstallingPackageName()原文。
    field_198: str | None = Field(default=None, description='安装来源的InstallingPackageName；仅第二台提交', examples=['com.android.vending'])

    # 来源：Google Play/GMS的PackageInfo.applicationInfo.sourceDir，经原2cac64选安装目录，
    # 取首个连字符后的后缀，UTF-8长度必须大于9；只截取目录名，不自行生成哈希或随机数。
    field_218: str | None = Field(default=None, description='Google Play安装目录后缀；仅第二台提交', examples=['dOFiALhb2fbQCg5_RG2a_A=='])
    field_219: str | None = Field(default=None, description='com.google.android.gms安装目录后缀；仅第二台提交', examples=['DJD_UQ2X89GxMRlHQhgfRQ=='])

    # 来源：FirebaseMessaging.getInstance(默认FirebaseApp).d()成功回调String，经command4340。
    # 两台均未提交；不是从Android ID或UUID本地计算的token。
    field_244: str | None = Field(default=None, description='Firebase Messaging成功回调token；两台均未提交')

    # 来源：Google Play Integrity成功回调返回的token，经SP缓存和command4351；不在本地伪造。
    field_255: str | None = Field(default=None, description='Google Play Integrity token；仅第二台提交')

    # 来源：与255同一成功回调中的System.currentTimeMillis()，持久化后经command4353。
    field_257: str | None = Field(default=None, description='Play Integrity token接收时间，epoch毫秒文本；仅第二台提交', examples=['1794896116068'])

    field_13: str = Field(description='当前应用标签原文')
    field_14: str = Field(description='当前应用版本名称原文')

    # 原DEX getInstalledPackages(128)，按firstInstallTime降序；成功转换PackageInfo后按flags&1分system/non-system，调用方限额system20、non-system30，分别保留先出现的记录，最终先non-system后system；隐私门控可使整段不执行；八列依次firstInstallTime、packageName以com.开头时全局replace(com.,-)后的名称、去全部逗号label、SDK>=28的getLongVersionCode、去全部逗号versionName、lastUpdateTime-firstInstallTime、APK sourceDir的inode十进制文本、!(ApplicationInfo.flags&1)的0/1；inode优先Os.stat.st_ino，空值再解析stat命令的Inode:到Links:文本；label采集开关关闭时写单个ASCII空格；本SO环境仍显式回放53条setter中的4134；原DEX用于钉死上游，不声称native测试执行了Android包枚举线程。
    field_38: InstalledPackages = Field(description='近期安装应用八列记录列表')

    # 来源：PackageManager.getPackageInfo(自身包,0)
    # 规则：PackageManager.getPackageInfo(自身包,0)及ApplicationInfo；八列依次firstInstallTime、packageName以com.开头时全局replace(com.,-)后的名称、去全部逗号label、SDK>=28的getLongVersionCode、去全部逗号versionName、lastUpdateTime-firstInstallTime、APK
    # sourceDir的inode十进制文本、!(ApplicationInfo.flags&1)的0/1；inode优先Os.stat.st_ino，空值再解析stat命令的Inode:到Links:文本；label采集开关关闭时写单个ASCII空格。
    field_42: OwnPackage = Field(description='自身应用八列记录')

    # 来源：PackageManager.getInstalledApplications(128)
    # 规则：command4139序列化uuwwvwwuu：T5=PackageManager.getInstalledApplications(128)遍历非系统应用，再getPackageInfo(GET_PERMISSIONS=4096)筛出请求android.permission.ACCESS_MOCK_LOCATION的应用，最多10项；T3=uwwuwwuvv的任务919定位采样队列拷贝；原DEX注解确认T3元素t=Location.getTime()，x=getAccuracy()，y=latitude转float，z=longitude转float；setScale返回对象未接收，不能擅自声称结果被六位小数舍入。
    field_43: str = Field(description='定位检测DTO与声明模拟定位权限的应用列表')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：检查com.android.vending包后bindService(action=com.google.android.gms.ads.identifier.service.START,package=com.google.android.gms)，包装IBinder读取广告ID；服务绑定失败/异常为空串；与T14.gaid的AdvertisingIdClient入口分别记录。
    field_45: str = Field(description='Google广告ID Binder读取结果')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原SO解析base.apk签名证书DER（943字节，APK文件偏移0x4853058），MD5入口RVA0x661648，lowercase hex输出；不是对整个APK做MD5。
    field_61: str = Field(description='APK签名证书DER的MD5')

    # 来源：Context.getPackageName()
    # 规则：Context.getPackageName()读取并写入原core cache4172，再由组包提交76；53条捕获setter中没有4172，不能误标为外部回放字符串。
    field_76: str = Field(description='SDK Context的包名')

    # 来源：Context.getCacheDir()
    # 规则：Context.getCacheDir().getParentFile().getParentFile().getAbsolutePath()。
    field_95: str = Field(description='缓存目录的上上级绝对路径')

    # 来源：PackageManager.getApplicationInfo(自身包,128)
    # 规则：PackageManager.getApplicationInfo(自身包,128)返回对象的targetSdkVersion，经native上下文保存后转十进制；改变该作用域字段才应改变127，不能把碰巧同值35的metadata.keySet.size当来源。
    field_127: str = Field(description='自身ApplicationInfo.targetSdkVersion')

    # 来源：PackageManager.getApplicationInfo(自身包,128)
    # 规则：PackageManager.getApplicationInfo(自身包,128).className原文。
    field_128: str = Field(description='ApplicationInfo的className')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：getApplicationInfo(自身包,128).metaData.keySet().toArray顺序；原2c4e5c用配置getter55b398返回16个前缀、55b828返回9个完整名称，区分大小写排除；保留其余键名组成逗号串，不序列化value，不排序重排输入；完整16前缀/9精确名单保存于stage19-metadata-exclusions.json。
    field_129: list[str] = Field(
        description='排除SDK已知名称后的应用元数据键',
        
    )

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原DEX
    # uwvvwvwvu.wuwvuvuuu(Context,int,int)读取getInstalledPackages(128)，仅统计成功转换的PackageInfo；ApplicationInfo.flags&1非零计system；非system且Long.toString(firstInstallTime).endsWith(000)计第二项；其余非system计第一项；Locale.ENGLISH
    # %1$d_%2$d_%3$d按普通非system、整秒安装非system、system拼接，command4243→最终147；不是风险分数，不用flags&128判断第二项；列表输出的上限不截断三个计数；空PM/空列表为0_0_0；异常保留当时计数。
    field_147: InstalledPackageCounts = Field(
        description='安装应用的三类计数',
    )

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：getPackageInfo(自身包,0/64).applicationInfo.appComponentFactory实际字符串字段；将typed字段改为diag.Factory19→165同值；application_info_static_sources仅旧输入来源记录，单改该处没有改变165。
    field_165: str = Field(description='应用组件工厂类名（ApplicationInfo.appComponentFactory）')

    # 来源：PackageManager.getPackageInfo("com.shopee.id",64=GET_SIGNATURES)
    # 规则：PackageManager.getPackageInfo("com.shopee.id",64=GET_SIGNATURES).signatures[0].toByteArray() → Java
    # MessageDigest MD5。
    field_182: str = Field(description='com.shopee.id 的Java签名证书MD5')

    # 来源：PackageManager.getPackageInfo("com.android.phone",64=GET_SIGNATURES)
    # 规则：PackageManager.getPackageInfo("com.android.phone",64=GET_SIGNATURES).signatures[0].toByteArray() →
    # Java MessageDigest MD5。
    field_201: str = Field(description='com.android.phone 的Java签名证书MD5')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：分别查询com.android.vending和com.google.android.gms；SDK
    # callback51→wvvvuwwu.vuwuuuvv→uwuvvvwuv.wuwwuuwuu，getPackageInfo(pkg,0)，firstInstallTime_（lastUpdateTime-firstInstallTime）；正式环境原先回放这两个callback字符串。
    field_202: GooglePackageMarkers = Field(
        description='Google包首次安装时间与更新时间差',
    )

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：ApplicationInfo.metaData Bundle.getString("com.google.android.geo.API_KEY")。
    field_205: str = Field(description='应用Google地图API元数据原文')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原DEX SDK配置对象中的host经command4302写入，组包206提交该原字符串；不是用当前网络接口计算的URL。
    field_206: str = Field(description='SDK配置的服务主机URL')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：本版本原生初始化构造shopeenormal，shopee及normal分别经原2aa388 CString复制，随后拼接为shopeenormal并经1893b0
    # SSO复制写缓存4330；只读constructor观察直接记录源指针与原字节；它不是设备哈希；本版本固定文本，不能推测其他APK版本渠道。
    field_234: str = Field(description='SDK本版本渠道文本')

    # 来源：/system/priv-app/TeleService/TeleService.apk
    # 规则：com.android.phone 的ApplicationInfo.sourceDir=/system/priv-app/TeleService/TeleService.apk。
    field_235: str = Field(description='TeleService APK的原生证书解析摘要')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原DEX SDK初始化参数经String.valueOf转换后通过command4350交给SO。它是项目号，不是设备哈希；应使用实际初始化配置，不从手机型号生成。
    field_254: str = Field(description='Play Integrity配置cloudProjectNumber')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原DEX
    # callback78(CmdGetMMPId)反射com.shopee.tracker.ShopeeTracker.isInitialized，满足条件后取MMPIDHandler.INSTANCE.getMMPID()结果；不是本SO
    # UUID/时间拼接生成。
    field_270: str = Field(description='ShopeeTracker跟踪标识MMPID')

    # 来源：PackageManager.queryBroadcastReceivers(Intent(android.intent.action.PACKAGE_ADDED,data=package:com.example.test)
    # 规则：PackageManager.queryBroadcastReceivers(Intent(android.intent.action.PACKAGE_ADDED,data=package:com.example.test),0)→activityInfo.packageName存LinkedHashSet去重；287为总size。
    field_287: str = Field(description='PACKAGE_ADDED接收器不同包总数')

    # 来源：PackageManager.queryBroadcastReceivers(Intent(android.intent.action.PACKAGE_ADDED,data=package:com.example.test)
    # 规则：PackageManager.queryBroadcastReceivers(Intent(android.intent.action.PACKAGE_ADDED,data=package:com.example.test),0)→activityInfo.packageName存LinkedHashSet去重；288取最后最多5个包，保留LinkedHashSet顺序。
    field_288: list[str] = Field(
        description='PACKAGE_ADDED接收器不同包列表',
    )

    # 来源：AppSet.getClient(context)
    # 规则：AppSet.getClient(context).getAppSetIdInfo()成功回调AppSetIdInfo.getId()→对应setter；307与GAID/Android
    # ID分别来自不同API，308=1是API返回scope值，不能改成bool。
    field_307: str = Field(description='Google应用组标识符（App Set ID）')

    # 来源：AppSet.getClient(context)
    # 规则：AppSet.getClient(context).getAppSetIdInfo()成功回调AppSetIdInfo.getScope()→对应setter；307与GAID/Android
    # ID分别来自不同API，308=1是API返回scope值，不能改成bool。
    field_308: str = Field(description='Google应用组作用域枚举（App Set scope）')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：读取该包PackageInfo.applicationInfo.sourceDir，经原2cac64按/分隔、跳过连续分隔符；非空分段数为5时取第4段，为4时取第3段，其他长度拒绝；在目录名找第一个-，截取其后全部文本，UTF-8字节数必须>9，否则空串；没有对该后缀执行MD5/SHA/Base64生成；D值直接来自捕获的sourceDir：JSG0zpc4CzIJjIkV6mcgtA==；旧式四分段路径的9字节后缀→getter空串、最终219不提交；313用同一函数，输入包不同。
    field_313: str = Field(description='com.shopee.id的安装目录后缀')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：读取当前APK fstat结构+8的uint64 st_ino，RVA0x2a95b0读取，经0x2a95bc后的转换得到十进制编号。必须用当前APK的inode，不写固定历史inode。
    field_314: str = Field(description='自身base.apk的inode')

    # 来源：/data/app/
    # 规则：lstat/新内核fstatat(base.apk,AT_SYMLINK_NOFOLLOW) → ARM64 stat偏移72为tv_sec、80为tv_nsec →
    # sec*1000+trunc(nsec/1000000) → 中间结构 → VM槽+0x258 →
    # 十进制文本；输入路径=/data/app/~~-p0Nwl-PlfhInFl3HqfT1w==/com.shopee.id-JSG0zpc4CzIJjIkV6mcgtA==/base.apk。
    field_315: str | None = Field(default=None, description='自身base.apk的stat.atime毫秒时间')

    # 来源：/data/app/
    # 规则：lstat/新内核fstatat(base.apk,AT_SYMLINK_NOFOLLOW) → ARM64 stat偏移104为tv_sec、112为tv_nsec →
    # sec*1000+trunc(nsec/1000000) → 中间结构 → VM槽+0x268 →
    # 十进制文本；输入路径=/data/app/~~-p0Nwl-PlfhInFl3HqfT1w==/com.shopee.id-JSG0zpc4CzIJjIkV6mcgtA==/base.apk。
    field_316: str | None = Field(default=None, description='自身base.apk的stat.ctime毫秒时间')

    # 来源：/data/app/
    # 规则：lstat/新内核fstatat(base.apk,AT_SYMLINK_NOFOLLOW) → ARM64 stat偏移88为tv_sec、96为tv_nsec →
    # sec*1000+trunc(nsec/1000000) → 中间结构 → VM槽+0x278 →
    # 十进制文本；输入路径=/data/app/~~-p0Nwl-PlfhInFl3HqfT1w==/com.shopee.id-JSG0zpc4CzIJjIkV6mcgtA==/base.apk。
    field_317: str | None = Field(default=None, description='自身base.apk的stat.mtime毫秒时间')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：读取APK fstat结构+48的st_size，经native上下文保存后转十进制。来自当前APK字节数，不是CRC或版本号，也不是按型号固定的常量。
    field_318: str = Field(description='自身base.apk的字节数')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：依次对自身、com.google.android.gms、com.android.vending的ApplicationInfo.sourceDir执行stat，成功返回0时分别置权重4/2/1，按位或后转十进制文本；不是mode权限位，也不取时间成员；三个调用返回RVA分别0x40bd64/0x3fd074/0x3ff600，均fstatat
    # syscall79、flags=0（跟随符号链接），与字段315/316/317的lstat路径应区分；三项全部成功→7，全部失败→0；八种实际成功组合已覆盖；早期00..03-13虽然给自身配置IOResolver
    # ENOENT，框架仍回退原文件，实际stat成功；这些行仅证明4..7；00..03-13b在SVC返回-1，虽成功制造失败，但guest实际errno为EPERM，不能称EIO；最终00..03-13c按Linux
    # ABI在SVC返回-5并观测stat=-1，补全0..3；另两项默认缺失路径实际guest errno=1(EPERM)，框架getLastErrno缓存却为2(ENOENT)：默认fstatat的负errno
    # ABI仍有缺陷，本阶段未改公共框架；该缺陷不改变319按成功/失败置位的结果，但采集器不能把框架errno缓存当作guest实际errno。
    field_319: str = Field(description='自身/GMS/Play商店APK的stat成功位掩码')

    # 来源：PackageManager.getPackageInfo("com.android.systemui",64)；/system_ext/priv-app/SystemUI/SystemUI.apk
    # 规则：PackageManager.getPackageInfo("com.android.systemui",64)；签名[0]DER的MD5(32字符)后直接接lstat(base
    # APK)的st_size十进制（中间没有逗号），再以逗号依次接versionName、getLongVersionCode()、firstInstallTime毫秒、(lastUpdateTime−firstInstallTime)毫秒、st_ino十进制；文件路径来自该包ApplicationInfo.sourceDir=/system_ext/priv-app/SystemUI/SystemUI.apk；文件stat失败时size=0、末尾inode为空串。
    field_338: SystemUiPackageInfo = Field(
        description='com.android.systemui 包签名/文件/版本/时间/inode拼接串',
    )

    # 来源：PackageManager.getPackageInfo("com.android.settings",64)；/system_ext/priv-app/Settings/Settings.apk
    # 规则：PackageManager.getPackageInfo("com.android.settings",64)；签名[0]DER的MD5(32字符)后直接接lstat(base
    # APK)的st_size十进制（中间没有逗号），再以逗号依次接versionName、getLongVersionCode()、firstInstallTime毫秒、(lastUpdateTime−firstInstallTime)毫秒、st_ino十进制；文件路径来自该包ApplicationInfo.sourceDir=/system_ext/priv-app/Settings/Settings.apk；文件stat失败时size=0、末尾inode为空串。
    field_339: str = Field(description='com.android.settings 包签名/文件/版本/时间/inode拼接串')

    # 来源：PackageManager.getPackageInfo("android",64)；/system/framework/framework-res.apk
    # 规则：PackageManager.getPackageInfo("android",64)；签名[0]DER的MD5(32字符)后直接接lstat(base
    # APK)的st_size十进制（中间没有逗号），再以逗号依次接versionName、getLongVersionCode()、firstInstallTime毫秒、(lastUpdateTime−firstInstallTime)毫秒、st_ino十进制；文件路径来自该包ApplicationInfo.sourceDir=/system/framework/framework-res.apk；文件stat失败时size=0、末尾inode为空串。
    field_340: AndroidPackageInfo = Field(
        description='android 包签名/文件/版本/时间/inode拼接串',
    )
