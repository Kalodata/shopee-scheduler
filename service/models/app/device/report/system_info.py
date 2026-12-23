"""系统属性、设置、文件系统元数据和挂载原文。 字段定义与来源注释随模块保存。"""

from typing import ClassVar
from pydantic import BaseModel, Field, model_serializer, model_validator

from service.models.app.device.report.report_common import DeviceNumber, ReportObject, TupleRecord


class DirectoryStat(TupleRecord):
    """174：lstat九列，dev保留原dev_t，mtime在ctime之前。"""
    separator: ClassVar[str] = '!'  # 字段拼接分隔符
    inode: int = Field(description='目录索引节点号（st_ino）')
    dev: int = Field(description='原st_dev整数，不是major:minor文本')
    gid: int = Field(description='目录所属组ID（st_gid）')
    blksize: int = Field(description='st_blksize；不是文件size')
    atime_sec: int = Field(description='目录最后访问时间戳秒（st_atim.tv_sec）')
    mtime_sec: int = Field(description='目录最后修改时间戳秒（st_mtim.tv_sec）')
    ctime_sec: int = Field(description='目录元数据变更时间戳秒（st_ctim.tv_sec）')
    size: int = Field(description='目录字节大小（st_size）')
    uid: int = Field(description='目录属主用户ID（st_uid）')


class StatFailure(BaseModel):
    errno: int = Field( description='lstat失败的实际errno；13为两机/cache共同结果')

    @model_validator(mode='before')
    @classmethod
    def parse_text(cls, value):
        if isinstance(value, str):
            if not value.startswith('errCode='):
                raise ValueError('stat失败记录必须为errCode=N')
            return {'errno': int(value[8:])}
        return value

    @model_serializer(when_used='json')
    def serialize(self) -> str:
        return f'errCode={self.errno}'


class FilesystemProbeResults(ReportObject):
    m1: DirectoryStat | StatFailure = Field(description='lstat /data，不跟随软链接')
    m2: DirectoryStat | StatFailure = Field( description='探测目录状态（lstat /cache）')
    m3: DirectoryStat | StatFailure = Field(description='探测共享存储状态（lstat /storage/emulated）')
    n0: DirectoryStat | StatFailure = Field(description='探测用户目录状态（lstat /data/user）')


class BootProperties(ReportObject):
    """176：只记录两机共有的两个属性，不补未提交的verity_mode。"""
    verified_boot_state: str = Field( alias='2', description='ro.boot.verifiedbootstate原文')
    flash_locked: str = Field( alias='3', description='ro.boot.flash.locked原文，不转bool')


class GlobalSettingStates(ReportObject):
    """209：Settings.Global.getString原文，默认值来自当前两机。"""
    wifi_on: str = Field( description='Wi-Fi全局开关状态（wifi_on）')
    cell_on: str = Field( description='蜂窝数据全局开关状态（cell_on）')
    bluetooth_on: str = Field( description='蓝牙全局开关状态（bluetooth_on）')
    development_settings_enabled: str = Field( description='开发者选项开关状态（development_settings_enabled）')
    auto_time_zone: str = Field( description='自动时区开关状态（auto_time_zone）')
    adb_wifi_enabled: str = Field( description='无线ADB调试开关状态（adb_wifi_enabled）')
    adb_enabled: str = Field( description='USB ADB调试开关状态（adb_enabled）')


class SecureSettingStates(ReportObject):
    lockscreen_disabled: str = Field( alias='lockscreen.disabled', description='Settings.Secure字符串')
    flashlight_available: str = Field( description='Settings.Secure字符串')


class ProcMetadata(ReportObject):
    status: DeviceNumber = Field( description='stat /proc/self/status的st_dev')
    maps: DeviceNumber = Field( description='stat /proc/self/maps的st_dev')
    mountinfo: DeviceNumber = Field( description='stat /proc/self/mountinfo的st_dev')
    proc: DeviceNumber = Field( description='mountinfo中/ /proc条目的设备号')


class FilesystemIdentity(ReportObject):
    at: str = Field( description='指定目录stat的atime达到既定epoch阈值时置1')
    new_id: str = Field(description='175值的uint64小写hex + - + 选定路径/时间XXH64的小写hex')
    vi: str = Field( description='五路径任一成功stat的unsigned inode达到50001时置1')


class BuildPropStat(TupleRecord):
    """320：inode/mode/uid/gid/size/atime/ctime/mtime，全部十进制。"""
    inode: int = Field( description='文件索引节点号（st_ino）')
    mode: int = Field( description='完整st_mode，包含文件类型位')
    uid: int = Field( description='文件属主用户ID（st_uid）')
    gid: int = Field( description='文件所属组ID（st_gid）')
    size: int = Field( description='文件字节大小（st_size）')
    atime_sec: int = Field(description='最后访问时间戳秒（st_atim.tv_sec）')
    ctime_sec: int = Field(description='st_ctim.tv_sec，先于mtime')
    mtime_sec: int = Field(description='最后修改时间戳秒（st_mtim.tv_sec）')


class SystemFields(BaseModel):
    """系统属性、设置、文件系统元数据和挂载原文。"""
    # 条件字段：以下各项两台均未提交，默认None；不能用shell或模拟环境可读值替代App结果。
    # 来源：对应native __system_property_get属性原文，保留字符串，不转成bool或int。
    field_3: str | None = Field(default=None, description='原生属性ro.serialno；两台均未提交')
    field_26: str | None = Field(default=None, description='原生属性ro.debuggable；两台均未提交')
    field_334: str | None = Field(default=None, description='原生属性ro.secure；两台均未提交')
    field_8288: str | None = Field(default=None, description='原生属性ro.boot.vbmeta.device_state；两台均未提交')
    field_8289: str | None = Field(default=None, description='原生属性ro.boot.verifiedbootstate；两台均未提交')
    field_8290: str | None = Field(default=None, description='原生属性ro.boot.flash.locked；两台均未提交')
    field_8291: str | None = Field(default=None, description='原生属性ro.boot.veritymode；两台均未提交')
    field_8332: str | None = Field(default=None, description='原生属性ro.runtime.firstboot；两台均未提交')
    field_8362: str | None = Field(default=None, description='原生属性ro.product.model的另一输出槽；两台均未提交')
    field_8364: str | None = Field(default=None, description='原生属性ro.dalvik.vm.native.bridge；两台均未提交')

    # 来源：读取/sys/devices/soc0/serial_number文本并移除末尾LF。
    field_179: str | None = Field(default=None, description='SoC序列号文件文本；两台均未提交')

    # 来源：Settings.System.getString依次读取marketing_info_agree_time、hsm.policy.date、
    # agree_trustspace_timestamp，取首个非空文本；字符串0有效，不能用当前时间补值。
    field_197: str | None = Field(default=None, description='用户同意/策略时间设置的首个非空值；两台均未提交')

    # 来源：Settings.Secure.getString(ContentResolver, 'bluetooth_name')，受App可读性限制。
    field_249: str | None = Field(default=None, description='蓝牙名称设置文本；两台均未提交')

    field_1: str = Field(description='Android ID：已确认取值路径为Settings.Secure.getString(ContentResolver,"android_id")；取值受App签名/用户作用域影响。')

    # 原SO函数0x2fffb8对精确路径/data/system/执行stat（调用返回RVA0x309c04），不是文件内容MD5，也不是直接MD5原始stat结构体；将File/Size/Blocks/类型/Device/Inode/Links/Device type/Access权限/Uid/Gid/三个时间的文本按固定顺序连续拼接；无LF，保留TAB和所有空格；时间分别由st_atim/st_mtim/st_ctim的秒与纳秒、localtime_r和strftime(%F/%T/%z)构成，native persist.sys.timezone会影响文本；uid/gid分别经getpwuid/getgrgid取名，查询返回NULL时填unknown，数值宽5、名称宽8；IO Blocks恒为SO常量512，不读st_blksize；权限八进制为0+oct(mode&07777)，rwx文本不显示s/t；regular且size=0用regular empty file；st_rdev的major/minor按小写hex输出；完整模板与ARM64偏移见输入对照表；最终MD5(全部格式化字节)→lowercase hex→cache command4101→report key5；stat失败时不生成该摘要；独立路径、单成员变化、只换内容保留元数据、时区、高位uint64 inode与零权限已验证。
    field_5: str = Field(description='stat(/data/system/)格式化元数据文本的MD5')
    field_6: str = Field(description='stat(/system/build.prop)格式化元数据文本的MD5')
    field_7: str = Field(description='stat(/vendor/lib/)格式化元数据文本的MD5')

    field_11: str = Field(description='原生固定字符串 android')
    field_12: str = Field(description='原生系统属性 ro.build.version.release')

    field_17: str = Field(description='原生系统属性 ro.build.fingerprint')

    # __system_property_get("sys.usb.state")
    field_28: str = Field(description='当前USB状态属性')

    # 原SO0x2afee4 statfs("/storage/emulated/0")，f_type@0、f_bsize@8、f_blocks@16、f_bavail@32，均按64位读取；total=(bsizeblocks) mod2^64，used=(total-bsizebavail) mod2^64；f_bfree@24不参与第三项；36为容量标签+","+f_type+","+total+"B,"+used+"B"；容量函数0x2b0124每1024换单位，在GB域严格大于18/45/95/130/260/520/780时返回32GB/64GB/128GB/256GB/512GB/768GB/1TB；18恰好输出18GB；第三项是已使用字节，不是剩余字节；失败时函数返回空结果。
    field_36: str = Field(description='外部存储容量/已使用量')

    # 原SO0x2afee4 statfs("/system")，f_type@0、f_bsize@8、f_blocks@16、f_bavail@32，均按64位读取；total=(bsizeblocks) mod2^64，used=(total-bsizebavail) mod2^64；f_bfree@24不参与第三项；37为f_type+","+total+"B,"+used+"B"；第三项是已使用字节，不是剩余字节；失败时函数返回空结果。
    field_37: str = Field(description='/system文件系统总量/已使用量')


    # init.svc.adbd属性文本恰为running，或者Settings.Global.getInt(adb_enabled)==1时true；独立组合：stopped/0→false，running/0→true，空/0与invalid14/0→false，stopped/1→true，stopped/2和stopped/-1→false；不是adb_enabled任意非零，也不是仅比较adbd状态。
    field_40: str = Field(description='adbd运行或Global.adb_enabled==1')  # 这个需要测试如果adb没开的情况

    # 来源：__system_property_get("ro.build.display.id")
    # 规则：原SO经__system_property_get("ro.build.display.id")读取原字符串后提交。
    field_48: str = Field(description='原生系统属性 ro.build.display.id')

    # 来源：__system_property_get(ro.build.date.utc)
    # 规则：__system_property_get(ro.build.date.utc)。
    field_49: str = Field(description='原生系统属性 ro.build.date.utc')

    # 来源：__system_property_get("ro.build.tags")
    # 规则：原SO经__system_property_get("ro.build.tags")读取原字符串后提交。
    field_50: str = Field(description='原生系统属性 ro.build.tags')

    # 来源：/system/fonts；opendir("/system/fonts")
    # 规则：原SO 0x2b892c opendir("/system/fonts") → 按readdir实际顺序，仅收d_type=0(DT_UNKNOWN)或8(DT_REG) → 每项原始文件名 +
    # d_ino的uint64十进制 + LF(0a) → 连续拼接 → 0x192c34/0x661648 MD5 → lowercase
    # hex；不按文件名排序，不读取字体内容，也不要求.ttf扩展名；DIR(4)/LNK(10)被排除。
    field_67: str = Field(description='/system/fonts目录项名称及inode序列的MD5')

    # 来源：__system_property_get("persist.sys.locale")
    # 规则：原SO经__system_property_get("persist.sys.locale")读取原字符串后提交。
    field_68: str = Field(description='原生系统属性 persist.sys.locale')

    # 来源：TimeZone.getDefault()
    # 规则：TimeZone.getDefault().getID()原文，经native缓存提交；将时区及raw/current
    # offset一致改为Asia/Kathmandu/20700000ms后字段原样Asia/Kathmandu；仅改ID留下28800000ms的先前输入被模型拒绝，失败证据保留。
    field_89: str = Field(description='默认时区ID')

    # 来源：__system_property_get("ro.build.version.sdk")
    # 规则：__system_property_get("ro.build.version.sdk")原文。
    field_90: str = Field(description='原生SDK版本属性')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：UiModeManager.getCurrentModeType()。
    field_93: str = Field(description='系统当前UI运行模式枚举（UiModeManager.getCurrentModeType）')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：按权重128/64/32/16/8/4/2/1，依次为READ_PHONE_STATE,WRITE_EXTERNAL_STORAGE,READ_EXTERNAL_STORAGE,ACCESS_FINE_LOCATION,ACCESS_COARSE_LOCATION,INTERNET,ACCESS_WIFI_STATE,BLUETOOTH；返回0置该位，其余返回不置位；结果按十进制文本提交。
    field_97: str = Field(description='八项checkSelfPermission结果的位掩码')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：API已启用服务与Settings.Secure.enabled_accessibility_services合并去重，按原DEX
    # wuuuvvuuu过滤包名/服务/label，最多10条DTO.toString；105计数在过滤前。
    field_103: str = Field(description='过滤后的已启用无障碍服务列表')

    # 来源：AccessibilityManager.getInstalledAccessibilityServiceList()
    # 规则：AccessibilityManager.getInstalledAccessibilityServiceList()，按同一过滤器过滤，并排除已列入103的DTO，最多10条。
    field_104: str = Field(description='过滤后的已安装非重复无障碍服务列表')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：先对合并去重的enabled列表size与installed列表size拼接下划线，再执行103/104过滤。
    field_105: str = Field(description='无障碍过滤前的启用数_安装数')

    # 来源：Settings.Secure.accessibility_enabled
    # 规则：无障碍综合状态：Settings.Secure.accessibility_enabled == 1，或AccessibilityManager.isEnabled()。
    field_106: str = Field(description='无障碍综合状态：Settings.Secure.accessibility_enabled == 1，或AccessibilityManager.isEnabled()')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原38e4b0按ctx+0x108私有maps记录的原顺序，以ctx+0x138的libshpssdk.so做大小写敏感子串匹配；首匹配完整path优先；没有匹配时，取ctx+0x150已经保存的ELF/PLT解析路径；两路均空时不提交；该备用路径由37f800遍历库输入、38fbc0/3910f4原ELF查询返回对象+0x20的path
    # SSO，经37fa8c保存，再由本getter进入cache4213及report117；阶段19只证明maps正常匹配分支，把它写成唯一来源不完整；四组原SO组件输入独立证明maps优先、无匹配回退、首项顺序及两路空；新真机21-13同次捕获libshpssdk.so输入、ELF返回完整apk!libshpssdk.so路径、保存到ctx+0x150、后续读取和report117；3301条该次私有maps没有libshpssdk.so匹配。
    field_117: str = Field(description='私有maps记录中的自身SO完整路径')

    # 来源：Settings.Global.getInt(...,"auto_time",...)
    # 规则：Settings.Global.getInt(...,"auto_time",...)。
    field_172: str = Field(description='全局自动校准网络时间开关（Settings.Global auto_time）')

    # 来源：/data；/storage/emulated；/data/user
    # 规则：m1=/data，m2=/cache，m3=/storage/emulated，n0=/data/user；lstat/ARM64 fstatat
    # flags=AT_SYMLINK_NOFOLLOW(256)成功后拼接inode!dev!gid!blksize!atime_sec!mtime_sec!ctime_sec!size!uid；实际ARM64成员偏移8/0/28/56/72/88/104/48/24；mtime先于ctime，gid先于uid，blksize先于size；失败输出errCode=guest
    # errno；默认其他三条零元组来自未补完整stat的目录模型，不能当作设备真实元数据。
    field_174: FilesystemProbeResults = Field(
        description='四个目录的lstat九项元组',
    )

    # 来源：/system/lib64/libandroid.so；/system/lib64/libandroid_runtime.so；/data/app-lib；/data/app；/data/system
    # 规则：XXH64(seed=0)；原SO顺序读取/system/lib64/libandroid.so、/system/lib64/libandroid_runtime.so，各最多524288字节，以32768块读取，包含上限内不足一块的尾部；再依次stat
    # /data/app-lib、/data/app、/data/system、/sdcard/Android、/sdcard；成功项追加路径原字节（无NUL）+ LE64
    # st_ino；前三路径再追加16字节原始stat.st_atim={LE64 sec,LE64
    # nsec}，后两路径不加时间；最终uint64摘要转十进制；任一库有读入字节且任一五路径stat成功才采用此摘要；库文件采集全部无数据走原SO0xdeadc0de，库有数据但五路径stat均失败保留0xdeadbeef；完整输入已按fixture独立重建、逐字节等于内存观察，并由官方XXH64实现复算一致；只改512KiB上限后的字节不影响摘要。
    field_175: str = Field(description='系统库前缀与五路径stat元数据的XXH64/失败标记')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：当前已出现键2=ro.boot.verifiedbootstate、3=ro.boot.flash.locked、4=ro.boot.veritymode；__system_property_get结果非空才写字符串；当前输入未显式提供的其他品牌属性不填成默认。
    field_176: BootProperties = Field(
        description='启动校验属性文本对象',
        
    )

    # 来源：Settings.Global.getString(ContentResolver,"boot_count")
    # 规则：Settings.Global.getString(ContentResolver,"boot_count")原文；不是本SDK启动次数或CPU核心数。
    field_195: str = Field(description='系统boot_count设置文本')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原31b760只读open当前SDK已保存的自身APK路径，再fstatat(fd,"",out,AT_EMPTY_PATH=0x1000)；ARM64
    # stat偏移24、28各读4字节st_uid/st_gid，以uint32解释后十进制冒号拼接，cache4295→199；真机128字节stat给1000:1000，App进程UID为10241，两者不同；独立uid12345/gid23456控制分别只改对应项；0xffffffff/0x80000001真实输出4294967295:2147483649；读观察器修正空路径AT_EMPTY_PATH应取fd_path后，原31c304/31c0e8对偏移24/28的读取也已捕获；输出模型FileOwner(uid,gid)，序列化仍uid:gid；旧profile最初值曾由report反推的历史来源保留。
    field_199: str = Field(description='自身APK属主uid/gid')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原31c620只读open与199同一自身APK路径；先清零1024字节，再fgetxattr(fd,"security.selinux",buf,1024)，返回正数时按C字符串复制，随后缓存按isspace裁两端；cache4296→200；23真机实参name、fd、容量、真实返回28字节（含系统提供NUL）及结果u:object_r:apk_data_file:s0绑定；不是把ls
    # -Z整行当原API数据；内嵌NUL对照只保留NUL前缀；空属性对照得到空缓存，最终不提交200；API失败的错误分类仍以实际返回/errno采集，不从字段缺失猜errno；旧profile最初值曾由report反推的历史来源保留。
    field_200: str = Field(description='自身APK的security.selinux扩展属性')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：当前APK的com/shopee/shpssdk/wvvvuwwu.wvvvuuwu:I=456、wvvvuvvv.wuvvuvvv:I=12、wvvvuvww.wvvvvuuw:I=18均为static
    # final int；原SO按此顺序经JNI读取并以_拼接缓存4303，最终207=456_12_18；JNI实际返回、DEX定义及报告相互对应；三个数不是手机硬件参数；不猜456/12/18更高层业务含义。
    field_207: str = Field(description='三个DEX静态整数的拼接')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：Settings.Global逐项getString读取adb_enabled、adb_wifi_enabled、development_settings_enabled、auto_time_zone、bluetooth_on、cell_on、wifi_on；非null值写入同名JSON成员，字符串保留。
    field_209: GlobalSettingStates = Field(
        description='Global设置字符串对象',
        
    )

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：Settings.Secure逐项getString读取flashlight_available、lockscreen.disabled、permission_revocation_first_enabled_timestamp_ms、first_boot_time；非null才写入JSON。
    field_210: SecureSettingStates = Field(
        description='Secure设置字符串对象',
        
    )

    # 来源：Settings.System.getString(contentResolver,"font_scale")
    # 规则：Settings.System.getString(contentResolver,"font_scale")→非null字符串写同名成员。
    field_211: str = Field(description='System字体缩放设置字符串对象')

    # 来源：/proc/self/<；/proc/self/mountinfo；/proc；/proc/sys
    # 规则：status/maps/mountinfo：对/proc/self/<成员> stat，成功取st_dev并按Linux
    # dev_t展开为major:minor；major=((dev>>8)&0xfff)|((dev>>32)&0xfffff000)，minor=(dev&0xff)|((dev>>12)&0xffffff00)；是设备号，不是uid:gid；dev=0xe2a→14:42，高位dev=0x1000002345678012→268437376:36984338；stat失败省略对应成员；proc成员从/proc/self/mountinfo中包含"/
    # /proc"的行用格式%*d %*d %d:%d %*s取第三列；/ /proc/sys也命中，不能按精确mountpoint等于/proc重写；未匹配为-1:-1。
    field_212: ProcMetadata = Field(
        description='proc文件的设备号与proc挂载条目设备号',
        
    )

    # 来源：/proc/self/attr/prev
    # 规则：原31d3f4经574368(mode0)→5735a8只读/proc/self/attr/prev，用fgets(buf,4095)；读取块最多4094字节，先按首个NUL取C字符串；收集器取第一个读块，不跳过空首行到后续行；原getter保留行首/行末空白和LF；进入373a80缓存写入后调用193268，先19338c裁尾再193290裁头，逐unsigned
    # byte调用原PLT178d90=isspace；空结果不提交；23真机捕获fgets完成后4095字节零初始化目标缓冲区，C字符串u:r:init:s0与cache4320及后续224一致；该缓冲区的零尾不是内核read实际返回内容；LF、CRLF、NUL、内部空格、VT/FF、其他控制字节、首行空及空文件均有原SO对照；旧profile最初值曾由report反推的历史来源保留。
    field_224: str = Field(description='App进程attr/prev首个读取块及缓存裁剪结果')

    # 来源：/proc/self/exe
    # 规则：原SO 0x31f9a0→getauxval(31=AT_EXECFN)，非NULL时按C字符串缓存，NULL为空而最终未提交；此前只补/proc/self/exe
    # readlink是错误接口，不能由readlink存在声称226来源已补齐。
    field_226: str = Field(description='auxv的AT_EXECFN字符串')

    # 来源：/system/lib64/libc.so
    # 规则：缓存命中读取原偏好键；缓存缺失时读取/system/lib64/libc.so，只把完整8192字节块按顺序送入CRC32（初始seed为0），忽略末尾不足8192字节。把最终uint32
    # CRC32转成十进制ASCII，再MD5得到小写hex文本。不是逐块MD5，也不是整个文件直接MD5。
    field_228: str = Field(description='系统文件完整8KB块CRC32十进制文本的MD5')

    # 来源：/system/framework/arm64/boot-framework.oat
    # 规则：缓存命中读取原偏好键；缓存缺失时读取/system/framework/arm64/boot-framework.oat，只把完整8192字节块按顺序送入CRC32（初始seed为0），忽略末尾不足8192字节。把最终uint32
    # CRC32转成十进制ASCII，再MD5得到小写hex文本。
    field_229: str = Field(description='系统文件完整8KB块CRC32十进制文本的MD5')

    # 来源：/proc/version
    # 规则：原2cdf00清零390字节utsname并调用uname；返回0才复制machine/release/version三个SSO；当前ARM64
    # ABI每成员65字节；本字段取偏移260的machine，以首NUL结束，经过缓存isspace裁两端，cache4326→report230；23在原调用返回RVA2cdf7c捕获完整390字节结构并独立读该成员；三组只改machine/release/version的输入使对应编号精确变化，不互相串列；来源是原uname返回，不从getprop或/proc/version字符串推断；失败不复制SSO为原指令CBNZ分支；未冒称所有内核/ABI行为等价；旧profile最初值曾由report反推的历史来源保留。
    field_230: str = Field(description='内核系统架构标识（uname.machine）')

    # 来源：/data/dalvik-cache；/data/dalvik-cache/arm
    # 规则：new_id = lowercase_hex(uint64字段175值) + "-" +
    # lowercase_hex(第二摘要)；第二摘要候选按/sdcard、/sdcard/Android、/data/dalvik-cache、/data/dalvik-cache/arm的顺序stat；无候选则第二值固定1；顺序反转/相同秒/阈值两侧的路径选择与两段输入均已观察并独立复算；at、vi初始化为字符串"0"：175成功采集目录metadata时，前三路径任意atime秒
    # >=1325347201则at="1"；五路径任意inode >=50001则vi="1"。
    field_236: FilesystemIdentity = Field(
        description='系统文件/目录元数据派生的new_id与at/vi阈值标志',
    )

    # 来源：/proc/version
    # 规则：原2cdf00清零390字节utsname并调用uname；返回0才复制machine/release/version三个SSO；当前ARM64
    # ABI每成员65字节；本字段取偏移130的release，以首NUL结束，经过缓存isspace裁两端，cache4348→report252；23在原调用返回RVA2cdf7c捕获完整390字节结构并独立读该成员；三组只改machine/release/version的输入使对应编号精确变化，不互相串列；来源是原uname返回，不从getprop或/proc/version字符串推断；失败不复制SSO为原指令CBNZ分支；未冒称所有内核/ABI行为等价；旧profile最初值曾由report反推的历史来源保留。
    field_252: str = Field(description='Linux内核发行版本串（uname.release）')

    # 来源：/proc/version
    # 规则：原2cdf00清零390字节utsname并调用uname；返回0才复制machine/release/version三个SSO；当前ARM64
    # ABI每成员65字节；本字段取偏移195的version，以首NUL结束，经过缓存isspace裁两端，cache4349→report253；23在原调用返回RVA2cdf7c捕获完整390字节结构并独立读该成员；三组只改machine/release/version的输入使对应编号精确变化，不互相串列；来源是原uname返回，不从getprop或/proc/version字符串推断；失败不复制SSO为原指令CBNZ分支；未冒称所有内核/ABI行为等价；旧profile最初值曾由report反推的历史来源保留。
    field_253: str = Field(description='Linux内核编译版本详情串（uname.version）')

    # 来源：MediaStore.getVersion(Context)
    # 规则：MediaStore.getVersion(Context)返回字符串原样提交；它由系统媒体Provider维护，本SO不以Android ID或UUID计算。
    field_281: str = Field(description='MediaStore数据库版本标识')

    # 来源：/proc/self/mountinfo
    # 规则：原5f67e0经57430c/574368读取/proc/self/mountinfo，不验证mountinfo列数、文件系统种类或关键字；首行预读后直接处理；后续循环只处理LF完成行，所以单行无LF仍保留，多行无LF末行丢弃；跳过长度0的行；空格和CR均不是空行，CRLF的CR保留；按原顺序保留重复项；189f80以pos=0/count=80从std::string截取前min(字节长度,80)字节；非空计数0..200共201项；open失败字段不提交；成功但空文件/仅空行输出[]；原SO直接序列化截断字节，切断UTF-8字符时可生成非UTF8的292文本，不能把替换字符作为原值；15组本阶段新native输出中，13组mount及2组独立mask
    # setter对照；最长原行未被采集器截断；这不是从报告补造原行，也不是完整文件syscall字节捕获。
    field_292: list[str] = Field(
        description='mountinfo行前80字节列表；每项保留截断原行，不补未采集的mountinfo列',
    )

    # 来源：/proc/self/fd；/system/framework/framework.jar；/proc/self/fdinfo/<fd>；/proc/self/mountinfo
    # 规则：0x335d50枚举/proc/self/fd，readlink目标恰为/system/framework/framework.jar才选取fd；/proc/self/fdinfo/<fd>的mnt_id行给第二项文本；另读/proc/self/mountinfo，首项按数字解析后匹配该ID才第一项1，否则0；并非读取成功/errno/可写位；相同ID而不同挂载点、root或ext4/tmpfs仍1；只把该ID放父ID列为0；前缀1402950不匹配140295，带前导0的0140295匹配，只有140295的短行也匹配，不验证整行mountinfo语法；布尔从VM+0x4c9
    # byte转入+0x4cc int，再与mnt_id逗号拼接；无匹配framework.jar描述符则不提交，缺mnt_id保持空串。
    field_295: str = Field(description='framework.jar描述符的挂载ID及mountinfo匹配')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：0x19b68c读取解密后RVA0x7a1800="59"与0x7a1804="40"，分别按base10解析，返回100*59+40=5940；0x6a0b2c
    # uint32转文本，经初始化command4405写入309；不是来自设备哈希或随机数；其作为编码salt时mask=(7-19*5940)&255=43；业务版本名不另猜。
    field_309: str = Field(description='原SO两段十进制常量组成的编号')

    # 来源：AccessibilityManager.isEnabled()
    # 规则：AccessibilityManager.isEnabled()和isTouchExplorationEnabled()各转0/1，以逗号连接。
    field_310: str = Field(description='AccessibilityManager.isEnabled()和isTouchExplorationEnabled()各转0/1，以逗号连接')

    # 来源：/system/build.prop；stat("/system/build.prop")
    # 规则：stat("/system/build.prop")成功后，按inode、完整mode、uid、gid、size、atime秒、ctime秒、mtime秒顺序，逐项转十进制并用七个逗号连接，无尾逗号；ARM64成员偏移8/16/24/28/48/72/104/88，读取宽度8/4/4/4/8/8/8/8；inode为uint64；mode/uid/gid为uint32；size/三个秒为int64；原SO0x6a0c48是uint64转换，0x6a082c是有符号64转换；旧观察器int标签不表示int32；超过4GB的size=4294967311、负size=-7、秒2147483648/4294967303/4294967295以及uid=2147483665/gid=4294967295均保持完整，未截成32bit；纳秒与时区不在这个元组中；缓存command4416→最终key320；该次stat失败则不提交320/321；这些D成员来自已捕获报告的算法解释，未伪称另抓到了同次raw
    # stat。
    field_320: BuildPropStat = Field(
        description='build.prop的八项stat元数据十进制元组',
    )

    # 来源：/system/build.prop
    # 规则：再次stat("/system/build.prop")成功后，依次取st_ino(uint64)、st_mode(完整mode)、st_uid、st_gid、st_size、st_atim.tv_sec、st_ctim.tv_sec、st_mtim.tv_sec；八项各转十进制，前七项后接逗号；第八项后直接接字段6的32字符摘要，无额外逗号/空格/LF；对全部ASCII再MD5→lowercase
    # hex；ARM64原始成员偏移依次8/16/24/28/48/72/104/88；观测到原SO确实逐项读取；注意顺序atime、ctime、mtime；字段6有自己的较早采集时刻，本算法拼接的是已有字段6摘要；不能擅自假设两次stat完全相同；该次stat失败不提交321；纳秒/时区可通过字段6间接影响321，但不作为这八个直接成员。
    field_321: str = Field(description='build.prop八个stat成员与字段6摘要拼接的MD5')

    # 来源：/dev/binder；ioctl(fd,0xc0046209=BINDER_VERSION,&binder_version)
    # 规则：原SO helper RVA0x5eb23c：open("/dev/binder",0x80802=O_RDWR|O_NONBLOCK|O_CLOEXEC) →
    # ioctl(fd,0xc0046209=BINDER_VERSION,&binder_version) → int32 protocol_version →
    # 十进制文本，最后close；打开失败或ioctl失败返回-1。
    field_336: str = Field(description='Binder驱动协议版本')

    # 来源：/system/bin/am；/system/bin；/system/xbin
    # 规则：原SO
    # pipe2/fork/execve(/system/bin/am,[am,get-config],PATH=/system/bin:/system/xbin)；报告为SO处理状态码+逗号+stdout，第一项不是子进程exit
    # code：wait退出7或信号9仍为0；read失败当前路径仍0空串，poll失败后仍会读取；stdout保留内部换行/前导空格，末尾空格/tab/CR/LF被裁；未泛化未测Unicode空白；独立POSIX响应夹具只用于父进程路径，未启动实际child、am或shell，未称真机同次wait状态已捕获。
    field_337: str = Field(description='am get-config的SO处理码及stdout')

    # 来源：__system_property_get("ro.build.product")
    # 规则：原SO经__system_property_get("ro.build.product")读取原字符串后提交。
    field_8192: str = Field(description='原生系统属性 ro.build.product')

    # 来源：__system_property_get("ro.build.id")
    # 规则：原SO经__system_property_get("ro.build.id")读取原字符串后提交。
    field_8193: str = Field(description='原生系统属性 ro.build.id')

    # 来源：__system_property_get("ro.build.version.incremental")。
    # 规则：原生属性文本原样提交，不做布尔或版本数字归一化。
    field_8194: str = Field(description='原生属性 ro.build.version.incremental')

    # 来源：__system_property_get("ro.build.type")
    # 规则：原SO经__system_property_get("ro.build.type")读取原字符串后提交。
    field_8195: str = Field(description='原生系统属性 ro.build.type')

    # 来源：__system_property_get("ro.crypto.state")
    # 规则：原SO经__system_property_get("ro.crypto.state")读取原字符串后提交。
    field_8205: str = Field(description='原生系统属性 ro.crypto.state')

    # 来源：__system_property_get("ro.build.user")
    # 规则：原SO经__system_property_get("ro.build.user")读取原字符串后提交。
    field_8267: str = Field(description='原生系统属性 ro.build.user')

    # 来源：__system_property_get("ro.build.host")
    # 规则：原SO经__system_property_get("ro.build.host")读取原字符串后提交。
    field_8268: str = Field(description='原生系统属性 ro.build.host')

    # 来源：__system_property_get("ro.build.flavor")
    # 规则：原SO经__system_property_get("ro.build.flavor")读取原字符串后提交。
    field_8269: str = Field(description='原生系统属性 ro.build.flavor')

    # 来源：__system_property_get("dalvik.vm.isa.arm64.features")
    # 规则：原SO经__system_property_get("dalvik.vm.isa.arm64.features")读取原字符串后提交。
    field_8284: str = Field(description='原生系统属性 dalvik.vm.isa.arm64.features')

    # 来源：__system_property_get("dalvik.vm.isa.arm.features")
    # 规则：原SO经__system_property_get("dalvik.vm.isa.arm.features")读取原字符串后提交。
    field_8285: str = Field(description='原生系统属性 dalvik.vm.isa.arm.features')

    # 来源：__system_property_get("dalvik.vm.isa.arm64.variant")
    # 规则：原SO经__system_property_get("dalvik.vm.isa.arm64.variant")读取原字符串后提交。
    field_8286: str = Field(description='原生系统属性 dalvik.vm.isa.arm64.variant')

    # 来源：__system_property_get("dalvik.vm.isa.arm.variant")
    # 规则：原SO经__system_property_get("dalvik.vm.isa.arm.variant")读取原字符串后提交。
    field_8287: str = Field(description='原生系统属性 dalvik.vm.isa.arm.variant')

    # 来源：__system_property_get(gsm.current.phone-type)
    # 规则：__system_property_get(gsm.current.phone-type)。
    field_8295: str = Field(description='原生系统属性 gsm.current.phone-type')

    # 来源：__system_property_get("ro.boot.bootdevice")
    # 规则：原SO经__system_property_get("ro.boot.bootdevice")读取原字符串后提交。
    field_8296: str = Field(description='原生系统属性 ro.boot.bootdevice')

    # 来源：__system_property_get("ro.boot.boot_devices")
    # 规则：原SO经__system_property_get("ro.boot.boot_devices")读取原字符串后提交。
    field_8297: str = Field(description='原生系统属性 ro.boot.boot_devices')

    # 来源：__system_property_get("ro.bootmode")
    # 规则：原SO经__system_property_get("ro.bootmode")读取原字符串后提交。
    field_8298: str = Field(description='原生系统属性 ro.bootmode')

    # 来源：__system_property_get("ro.soc.manufacturer")
    # 规则：原SO经__system_property_get("ro.soc.manufacturer")读取原字符串后提交。
    field_8322: str = Field(description='原生系统属性 ro.soc.manufacturer')

    # 来源：__system_property_get("ro.soc.model")
    # 规则：原SO经__system_property_get("ro.soc.model")读取原字符串后提交。
    field_8323: str = Field(description='原生系统属性 ro.soc.model')

    # 来源：__system_property_get(ro.product.first_api_level)
    # 规则：__system_property_get(ro.product.first_api_level)。
    field_8350: str = Field(description='原生系统属性 ro.product.first_api_level')

    # 来源：__system_property_get(ro.vendor.api_level)
    # 规则：__system_property_get(ro.vendor.api_level)。
    field_8352: str = Field(description='原生系统属性 ro.vendor.api_level')

    # 来源：__system_property_get(ro.board.api_level)
    # 规则：__system_property_get(ro.board.api_level)。
    field_8353: str = Field(description='原生系统属性 ro.board.api_level')
