"""风险/环境检查、权限探测和相关状态。 字段定义与来源注释随模块保存。"""

from pydantic import BaseModel, Field

from service.models.app.device.report.report_common import ReportObject


class MagiskChecks(BaseModel):
    """原生0x380518的属性与JIT映射统计；不是是否安装Magisk的总布尔。"""
    selinux: str = Field(
        
        description='ro.build.selinux：空串或单字符0转0，其余非空文本转1',
    )
    jci: str = Field(
        
        description='/memfd:且含jit-cache的不同inode数，按private,shared分别统计；inode0也计入',
    )
    jcc: str = Field( description='jit-cache私有/共享映射记录总数')
    jce: str = Field( description='jit-cache映射中带执行权限的记录数')
    jzci: str = Field(
        
        description='jit-zygote-cache的不同inode数，按private,shared分别统计',
    )
    jzcc: str = Field( description='jit-zygote-cache映射记录总数')
    jzce: str = Field( description='jit-zygote-cache映射中带执行权限的记录数')


class FridaChecks(BaseModel):
    """原生maps/fd两个助手的检测结果；布尔值保留JSON bool类型。"""
    # 私有maps路径匹配frida-agent、frida-gadget、re.frida.serve，
    # 或fd符号链接目标匹配re.frida.server，可使此结果为true。
    # 单纯记录/data/local/tmp/路径不等于fridaRunning=true。
    fridaRunning: bool = Field( description='原生0x38301c→0x553bd0合并maps/fd检测布尔')


class RiskChecks(BaseModel):
    """41：各子collector的结果对象；不计算统一风险分或全对象哈希。

    只保留两机都有的N7、magisk、frida、injectso；未提交的子项不补出。
    默认值仅对应当前Pixel 6/ROM样本，injectso的安装目录分组必须实际填写。
    """
    N7: str = Field(
        
        description='uname -a样式原始输出；不是SDK固定常量',
    )
    magisk: MagiskChecks = Field( description='属性及JIT映射统计子项')
    frida: FridaChecks = Field( description='maps/fd检测子项')
    # 来源：原0x3833a4读取private maps、callback23及配置的包名/文件名表。
    # 按既定路径分类和过滤，应用组去重且保留输入顺序，每组最多10项；
    # unknown组有不同的排除及数量规则。组名不是包名常量，也不能据库名判定恶意注入。
    injectso: dict[str, list[str]] = Field(description='实际安装目录分组名→过滤后的库/代码文件名列表')


class RuntimeCheckFlags(ReportObject):
    cf: int = Field( description='随机SDK类名FindClass的返回/异常条件结果')
    or_value: int = Field( alias='or', description='uname.release包含精确小写unidbg子串时为1')


class PathCheckStates(ReportObject):
    dc: str = Field( description='41条既定设备路径access(F_OK)的按位结果')
    sf: str = Field( description='access /sys/fs/selinux的0/1文本，不是getenforce')


class RiskFields(BaseModel):
    """风险/环境检查、权限探测和相关状态。"""
    # 条件字段：两台均未提交，未采集时None，不补历史诊断值。
    # 来源：与70同一native SO筛选结果，命中完整库名/路径后排序去重，以逗号连接。
    field_110: str | None = Field(default=None, description='按配置名称匹配的完整库名列表文本；两台均未提交')

    # 来源：各子collector实际失败时记录的条件性错误成员，序列化成JSON文本。
    field_125: str | None = Field(default=None, description='条件性采集错误诊断JSON文本；两台均未提交')

    # 来源：原生命令echo $LD_PRELOAD的stdout，裁去末尾LF；不能用宿主机环境变量替代。
    field_184: str | None = Field(default=None, description='LD_PRELOAD命令输出文本；两台均未提交')

    # 来源待补证：历史模拟中见Throwable.getStackTrace适配引入的宿主堆栈；
    # 真机上游和触发条件未补证，保留协议文本入口，不把宿主堆栈当Android值。
    field_278: str | None = Field(default=None, description='异常堆栈诊断文本；两台均未提交，真机上游及条件待补证')

    # 原SO对指定路径调用access(path,F_OK=0)，任一成功为字符串true，全失败为false；17个不同路径为["/sbin/su", "/system/lib64/libzygisk.so", "/vendor/bin/su", "/system/sbin/su", "/system/bin/su", "/system/xbin/su", "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su", "/system/bin/.ext/su", "/system/bin/failsafe/su", "/system/sd/xbin/su", "/su/xbin/su", "/su/bin/su", "/magisk/.core/bin/su", "/system/usr/we-need-root/su", "/su"]；只增加无关路径/diag/su仍为false；检测的是路径可见性，没有读取文件内容、判断可执行权限或执行su；true不能直接等同于实际获得root权限；补充此前遗漏的PATH分支：0x319ab8读取getenv("PATH")到1024字节缓冲区，以冒号拆目录并追加/su，仍以faccessat mode0(F_OK)查存在性；因此17条固定路径并非全部候选；内部包装参数1/4不是Linux access的X_OK/R_OK，实际系统调用mode0已观察。
    field_22: str = Field(description='su/zygisk固定路径与PATH查找布尔串')

    # 已验证20条路径中的任一access(F_OK)成功均令25为true，路径完整表=["/system/lib/libxposed_art.so", "/system/lib64/libxposed_art.so", "/system/xposed.prop", "/cache/recovery/xposed.zip", "/system/framework/XposedBridge.jar", "/system/bin/app_process64_xposed", "/system/bin/app_process32_xposed", "/magisk/xposed/system/lib/libsigchain.so", "/magisk/xposed/system/lib/libart.so", "/magisk/xposed/system/lib/libart-disassembler.so", "/magisk/xposed/system/lib/libart-compiler.so", "/system/bin/app_process32_orig", "/system/bin/app_process64_orig", "/system/lib/libmemtrack_real.so", "/system/lib64/libmemtrack_real.so", "/system/lib/libriru_edxp.so", "/system/lib64/libriru_edxp.so", "/system/lib/libwhale.edxp.so", "/system/lib64/libwhale.edxp.so", "/system/framework/edxp.jar"]；补全0x385c9c的maps分支：扫描缓存私有映射vector+0x108的path，以大小写敏感子串匹配/data/misc/edxp、io.va.exposed、XposedBridge.jar、libriru_lspd.so；任一命中写xposed_charact_files，最终通用非空结果转true；四项各自独立带前后缀路径均true，XPOSEDBRIDGE.JAR反例false；结合此前20个固定路径one-hot，当前路径/私有maps两条链均已确认；普通共享/私有容器的重复加载问题按JIT条目单列，不把模拟输入当真机maps。
    field_25: str = Field(description='Xposed固定路径及私有maps子串布尔串')

    # 0x385b08的call_once任务0x3a37a0先调用0x2b0bd4；本SO后者仅mov w0,#183;ret；183命中架构提前返回，未进入后续路径表扫描，空结果转false；这里183来自版本指令常量，不读取uname或/proc/self/exe；修改环境不能越过这一分支；122槽路径表末槽为空，不能把它误称122个已执行探针。
    field_30: str = Field(description='ARM64架构短路的模拟器路径检查')

    # 原SO0x2b7ac4 getuid()→uint32；lsr w8,w0,#5后与0xc34比较，条件为(w0>>5)>3124，等价UID>=100000；UID0/1000/99999均false，100000/110241均true；不是uid==0，也不是root授权成功；静态指令见。
    field_31: str = Field(description='UID达到Android次级用户范围的布尔串')

    # 原SO collector 0x37df78调用android.os.Debug.isDebuggerConnected()，结果转true/false；正式模拟入口的默认false来自AbstractJni实现，不能把它当作设备实际检测证据。
    field_32: str = Field(description='当前进程Java调试器连接状态')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：各子collector结果按既定JSON键合并；41.N7为uname命令原输出，magisk/frida/dobbyhook/injectso/N11按各叶项已钉死的接口与条件，保留缺失键及动态包名分组；没有统一的风险评分或全对象哈希；153是linker收集门控/名称vector状态，不等于41所有子项。
    field_41: RiskChecks = Field(description='原生风险子收集结果对象')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：0x38a4dc读取callback23 CmdGetNativeLibraries列出的应用SO名字及缓存private
    # maps的路径，作大小写敏感子串匹配；实际默认原生表12项=["libappcloner.so", "libsandhook.so", "libsandhook-native.so",
    # "libAKCompat.so", "libAK.so", "libepic.so", "libexp824.so", "libriru_lspd.so", "libpine.so",
    # "libepic64.so", "libexp82464.so",
    # "libblackbox.so"]；任一命中使收集结果非空→true，否则false；保留原目录清单、只追加一个名字的14种正例均通过；普通库和全大写LIBEPIC.SO不命中，带前后缀的libepic.so命中；完整性补充：私有maps路径含libriru_lspd.so时即使callback23未改也70=true，并把完整命中路径写110；反例共享maps中的libepic.so不命中。
    field_70: str = Field(description='应用SO清单及私有maps特征匹配布尔串')

    # 来源：popen("ls ","rb")
    # 规则：原SO popen("ls
    # ","rb")，原样读取stdout，包含小写fstab.titan时true；ordinary换行→false，fstab.titan换行及prefix-fstab.titan-suffix换行→true；不能把它命名成纯SDK_INT/ROM布尔。
    field_73: str = Field(description='ls命令stdout的fstab.titan子串命中')

    # 来源：/data/user/0/com.shopee.id/cache；/data/user/0
    # 规则：原SO 0x37c580调用Context.getCacheDir()，拼接/../..再new
    # File(path).canRead()，结果转布尔串；该样本cacheDir为/data/user/0/com.shopee.id/cache，路径落到/data/user/0；只对该逻辑路径返回false/true，字段分别false/true。
    field_74: str = Field(description='应用数据目录上两级的Java可读性')

    # 来源：Context.getApplicationInfo()
    # 规则：Context.getApplicationInfo().flags → (flags >> 1) & 1；原SO 0x2ce5b0 ubfx w19,w19,#1,#1。
    field_75: str = Field(description='应用自身是否开启可调试标记（ApplicationInfo.FLAG_DEBUGGABLE）')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：uuwwvwwuu.uvuwwuwuv(Integer)提交Boolean(value!=null &&
    # value>0)到4173；参数来自vwwuuwvww模拟定位状态机：0=NONE，1=ALLOW_MOCK_LOCATION，2=LocationManager last-known，3=Fused
    # last-known，4=LocationManager更新，5=Fused更新；后四种的触发依据Location.isFromMockProvider()，老SDK还检查Secure.mock_location。
    field_77: str = Field(description='模拟定位状态是否为正')

    # 来源：/data/local/tmp/minicap；/data/local/tmp/minicap.so；access("/data/local/tmp/minicap",F_OK=0)；access("/data/local/tmp/minicap.so",0)
    # 规则：access("/data/local/tmp/minicap",F_OK=0)成功置1，access("/data/local/tmp/minicap.so",0)成功置2，按位或转十进制；路径存在不表示进程正在运行。
    field_108: str = Field(description='minicap两个路径的F_OK位掩码')

    # 来源：/data/local/tmp
    # 规则：原2c4d60以opendir读取/data/local/tmp，按readdir原顺序排除名称.、..及d_type=4(DT_DIR)，其他类型均可；累计5项立即停止；不排序、不按可疑名字过滤、不stat跟随symlink；最终109为带换行缩进JSON数组，D为空数组。
    field_109: str = Field(description='临时目录前五个非目录项')

    # 来源：/proc/mounts
    # 规则：已测/proc/mounts含小写magisk的行进入magisk_charact_files，overlay/system_root只产生附加元数据；随后主调度器0x45f8f0→0x3b3a7c按实际CString
    # magisk_charact_files查询JSON成员是否存在：不存在时清空候选SSO，存在时保留，再由0x43da88按SSO是否为空写cache
    # command4207的false/true，最终root111；不是把整个magisk对象非空、selinux=1或任意JIT计数非零都当true；特征成员由原生真实采集产生，未把键名直接注入缓存。
    field_111: str = Field(description='Magisk特征键存在性的最终布尔串')

    # 来源：/data/local/tmp/；/data/local/tmp；/proc/self/task
    # 规则：当前0x38301c→0x553bd0合并maps助手0x553784与fd助手0x553144的布尔；私有maps路径大小写敏感含frida-agent、frida-gadget、re.frida.serve任一使true；/data/local/tmp/路径只记frida_charact_files，不使true；fd分支必须lstat为S_IFLNK，再readlink；目标含re.frida.server使true并记named_pipe，含linjector只记named_pipe而false；普通/data/local/tmp目标还要求(mode&0700)==0300才记named_pipe，仍false；REG0600伪目标被类型检查拒绝；symlink0600的普通临时路径不记录；七组fd及临时路径maps对照已确认；最终JSON的fridaRunning和root112一致；不能把非空named_pipe/特征列表误当true；相邻/proc/self/task、gum-js-loop/gmain字符串没有当前入口实际调用证据，不将它们列为已执行规则。
    field_112: str = Field(description='当前原生Frida maps/FD检查布尔串')

    # 来源：/proc/net/tcp
    # 规则：0x37e23c读取/proc/net/tcp并匹配local_address端口；实际unordered_map初始化表={"23946": "AndroidServerPort", "27042":
    # "FridaPort", "5037": "ADBPort", "9555":
    # "GDBPort"}；本地27042、23946、5037、9555分别true并在41.debugtestinfo保留标签及十进制端口；只把27042放remote_address而本地27043时false；01/0A/06三种状态正例，不能将规则改成只认LISTEN；5554/5555/5038/5039及27043为未命中反例。
    field_113: str = Field(description='proc TCP本地端口匹配')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：自身ApplicationInfo.metaData.keySet().toArray()交给native扫描；精确、区分大小写匹配BugXposed时为1；不是metadata非空就为1。
    field_115: str = Field(description='manifest metadata中的BugXposed精确键')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：启动已认证云缓存checkClasses→配置对象+0x138（4ccddc）→按原顺序复制配置名单；7个原生补充类若不在名单中才依次追加，配置自身重复项保留；原函数2c686c逐名处理：含ASCII点号跳过；斜杠名原样传JNI
    # FindClass（2c69ac），ExceptionCheck（2c69c0）；有异常则ExceptionClear（2c6944）后继续，成功非零引用且无异常才复制原类名入结果；JSON数组→cache
    # command4216→65535报告key120；没有MD5/SHA等hash；空结果仍提交[]。
    field_120: str = Field(description='敏感类JNI可见性数组；配置与原生补充名单')

    # 来源：/data/local/tmp/lp_utils
    # 规则：原收集器枚举已认证云配置checkDirs及本版本原生fallback路径，以access(F_OK)判断；另外两个/data/local/tmp/lp_utils与xposed按配置顺序返回；换成仅两条配置路径后，只存在的/diag/source18/present进入，absent不进入；不是固定空列表；原配置32项、原生fallback和实际access路径另见原trace，替换只用于检查，不改写输出名称。
    field_121: str = Field(description='配置路径存在性命中列表')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：已认证云配置checkPermissions逐名组成android.permission.<name>，经Context.checkSelfPermission返回0才收进结果；输出保留未加前缀的配置名；仅授予该权限→[READ_PHONE_STATE]；不是权限位掩码97的复制。
    field_122: str = Field(description='配置中已授权的Android权限名称')

    # 来源：/data/data/<；/proc/self/fd/N
    # 规则：原wwvuuwwuu取cgroup生成的u0_a<uid-10000>前缀，执行ps，以第一个空格前文本严格等于该前缀筛行；取最后一个空格后包名且/data/data/<包名>存在，去重后>1返回true；不是只检查ps行是否包含uid文本；另wwuwuvwuu在SDK>=26且dataDir非空时写dataDir/sz_test，反射fd后readSymbolicLink(/proc/self/fd/N)；末个/开始的basename不等于/sz_test时true；相等时将完整路径中所有sz_test替换成..，File.canRead为true则true，否则false；无斜杠触发substring异常、文件/反射/读链接异常均false，错误文本独立放143；最终原wuwuvuvwv在003a..0058对两布尔做OR，true写command4238=true且4239=细节，false写4238=false；外层异常可不执行setter；四组合直接解释原DEX分支字节验证，不等于在宿主执行Android
    # API。
    field_142: str = Field(description='Java UID进程与dataDir文件链接异常组合检查')

    # 来源：PackageManager.getPackageInfo(pkg,0)
    # 规则：枚举已认证云配置checkApps，PackageManager.getPackageInfo(pkg,0)，不存在(NameNotFoundException)跳过；存在则读取PackageInfo/ApplicationInfo，用同一八列包记录格式输出；原配置com.android.xwkeyboard及me.twrp.twrpapp在D均不存在→[]；记录尾1是!(flags&1)，不是已安装状态的猜名。
    field_144: str = Field(description='配置应用名单中存在的包记录')

    # 来源：getenv("V_SO_PATH")；getenv("V_SO_PATH64")
    # 规则：原SO实际读取getenv("V_SO_PATH")及getenv("V_SO_PATH64")；任一非空时true，缺失或空串为false；V_SO_PATH非空时同时把文本放41.N8，V_SO_PATH64分支独立非空也为true；原先围绕uname/x86文本的变更均为反例。
    field_150: str = Field(description='虚拟化环境变量是否非空')

    # 来源：popen("echo $LD_PRELOAD","rb")
    # 规则：原SO 0x2b9694 popen("echo
    # $LD_PRELOAD","rb")，将每次fgets结果原样追加；worker先用0x17beb4检查empty，再用0x1a7cdc精确比较"\n"；布尔结果=stdout非空且stdout !=
    # "\n"；空串/单LF为false；库名+LF、空格+LF、TOKEN+LF、CRLF为true；没有trim所有空白。
    field_151: str = Field(description='LD_PRELOAD命令stdout是否非空且不等于单换行')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：0x4c7944→0x4c973c按SDK选择目标库/符号。0x2b0bdc先检查msync(page,page_size,1)==0、mincore返回0且vec[0]&1；不通过不读取入口指令。通过后检查首LE32的最高字节为0xd4且(word&0x1c)==0；匹配结果非空时最终为字符串true。SDK>27另用mprotect把首4字节所在页设为PROT_READ|PROT_EXEC，其返回值不参与这个入口谓词。此规则只描述指定入口的SVC模式，不扩展为完整ART/inline
    # Hook判断。
    field_152: str = Field(description='指定native函数入口SVC模式检测')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：继承阶段16已钉死的maxFunctionExecuteNums.linkerSoCheck字符串限额/SHA1(count_+功能名)缓存计数门控；SDK36启用后原5086a4从maps定位linker，原5058b0解析其ELF，5061a8实际查询__dl__ZL6solist、__dl__ZL6somain、__dl__ZL18g_soinfo_allocator、__dl__ZNK6soinfo12get_realpathEv、__dl__ZL4vdso；SDK36当前路径由50dab0初始化全局solist/somain/getter并探测next指针偏移；50d70c沿链取soinfo，509bf8调用真实getter并忽略空名称；38d42c检查context+200的名称vector是否非空；非空才转成64字节候选并调用3833a4，收集结果放41.N11，153=true；禁用门控或空链无名称为false，不是“发现Hook”布尔，也不是maps和linker的差集；next偏移64和256均由原SO自然发现；256分支中getter返回空名字的节点不进入vector；完整body前原collector实际工作：非空链→153=true及41.N11含com.diag.linker:[libDiag.so]；空链→false且无N11；有效链但配置缺项→false且不枚举。
    field_153: str = Field(description='linker门控后非空名称枚举的执行状态')

    # 来源：当前进程的libc environ。
    # 规则：逐项枚举NAME=VALUE，只取第一个等号之前的名称，按原顺序用逗号拼接；不同于157按配置名称逐个getenv。
    field_154: str = Field(description='libc environ中的名称列表')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：uvvvvuwuw.uwvwuwvuu：命中指定Ratel资产分支为3；命中外部white_dir/<包>分支为2；否则先提交0并bindService(com.virjar.ratel.ipc.register,com.virjar.ratel.manager)，连接回调再提交1；异常提交0。
    field_155: str = Field(description='Ratel资产/目录/绑定结果码')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：0x38c6e8固定加入ANDROID_BOOTLOGO，再取配置对象+0xf0的名称vector；它来自check_env_values数组，由0x4cbad8逐个取非空string并经0x4cdd48追加，不是check_env_keys或black_new_env_keys。逐名getenv；变量存在时原字符串进入JSON，空字符串保留，未定义变量省略，重复名称只有一个JSON成员。
    field_157: str = Field(description='固定与配置名称的getenv结果对象')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原2ca28c调用反射Class.forName(android.app.ActivityManagerNative)，getDeclaredMethod(getDefault)并invoke(null)，得到服务对象；54f6fc通过对象getClass及Class.getName取得名字，复制到第一输出SSO，原cache4257→report161；23真实class/method参数、服务对象句柄、Class.getName输出SSO和cache4257均捕获，服务对象句柄与后续asBinder调用接收者相同；无服务的显式模型控制使161/162都不提交；不是直接把这个字符串返回给native；JNI/反射异常分支不据类名猜测；旧profile最初值曾由report反推的历史来源保留。
    field_161: str = Field(description='ActivityManager服务对象运行时类名')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原2ca28c对前一步同一服务对象的运行时class反射getDeclaredMethod(asBinder)并invoke(service)，再对返回Binder对象调用getClass/getName；第二输出SSO进入cache4258→report162；23同一服务接收者、asBinder字面量、不同Binder接收者句柄及返回的android.os.BinderProxy完整SSO均已捕获；模拟器只建模这些接口和稳定对象关系，没有Binder驱动/transact/服务端IPC实现；这个边界不再等同于本字段来源未定位；旧profile最初值曾由report反推的历史来源保留。
    field_162: str = Field(description='同一ActivityManager服务的Binder对象类名')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原DEX异步app_process程序通过ServiceManager.activity的Binder，transact1598837584/token
    # LSPosed/模式2/包名/回调Binder取得服务，再以org.lsposed.lspd.service.ILSPApplicationService代码1/2/4读取typed
    # list，提取DTO第一个Parcel字符串并逗号连接；回退代码7读取Map键或String[]；另一接口前缀io.github.lsposed.lspd.service.ILSPApplicationService也有代码7回退；stdout须以success开头，成功理由放success####之后；不是通用su授权测试；启动先读SP键4262/4263并提交，然后清空缓存并调度异步；旧boolean
    # false→0，true且理由空→1，true且非空→2；新回调成功理由空→1，非空→2；0是默认/等待状态，执行异常或非success stdout不会当成成功结果。
    field_166: str = Field(description='LSPosed Binder查询的缓存/异步结果码')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原DEX uvuvwvwwu.uvuwwuwww分别用LocalSocket连接stfagent/stfservice；连接成功或异常文本包含Permission
    # denied视为命中；两者均未命中1，仅service2，仅agent4，均命中3；native callback46(CmdGetStfStatus)结果直接进入171。
    field_171: str = Field(description='STF抽象socket探测四状态码')

    # 来源：Settings.Global.getInt(contentResolver,airplane_mode_on,0)
    # 规则：Settings.Global.getInt(contentResolver,airplane_mode_on,0)!=0，转true/false字符串。
    field_178: str = Field(description='飞行模式布尔串')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：自身base.apk由0x2b09ec→0x2ef52c解析证书；inline上下文RVA0x822b30+0x44初始化0，0x25ba94实际写状态，0x3b0e68以LDAR读回；此值按实际解析路径定义，不擅自等同最高APK签名版本；原APK同时包含v2/v3等ID；将v2
    # ID改名、保留v3时仍2；同时改名v2/v3 ID但保留SigningBlock魔数时回退1，说明2表示已识别v2/v3解析路径，非最高版本编号或仅检查魔数；签名有效性未验证。
    field_181: str = Field(description='APK原生签名解析方式状态')

    # 来源：/proc/cpuinfo
    # 规则：0x5af5b0以com/shopee/shpssdk/加随机名字调用JNI FindClass，并检查pending
    # exception；实际APK的SDK类目录中没有该名字；按类不存在语义抛NoClassDefFoundError后cf=0；不是Android版本或架构位；0x5b2718调用getauxval(AT_HWCAP=16)，只枚举低32位，并按stage15-hwcap-names.json的fp..pacg名称表生成列表；没有识别出的能力时父函数写ha=1，有能力时ha省略；单独bit32仍ha=1，不能把任何非0值都当有效，也不能把省略当0；0x5b2f54读取/proc/cpuinfo，大小写敏感寻找含Features的行，按ASCII空格拆分特征；缺少/空的可用列表时父函数写hf=1，有列表时hf省略；prefixFeatures、FeaturesX和无冒号Features行均可通过；小写features不匹配，tab不会充当特征间的空格；恰50省略，去重后再计算。
    field_183: RuntimeCheckFlags = Field(
        description='类解析、CPU特征列表与内核标记检查',
        
    )

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原SO0x1943b0解析对应检查JSON，按字符串键injectso找到子对象，0x194780取该RapidJSON对象的size成员（不是数组里SO总数）；字段188：真机injectso有应用路径组与unknown两组，故2；字段189：D未出现dobbyhook→0；原始输入字符串、键参数与返回值已观察，不按数值外观定义状态枚举。
    field_188: str = Field(description='injectso子对象成员数量')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原SO0x1943b0解析对应检查JSON，按字符串键dobbyhook找到子对象，0x194780取该RapidJSON对象的size成员（不是数组里SO总数）；字段188：真机injectso有应用路径组与unknown两组，故2；字段189：D未出现dobbyhook→0；原始输入字符串、键参数与返回值已观察，不按数值外观定义状态枚举。
    field_189: str = Field(description='dobbyhook子对象成员数量')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：86须恰有两条非空记录，每条split逗号后恰5列；逐项比较第1..4列（忽略第0列cameraId），两项均非空且相等时置1<<(列号-1)；不满足格式返回0。
    field_190: str = Field(description='两路相机元数据相同列的4位掩码')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：整理后的非空输入设备名称在uvvuvvwwu(4233,fallback)配置中取indexOf首索引；未命中不置位；原DEX明确const-wide/16
    # 1→shl-long→or-long，不是int移位；有效位号index&63，bit63置位后按有符号64位十进制输出；index32=4294967296，index63=-9223372036854775808，index64回绕到bit0=1；随后command4287→report191；阶段21及更早说明中的Java
    # int/超32位未验证已纠正；原Java API线程未在宿主执行，边界以原DEX指令、Java17实际long运算及原SO接收高位/负值的三层证据区分。
    field_191: str = Field(description='输入设备名称命中配置的位图')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：uwuvvvwuv.vwuuwvwwv初始Long0，vuuvuvwvv(long)同步执行old|new，uvvuvvwvv()读回后command4288；来源包括vvwwuvwvv(context,true)：getRunningTasks(50)的非空topActivity包名，按StringBuilder.indexOf作子串去重，最多5个；在配置4134回退列表中找index后用Java
    # int的1<<index再并入long；安装应用收集wuwvuvuuu也向同一累积值OR，具体筛选见原DEX，不能把192当作当前任务数或纯布尔。
    field_192: str = Field(description='配置包名命中位图的进程内累积值')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原SO取得进程环境变量名称vector，与SDK当前比较列表VMOS_SYS_NUM、TANGBOX、VMOS_ROOT_DIR逐项作完整字符串相等匹配；命中位置0/1/2分别置1/2/4，OR后十进制文本；只看名称存在，不把变量文本解释成数值或要求它等于1。
    field_194: str = Field(description='虚拟化环境变量名称的位掩码')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：反射ActivityThread.currentActivityThread()、getDeclaredField("mInstrumentation")、setAccessible(true)、Field.get(thread)，再Object.getClass().getName()，输出该实际实例类型；当前虚拟实例是android.app.Instrumentation。
    field_204: str = Field(description='ActivityThread的Instrumentation运行时类名')

    # 来源：/sys/fs/selinux/load
    # 规则：0x31e6d4对/sys/fs/selinux/load执行stat（AArch64 newfstatat
    # flags0）；失败→false；成功后读结构偏移72的atime秒、80的atime纳秒、112的ctime纳秒，条件(atime_sec>2 OR
    # atime_nsec!=ctime_nsec)→true，否则false；九组atime/ctime/mtime独立变值以及缺文件反例均吻合；sec=2与3、相同/不同纳秒均验证；mtime、mode、uid、size不是该时间谓词输入；更正旧表“stat成功即true”的过度结论。
    field_225: str = Field(description='SELinux load节点stat时间条件布尔串')

    # 来源：/sys/bus/platform/drivers/intel_msic；/sys/bus/platform/drivers/vhci_hcd；/sys/bus/platform/drivers/restart-gpio；/sys/bus/platform/drivers/virtio-mmio；/sys/bus/platform/drivers/basic-mmio-gpio；/sys/bus/platform/drivers/pci-host-generic；/sys/bus/platform/drivers/vexpress-osc；/sys/bus/platform/drivers/efi-framebuffer；/sys/bus/platform/drivers/kgdboc；/sys/bus/platform/drivers/simple-framebuffer；/sys/bus/platform/drivers/xgene-rng；/sys/bus/platform/drivers/xgene-pmu；/sys/bus/platform/drivers/xgene-pcie；/sys/bus/platform/drivers/xgene-msi；/sys/bus/platform/drivers/xgene-mdio；/sys/bus/platform/drivers/xgene-gpio；/sys/bus/platform/drivers/xgene-enet；/sys/bus/platform/drivers/fw_cfg；/sys/module/virtio_snd；/sys/module/virtio_rng；/sys/module/virtio_pmem；/sys/module/virtio_pci；/sys/module/virtio_net；/sys/module/virtio_mmio；/sys/module/virtio_input；/sys/module/virtio_gpu；/sys/module/virt_wifi；/sys/module/goldfish_sync；/sys/module/goldfish_pipe；/sys/module/goldfish_battery；/sys/module/tpm_tis；/sys/module/serial8250；/sys/module/net_failover；/sys/module/vmw_vsock_virtio_transport_common；/sys/module/simple_framebuffer；/sys/module/fw_cfg；/sys/module/kgdboc；/sys/module/efi_pstore；/sys/fs/selinux；/sys/class/dmi/id/power
    # 规则：dc为左起0基41字符，按原SO固定顺序对每路径access(F_OK)成功写1、失败写0；路径序列=["sys/module/intel_idle",
    # "/sys/bus/platform/drivers/intel_msic", "/sys/bus/platform/drivers/vhci_hcd",
    # "/sys/bus/platform/drivers/restart-gpio", "/sys/bus/platform/drivers/virtio-mmio",
    # "/sys/bus/platform/drivers/basic-mmio-gpio", "/sys/bus/platform/drivers/pci-host-generic",
    # "/sys/bus/platform/drivers/vexpress-osc", "/sys/bus/platform/drivers/virtio-mmio",
    # "/sys/bus/platform/drivers/efi-framebuffer", "/sys/bus/platform/drivers/kgdboc",
    # "/sys/bus/platform/drivers/simple-framebuffer", "/sys/bus/platform/drivers/xgene-rng",
    # "/sys/bus/platform/drivers/xgene-rng", "/sys/bus/platform/drivers/xgene-pmu",
    # "/sys/bus/platform/drivers/xgene-pcie", "/sys/bus/platform/drivers/xgene-msi",
    # "/sys/bus/platform/drivers/xgene-mdio", "/sys/bus/platform/drivers/xgene-gpio",
    # "/sys/bus/platform/drivers/xgene-enet", "/sys/bus/platform/drivers/fw_cfg", "/sys/module/virtio_snd",
    # "/sys/module/virtio_rng", "/sys/module/virtio_pmem", "/sys/module/virtio_pci", "/sys/module/virtio_net",
    # "/sys/module/virtio_mmio", "/sys/module/virtio_input", "/sys/module/virtio_gpu", "/sys/module/virt_wifi",
    # "/sys/module/goldfish_sync", "/sys/module/goldfish_pipe", "/sys/module/goldfish_battery",
    # "/sys/module/tpm_tis", "/sys/module/serial8250", "/sys/module/net_failover",
    # "/sys/module/vmw_vsock_virtio_transport_common", "/sys/module/simple_framebuffer", "/sys/module/fw_cfg",
    # "/sys/module/kgdboc",
    # "/sys/module/efi_pstore"]；virtio-mmio与xgene-rng各重复两次，同一路径同时改变两位；sf为/sys/fs/selinux的F_OK结果0/1字符串；额外/sys/class/dmi/id/power成功会新增pw="1"；41个不同路径单项及全部组合均保留输入/输出。
    field_227: PathCheckStates = Field(
        description='41个设备路径存在位与SELinux路径状态',
        
    )

    # 来源：/proc/self/status的Seccomp行；prctl(PR_GET_NO_NEW_PRIVS=39)。
    # 规则：第一项解析Seccomp；status打开失败为-2，可读但没有Seccomp行为-3。第二项来自prctl(39)的实际返回值，不抄NoNewPrivs文本；两个十进制数以逗号连接。
    field_246: str = Field(description='Seccomp与PR_GET_NO_NEW_PRIVS的二元串')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：AndroidKeyStore流程异常的Throwable.toString()，沿getCause()取后续异常.toString，按ASCII竖线连接，原native
    # 0x5642d8写JSON成员e；D是稍后的EC attestation/alias异常链，保留原真机整串。
    field_247: str | None = Field(default=None, description='AndroidKeyStore异常链诊断对象；无本应用实例观测时省略')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原SO
    # 0x346e6c建立固定分类键01/02/03/04/05/06，分别有2/4/4/2/2/2条路径；每类mask=各access(path,F_OK)==0的权重1/2/4/8相加；按键序选择首个mask非0的类，输出固定两字符键
    # +
    # mask十进制，无命中固定"00"；所以011=键01+mask1，0215=键02+mask15，前导0是分类键常量的一部分；不是额外布尔/API结果；全部单路径、同类组合、跨类优先级及mask10/12已验证。
    field_259: str = Field(description='固定路径分类码与十进制mask拼接')

    # 来源：access(path,F_OK)
    # 规则：原SO access(path,F_OK)检测，当前所有路径返回-1，故全部为0；逐个路径映射为空虚拟文件后只改变对应一位；全部路径/别名与10位的对应已验证。
    field_271: str = Field(description='原生路径存在性检测位串')

    # 来源：access(path,F_OK)
    # 规则：原SO access(path,F_OK)检测，当前所有路径返回-1，故全部为0；逐个路径映射为空虚拟文件后只改变对应一位；全部路径/别名与6位的对应已验证。
    field_272: str = Field(description='原生路径存在性检测位串')

    # 来源：access(path,F_OK)
    # 规则：原SO access(path,F_OK)检测，当前所有路径返回-1，故全部为0；逐个路径映射为空虚拟文件后只改变对应一位；全部路径/别名与11位的对应已验证。
    field_273: str = Field(description='原生路径存在性检测位串')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：使用266哈希前同一份feature名称拼接文本；0x2597f4执行大小写敏感find("lineageos",0)，非npos转1，否则0；feature=lineageos和prefix_lineageos_suffix都为1，LineageOS为0。
    field_280: str = Field(description='feature拼接文本中小写lineageos子串命中')

    # 来源：access(path,F_OK)
    # 规则：原SO access(path,F_OK)检测，当前所有路径返回-1，故全部为0；逐个路径映射为空虚拟文件后只改变对应一位；全部路径/别名与9位的对应已验证。
    field_285: str = Field(description='原生路径存在性检测位串')

    # 来源：access(path,F_OK)
    # 规则：原SO access(path,F_OK)检测，当前所有路径返回-1，故全部为0；逐个路径映射为空虚拟文件后只改变对应一位；全部路径/别名与9位的对应已验证。
    field_286: str = Field(description='原生路径存在性检测位串')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：0x5fa3fc在当前SDK36路径扫描已加载映射的路径，大小写敏感包含base.odex及自身包名才候选；用0x19ca78只读打开，再按16384字节块读取；文件含精确子串--inline-max-code-units=0则1；无可用目标/打开失败为2；其他SDK分支未穷尽。
    field_289: str = Field(description='已映射base.odex中的编译选项状态')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原0x3112d8解析maps，按完整path分组为有序树；每组segment记录24字节：+0起始uint64、+8结束uint64、+0x10为uint32
    # PROT位、+0x14为映射类型。0x5fa3fc逐段检查，任一单段同时READ|WRITE|EXEC（保护值7）即收录路径，private/shared均可；同路径分开的rw-p与r-xp不能合并成rwx。按完整路径字节序升序，每路径一次；不套用41.injectso的应用组数量上限，不以base.odex等名称排除路径。0x5a36c8→0x241d28/0x373a80缓存command4386，0x35afb4→0x19ce24提交紧凑JSON数组到290；无命中时不提交。已有原SO验证不支持把enable_rwx_memory_check按名称简单认作该字段的硬门控。
    field_290: list[str] | None = Field(
        default=None,
        description='maps单段读写执行权限命中的有序唯一路径',
    )

    # 来源：/proc/self/status
    # 规则：原SO读取/proc/self/status并提取TracerPid；默认环境的openat返回-2，故未得到该成员而提交-2；不能把-2当真实CPU号或TracerPid。
    field_332: str = Field(description='/proc/self/status 的TracerPid')
