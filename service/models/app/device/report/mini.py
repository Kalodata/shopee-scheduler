"""Mini报告、身份/缓存状态与Widevine属性；复用现有密码算法。 字段定义与来源注释随模块保存。"""

import json
from pydantic import BaseModel, Field, model_serializer, model_validator
from algorithm.app.device.mini import decrypt_mini268, encrypt_mini268

from service.models.app.device.report.report_common import ReportObject


class MiniPayload268(ReportObject):
    """268认证解密的24个真实成员；默认值只来自当前两机的共同值。"""
    adLimit: str = Field(default='0', description='AdvertisingIdClient.Info.isLimitAdTrackingEnabled的0/1文本')
    initStatus: str = Field(default='3', description='Mini原生执行阶段状态')
    mod: str = Field(description='Mini保存的设备型号')
    insSource: str = Field(description='当前应用的安装来源')
    costTime: str = Field(description='本次Mini工作线程耗时文本')
    pkgname: str = Field(description='自身应用包名')
    reqCount: str = Field(default='2', description='两台真实明文都有的成员；上游写入/生成来源尚未钉死')
    appVer: str = Field(description='自身应用版本字符串')
    spdf: str = Field(description='Mini生命周期命令实际传入的原字符串')
    adTimeout: str = Field(default='2', description='广告信息采集阶段标记；不是超时秒数')
    insTime: str = Field(description='PackageInfo.firstInstallTime，epoch毫秒文本')
    aid: str = Field(description='Settings.Secure.ANDROID_ID原字符串')
    upgTime: str = Field(description='lastUpdateTime-firstInstallTime，毫秒差，不是升级epoch')
    respCount_af_cb: str = Field(default='0', description='SP miniResponseCount3原文')
    bra: str = Field(description='原生ro.product.brand')
    execCount: str = Field(default='2', description='SP execute_count执行递增后的文本')
    reqTime: str = Field(description='本次Mini组装CLOCK_REALTIME/gettimeofday的epoch毫秒')
    adid: str = Field(description='Google广告标识符GAID（AdvertisingIdClient.Info.getId）')
    miniUuid: str = Field(description='SP mini-uuid缓存；空时首次生成并保存')
    respCount: str = Field(default='0', description='SP miniResponseCount1原文')
    reportScene: str = Field(default='2', description='Mini工作线程原始整型场景参数的文本')
    respCount_dfp: str = Field(default='0', description='SP miniResponseCount2原文')
    adState: str = Field(default='0', description='GoogleApiAvailability返回码，不是广告ID成功布尔')
    version: str = Field(default='3', description='内层协议版本常量，区别于appVer')


class MiniReport268(ReportObject):
    """只将payload当明文编辑，导出复用项目现有固定版本AES-GCM算法。"""
    header_hex: str = Field(default='0100000002', description='固定版本五字节头')
    payload: MiniPayload268 = Field(description='认证解密后的Mini JSON')

    @model_validator(mode='before')
    @classmethod
    def parse_text(cls, value):
        if isinstance(value, str):
            header, plain = decrypt_mini268(value)
            return {'header_hex': header, 'payload': json.loads(plain)}
        return value

    @model_serializer(when_used='json')
    def serialize(self) -> str:
        # 这两份原文内层使用默认JSON逗号/冒号空格及以下成员声明顺序。
        plain = json.dumps(self.payload.model_dump(), ensure_ascii=False)
        return encrypt_mini268(plain, self.header_hex)


class WidevineInfo(ReportObject):
    si: str = Field( description='AMediaDrm systemId或缓存同名成员')
    sl: str = Field( description='AMediaDrm securityLevel或缓存同名成员')
    vd: str = Field( description='AMediaDrm vendor或缓存同名成员')
    vs: str = Field( description='AMediaDrm version或缓存同名成员')


class MiniFields(BaseModel):
    """Mini报告、身份/缓存状态与Widevine属性；复用现有密码算法。"""
    # 条件字段：无实际缓存/结果时None，空JSON文本也属于有效采集值。
    # 来源：响应data.riskToken与自身firstInstallTime拼成token + '&' + 安装毫秒文本；
    # native command58对UTF-8做SHA-1，取前16字节lowerhex；SP sz-time经command4242读取后清空。
    field_146: str | None = Field(default=None, description='riskToken与首次安装时间绑定的SHA-1前16字节hex缓存；report成功后写入，下一次采集读取后清空')

    # 来源：安装绑定缓存校验失败分支读取已有tag1 LE64，以signed64十进制写Mini+0x48。
    # 不是重新计算的当前安装CRC，也不是风险等级。
    field_242: str | None = Field(default=None, description='安装绑定Mini缓存失败时已有CRC的诊断文本；两台均未提交')

    # 来源：SPHelper_sp_main.8B70CAF1C2EC5841，经安装时间CRC/位扩散校验、TLV和XOR解码。
    # 最终原样提交解出的JSON文本；业务键结构未知，不能把空对象推断成工具清单。
    field_291: str | None = Field(default=None, description='安装绑定缓存解出的原始JSON文本；仅第一台提交', examples=['{}'])

    # 来源：SPHelper_sp_main.DE3F5R8E678M
    # 规则：缓存命中时读SPHelper_sp_main.DE3F5R8E678M，Base64/TLV/XOR解码；缓存缺失时原SO dlopen(libmediandk.so)，scheme
    # UUID实际为edef8ba979d64acea3c827dcd51d21ed，AMediaDrm_createByUUID →
    # AMediaDrm_getPropertyByteArray("deviceUniqueId") → 原字节逐字节lowercase hex；没有SHA-256运算。
    field_57: str = Field(description='Widevine deviceUniqueId 字节的hex编码（不是哈希）')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：Mini对象+0x18：初始化构造器0x186f24调用0x192188(1,0)新生成UUID；0x192188→0x191838：取得16个native随机字节，将byte6=(byte6&15)|64、byte8=(byte8&63)|128，逐字节lowerhex并按8-4-4-4-12插入连字符；观测完整原始16字节、hex和加连字符后的输出，Python
    # UUID独立重建一致；底层生成器细节由本阶段后续CLOCK_MONOTONIC/MT19937逐字节复算补全。
    field_91: str = Field(description='初始化新生成UUIDv4')

    # 来源：SPHelper_sp_main.E1YASQpPEEUQWR1CCUwVVVVw
    # 规则：Mini对象+0x30先读SPHelper_sp_main.E1YASQpPEEUQWR1CCUwVVVVw，按241的安装时间CRC/TLV校验后，tag2逐字节XOR((7-19*crc)&255)得UUID；缓存空/无效则调用91所述CLOCK_MONOTONIC/MT19937随机字节→UUIDv4链再持久化。
    field_92: str = Field(description='安装元数据绑定缓存中的持久化UUID')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原DEX
    # wwuvwuwvw.vvwwuuuwu→uuvuuvvuv.uvuwuvuuv()：配置成员uwwuwwuuu非0时取该值，否则uvuvwvwwu.wuuuvvvvv()回退；Integer经command4215进入119；原输入1001；只改该setter为140119而native初始化实参仍1001，119变140119，证明字段来自setter配置而非读取init实参。
    field_119: str = Field(description='SDK初始化配置appId')

    # 来源：SPHelper_sp_main.kcldcfg
    # 规则：原65533先构造新请求并保存16字节key与12字节nonce；原65532接HTTP data的Base64字符串，解码ciphertext+末16字节GCM
    # tag，用当前请求材料认证解密；成功时原187780将time(NULL)低32位写tag1(LE64)、spread16(time)写tag5(LE64)、firstInstallTime十进制ASCII写tag6，tag3/4为key/nonce分别XOR
    # (7-19*time)&255，tag2直接复用收到的响应字节，按1..6排序TLV并加7fELF/Base64；DEX只在状态1及非空输出时保存SPHelper_sp_main.kcldcfg；响应成功不立即替换已加载配置；新原生实例启动从此缓存完成解码/认证/内层AES-GCM+zlib/JSON，envelope.config_id进入126。
    field_126: str | None = Field(default=None, description='本实例已加载云配置的config_id；未提供时省略')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：wvvvuvvv.wvvvuuuv()J →
    # vuvwvwuvu.uvvuwuwvw()：metric为1,2,4,...,1024，每项状态占3bit，移位3*log2(metric)后按位或；不是CRC。
    field_173: str = Field(description='SDK各阶段状态的3bit打包字')

    # 来源：SPHelper_sp_main.E1YASQpPEEUQWR1CCUwVVVVw
    # 规则：0x51ca8c→0x51ca94校验SPHelper_sp_main.E1YASQpPEEUQWR1CCUwVVVVw；缓存Base64解码为7f454c46四字节头及LE32 tag/len
    # TLV；tag1的LE64须等于PackageInfo.firstInstallTime十进制ASCII的自定义CRC：初值FFFFFFFF、逐位右移/反射多项式D5714649、末异或FFFFFFFF；tag3的LE64须等于CRC低16位分别展开到偶数位置0..30；高32位也须0；tag2非空，以(7-19*crc)&255逐字节XOR解码UUID；默认1793588976071→CRC649309305(26b3ac79)→展开1146099009(44501541)；本UUID包装调用strict=0，不启用可选tag4的APK校验；返回值取反&1写Mini+0x60→241；空缓存返回有效且重新生成UUID；格式/校验失败为1并另生成UUID；只改lastUpdateTime不影响；改firstInstallTime旧缓存失败，同步重算tag1/tag3/UUID掩码后恢复0。
    field_241: str = Field(description='首次安装元数据绑定的Mini UUID缓存校验异常位')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：0x1889a4/0x1889a8传3/3，0x1889ac传w4=11，0x1a754c→0x1a7680构造0x1a8字节对象；0x1a76c8将+8..+0x17清零，0x1a7730将参数w4写+4、5940写+8；故+0xc初始0；selector11使用RVA0x7a350b内置Base64
    # DER公钥，独立解析为P-256/91字节，SHA256=df625a716a11477bd37e9947bb9672d39057ee4bb96bef9f463fa26f75ccfb55；内置key空时才读运行时+0x1d0备用ID；ID在1..8且配套key非空才写+0xc；仍无key则selector=5/+0xc=0；0x1b4134实际读取+4/+0xc，VM+0x290/+0x2a8保存，uint32转十进制逗号连接，得到11,0；枚举11的SDK命名未恢复，不能拆成风险位。
    field_250: str = Field(description='Mini公钥选择码与备用公钥ID')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：认证解码SP kcldcfg的Base64、两层GCM及zlib后，0x4cf7d8读取dynamic_ecc。enable_dy_ecc须为JSON bool，enable_dy_ver须为JSON
    # uint32；pk.ecc须为string，pk.crc_index须为JSON
    # uint32。0x5024f0→0x597e08写入全局RVA823270的+1b0/+1b4/+1b8/+1d0。三个getter只读取开关、版本、crc_index，以逗号连接，不输出公钥，也不计算CRC。配置缺项/错误类型按0或空串处理，负数不满足uint32；uint32上界允许。不得把直接setter的低位截断当成JSON输入规则。
    field_251: str = Field(description='dynamic_ecc配置写入的开关/版本/备用索引')

    # 来源：SPHelper_sp_main.DE3F5R8E678N
    # 规则：缓存命中时读SPHelper_sp_main.DE3F5R8E678N，Base64/TLV/XOR解码；缓存缺失时原SO dlopen(libmediandk.so)，scheme
    # UUID实际为edef8ba979d64acea3c827dcd51d21ed，AMediaDrm_createByUUID →
    # AMediaDrm_getPropertyByteArray("provisioningUniqueId") → 原字节逐字节lowercase hex；没有SHA-256运算。
    field_258: str = Field(description='Widevine provisioningUniqueId 字节的hex编码（不是哈希）')

    # 来源：SPHelper_sp_main.mini-uuid
    # 规则：Mini对象+0：读SPHelper_sp_main.mini-uuid原文；空时当前epoch毫秒十进制+连字符+0x192188(1,0)新UUID，然后保存mini-uuid；0x192188→0x191838：取得16个native随机字节，将byte6=(byte6&15)|64、byte8=(byte8&63)|128，逐字节lowerhex并按8-4-4-4-12插入连字符；观测完整原始16字节、hex和加连字符后的输出，Python
    # UUID独立重建一致；底层生成器细节由本阶段后续CLOCK_MONOTONIC/MT19937逐字节复算补全。
    field_267: str = Field(description='mini-uuid缓存或毫秒-UUIDv4生成值')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：0x185fd4→0x1ba10c→0x19ebbc/0x19ebe4：Mini JSON的UTF-8字节用AES-128-GCM处理；固定版本key为ASCII
    # d04261134475t6d1，nonce为12个零字节，AAD为空，tag长16字节。输出为0100000002五字节头+ciphertext+tag，再标准Base64；头前4字节为LE32常量1，末字节是构造模式2。内层JSON仅保留实际成员，缺失不补0。各成员来源在本节子项表说明，reqCount上游仍未确认。
    field_268: MiniReport268 = Field(
        description='Mini JSON的AES-128-GCM封包及Base64',
    )

    # 来源：SPHelper_sp_main.DE3F5R8E678O
    # 规则：缓存键SPHelper_sp_main.DE3F5R8E678O：Base64→ELF/TLV→条目2按salt公式XOR解码JSON；缓存缺失时Widevine UUID
    # edef8ba979d64acea3c827dcd51d21ed→AMediaDrm_createByUUID→AMediaDrm_getPropertyString分别systemId/securityLevel/vendor/version，映射si/sl/vd/vs；未做hash；该适配器不是TEE实现。
    field_275: WidevineInfo = Field(
        description='Widevine四属性的缓存JSON',
        
    )
