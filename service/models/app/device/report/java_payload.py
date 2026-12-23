"""56的Java采集DTO、S90耗时及256追加配置。 字段定义与来源注释随模块保存。"""

import json
from pydantic import BaseModel, Field, field_serializer, field_validator

from service.models.app.device.report.report_common import ReportObject


class DeviceTiming(BaseModel):
    """56.T14.S90：从SP键1ABD2DAECFB43A00加各后缀读取的六个字符串。

    默认空串来自两台真机，未记录时不补成0；导出时保留S90的JSON文本层。
    """
    I2: str = Field( description='Integrity token成功回调的elapsedRealtime耗时，毫秒文本')
    RE: str = Field( description='native两次CLOCK_MONOTONIC纳秒差截断为毫秒，经callback20持久化')
    JO: str = Field( description='JO Java其他collector前后elapsedRealtime差，毫秒文本')
    I1: str = Field( description='Integrity provider准备回调的elapsedRealtime耗时，毫秒文本')
    DR: str = Field( description='DR设备collector前后elapsedRealtime差，毫秒文本')
    RC: str = Field( description='RC root collector前后elapsedRealtime差，毫秒文本')


class DeviceDetails(BaseModel):
    """56.T14：Java采集Map的成员；共有模板值不代表其他设备的API默认值。

    保留原S键名，不将这些Java取值与同值的根native字段合并。
    gaid、S49、S29在两机不同，按实际API/采集现场填写。
    """
    S3: str = Field( description='授权时Build.getSerial；空/unknown依次回退SystemProperties(ro.serialno)、Build.SERIAL')
    gaid: str = Field(description='Google广告标识符GAID（AdvertisingIdClient.getAdvertisingIdInfo）')
    S9: str = Field( description='Build.MANUFACTURER，经原DEX字符整理；不是native属性getter')
    S60: str = Field( description='Java层设备代号（Build.DEVICE）')
    S40: str = Field( description='Settings.Global.getInt(adb_enabled,0)>0转布尔字符串，与根40谓词分开')
    S61: str = Field( description='Java PackageInfo.signatures[0]证书DER的MD5小写hex，与根61的native APK解析分开')
    S20: str = Field( description='Build.SUPPORTED_ABIS[1]；不足两项为空，不是根20固定arm')
    S21: str = Field( description='/sys/devices/system/cpu/下名称匹配cpu[0-9]+的文件数；不是Runtime核数')
    S89: str = Field( description='Build.VERSION.SDK_INT转十进制字符串')
    S48: str = Field( description='Java层系统显示版本号（Build.DISPLAY）')
    S47: str = Field( description='Build.getRadioVersion()原文')
    S49: str = Field(description='Build.TIME的epoch毫秒文本；根49是native ro.build.date.utc秒')
    S29: str = Field(description='校时对象有效时为currentTimeMillis加偏移，否则/异常回退currentTimeMillis；不是初始化缓存时刻')
    gaidEnabled: str = Field( description='isLimitAdTrackingEnabled()按原DEX编码为0/1；异常路径可为异常文本')
    S90: DeviceTiming = Field( description='六个采集/Integrity耗时的JSON文本子项')
    O31: str = Field( description='File("/system/lib/libhoudini.so").exists()转0/1')
    S51: str = Field( description='Build.HARDWARE原文')
    S50: str = Field( description='Build.TAGS原文')
    S53: str = Field( description='Build.PRODUCT原文')
    S52: str = Field( description='Build.BRAND原文')
    S10: str = Field( description='Build.MODEL，null为空，再经原DEX字符整理')
    S12: str = Field( description='Build.VERSION.RELEASE原文')
    S59: str = Field( description='Java层硬件主板名称（Build.BOARD）')
    S17: str = Field( description='反射android.os.SystemProperties.get(ro.build.fingerprint)；异常为空')
    S19: str = Field( description='Build.SUPPORTED_ABIS[0]；数组空/异常时为空')
    gaidError: str = Field( description='GoogleApiAvailability.isGooglePlayServicesAvailable返回码；异常为-1')

    @field_validator('S90', mode='before')
    @classmethod
    def parse_timing(cls, value):
        """读取真机原JSON时，也把S90文本接成可访问的子模型。"""
        return json.loads(value) if isinstance(value, str) else value

    @field_serializer('S90', when_used='json')
    def serialize_timing(self, value: DeviceTiming) -> str:
        return value.model_dump_json()


class DevicePayload(BaseModel):
    """56数组内的DTO；仅记录两机实际共有的T13/T14结构。"""
    T13: int = Field( description='原DTO构造参数类型码；两机均为1，不是风险布尔')
    T14: DeviceDetails = Field(description='对应类型的Java采集Map；各成员来源单独标注')


class AppendingData(ReportObject):
    afName: str = Field( description='ApplicationInfo.metaData.AF_PRE_INSTALL_NAME，缺失为空串')
    mmpName: str = Field( description='ApplicationInfo.metaData.MMP_PRE_INSTALL_NAME，缺失为空串')
    sdf: str = Field(description='callback75 CmdGetAppendingData读取的配置原文，不从名字推定算法')


class PayloadFields(BaseModel):
    """56的Java采集DTO、S90耗时及256追加配置。"""
    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原DEX
    # uwuuuuuwv创建uwuwwwuwv(0)和(1)，分别存键/值字符串HashMap；仅键和值都非空才put；先0后1，仅非空Map对应DTO加入列表，command4152交native保存，Gson序列化T13类型和T14
    # Map；每个T14成员独立取值源见叶项，不能把根属性读取链套给同名S项；SO当前回放已捕获4152。
    field_56: list[DevicePayload] = Field(description='Java采集DTO的JSON数组；T13/T14及S90均保留子结构')

    # 来源：PackageManager.getApplicationInfo(自身包,GET_META_DATA=128)
    # 规则：afName=PackageManager.getApplicationInfo(自身包,GET_META_DATA=128).metaData.getString("AF_PRE_INSTALL_NAME")，mmpName同一Bundle的MMP_PRE_INSTALL_NAME，缺失转空串；三个成员上游均已钉死，空值不等于查不到来源。
    field_256: AppendingData = Field(
        description='预装渠道metadata与SDK追加配置',
    )
