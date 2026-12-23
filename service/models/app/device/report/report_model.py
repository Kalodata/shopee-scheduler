"""设备report统一入口：按模块汇总字段，省略None并按协议序列化。"""

import json
from algorithm.app.device.mini import encrypt_mini268
from pydantic import Field, ConfigDict, field_serializer, field_validator, model_serializer

from service.models.app.device.report.hardware import (
    BatteryInfo,
    CameraRecord,
    CodecRecord,
    DisplayRecord,
    DisplaySize,
    HardwareFields,
    MicrophoneRecord,
    SensorGroup,
    SensorManager,
    SensorRecord,
    SensorSample,
)
from service.models.app.device.report.packages import (
    AndroidPackageInfo,
    GooglePackageMarkers,
    InstallUpdateTimes,
    InstalledPackage,
    InstalledPackageCounts,
    InstalledPackages,
    OwnPackage,
    PackageFields,
    SystemPackageInfo,
    SystemUiPackageInfo,
)
from service.models.app.device.report.runtime_info import ArtMethodLocation, ArtMethodMappings, RuntimeFields, UptimeInfo
from service.models.app.device.report.java_payload import AppendingData, DeviceDetails, DevicePayload, DeviceTiming, PayloadFields
from service.models.app.device.report.mini import MiniFields, MiniPayload268, MiniReport268, WidevineInfo
from service.models.app.device.report.audio import (
    AUDIO_SETTING_NAMES,
    AudioFields,
    AudioStreamVolume,
    AudioStreams,
    AudioVolumeLevels,
    RingtoneSettings,
)
from service.models.app.device.report.risk_checks import (
    FridaChecks,
    MagiskChecks,
    PathCheckStates,
    RiskChecks,
    RiskFields,
    RuntimeCheckFlags,
)
from service.models.app.device.report.report_common import DeviceNumber, ReportObject, TupleRecord, structured_value
from service.models.app.device.report.input_methods import InputFields, InputMethodManager
from service.models.app.device.report.system_info import (
    BootProperties,
    BuildPropStat,
    DirectoryStat,
    FilesystemIdentity,
    FilesystemProbeResults,
    GlobalSettingStates,
    ProcMetadata,
    SecureSettingStates,
    StatFailure,
    SystemFields,
)
from service.models.app.device.report.network import NetworkFields

__all__ = [
    'InputMethodManager',
    'SensorGroup',
    'SensorManager',
    'InstalledPackage',
    'OwnPackage',
    'InstalledPackages',
    'MagiskChecks',
    'FridaChecks',
    'RiskChecks',
    'BatteryInfo',
    'DeviceTiming',
    'DeviceDetails',
    'DevicePayload',
    'ReportObject',
    'TupleRecord',
    'CameraRecord',
    'UptimeInfo',
    'InstalledPackageCounts',
    'DirectoryStat',
    'StatFailure',
    'FilesystemProbeResults',
    'BootProperties',
    'RuntimeCheckFlags',
    'InstallUpdateTimes',
    'GooglePackageMarkers',
    'GlobalSettingStates',
    'SecureSettingStates',
    'DeviceNumber',
    'ProcMetadata',
    'DisplayRecord',
    'PathCheckStates',
    'FilesystemIdentity',
    'DisplaySize',
    'SensorSample',
    'SensorRecord',
    'AppendingData',
    'RingtoneSettings',
    'AudioVolumeLevels',
    'AudioStreamVolume',
    'AudioStreams',
    'MiniPayload268',
    'MiniReport268',
    'WidevineInfo',
    'CodecRecord',
    'MicrophoneRecord',
    'ArtMethodLocation',
    'ArtMethodMappings',
    'BuildPropStat',
    'SystemPackageInfo',
    'SystemUiPackageInfo',
    'AndroidPackageInfo',
    'structured_value',
    'DeviceReport',
    'AUDIO_SETTING_NAMES',
]


# App 3.85.37（BR、ID）：BR 3.85.37 真机抓包中的JSON成员顺序。
_T14_ORDER = ('S3', 'gaid', 'S9', 'S60', 'S40', 'S61', 'S20', 'S21', 'S89', 'S48', 'S47', 'S49', 'S29', 'gaidEnabled', 'S90', 'O31', 'S51', 'S50', 'S53', 'S52', 'S10', 'S12', 'S59', 'S17', 'S19', 'gaidError')
_S90_ORDER = ('JO', 'DR', 'RC', 'RE', 'I2', 'I1')
_MINI_ORDER = ('respCount', 'respCount_dfp', 'reportScene', 'adLimit', 'initStatus', 'insSource', 'mod', 'execCount', 'reqTime', 'bra', 'spdf', 'adTimeout', 'insTime', 'reqCount', 'appVer', 'adid', 'miniUuid', 'costTime', 'pkgname', 'respCount_af_cb', 'aid', 'upgTime', 'adState', 'version')
_SENSOR_ORDER = ('type', 'name', 'values')

def _ordered(value, keys):
    result = {key: value[key] for key in keys if key in value}
    result.update({key: item for key, item in value.items() if key not in result})
    return result


# App 3.85.27（TW/TH/VN）：TH 3.85.27 原SO离线输出的顺序，与旧ID 3.70.28真机一致。
_SDK6410_S90_ORDER = ('I2', 'RE', 'JO', 'I1', 'DR', 'RC')
_SDK6410_MINI_ORDER = (
    'adLimit', 'initStatus', 'mod', 'insSource', 'costTime', 'pkgname', 'reqCount',
    'appVer', 'spdf', 'adTimeout', 'insTime', 'adid', 'reqTime', 'execCount', 'respCount',
    'aid', 'upgTime', 'respCount_af_cb', 'bra', 'adState', 'version', 'reportScene',
    'respCount_dfp', 'miniUuid',
)


class DeviceReport(
    InputFields,
    HardwareFields,
    PackageFields,
    RiskFields,
    SystemFields,
    RuntimeFields,
    PayloadFields,
    AudioFields,
    MiniFields,
    NetworkFields,
):
    """ID/BR/TW/TH/VN共用字段，按字段编号命名；条件字段默认None且不导出。

    机型、系统、设置和历史观测值由机型配置提供。
    必填项：以各字段定义为准，按实际设备、安装及运行现场填写。
    条件项：包括仅一台提交或两台均未提交的字段，无实际值时保持None。
    已展开字段内部保留子结构，导出时恢复JSON文本或拼接串；其余保留线上原格式字符串。
    """

    model_config = ConfigDict(
        alias_generator=lambda name: name.removeprefix('field_'),
        populate_by_name=True,
        serialize_by_alias=True,
    )

    field_177: str | None = Field(default=None, alias='177', description='SO内存与文件的代码差异片段（本次含uprobe）')
    field_342: str | None = Field(default=None, alias='342', description='Vulkan instance API版本')
    field_343: str | None = Field(default=None, alias='343', description='Vulkan instance扩展数量')
    field_344: str | None = Field(default=None, alias='344', description='Vulkan instance扩展名称串')
    field_345: str | None = Field(default=None, alias='345', description='Vulkan物理设备数量')
    field_346: str | None = Field(default=None, alias='346', description='Vulkan设备名称')
    field_347: str | None = Field(default=None, alias='347', description='Vulkan物理设备ID（deviceID）')
    field_348: str | None = Field(default=None, alias='348', description='Vulkan硬件厂商ID（vendorID）')
    field_349: str | None = Field(default=None, alias='349', description='Vulkan设备类型枚举')
    field_350: str | None = Field(default=None, alias='350', description='Vulkan设备API版本')
    field_351: str | None = Field(default=None, alias='351', description='Vulkan驱动原始版本值')
    field_352: str | None = Field(default=None, alias='352', description='Vulkan驱动厂商ID（driverID）')
    field_353: str | None = Field(default=None, alias='353', description='Vulkan驱动名称')
    field_354: str | None = Field(default=None, alias='354', description='Vulkan驱动说明')
    field_355: str | None = Field(default=None, alias='355', description='Vulkan conformance版本格式化串')
    field_356: str | None = Field(default=None, alias='356', description='Vulkan物理设备唯一标识UUID（deviceUUID）')
    field_357: str | None = Field(default=None, alias='357', description='Vulkan驱动唯一标识UUID（driverUUID）')
    field_358: str | None = Field(default=None, alias='358', description='Vulkan管线缓存唯一标识UUID（pipelineCacheUUID）')
    field_359: str | None = Field(default=None, alias='359', description='Vulkan内存堆数量')
    field_360: str | None = Field(default=None, alias='360', description='Vulkan内存堆记录数组')
    field_361: str | None = Field(default=None, alias='361', description='Vulkan内存类型数量')
    field_362: str | None = Field(default=None, alias='362', description='Vulkan内存类型记录数组')
    field_363: str | None = Field(default=None, alias='363', description='Vulkan采集八位故障状态串')
    field_366: str | None = Field(default=None, alias='366', description='linker内存dlactivity前两指令')
    field_367: str | None = Field(default=None, alias='367', description='dlactivity命名入口及runtime r_brk地址对')
    field_368: str | None = Field(default=None, alias='368', description='maximum WindowMetrics几何及density')
    field_369: str | None = Field(default=None, alias='369', description='current WindowMetrics几何及density')
    field_370: str | None = Field(default=None, alias='370', description='peer采集前置条件位图')
    field_371: str | None = Field(default=None, alias='371', description='八项SELinux权限查询二位状态')
    field_372: str | None = Field(default=None, alias='372', description='八种SELinux context可接受性位图')
    field_373: str | None = Field(default=None, alias='373', description='peer采集错误位图')
    field_374: str | None = Field(default=None, alias='374', description='peer子进程两段检查累计耗时毫秒')
    field_375: str | None = Field(default=None, alias='375', description='peer子进程当前线程SELinux上下文')
    field_378: str | None = Field(default=None, alias='378', description='九包launcher可见性逆序位串')
    field_379: str | None = Field(default=None, alias='379', description='SELinux mode/文件系统观测编码')
    field_380: str | None = Field(default=None, alias='380', description='自身隔离peer服务绑定尝试结果')
    field_381: str | None = Field(default=None, alias='381', description='linker文件dlactivity前两指令')
    field_382: str | None = Field(default=None, alias='382', description='linker文件映射分组明细')
    field_383: str | None = Field(default=None, alias='383', description='当前进程socket对端SELinux类型去重列表')

    def to_report(self) -> dict[str, str]:
        """提交用字典：省略None，保留字符串编号键、协议字符串值及子项类型。"""
        return self.model_dump(by_alias=True)

    def uses_br_json_order(self) -> bool:
        """判定 JSON 成员序列化顺序模板：优先查询注册中心 use_br_json_order，未匹配时回退至 3.85.37。"""
        from device.apps.registry import get_region_catalog_by_package
        if self.field_76 and self.field_14:
            try:
                catalog = get_region_catalog_by_package(self.field_76)
                release = catalog.releases.get(self.field_14)
                if release is not None:
                    return release.use_br_json_order
            except ValueError:
                pass
        return self.field_14 == '3.85.37'

    @field_validator('field_18', 'field_24', 'field_38', 'field_41', 'field_42', 'field_55', 'field_56', mode='before')
    @classmethod
    def parse_wire_fields(cls, value, info):
        if not isinstance(value, str):
            return value
        if info.field_name == 'field_42':
            return cls.parse_package_record(value)
        value = json.loads(value)
        if info.field_name == 'field_18':
            return {'packages': value}
        if info.field_name == 'field_24':
            return {'sensors': [dict(vendor=row.split(',')[0], types=list(map(int, row.split(',')[1:]))) for row in value]}
        if info.field_name == 'field_38':
            return {'packages': [cls.parse_package_record(row) for row in value]}
        return value

    @staticmethod
    def parse_package_record(value: str) -> dict:
        first, package, label, version, name, delta, inode, normal = value.split(',')
        return dict(first_install_ms=int(first), package_name=package.replace('-', 'com.'),
                    label=label, version_code=int(version), version_name=name,
                    last_update_ms=int(first) + int(delta), apk_inode=int(inode), is_system=normal == '0')

    @field_serializer('field_18', 'field_24', 'field_38')
    def serialize_lists(self, value: InputMethodManager | SensorManager | InstalledPackages) -> str:
        """内部保留子模型，report导出为JSON数组字符串。"""
        return value.model_dump_json()

    @field_serializer('field_41')
    def serialize_risk_checks(self, value: RiskChecks) -> str:
        """内部保留RiskChecks及子项，导出为41所需的JSON对象字符串。"""
        return value.model_dump_json()

    @field_serializer('field_42')
    def serialize_own_package(self, value: OwnPackage) -> str:
        """八个子项导出成原来的逗号分隔记录，不再套JSON数组。"""
        return value.to_record()

    @field_serializer('field_55')
    def serialize_battery_info(self, value: BatteryInfo) -> str:
        """保留真机55的四空格缩进JSON文本及字符串成员类型。"""
        return value.model_dump_json(indent=4)

    @field_serializer('field_56')
    def serialize_device_payloads(self, value: list[DevicePayload]) -> str:
        """外层为紧凑JSON数组文本，S90保留文本层，并保留真机的斜杠转义。"""
        payloads = [item.model_dump(mode='json') for item in value]
        if self.field_309 in ('6410', '6500'):
            for payload in payloads:
                details = payload['T14']
                order = _S90_ORDER if self.uses_br_json_order() else _SDK6410_S90_ORDER
                details['S90'] = json.dumps(_ordered(json.loads(details['S90']), order),
                                            ensure_ascii=False, separators=(',', ':'))
                payload['T14'] = _ordered(details, _T14_ORDER)
        return json.dumps(payloads, ensure_ascii=False, separators=(',', ':')).replace('/', '\\/')

    @field_validator(
        'field_86', 'field_129', 'field_145', 'field_147', 'field_174',
        'field_176', 'field_183', 'field_202', 'field_209', 'field_210',
        'field_212', 'field_213', 'field_227', 'field_236', 'field_243',
        'field_245', 'field_256', 'field_261', 'field_262', 'field_268',
        'field_275', 'field_276', 'field_277', 'field_288', 'field_290',
        'field_292', 'field_302', 'field_320', 'field_326', 'field_338',
        'field_340', mode='before',
    )
    @classmethod
    def parse_structured_fields(cls, value, info):
        """允许读入真实报告字符串，字段内部统一接成声明的模型/列表。"""
        if isinstance(value, str) and info.field_name not in ('field_147', 'field_268', 'field_320', 'field_338', 'field_340'):
            return json.loads(value)
        return value

    @field_serializer(
        'field_86', 'field_129', 'field_145', 'field_147', 'field_174',
        'field_176', 'field_183', 'field_202', 'field_209', 'field_210',
        'field_212', 'field_213', 'field_227', 'field_236', 'field_243',
        'field_245', 'field_256', 'field_261', 'field_262', 'field_268',
        'field_275', 'field_276', 'field_277', 'field_288', 'field_290',
        'field_292', 'field_302', 'field_320', 'field_326', 'field_338',
        'field_340',
    )
    def serialize_structured_fields(self, value, info) -> str | None:
        """保留真机紧凑/空格/缩进格式，不重复包装文本元组或268密文。"""
        if value is None:
            return None
        if info.field_name == 'field_268' and self.field_309 in ('6410', '6500'):
            order = _MINI_ORDER if self.uses_br_json_order() else _SDK6410_MINI_ORDER
            plain = json.dumps(_ordered(value.payload.model_dump(), order), ensure_ascii=False)
            return encrypt_mini268(plain, value.header_hex)
        value = structured_value(value)
        if info.field_name == 'field_245' and self.uses_br_json_order():
            value = [_ordered(sensor, _SENSOR_ORDER) for sensor in value]
        if info.field_name in ('field_147', 'field_268', 'field_320', 'field_338', 'field_340'):
            return value
        if info.field_name in ('field_145', 'field_174'):
            return json.dumps(value, ensure_ascii=False, indent=4)
        if info.field_name in ('field_86', 'field_129', 'field_213', 'field_243', 'field_245', 'field_288', 'field_290', 'field_292'):
            return json.dumps(value, ensure_ascii=False, separators=(',', ':'))
        return json.dumps(value, ensure_ascii=False)

    @model_serializer(mode='wrap')
    def serialize_report(self, handler):
        """共用编号与None规则；内层JSON成员顺序见 uses_br_json_order()。"""
        values = dict(sorted(
            ((key, value) for key, value in handler(self).items() if value is not None),
            key=lambda item: int(item[0].removeprefix('field_')),
        ))
        return values
