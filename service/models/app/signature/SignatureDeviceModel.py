"""Shopee ID 3.70.28 / BR 3.85.37 / TW 3.85.27 的 44 槽明文结构。

字段名后缀即 FlatBuffer 槽号，与 alias 一一对应；调整结构时直接改这里。
成员偏移/cache来源注释沿用ID取证；BR本轮验证原JNI输出结构和长值四版本，未重做全部内部成员地址映射。

槽位表（0-43，6/12 保留）：
  0 short_dfp | 1 sdk_version | 2 app_label | 3 app_version | 4 vm_constant
  5 sdk_bitmap | 7 request_count | 8 session_uuid | 9 ri_hash | 10 android_id
  11 sdk_byte_state | 13 certificate_md5 | 14 sdk_boolean | 15 elapsed_seconds
  16 stats（尾表 4 槽） | 17 persistent_uuid | 18 config_timestamp | 19 package_name
  20 vm_zero | 21 sdk_status_word | 22 state_load_result | 23 state_count
  24 state_value | 25 metric_32 | 26 stack_trace | 27 window_count | 28 proof_nonce
  29 proof_elapsed_ms | 30 java_sdk_versions | 31 mini_uuid | 32 sdk_text_a8
  33 advertising_id | 34 sdk_text_d8 | 35 brand | 36 model | 37 mmp_id | 38 referrer
  39 jni_pointer_distance | 40 find_class_pointer | 41 request_class_handle
  42 sdk_text_240 | 43 android_api
"""
import struct
from typing import Annotated, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

UInt32 = Annotated[int, Field(ge=0, le=0xffffffff)]
UInt64 = Annotated[int, Field(ge=0, le=0xffffffffffffffff)]


class SignatureStats(BaseModel):
    """槽 16 尾表：原生 RI 统计记录。"""
    model_config = ConfigDict(populate_by_name=True, extra="forbid", validate_assignment=True)

    total_count_0: UInt32 = Field(0, alias="0", description="RI统计记录+0，总调用次数")
    response_count_1: UInt32 = Field(0, alias="1", description="记录+4，notifyResponse(URL)调用次数")
    total_rate_2: float = Field(0, alias="2", description="总次数/存续分钟数；不足一分钟按一分钟，序列化为float32")
    window_rate_3: float = Field(0, alias="3", description="窗口次数/窗口分钟数，120秒重置窗口；float32")


class SignatureDevice(BaseModel):
    """默认值仅表示已知常量/空输入，不自动随机补造设备统计。6、12为保留槽。"""
    model_config = ConfigDict(populate_by_name=True, extra="forbid", validate_assignment=True,
                              protected_namespaces=())

    short_dfp_0: str = Field("", alias="0",
                             description="Java current非空且UTF-16长度≤400时优先，否则取native65498缓存；token来自report响应")
    sdk_version_1: UInt32 = Field(5940, alias="1", description="native版本编码；旧ID=5940，新ID及BR/TH/TW/VN=6410；缺省仅兼容旧ID")
    app_label_2: str = Field("", alias="2", description="PackageManager label，经cache4109写SDK+40")
    app_version_3: str = Field("", alias="3", description="versionName，经cache4110写SDK+28")
    vm_constant_4: UInt32 = Field(64, alias="4", description="该版VM字节码立即数64，不是Android API")
    sdk_bitmap_5: str = Field("0000000000000000", alias="5", pattern=r"^[0-9a-fA-F]{16}$",
                              description="SDK+188累计条件位图，8字节小端hex；不是风险等级")
    request_count_7: UInt32 = Field(0, alias="7", description="全局业务原子计数，每次请求加1")
    session_uuid_8: str = Field("", alias="8", description="每次SDK初始化新建；monotonic→MT19937/XOR→UUIDv4")
    ri_hash_9: UInt32 | None = Field(0, alias="9",
                                     description="xxHash32(x-sap-ri ASCII)；显式值含0优先，省略或null时按本次RI自动计算")
    android_id_10: str = Field("", alias="10", description="Settings.Secure.android_id→SDK+168")
    sdk_byte_state_11: Annotated[int, Field(ge=0, le=255)] = Field(
        255, alias="11", description="SDK+180原生初始化0xff；枚举含义未命名")
    certificate_md5_13: str = Field("", alias="13",
                                    description="APK签名证书DER的MD5；config原始槽13与独立DER复算一致，早期13/33语义标注相反")
    sdk_boolean_14: bool = Field(False, alias="14", description="SDK+1a9 & 1；初始false，未观察的true分支不猜含义")
    elapsed_seconds_15: UInt32 = Field(0, alias="15", description="本次seconds−SDK首次业务seconds，截uint32")
    stats_16: SignatureStats = Field(default_factory=SignatureStats, alias="16")
    persistent_uuid_17: str = Field("", alias="17",
                                    description="SP E1YASQpPEEUQWR1CCUwVVVVw；安装时间绑定TLV缓存，失效重建UUIDv4")
    config_timestamp_18: UInt64 = Field(0, alias="18", description="有效updateRequestCfg根槽2，不是当前请求时间")
    package_name_19: str = Field("", alias="19", description="Context.getPackageName→SDK+1c8")
    vm_zero_20: UInt32 = Field(0, alias="20", description="该版VM pc7b7：0xec XOR 0xec得到0")
    sdk_status_word_21: UInt64 = Field(0, alias="21", description="Java SDK每项状态占3bit，经cache4269写SDK+1e8")
    state_load_result_22: UInt32 = Field(0, alias="22", description="原生状态文件加载码1..6；6为文件合法，可能已过期")
    state_count_23: UInt32 = Field(1, alias="23", description="初始1；有效且未过期时累加状态文件根槽4")
    state_value_24: UInt32 = Field(0, alias="24", description="有效且未过期状态文件根槽0，未按数值猜名")
    metric_32_25: UInt32 = Field(0, alias="25", description="RI统计记录+32；非零更新含义未命名")
    stack_trace_26: str = Field("", alias="26",
                                description="Throwable.getStackTrace各StackTraceElement.toString组装；区分ART采集与模拟器JVM栈")
    window_count_27: UInt32 = Field(0, alias="27", description="RI统计记录+36的计数")
    proof_nonce_28: UInt64 = Field(0, alias="28", description="最小nonce：SHA256(RI ASCII+nonce十进制)满足配置前导零位")
    proof_elapsed_ms_29: UInt32 = Field(0, alias="29", description="PoW两次monotonic之差整除1000000；未启用为0")
    java_sdk_versions_30: str = Field("", alias="30", description="三个Java SDK static int转十进制用_拼接")
    mini_uuid_31: str = Field("", alias="31", description="SP mini-uuid；缺失时毫秒时间-新UUIDv4")
    sdk_text_a8_32: str = Field("null", alias="32", description="SDK+a8初始化字面量null，类型是字符串")
    advertising_id_33: str = Field("", alias="33",
                                   description="广告ID；config原始槽33与同设备report字段45实采一致，早期13/33语义标注相反")
    sdk_text_d8_34: str = Field("", alias="34", description="SDK+d8初始空串，非空更新含义未命名")
    brand_35: str = Field("", alias="35", description="native属性/Build.BRAND回退→cache4148")
    model_36: str = Field("", alias="36", description="ro.product.model→cache4106")
    mmp_id_37: str = Field("", alias="37", description="callback78→ShopeeTracker/MMPIDHandler→cache4366")
    referrer_38: str = Field("", alias="38", description="setReferURL原JNI命令65499输入")
    jni_pointer_distance_39: UInt64 = Field(0, alias="39",
                                            description="abs(FindClass−DefineClass) XOR ((7−19×SDK版本)&255)，uint64")
    find_class_pointer_40: str = Field("", alias="40", description="FindClass地址小写hex文本逐字节XOR盐，再大写hex")
    request_class_handle_41: str = Field("", alias="41", description="Request类JNI句柄，编码同40")
    sdk_text_240_42: str = Field("", alias="42", description="SDK+240初始空串，非空更新含义未命名")
    android_api_43: UInt32 = Field(0, alias="43", description="ro.build.version.sdk解析，失败回退Build.VERSION.SDK_INT")

    # 结构元数据：不是明文槽，决定 FlatBuffer 的创建顺序/引用关系。
    string_slots: list[int] | None = Field(None, description="实际引用的字符串槽；None为普通业务的全部字符串槽")
    table_order: list[int] | None = Field(None, description="原生setter顺序；None为普通业务顺序，解密时保留report差异")
    vector_present: bool = Field(True, description="槽5是否在根表引用；原生即使不引用也创建8字节向量")
    unused_string: str = Field("", description="原生第19次字符串创建的输入，无根表引用")

    @model_validator(mode="before")
    @classmethod
    def accept_legacy(cls, value):
        """兼容原接口字典和保存的原SO结构；转换只在输入边界进行。"""
        if not isinstance(value, dict):
            return value
        if "created_strings" in value:
            data = {str(k): v for k, v in value["created_strings"].items() if str(k) != "unused"}
            data.update({str(k): v for k, v in value.get("scalars", {}).items()})
            data["5"] = value["vector_hex"]
            tail = value.get("tail_bits", {})
            data["unused_string"] = value["created_strings"].get("unused", "")
        elif "str" in value:
            data = {str(k): v for k, v in value["str"].items()}
            for key in ("scal", "u8", "u64"):
                data.update({str(k): v for k, v in value.get(key, {}).items()})
            vector = value.get("vec8", bytes(8))
            data["5"] = vector.hex() if isinstance(vector, bytes) else vector
            tail = value.get("tail", {})
            data["string_slots"] = [int(k) for k in value["str"]]
        else:
            return {str(k): v for k, v in value.items()}
        data["16"] = {str(k): struct.unpack("<f", struct.pack("<I", v))[0] if int(k) in (2, 3) else v
                      for k, v in tail.items()}
        for key in ("string_slots", "table_order", "vector_present", "unused_string"):
            if key in value:
                data[key] = value[key]
        return data
