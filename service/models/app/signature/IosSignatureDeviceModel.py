"""Shopee TW iOS 3.87.12 System B 的32槽设备模型。"""
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from service.models.app.signature.SignatureDeviceModel import UInt32


class IOSSignatureStats(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    # 原生子表的槽0/2/3。未确定的统计语义保留为槽号。
    count_0: UInt32 = 0
    value_2: float = Field(0, allow_inf_nan=False)
    value_3: float = Field(0, allow_inf_nan=False)


class IOSSignatureDevice(BaseModel):
    """已知常量使用该样本版本，其余默认空输入，不沿用模拟器的标识符或机型。"""
    model_config = ConfigDict(populate_by_name=True, extra="forbid", validate_assignment=True)

    text_0: str = Field("", alias="0")
    sdk_version_1: UInt32 = Field(6300, alias="1")
    bundle_id_2: str = Field("com.beeasy.shopee.tw", alias="2")
    app_version_3: str = Field("3.87.12", alias="3")
    constant_4: UInt32 = Field(64, alias="4")
    os_version_hex_5: Annotated[str, Field(pattern=r"^[0-9a-fA-F]{16}$")] = Field("0000000000000000", alias="5")
    short_dfp_6: str = Field("", alias="6")
    flags_7: UInt32 = Field(1, alias="7")
    app_dfp_8: str = Field("", alias="8")
    ri_hash_9: UInt32 | None = Field(None, alias="9", description="省略/null时按本次RI的ASCII文本计算xxHash32；显式0保留")
    idfa_10: str = Field("", alias="10")
    os_major_15: UInt32 = Field(0, alias="15")
    stats_16: IOSSignatureStats = Field(default_factory=IOSSignatureStats, alias="16")
    idfv_17: str = Field("", alias="17")
    tail_hash_20: UInt32 | None = Field(None, alias="20", description="省略时按本次短值尾部和runtime.tail_hash_selector计算")
    mini_uuid_23: str = Field("", alias="23")
    text_24: str = Field("", alias="24")
    text_25: str = Field("", alias="25")
    text_26: str = Field("", alias="26")
    spdf_27: str = Field("", alias="27")
    text_28: str = Field("", alias="28")
    request_count_29: UInt32 = Field(0, alias="29")
    os_version_short_30: str = Field("", alias="30")
    model_31: str = Field("", alias="31")
