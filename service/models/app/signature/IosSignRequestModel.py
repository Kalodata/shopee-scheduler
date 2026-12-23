"""iOS四/五项业务请求头的输入。随机材料可显式传入以复现原生输出。"""
from typing import Annotated, Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, model_validator

from service.models.app.signature.IosSignatureDeviceModel import IOSSignatureDevice
from service.models.app.signature.SignatureDeviceModel import UInt32, UInt64

Hex4 = Annotated[str, Field(pattern=r"^[0-9a-fA-F]{8}$")]
Hex8 = Annotated[str, Field(pattern=r"^[0-9a-fA-F]{16}$")]
Hex32 = Annotated[str, Field(pattern=r"^[0-9a-fA-F]{64}$")]
Selector = Annotated[int, Field(ge=1, le=9)]
IOS_CHAINING_VALUE_HEX = "a59588f1359406bc0d04a4766f188a2017ee1229dccfcc7f4514477f02e51394"


class IOSSignatureRuntime(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    seconds: UInt32 | None = None
    ri_ns: UInt64 | None = None
    x_sap_ri: Annotated[str, Field(pattern=r"^[0-9a-fA-F]{52}$")] | None = None
    dynamic_word_hex: Hex4 | None = None
    selectors: tuple[Selector, Selector, Selector] | None = None
    random_tail_hex: Annotated[str, Field(pattern=r"^[0-9a-fA-F]{12}$")] | None = None
    control_prefix_hex: Annotated[str, Field(pattern=r"^[0-9a-fA-F]{4}$")] | None = None
    control_padding_hex: Hex8 | None = None
    s2_suffix_hex: Hex4 | None = None
    tail_hash_selector: Selector = Field(5, description="独立于三个头名选择器；未显式传入时选用已观测分支5")
    version: Literal[0, 1, 2, 3] | None = None

    @model_validator(mode="after")
    def distinct_header_selectors(self):
        if self.selectors is not None and len(set(self.selectors)) != 3:
            raise ValueError("iOS三个动态头名必须使用不同的selector")
        return self


class IOSSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: Literal["ios"] = "ios"
    url: str = Field(min_length=1, description="完整URL或path/query，保留原始转义和查询参数顺序")
    body: str | bytes | dict | None = Field(None, description="最终请求体；dict与Android入口一样按紧凑JSON编码")
    device: IOSSignatureDevice = Field(default_factory=IOSSignatureDevice,
                                       validation_alias=AliasChoices("device_model", "device"))
    runtime: IOSSignatureRuntime = Field(default_factory=IOSSignatureRuntime)
    raw_buffer_hex: Annotated[str, Field(pattern=r"^(?:[0-9a-fA-F]{2})+$")] | None = Field(
        None, description="已有的32槽原始明文，传入时优先于device_model")
    chaining_value_hex: Hex32 = IOS_CHAINING_VALUE_HEX


class IOSDecryptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: Literal["ios"] = "ios"
    url: str = Field(min_length=1)
    headers: dict[str, str] = Field(description="同一次签名的完整四项/五项输出")
    chaining_value_hex: Hex32 = IOS_CHAINING_VALUE_HEX
