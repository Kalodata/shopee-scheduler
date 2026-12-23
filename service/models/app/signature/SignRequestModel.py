from typing import Optional

from pydantic import AliasChoices, BaseModel, ConfigDict, Field

from service.models.app.device.RequestConfigModel import RequestConfig
from service.models.app.signature.SignatureDeviceModel import SignatureDevice, SignatureStats, UInt32, UInt64


class SignatureRuntime(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    seconds: UInt32 | None = Field(None, description="RI/长值epoch秒数，无需加1；缺省读取本机时间")
    ri_ns: UInt64 | None = Field(None, description="RI tail的monotonic纳秒；缺省本地生成")
    control_us: UInt64 | None = Field(None, description="control的realtime微秒；缺省本地生成")
    control_ns: UInt64 | None = Field(None, description="control的monotonic纳秒；缺省本地生成")
    word_ns: UInt64 | None = Field(None, description="动态字的monotonic纳秒；缺省本地生成")
    suffix_ns: UInt64 | None = Field(None, description="短值后缀的monotonic纳秒；缺省本地生成")
    ri_flag: int | None = Field(None, ge=0, le=1, description="业务RI builder低位标志；缺省沿用平铺参数或1")
    proof_elapsed_ms: UInt32 | None = Field(None, description="显式PoW耗时，优先于模型槽29；两处均未提供时本地测量")
    elapsed_ms: UInt32 | None = Field(None, description="report外层耗时；缺省本地测量，显式0保留")


class SignRequest(BaseModel):
    """统一签名请求: 业务接口与设备上报共用，按 url 自动分流。"""

    url: str = Field(description="请求 url；report 走设备两头签名，其余走业务多签名")
    body: str | bytes | dict | None = Field(
        default=None, description="最终请求 body；dict 会按紧凑 JSON 编码，device 类型必须是最终 bytes")
    device: SignatureDevice = Field(default_factory=SignatureDevice,
                                    validation_alias=AliasChoices("device_model", "device"),
                                    description="完整44槽模型，优先传解密返回的device_model；兼容旧device参数，计数和环境由调用方维护")
    runtime: SignatureRuntime | None = Field(None,
                                             description="可选运行参数，可只传部分；显式值优先，缺少项使用平铺参数或本机时钟")
    raw_buffer_hex: Optional[str] = Field(default=None,
                                          description="原始FlatBuffer hex，与device_model择一；raw优先，已有槽9保留，缺少时按本次RI计算")
    state: Optional[dict] = Field(default=None,
                                  description="report的SDK内层/外层状态；SDK6410必须显式提供，缺省只兼容ID历史样本，业务签名不使用")
    request_config: RequestConfig | str | None = Field(default=None,
                                                       description="生效的updateRequestCfg模型或原Base64；业务签名使用其CV、版本、时间戳及PoW策略")
    proof_elapsed_ms: int | None = Field(default=None, ge=0, le=0xffffffff,
                                         description="显式PoW耗时；未提供时取显式槽29，否则本地测量")
    elapsed_ms: int | None = Field(default=None, ge=0, le=0xffffffff, description="旧式平铺参数：report外层耗时")
    x_sap_ri_runtime_flag: int = Field(1, ge=0, le=1, description="原生RI builder输入的低位标志")

    control_realtime_us: Optional[int] = Field(default=None, description="旧式平铺参数：CLOCK_REALTIME微秒；缺省本地生成")
    value_realtime_seconds: Optional[int] = Field(default=None,
                                                  description="兼容旧参数：短值秒参数，RI/长值校验秒为此值减1")
    control_monotonic_ns: Optional[int] = Field(default=None, description="CLOCK_MONOTONIC 纳秒")
    value_dynamic_word_monotonic_ns: Optional[int] = Field(default=None, description="CLOCK_MONOTONIC 纳秒")
    suffix_monotonic_ns: Optional[int] = Field(default=None, description="CLOCK_MONOTONIC 纳秒")
    x_sap_ri_tail_monotonic_ns: Optional[int] = Field(default=None, description="CLOCK_MONOTONIC 纳秒")
