from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from service.models.app.signature.SignRequestModel import SignatureRuntime


class ReportSignRequest(BaseModel):
    """设备上报签名请求；对应 algorithm.app.signature.core.sign_report。"""

    model_config = ConfigDict(extra="forbid")

    body: str | bytes = Field(description="report 最终请求 body 的原始文本或 bytes")
    state: dict[str, Any] | None = Field(None, description="完整SDK状态；BR必须显式传入，缺省只兼容ID历史样本")
    runtime: SignatureRuntime | None = Field(None, description="可选完整或部分运行参数；缺少的时钟和耗时本地生成")
    details: bool = Field(default=False, description="是否同时返回 runtime 和 elapsed_ms 明细")
