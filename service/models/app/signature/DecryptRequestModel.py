from typing import Optional

from pydantic import BaseModel, Field
from service.models.app.device.RequestConfigModel import RequestConfig


class DecryptRequest(BaseModel):
    long_value: str = Field(description="业务长值或report完整x-sap-a；自定义Base64，支持v0-v3")
    x_sap_ri: str = Field(description="同一请求的 x-sap-ri 值(hex)")
    path: Optional[str] = Field(default=None, description="所有版本均需完整path/query；也可传完整URL")
    request_config: RequestConfig | str | None = Field(default=None,
                                                       description="同次生效的updateRequestCfg模型或Base64，解密使用其32字节CV")
    model_only: bool = Field(False, description="只返回status/version/device_model，省略旧字符串视图、raw和device_full")
