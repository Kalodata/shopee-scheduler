"""updateRequestCfg生效后的签名配置；不是/v3/config设备明文。"""
from pydantic import BaseModel, ConfigDict, Field


class RequestConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    version: int = Field(ge=0, le=0xffffffff, description="根槽0，写入control头版本；RI格式word为2")
    chaining_value: str = Field(pattern=r"^[0-9a-fA-F]{64}$", description="根槽1，32字节BLAKE3 CV的hex")
    timestamp: int = Field(0, ge=0, le=0xffffffffffffffff, description="根槽2→长明文18")
    difficulty: int = Field(0, ge=0, le=256, description="根槽3，PoW的SHA256前导零位数")
    url_substrings: list[str] = Field(default_factory=list, description="根槽7，匹配完整path/query的子串名单")
