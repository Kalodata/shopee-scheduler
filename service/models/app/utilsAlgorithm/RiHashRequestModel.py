"""签名槽9 ri_hash的计算参数。"""
from pydantic import AliasChoices, BaseModel, Field


class RiHashRequest(BaseModel):
    x_sap_ri: str = Field(
        validation_alias=AliasChoices("x_sap_ri", "x-sap-ri"),
        pattern=r"^[0-9a-fA-F]{52}$",
        description="同次请求完整的52字符RI文本；按原始ASCII计算，不解码hex、不转换大小写",
    )
