"""槽5 sdk_bitmap的只读解析参数。"""
from pydantic import AliasChoices, BaseModel, Field


class BitmapDecryptRequest(BaseModel):
    bitmap: str = Field(
        validation_alias=AliasChoices("bitmap", "sdk_bitmap"),
        pattern=r"^[0-9a-fA-F]{16}$",
        description="槽5的8字节小端hex，16个字符；兼容sdk_bitmap参数名",
        examples=["c001800000000080"],
    )
