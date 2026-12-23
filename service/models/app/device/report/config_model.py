"""/v3/config 的明文结构；仅对应 Shopee 3.70.28 当前默认 config 分支。

字段是 SDK 缓存处理后的值；直接实例化不会再次裁剪。
原始系统属性用 from_properties() 转换。证据见 docs/config明文来源对照表.md。
"""
from pydantic import BaseModel, ConfigDict, Field


class ConfigPlaintext(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", strict=True)

    device_model: str = Field(
        "", alias="10", examples=["Pixel 6"],
        description='ro.product.model → 原生缓存4106裁两端ASCII空白 → 字段10；缓存为空时重新读取原属性且不裁剪。不回退Build.MODEL；空串仍提交。')
    brand: str = Field(
        "", alias="52", examples=["google"],
        description='初始化：ro.product.brand原串为空时回退Build.BRAND → 缓存4148裁两端ASCII空白；config：缓存为空时重读原属性，不再回退/裁剪。空串仍提交52。')

    @classmethod
    def from_properties(cls, properties: dict[str, str | None], build_brand: str = ""):
        """初始化及config时属性未变化的两级规则；build_brand只供初始化回退。"""
        model = (properties.get("ro.product.model") or "").split("\0", 1)[0]
        brand = (properties.get("ro.product.brand") or "").split("\0", 1)[0]
        cached_model = model.strip(" \t\n\r\v\f")
        cached_brand = (brand or build_brand).strip(" \t\n\r\v\f")
        return cls(device_model=cached_model or model, brand=cached_brand or brand)

    def to_fields(self) -> dict[str, str]:
        # config始终写两项，包括空字符串；不按report的非空过滤规则删除。
        return self.model_dump(by_alias=True)
