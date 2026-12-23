from pydantic import BaseModel, ConfigDict, Field


class ConfigEncryptRequest(BaseModel):
    """config/report 正文加密请求；对应 algorithm.app.device.encrypt.encrypt_body。"""

    model_config = ConfigDict(extra="forbid")

    fields: dict[str, str] = Field(description="明文字段：字段编号字符串 → 报告原格式字符串")
    report_nonce: str | None = Field(
        None, description="32位大写字母/数字；缺省按当前时间生成本次材料")
    timestamp_ms: int | None = Field(
        None, description="13位毫秒时间戳；缺省取当前时间")
    iv_hex: str | None = Field(
        None, description="24 个 hex 字符的 12 字节 IV；缺省生成本次材料")
    mask_hex: str | None = Field(
        None, description="32 个 hex 字符的 16 字节 mask；缺省按本次 ECDH 生成")
    prefix_hex: str | None = Field(
        None, description="外层头 + SPKI + 可选 tag0；缺省生成本次材料")
    sdk_version: int = Field(5940, description="生成 prefix 时写入的 SDK 版本")
    extra_tlv_hex: str = Field("", description="生成 prefix 时附加的 tag0 TLVs")
