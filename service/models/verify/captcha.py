"""验证码指纹与 SAP profile 模型。"""
from pydantic import BaseModel, ConfigDict, JsonValue

from service.models.verify.CaptchaFingerprint import CaptchaFingerprint

__all__ = ["CaptchaFingerprint", "PureSapProfile"]


class PureSapProfile(BaseModel):
    """对应设备的原纯算 SAP profile；不把 a0 字段猜测映射为 SAP 槽位。"""
    model_config = ConfigDict(extra="forbid")

    sdk_version: str
    sdk_sha256: str
    provenance: dict[str, JsonValue]
    clock_reference: dict[str, JsonValue]
    runtime_state: list[JsonValue]
    performance_entries: int
    probe_inputs: dict[str, JsonValue]
    plain_inputs: dict[str, JsonValue]
    vm_telemetry: dict[str, JsonValue]
