# -*- coding: utf-8 -*-
"""签名用的结构化上下文(dataclass): SDK 常量 / 运行时时钟 / 请求 / 组合。
一切经这些结构传递, 不用全局可变状态。"""
from dataclasses import dataclass, field
from service.models.app.device.RequestConfigModel import RequestConfig
from service.models.app.signature.SignatureDeviceModel import SignatureDevice


@dataclass(frozen=True)
class SDKConfig:
    blake3_chaining_value: bytes = bytes.fromhex(
        "7584f337b6d1f7794f5d78436a559b06"
        "5ecf90990ce9d59fa732b80dab5c6e75"
    )
    chacha_static_secret: bytes = b"5pC5QlE9zKWoSRBygkXKQn1X6TZ1OR49"


@dataclass(frozen=True)
class RuntimeContext:
    control_realtime_us: int
    value_realtime_seconds: int
    control_monotonic_ns: int
    value_dynamic_word_monotonic_ns: int
    suffix_monotonic_ns: int
    x_sap_ri_tail_monotonic_ns: int
    x_sap_ri_runtime_flag: int = 1
    chacha_prefix_material: bytes | None = None
    body_prefix_material: bytes | None = None
    proof_elapsed_ms: int | None = None


@dataclass(frozen=True)
class RequestContext:
    url: str
    body: bytes | None = None
    device_data: SignatureDevice | dict | None = None
    raw_buffer_hex: str | None = None  # 原始 flatbuffer hex; 传入时跳过本地构建

    @property
    def path(self) -> str:
        """完整path/query参与派生，保留编码与参数顺序。"""
        p = self.url
        if not p.startswith(("http://", "https://")):
            return p
        from urllib.parse import urlsplit
        parts = urlsplit(p)
        return f"{parts.path}?{parts.query}" if parts.query else parts.path


@dataclass(frozen=True)
class SignContext:
    request: RequestContext
    runtime: RuntimeContext
    sdk: SDKConfig = field(default_factory=SDKConfig)
    request_config: RequestConfig | None = None
