"""SAP 签名器选择；pure 本地纯算，v8 按需加载原生扩展。"""
from typing import Protocol


class Signer(Protocol):
    """PureSigner / SapSigner 的共同签名接口。"""

    def sign(self, url: str, method: str = "GET", body=None) -> dict[str, str]:
        ...


def get_signer(origin: str, engine: str = "pure", sap_profile: dict | None = None) -> Signer:
    engine = (engine or "pure").lower()
    if engine == "v8":
        from algorithm.web.signature.v8_auto.sap import SapSigner
        return SapSigner(origin, profile=sap_profile)
    if engine != "pure":
        raise ValueError("sign_engine 只能是 pure 或 v8")
    from algorithm.web.signature import PureSigner
    return PureSigner(origin, profile=sap_profile)
