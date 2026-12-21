"""V8 版 SAP 签名入口。

首次调用时按 origin 初始化 SapSigner，同一 origin 复用；
V8 会话内部有可变的全局状态，调用串行执行。
"""
import threading
from urllib.parse import urlsplit

from .signer import SapSigner

_signers = {}
_signers_lock = threading.Lock()

__all__ = ["sign", "SapSigner"]


def sign(url, method="GET", body=None):
    """返回由 sap.js 在 V8 中计算的 x-sap-ri / x-sap-sec。"""
    parsed = urlsplit(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    with _signers_lock:
        signer = _signers.get(origin)
        if signer is None:
            signer = _signers[origin] = SapSigner(origin)
        return signer.sign(url, method=method, body=body)
