"""HTTP 出口：所有请求都通过 send()，避免直接调用底层 session 方法。"""
import secrets

from curl_cffi.requests import Response, Session

from captcha import config
from captcha.utils.signers import Signer


def send(session: Session, method: str, url: str, *, headers: dict,
         data: bytes | str | None = None,
         raise_for_status: bool = False) -> Response:
    """curl → Python 的唯一出口；返回原始响应，状态码由调用方检查。"""
    response = session.request(method, url, headers=headers, data=data)
    if raise_for_status:
        response.raise_for_status()
    return response


def sign_headers(signer: Signer, url: str, method: str, body) -> dict[str, str]:
    """SAP 签名头；signer 为 PureSigner 或 SapSigner。"""
    return signer.sign(url, method, body)


def risk_headers(sz_fingerprint: str | None = None) -> dict[str, str]:
    """真实浏览器 generate / verify 都会带的 SDK 与风控头。

    已验证项目里这两步都带；缺 af-ac-enc-sz-token 时 verify 会被风控拒绝
    （31600029），表现为“识别出的距离怎么都不对”。
    """
    return {
        "x-sz-sdk-version": config.SZ_SDK_VERSION,
        "af-ac-enc-dat": secrets.token_hex(8),
        "af-ac-enc-sz-token": sz_fingerprint or config.SZ_FINGERPRINT,
    }
