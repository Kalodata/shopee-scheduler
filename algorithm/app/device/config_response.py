"""config 响应解密: 同次 GCM -> Base64 外壳 -> 内层 GCM/zlib/JSON。"""
import base64
import json
import zlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def cloud_configuration(envelope: dict) -> dict:
    key = b"spsdtCloud@#2021"
    ciphertext = base64.b64decode(envelope["content"], validate=True)
    tag = base64.b64decode(envelope["contenttag"], validate=True)
    return json.loads(zlib.decompress(AESGCM(key).decrypt(key, ciphertext + tag, b"")))


def decode_response(data: str, params: dict) -> tuple[bytes, dict, dict]:
    """返回 (外层明文, envelope, 配置 dict)。"""
    outer = AESGCM(bytes.fromhex(params["mask_hex"])).decrypt(
        bytes.fromhex(params["iv_hex"]), base64.b64decode(data, validate=True), b"")
    envelope = json.loads(base64.b64decode(outer, validate=True))
    return outer, envelope, cloud_configuration(envelope)
