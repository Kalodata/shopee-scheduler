"""字段268的固定版本AES-GCM编码；设备模型只负责保存和序列化结构。"""
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY = b"d04261134475t6d1"
HEADER = bytes.fromhex("0100000002")


def decrypt_mini268(value):
    raw = base64.b64decode(value, validate=True)
    if raw[:5] != HEADER:
        raise ValueError("Unverified Mini268 header")
    plain = AESGCM(KEY).decrypt(bytes(12), raw[5:], b"").decode("utf-8")
    return raw[:5].hex(), plain


def encrypt_mini268(plain, header_hex="0100000002"):
    if bytes.fromhex(header_hex) != HEADER:
        raise ValueError("Unverified Mini268 header")
    cipher = AESGCM(KEY).encrypt(bytes(12), plain.encode("utf-8"), b"")
    return base64.b64encode(HEADER + cipher).decode("ascii")
