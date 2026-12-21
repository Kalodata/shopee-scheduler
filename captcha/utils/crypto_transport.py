"""generate 请求/响应、verify 响应使用的 CryptoJS AES-CBC。"""
import base64
import hashlib
import os

from Crypto.Cipher import AES

GENERATE_PASSPHRASE = "dRgUkXp2r5u8x/A?D(G+KbPeShVmYq3t"


def derive_key(passphrase: str | bytes, salt: bytes) -> tuple[bytes, bytes]:
    if isinstance(passphrase, str):
        passphrase = passphrase.encode()
    previous = b""
    material = b""
    while len(material) < 48:
        previous = hashlib.md5(previous + passphrase + salt).digest()
        material += previous
    return material[:32], material[32:48]


def encrypt_text(text: str, passphrase: str = GENERATE_PASSPHRASE) -> str:
    salt = os.urandom(8)
    key, iv = derive_key(passphrase, salt)
    plain = text.encode()
    padding = 16 - len(plain) % 16
    plain += bytes([padding]) * padding
    encrypted = AES.new(key, AES.MODE_CBC, iv).encrypt(plain)
    return base64.b64encode(b"Salted__" + salt + encrypted).decode()


def decrypt_text(text: str, passphrase: str = GENERATE_PASSPHRASE) -> str:
    raw = base64.b64decode(text + "=" * (-len(text) % 4))
    if raw[:8] != b"Salted__":
        return raw.decode("utf-8", "replace")
    key, iv = derive_key(passphrase, raw[8:16])
    plain = AES.new(key, AES.MODE_CBC, iv).decrypt(raw[16:])
    padding = plain[-1]
    if 1 <= padding <= 16 and plain.endswith(bytes([padding]) * padding):
        plain = plain[:-padding]
    return plain.decode("utf-8", "replace")
