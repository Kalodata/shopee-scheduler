"""config/report 正文加密材料: P-256 ECDH、nonce、IV、prefix。"""
import base64
import struct
import time

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, load_der_public_key,
)

from algorithm.ciphers.MT19937 import MT19937

SERVER_PUBLIC_KEY_DER = base64.b64decode(
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgEl+dNEVzv8PwSEtWfByQENDJnTKq3qXIyLPa7IRJtL4hDrvjlHbtpJO8YZZJjqIxmD2pLfkXKlOzsDdKVyqmw==")


def make_nonce(realtime_us):
    state = MT19937(realtime_us & 0xffffffff).next_uint32() % 2147483647 or 1
    chars = []
    for _ in range(32):
        state = state * 48271 % 2147483647
        digit = state % 36
        chars.append(chr(digit + (48 if digit < 10 else 55)))
    return "".join(chars)


def make_iv(monotonic_ns):
    mt = MT19937((monotonic_ns & 0xffffffff) ^ 0xabcdef12)
    xor = bytes.fromhex("12efcdab")
    return bytes((mt.next_uint32() & 255) ^ xor[i % 4] for i in range(12))


def make_body_params(*, nonce_seed_us=None, timestamp_ms=None, iv_seed_ns=None,
                     private_scalar=None, extra_tlv_hex="", sdk_version=5940):
    """新生成 encrypt_body 所需参数; 显式种子可复现。"""
    nonce_seed_us = time.time_ns() // 1000 if nonce_seed_us is None else nonce_seed_us
    timestamp_ms = time.time_ns() // 1_000_000 if timestamp_ms is None else timestamp_ms
    private = (ec.generate_private_key(ec.SECP256R1()) if private_scalar is None
               else ec.derive_private_key(private_scalar, ec.SECP256R1()))
    public = private.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    shared = private.exchange(ec.ECDH(), load_der_public_key(SERVER_PUBLIC_KEY_DER))
    iv_seed_ns = time.monotonic_ns() if iv_seed_ns is None else iv_seed_ns
    prefix = bytes.fromhex("0d1b03") + struct.pack(">6I", 11, len(public), 0, 0, sdk_version, 1001)
    prefix += public + bytes.fromhex(extra_tlv_hex)
    return dict(report_nonce=make_nonce(nonce_seed_us), timestamp_ms=timestamp_ms,
                iv_hex=make_iv(iv_seed_ns).hex(), mask_hex=shared[::2].hex(),
                prefix_hex=prefix.hex())
