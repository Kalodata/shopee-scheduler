"""业务及report内层长值v0/v1/v2/v3；版本由动态字首字节模4选择。"""
import struct

from algorithm.ciphers import (
    ARXBlockInverter,
    MASK32,
    arx_body,
    chacha20_block,
    custom_base64_decode,
    custom_base64_encode,
    derive_shared_key,
    hash_mixer_128bit,
    rc6_32_20_32_decrypt_block,
    rc6_32_20_32_encrypt_block,
    salsa20_block,
    stream_xor,
    xxhash32,
)
from algorithm.app.context import SDKConfig
from algorithm.app.signature.fields import derive_arx_state


def material(path, word, seconds, sdk=None):
    sdk = sdk or SDKConfig()
    data = path.encode() + word
    shared = derive_shared_key(sdk.blake3_chaining_value, data)
    second_bytes = seconds.to_bytes(4, "little")
    version = word[0] % 4
    if version == 0:
        return (
            sdk.chacha_static_secret[16:] + shared[:12] + second_bytes,
            sdk.chacha_static_secret[:4] + word + second_bytes,
        )
    if version == 1:
        return sdk.chacha_static_secret[:16] + shared[:8] + second_bytes + word, None
    if version == 3:
        return sdk.chacha_static_secret[16:] + shared[:16], hash_mixer_128bit(data)[:4] + word
    return None, None


def rc6_decrypt(key, block):
    return rc6_32_20_32_decrypt_block(key, block)


def encrypt_long_value(plain, path, word, seconds, sdk=None):
    if len(word) != 4 or not 0 <= seconds <= MASK32:
        raise ValueError("需要4字节动态字及uint32秒数")
    version = word[0] % 4
    sdk = sdk or SDKConfig()
    key, nonce = material(path, word, seconds, sdk)
    if version == 0:
        cipher = stream_xor(plain, chacha20_block, key, nonce)
    elif version == 1:
        padded = plain + bytes(-len(plain) % 16)
        cipher = b"".join(
            rc6_32_20_32_encrypt_block(key, padded[index:index + 16])
            for index in range(0, len(padded), 16)
        )
    elif version == 2:
        cipher = arx_body(derive_arx_state(path, word, sdk), plain + bytes(-len(plain) % 64))
    else:
        cipher = stream_xor(plain, salsa20_block, key, nonce)
    tail = struct.pack("<II", len(plain), version) + cipher
    raw = struct.pack("<I", xxhash32(tail) ^ seconds) + tail
    return custom_base64_encode(bytes(b ^ word[index % 4] for index, b in enumerate(raw)))


def decrypt_value(value, path, ri, sdk=None):
    candidates = _recover_dynamic_word(custom_base64_decode(value), ri)
    if len(candidates) != 1:
        raise ValueError("内层校验无法唯一恢复动态字")
    word, version, length, checksum, raw = candidates[0]
    if version != word[0] % 4:
        raise ValueError("版本与原SO选择规则不符")
    cipher = raw[12:]
    seconds = int.from_bytes(bytes.fromhex(ri)[:4], "little")
    sdk = sdk or SDKConfig()
    state = derive_arx_state(path, word, sdk) if version == 2 else material(path, word, seconds, sdk)
    plain = BODY_CIPHER_DECODERS[version](state, cipher)
    return plain[:length], dict(version=version, dynamic_word=word.hex(), length=length, checksum=checksum)


def _recover_dynamic_word(payload: bytes, x_sap_ri_hex: str = None):
    """反推 4 字节 dynamic_word + 真实 version(暴力 dw[0], checksum 唯一确定)。
    不带 x_sap_ri 时用结构合理性(body_len 对齐)筛, 可能多解。"""
    if len(payload) < 12:
        raise ValueError("长值不足12字节")
    ri = bytes.fromhex(x_sap_ri_hex) if x_sap_ri_hex is not None else None
    if ri is not None and len(ri) != 26:
        raise ValueError("x-sap-ri应为26字节hex")
    body_total = len(payload) - 12
    cands = []
    for d0 in range(256):
        dw = bytes([d0, payload[9], payload[10], payload[11]])
        pre = bytes(payload[index] ^ dw[index % 4] for index in range(len(payload)))
        checksum, body_len, version = struct.unpack_from("<III", pre, 0)
        if version != d0 % 4:
            continue
        alignment = 16 if version == 1 else 64 if version == 2 else 1
        if (body_len + alignment - 1) // alignment * alignment != body_total:
            continue
        if x_sap_ri_hex:
            adj = struct.unpack_from("<I", ri, 0)[0]
            if (xxhash32(pre[4:], 0) ^ (adj & MASK32)) != checksum:
                continue
        cands.append((dw, version, body_len, checksum, pre))
    return cands


def _decode_body_v2(state, body: bytes) -> bytes:
    """v2 body cipher = arx_block 的逆(纯 Python 传播)。"""
    inv = ARXBlockInverter(state)
    out = bytearray()
    for block in range(len(body) // 64):
        words = list(struct.unpack_from("<8Q", body, block * 64))
        for word in inv.invert(words):
            out += word.to_bytes(8, "little")
    return bytes(out)


def _decode_body_v0(state, body):
    return stream_xor(body, chacha20_block, *state)


def _decode_body_v1(state, body):
    key, _ = state
    return b"".join(
        rc6_decrypt(key, body[index:index + 16])
        for index in range(0, len(body), 16)
    )


def _decode_body_v3(state, body):
    return stream_xor(body, salsa20_block, *state)


BODY_CIPHER_DECODERS = {
    0: _decode_body_v0,
    1: _decode_body_v1,
    2: _decode_body_v2,
    3: _decode_body_v3,
}
