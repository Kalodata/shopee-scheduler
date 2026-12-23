"""本版本 report 外层校验：CityHash32 + 定制 SHA-256 轮函数。

来源：原 SO SHA256 687e7200b2e43142754f0e277f2c5decdd34e45e5fb8b83ab7938806734b27f3。
0x1c5ae8 动态材料，0x1c500c IV，0x1bd7c0 压缩，0x612460 CityHash32。
此模块不加载 SO；本地迁移核验见 analysis/report-chain/。
原始/中间值取证保存在同级 shopee/analysis/signature-34/。
"""
import struct

from algorithm.ciphers.sap_hash import (
    INITIAL_STATE, MASK32, ROUND_CONSTANTS, cityhash32, expand_words, is_prime,
    rol, ror, sha_a, sha_b,
)


def derive_outer_words(x_sap_ri):
    seed = x_sap_ri[:16].encode('ascii')
    if len(seed) != 16:
        raise ValueError('RI is too short')
    words = []
    for i in range(16):
        raw = seed[(i % 4)*4:(i % 4+1)*4]
        word = int.from_bytes(raw, 'big')
        if i >= 4:
            word = ror(word, i)
        words.append(int.from_bytes(word.to_bytes(4, 'big'), 'little'))
    return expand_words(words)


def outer_digest(payload_hash, x_sap_ri):
    """4字节 payload CityHash -> 32字节定制摘要，不是 hashlib.sha256。"""
    data = struct.pack('<I', payload_hash) + b'\x80' + bytes(51) + struct.pack('>Q', 32)
    message = expand_words(struct.unpack('>16I', data))
    extra = derive_outer_words(x_sap_ri)
    state = list(INITIAL_STATE)
    for i in range(64):
        a, b, c, d, e, f, g, h = state
        first = (h + sha_b(e, f, g) + ROUND_CONSTANTS[i] + message[i]) & MASK32
        second = sha_a(a, b, c)
        if i % 8 == 7:
            first ^= extra[i]
        else:
            state[6-i % 8] ^= extra[i]
        a, b, c, d, e, f, g, h = state
        state = [(first+second) & MASK32, a, b, c,
                 (d+first) & MASK32, e, f, g]
    return struct.pack('>8I', *[(a+b) & MASK32 for a, b in zip(INITIAL_STATE, state)])


def outer_checksum(masked_tlv_bytes, x_sap_ri):
    return cityhash32(outer_digest(cityhash32(masked_tlv_bytes), x_sap_ri))
