# -*- coding: utf-8 -*-
"""RC6-32/20/32 分组加解密与 key 派生。"""
import struct

from algorithm.ciphers.primitives import MASK32, rol32


def _expand_key(key: bytes) -> list[int]:
    key_words = list(struct.unpack("<8I", key))
    subkeys = [
        (0xB7E15163 + index * 0x9E3779B9) & MASK32
        for index in range(44)
    ]

    left = right = key_index = subkey_index = 0
    for _ in range(132):
        left = subkeys[subkey_index] = rol32(
            subkeys[subkey_index] + left + right,
            3,
        )
        right = key_words[key_index] = rol32(
            key_words[key_index] + left + right,
            left + right,
        )
        subkey_index = (subkey_index + 1) % 44
        key_index = (key_index + 1) % 8
    return subkeys


def rc6_32_20_32_encrypt_block(key: bytes, block: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("RC6-32/20/32 key 必须为 32 字节")
    if len(block) != 16:
        raise ValueError("RC6 block 必须为 16 字节")

    subkeys = _expand_key(key)
    a, b, c, d = struct.unpack("<4I", block)
    b = (b + subkeys[0]) & MASK32
    d = (d + subkeys[1]) & MASK32
    for round_index in range(1, 21):
        t = rol32((b * ((2 * b + 1) & MASK32)) & MASK32, 5)
        u = rol32((d * ((2 * d + 1) & MASK32)) & MASK32, 5)
        a = (rol32(a ^ t, u) + subkeys[2 * round_index]) & MASK32
        c = (rol32(c ^ u, t) + subkeys[2 * round_index + 1]) & MASK32
        a, b, c, d = b, c, d, a
    a = (a + subkeys[42]) & MASK32
    c = (c + subkeys[43]) & MASK32
    return struct.pack("<4I", a, b, c, d)


def rc6_32_20_32_decrypt_block(key: bytes, block: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("RC6-32/20/32 key 必须为 32 字节")
    if len(block) != 16:
        raise ValueError("RC6 block 必须为 16 字节")

    subkeys = _expand_key(key)
    a, b, c, d = struct.unpack("<4I", block)
    a, c = (a - subkeys[42]) & MASK32, (c - subkeys[43]) & MASK32
    for round_index in range(20, 0, -1):
        a, b, c, d = d, a, b, c
        u = rol32(d * ((2 * d + 1) & MASK32), 5)
        t = rol32(b * ((2 * b + 1) & MASK32), 5)
        c = rol32((c - subkeys[2 * round_index + 1]) & MASK32, -t) ^ u
        a = rol32((a - subkeys[2 * round_index]) & MASK32, -u) ^ t
    b, d = (b - subkeys[0]) & MASK32, (d - subkeys[1]) & MASK32
    return struct.pack("<4I", a, b, c, d)


def derive_rc6_key(shared_key: bytes, out16: bytes) -> bytes:
    if len(shared_key) != 32 or len(out16) != 16:
        raise ValueError("RC6 key 派生需要 32 字节 shared_key 和 16 字节 out16")
    return shared_key[16:32] + out16


def rc6_crypt(key: bytes, data: bytes) -> bytes:
    """SDK Qe7：RC6-32/20，key 补零到 4 字节倍数，data 补零到 16 字节。"""
    key = bytes(key) + b"\0" * (-len(key) % 4)
    if not key:
        raise ValueError("Empty RC6 key")
    lanes = list(struct.unpack("<" + "I" * (len(key) // 4), key))
    schedule = [(0xB7E15163 + index * 0x9E3779B9) & MASK32 for index in range(44)]
    left = right = i = j = 0
    for _ in range(len(lanes) if len(lanes) > 44 else 132):
        left = schedule[i] = rol32(schedule[i] + left + right, 3)
        right = lanes[j] = rol32(lanes[j] + left + right, left + right)
        i = (i + 1) % 44
        j = (j + 1) % len(lanes)
    data = bytes(data) + b"\0" * (-len(data) % 16)
    output = bytearray()
    for offset in range(0, len(data), 16):
        a, b, c, d = struct.unpack_from("<4I", data, offset)
        b = (b + schedule[0]) & MASK32
        d = (d + schedule[1]) & MASK32
        for round_index in range(1, 21):
            t = rol32(b * (2 * b + 1), 5)
            u = rol32(d * (2 * d + 1), 5)
            a = (rol32(a ^ t, u) + schedule[2 * round_index]) & MASK32
            c = (rol32(c ^ u, t) + schedule[2 * round_index + 1]) & MASK32
            a, b, c, d = b, c, d, a
        a = (a + schedule[42]) & MASK32
        c = (c + schedule[43]) & MASK32
        output.extend(struct.pack("<4I", a, b, c, d))
    return bytes(output)
