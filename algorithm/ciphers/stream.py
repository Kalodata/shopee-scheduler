# -*- coding: utf-8 -*-
"""流密码：ChaCha20 / Salsa20 块函数、流式 XOR、ChaCha 前缀材料派生。"""
import struct

from algorithm.ciphers.primitives import MASK32, rol32


def _chacha_quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & MASK32
    state[d] = rol32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = rol32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & MASK32
    state[d] = rol32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = rol32(state[b] ^ state[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20 requires a 32-byte key and 12-byte nonce")

    initial = list(
        struct.unpack(
            "<16I",
            b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce,
        )
    )
    state = initial.copy()
    for _ in range(10):
        _chacha_quarter_round(state, 0, 4, 8, 12)
        _chacha_quarter_round(state, 1, 5, 9, 13)
        _chacha_quarter_round(state, 2, 6, 10, 14)
        _chacha_quarter_round(state, 3, 7, 11, 15)
        _chacha_quarter_round(state, 0, 5, 10, 15)
        _chacha_quarter_round(state, 1, 6, 11, 12)
        _chacha_quarter_round(state, 2, 7, 8, 13)
        _chacha_quarter_round(state, 3, 4, 9, 14)

    return struct.pack("<16I", *((left + right) & MASK32 for left, right in zip(initial, state)))


def _salsa_quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[b] ^= rol32((state[a] + state[d]) & MASK32, 7)
    state[c] ^= rol32((state[b] + state[a]) & MASK32, 9)
    state[d] ^= rol32((state[c] + state[b]) & MASK32, 13)
    state[a] ^= rol32((state[d] + state[c]) & MASK32, 18)


def salsa20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 8:
        raise ValueError("Salsa20 requires a 32-byte key and 8-byte nonce")

    constants = struct.unpack("<4I", b"expand 32-byte k")
    key_words = struct.unpack("<8I", key)
    nonce_words = struct.unpack("<2I", nonce)
    initial = [
        constants[0], key_words[0], key_words[1], key_words[2],
        key_words[3], constants[1], nonce_words[0], nonce_words[1],
        counter & MASK32, (counter >> 32) & MASK32, constants[2], key_words[4],
        key_words[5], key_words[6], key_words[7], constants[3],
    ]
    state = initial.copy()
    for _ in range(10):
        _salsa_quarter_round(state, 0, 4, 8, 12)
        _salsa_quarter_round(state, 5, 9, 13, 1)
        _salsa_quarter_round(state, 10, 14, 2, 6)
        _salsa_quarter_round(state, 15, 3, 7, 11)
        _salsa_quarter_round(state, 0, 1, 2, 3)
        _salsa_quarter_round(state, 5, 6, 7, 4)
        _salsa_quarter_round(state, 10, 11, 8, 9)
        _salsa_quarter_round(state, 15, 12, 13, 14)

    return struct.pack("<16I", *((left + right) & MASK32 for left, right in zip(initial, state)))


def stream_xor(data: bytes, block, key: bytes, nonce: bytes) -> bytes:
    stream = b"".join(block(key, counter, nonce) for counter in range((len(data) + 63) // 64))
    return bytes(a ^ b for a, b in zip(data, stream))


def derive_chacha_static_word(secret: bytes) -> int:
    """xxHash32 变体（自定义初值/轮常量）派生 ChaCha 前缀静态字。"""
    prime1 = 0x9E3779B1
    prime2 = 0x85EBCA77
    prime3 = 0xC2B2AE3D
    prime4 = 0x27D4EB2F
    prime5 = 0x165667B1
    offset = 0

    if len(secret) < 16:
        state = prime5
    else:
        lanes = [0x24234428, prime2, 0, 0x61C8864F]
        while offset + 16 <= len(secret):
            for lane in range(4):
                word = int.from_bytes(secret[offset + lane * 4: offset + lane * 4 + 4], "little")
                lanes[lane] = (rol32((lanes[lane] + word * prime2) & MASK32, 13) * prime1) & MASK32
            offset += 16
        state = (
            rol32(lanes[0], 1)
            + rol32(lanes[1], 7)
            + rol32(lanes[2], 12)
            + rol32(lanes[3], 18)
        ) & MASK32

    state = (state + len(secret)) & MASK32
    while offset + 4 <= len(secret):
        word = int.from_bytes(secret[offset: offset + 4], "little")
        state = (rol32((state + word * prime3) & MASK32, 17) * prime4) & MASK32
        offset += 4
    while offset < len(secret):
        state = (rol32((state + secret[offset] * prime5) & MASK32, 11) * prime1) & MASK32
        offset += 1

    state ^= state >> 15
    state = (state * prime2) & MASK32
    state ^= state >> 13
    state = (state * prime3) & MASK32
    return (state ^ (state >> 16)) & MASK32


def build_chacha_prefix_material(static_word: int) -> bytes:
    return struct.pack("<III", 0x3E9, 0x20001, static_word)
