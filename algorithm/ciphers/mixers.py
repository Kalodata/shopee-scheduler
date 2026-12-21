# -*- coding: utf-8 -*-
"""密钥材料混合器：128/64 位 mixer 与 body 前缀 hash（供短值/ARX 派生使用）。"""
import struct

from algorithm.ciphers.primitives import MASK64, ror64


def hash_mixer_128bit(data: bytes, seed: int = 0) -> bytes:
    if len(data) == 0:
        raise ValueError("128-bit mixer input must not be empty")

    prime_a = 0x4CF5AD432745937F
    prime_b = 0x87C37B91114253D5
    prime_c = 0x88A129EA80000000
    prime_d = 0x4E8B26FE00000000

    def mix_left(word: int) -> int:
        return (prime_a * (((prime_c * word) & MASK64) | (((prime_b * word) & MASK64) >> 33))) & MASK64

    def mix_right(word: int) -> int:
        return (prime_b * (((prime_d * word) & MASK64) | (((prime_a * word) & MASK64) >> 31))) & MASK64

    state_left = seed & MASK64
    state_right = state_left
    full_length = len(data) & ~0xF
    for offset in range(0, full_length, 16):
        left = int.from_bytes(data[offset: offset + 8], "little")
        right = int.from_bytes(data[offset + 8: offset + 16], "little")
        state_left = (5 * (ror64(mix_left(left) ^ state_left, 37) + state_right) + 1390208809) & MASK64
        state_right = (5 * (state_left + ror64(mix_right(right) ^ state_right, 33)) + 944331445) & MASK64

    tail = data[full_length:]
    if tail:
        state_left ^= mix_left(int.from_bytes(tail[:8], "little"))
        if len(tail) > 8:
            state_right ^= mix_right(int.from_bytes(tail[8:], "little"))

    mixed = state_right ^ len(data)
    first = ((state_left ^ len(data)) + mixed) & MASK64
    second = (first + mixed) & MASK64

    def avalanche(value: int) -> int:
        value ^= value >> 33
        value = (value * 0xFF51AFD7ED558CCD) & MASK64
        value ^= value >> 33
        value = (value * 0xC4CEB9FE1A85EC53) & MASK64
        value ^= value >> 33
        return value

    first = avalanche(first)
    second = avalanche(second)
    output_left = (second + first) & MASK64
    output_right = (output_left + second) & MASK64
    return output_left.to_bytes(8, "little") + output_right.to_bytes(8, "little")


def hash_mixer_64bit(data: bytes, seed: tuple[int, int] = (0, 0)) -> tuple[int, int]:
    if not data:
        raise ValueError("64-bit mixer input must not be empty")

    state_left, state_right = seed
    left = right = 0xDEADBEEFDEADBEEF
    offset = 0
    while offset + 16 <= len(data):
        word0, word1 = struct.unpack_from("<2Q", data, offset)
        value0 = (ror64((word0 + left) & MASK64, 14) + word1 + right) & MASK64
        value1 = value0 ^ state_left
        value2 = (value1 + ror64((word1 + right) & MASK64, 12)) & MASK64
        value3 = value2 ^ state_right
        value4 = (ror64(value1, 34) + value3) & MASK64
        value5 = value4 ^ value0
        value6 = (ror64(value3, 23) + value5) & MASK64
        value7 = value6 ^ value2
        value8 = (ror64(value5, 10) + value7) & MASK64
        value9 = value8 ^ value4
        value10 = (ror64(value7, 16) + value9) & MASK64
        value11 = value10 ^ value6
        value12 = (ror64(value9, 26) + value11) & MASK64
        value13 = value12 ^ value8
        value14 = (ror64(value11, 27) + value13) & MASK64
        value15 = value14 ^ value10
        value16 = (ror64(value13, 2) + value15) & MASK64
        value17 = value16 ^ value12
        value18 = (ror64(value15, 30) + value17) & MASK64
        value19 = value18 ^ value14
        state_left = (ror64(value17, 59) + value19) & MASK64
        left = state_left ^ value16
        state_right = (ror64(value19, 28) + left) & MASK64
        right = state_right ^ value18
        offset += 16
        if offset + 16 > len(data):
            break

    tail = data[offset:]
    upper = (right + (len(data) << 56)) & MASK64
    lower = left
    if len(tail) >= 8:
        lower = (lower + int.from_bytes(tail[:8], "little")) & MASK64
        tail = tail[8:]
        upper = (upper + int.from_bytes(tail, "little")) & MASK64
    else:
        lower = (lower + int.from_bytes(tail, "little")) & MASK64

    mixed0 = upper ^ lower
    rotate0 = ror64(lower, 49)
    mixed1 = (mixed0 + rotate0) & MASK64
    mixed2 = mixed1 ^ state_left
    rotate1 = ror64(mixed1, 12)
    mixed3 = (rotate1 + mixed2) & MASK64
    mixed4 = mixed3 ^ state_right
    rotate2 = ror64(mixed3, 38)
    mixed5 = (rotate2 + mixed4) & MASK64
    mixed6 = mixed5 ^ rotate0
    rotate3 = ror64(mixed5, 13)
    mixed7 = (rotate3 + mixed6) & MASK64
    mixed8 = mixed7 ^ rotate1
    rotate4 = ror64(mixed7, 36)
    mixed9 = (rotate4 + mixed8) & MASK64
    mixed10 = mixed9 ^ rotate2
    rotate5 = ror64(mixed9, 55)
    mixed11 = (rotate5 + mixed10) & MASK64
    mixed12 = mixed11 ^ rotate3
    rotate6 = ror64(mixed11, 17)
    mixed13 = (rotate6 + mixed12) & MASK64
    mixed14 = mixed13 ^ rotate4
    rotate7 = ror64(mixed13, 10)
    mixed15 = (rotate7 + mixed14) & MASK64
    folded = (ror64(mixed15, 32) + (mixed15 ^ rotate5)) & MASK64
    mixed16 = (ror64(folded, 39) + (folded ^ rotate6)) & MASK64
    output_left = ror64(mixed16, 1)
    output_right = (output_left + (mixed16 ^ rotate7)) & MASK64
    return output_left, output_right


def hash_mixer_64bit_bytes(data: bytes) -> bytes:
    """返回 hash_mixer_64bit 的完整 16 字节输出 (out16)。"""
    left, right = hash_mixer_64bit(data)
    return left.to_bytes(8, "little") + right.to_bytes(8, "little")


def hash_body_prefix(body: bytes) -> bytes:
    if not body:
        raise ValueError("body must not be empty")

    prime1 = 0x9E3779B185EBCA87
    prime2 = 0xC2B2AE3D27D4EB4F
    prime3 = 0x85EBCA77C2B2AE63
    prime4 = 0x27D4EB2F165667C5
    prime5 = 0x165667B19E3779F9
    lane3_init = 0x61C8864E7A143579

    lanes = [0x60EA27EEADC0B5D6, prime2, 0, lane3_init]
    offset = 0
    while offset + 32 <= len(body):
        for lane in range(4):
            word = int.from_bytes(body[offset + lane * 8: offset + lane * 8 + 8], "little")
            lanes[lane] = (ror64((lanes[lane] + word * prime2) & MASK64, 33) * prime1) & MASK64
        offset += 32

    state = (
                    ror64(lanes[0], 63)
                    + ror64(lanes[1], 57)
                    + ror64(lanes[2], 52)
                    + ror64(lanes[3], 46)
            ) & MASK64
    for lane in lanes:
        mixed = (ror64((lane * prime2) & MASK64, 33) * prime1) & MASK64
        state = ((state ^ mixed) * prime1 + prime3) & MASK64  # xxHash64 mergeRound

    state = (state + len(body)) & MASK64
    tail = body[offset:]
    tail_offset = 0
    while tail_offset + 8 <= len(tail):
        word = int.from_bytes(tail[tail_offset: tail_offset + 8], "little")
        mixed = (ror64((word * prime2) & MASK64, 33) * prime1) & MASK64
        state = (ror64(state ^ mixed, 37) * prime1 + prime3) & MASK64
        tail_offset += 8
    if tail_offset + 4 <= len(tail):
        word = int.from_bytes(tail[tail_offset: tail_offset + 4], "little")
        state = (ror64(state ^ ((word * prime1) & MASK64), 41) * prime2 + prime5) & MASK64
        tail_offset += 4
    while tail_offset < len(tail):
        state = (ror64(state ^ ((tail[tail_offset] * prime4) & MASK64), 53) * prime1) & MASK64
        tail_offset += 1

    state ^= state >> 33
    state = (state * prime2) & MASK64
    state ^= state >> 29
    state = (state * prime5) & MASK64
    state ^= state >> 32
    return state.to_bytes(8, "little") + len(body).to_bytes(4, "little") + b"\x00" * 4
