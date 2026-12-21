# -*- coding: utf-8 -*-
"""哈希族: selector1-9(字段名)。位运算与 xxHash32 由 ciphers 提供。"""
from algorithm.ciphers.primitives import MASK32, MASK64, ror32, ror64
from algorithm.ciphers.xxhash import xxhash32


def _rol32(value, shift):
    return ((value << shift) | (value >> (32 - shift))) & MASK32


def _selector1_long(data: bytes) -> int:
    k1 = 0xCC9E2D51
    k2 = 0x16A88000
    k3 = 0x1B873593
    increment = 0xE6546B64
    length = len(data)

    def mix_word(word: int) -> int:
        low = (word * k1) & MASK32
        high = (word * k2) & MASK32
        return ((high | (low >> 17)) * k3) & MASK32

    if length < 25:
        raise ValueError("selector1 currently requires at least 25 bytes")

    w17 = int.from_bytes(data[-4:], "little")
    w2 = int.from_bytes(data[-8:-4], "little")
    w1 = int.from_bytes(data[-12:-8], "little")
    w13 = int.from_bytes(data[-16:-12], "little")
    w3 = int.from_bytes(data[-20:-16], "little")
    w16 = (k1 * length) & MASK32
    w12 = length

    w14 = mix_word(w17)
    w15 = mix_word(w2)
    w13 = mix_word(w13)
    w17 = mix_word(w1)
    w1 = (mix_word(w3) + w16) & MASK32
    w12 ^= w14
    w14 = w15 ^ w16
    w15 = (ror32(w1, 19) * 5) & MASK32
    w12 = (ror32(w12, 19) * 5) & MASK32
    w16 = (ror32(w14, 19) * 5) & MASK32
    w14 = (w15 + increment) & MASK32
    w12 = (w12 + increment) & MASK32
    w15 = (w16 + increment) & MASK32
    w12 ^= w13
    w13 = w15 ^ w17
    w12 = (ror32(w12, 19) * 5 + increment) & MASK32
    w15 = (ror32(w13, 19) * 5 + increment) & MASK32

    for offset in range(0, ((length - 1) // 20) * 20, 20):
        w16 = int.from_bytes(data[offset: offset + 4], "little")
        w17 = int.from_bytes(data[offset + 4: offset + 8], "little")
        w1 = int.from_bytes(data[offset + 8: offset + 12], "little")
        w2 = int.from_bytes(data[offset + 12: offset + 16], "little")
        mixed0 = mix_word(w16)
        mixed2 = mix_word(w1)
        mixed3 = mix_word(w2)
        w3 = int.from_bytes(data[offset + 16: offset + 20], "little")
        w14 = ror32((w17 + w14) & MASK32, 19)
        w15 = ror32((mixed2 + w15) & MASK32, 18)
        w1 = mixed0 ^ w12
        w12 = (w14 * k1 + mixed0) & MASK32
        w14 = (ror32(w1, 18) * 5 + increment) & MASK32
        w15 = (w15 * 5 + increment) & MASK32
        w17 = (mixed3 + w17) & MASK32
        w15 ^= w3
        w14 ^= w17
        w15 = int.from_bytes(w15.to_bytes(4, "little"), "big")
        w16 = ror32(w14, 19)
        w14 = (w15 * 5) & MASK32
        w15 = (w16 + w3) & MASK32
        w15 = (w15 * 5 + increment) & MASK32
        w15 = int.from_bytes(w15.to_bytes(4, "little"), "big")

    w11 = ror32(w15, 11)
    w13 = ror32(w14, 11)
    w11_low = (w11 * k1) & MASK32
    w11 = ((w11 * k2) & MASK32) | (w11_low >> 17)
    w11 = (w11 * k1 + w12) & MASK32
    w11 = (ror32(w11, 19) * 5 + increment) & MASK32
    w10 = ((w13 * k2) & MASK32) | (((w13 * k1) & MASK32) >> 17)
    w10 = (ror32(w11, 17) + w10) & MASK32
    low = (w10 * k1) & MASK32
    high = (w10 * 0xC5AA2000) & MASK32
    w10 = high | (low >> 19)
    w10 = (w10 * 5 + increment) & MASK32
    return (ror32(w10, 17) * k1) & MASK32


def selector1(data: bytes) -> int:
    """SDK CityHash32 variant: <=4-byte inputs use unsigned bytes."""
    c1, c2 = 0xcc9e2d51, 0x1b873593
    u = lambda x: x & MASK32
    r = lambda x, n: _rol32(x, (-n) % 32)
    fetch = lambda p: int.from_bytes(data[p:p + 4], 'little')

    def fmix(x):
        x = u((x ^ (x >> 16)) * 0x85ebca6b)
        x = u((x ^ (x >> 13)) * 0xc2b2ae35)
        return x ^ (x >> 16)

    def mur(a, h):
        a = u(r(a * c1, 17) * c2)
        return u(r(h ^ a, 19) * 5 + 0xe6546b64)

    n = len(data)
    if n <= 4:
        b, c = 0, 9
        for v in data:
            b = u(b * c1 + v);
            c ^= b
        return fmix(mur(b, mur(n, c)))
    if n <= 12:
        a = u(n + fetch(0));
        b = u(n * 5 + fetch(n - 4));
        c = u(9 + fetch((n >> 1) & 4))
        return fmix(mur(c, mur(b, mur(a, n * 5))))
    if n <= 24:
        h = n
        for p in [n // 2 - 4, 4, n - 8, n // 2, 0, n - 4]: h = mur(fetch(p), h)
        return fmix(h)
    return _selector1_long(data)


def selector2(data: bytes) -> int:
    """原SO258c5c：32位乘法混合；补齐旧实现遗漏的0/1..3字节尾块。

    同时用于2550e8的选择器2。native短输入、文件944B和inode8B均已核验，
    证据位于阶段42；不读取输入边界外的内存。
    """

    def mix(a, b):
        value = (a ^ 0x53c5ca59) * (b ^ 0x74743c1b)
        return value & MASK32, (value >> 32) & MASK32

    a, b = mix(0, len(data));
    offset = 0;
    remaining = len(data)
    while remaining > 8:
        a ^= int.from_bytes(data[offset:offset + 4], 'little')
        b ^= int.from_bytes(data[offset + 4:offset + 8], 'little')
        a, b = mix(a, b);
        offset += 8;
        remaining -= 8
    if remaining >= 4:
        a ^= int.from_bytes(data[offset:offset + 4], 'little')
        b ^= int.from_bytes(data[offset + remaining - 4:offset + remaining], 'little')
    elif remaining:
        a ^= (data[offset] << 16) | (data[offset + (remaining >> 1)] << 8) | data[offset + remaining - 1]
    a, b = mix(a, b);
    a, b = mix(a, b)
    return a ^ b


def selector3(data: bytes) -> int:
    remaining = len(data)
    a = b = c = (0xDEADBEEF + remaining) & MASK32

    for offset in range(0, ((len(data) - 1) // 12) * 12, 12):
        word0 = int.from_bytes(data[offset: offset + 4], "little")
        word1 = int.from_bytes(data[offset + 4: offset + 8], "little")
        word2 = int.from_bytes(data[offset + 8: offset + 12], "little")
        remaining = (remaining - 12) & MASK32
        c = (word0 + c) & MASK32
        b = (word1 + b) & MASK32
        word2 = (word2 + a) & MASK32
        c = ((c - word2) ^ ror32(word2, 28)) & MASK32
        word1 = (word2 + b) & MASK32
        b = ((b - c) ^ ror32(c, 26)) & MASK32
        word2 = (c + word1) & MASK32
        c = (word1 - b) & MASK32
        word1 = (b + word2) & MASK32
        b = c ^ ror32(b, 24)
        c = (word2 - b) & MASK32
        word2 = (b + word1) & MASK32
        b = c ^ ror32(b, 16)
        word1 = (word1 - b) & MASK32
        word1 ^= ror32(b, 13)
        c = (b + word2) & MASK32
        word2 = (word2 - word1) & MASK32
        b = (word1 + c) & MASK32
        a = word2 ^ ror32(word1, 28)

    tail_size = len(data) % 12
    tail = data[-tail_size:] if tail_size else data[-12:]
    if tail_size == 0:
        tail_word = int.from_bytes(tail[:4], "little")
        a = (a + int.from_bytes(tail[8:12], "little")) & MASK32
        b = (b + int.from_bytes(tail[4:8], "little")) & MASK32
    elif tail_size <= 4:
        tail_word = int.from_bytes(tail, "little")
    elif tail_size <= 8:
        tail_word = int.from_bytes(tail[:4], "little")
        b = (b + int.from_bytes(tail[4:], "little")) & MASK32
    else:
        tail_word = int.from_bytes(tail[:4], "little")
        b = (b + int.from_bytes(tail[4:8], "little")) & MASK32
        a = (a + int.from_bytes(tail[8:], "little")) & MASK32

    c = (c + tail_word) & MASK32
    mixed = (a ^ b) - ror32(b, 18)
    mixed &= MASK32
    c = (mixed ^ c) - ror32(mixed, 21)
    c &= MASK32
    b = (c ^ b) - ror32(c, 7)
    b &= MASK32
    mixed = (b ^ mixed) - ror32(b, 16)
    mixed &= MASK32
    c = (mixed ^ c) - ror32(mixed, 28)
    c &= MASK32
    b = (c ^ b) - ror32(c, 18)
    b &= MASK32
    return ((b ^ mixed) - ror32(b, 8)) & MASK32


def selector4(data: bytes, seed: int = 0) -> int:
    prime1 = 0x9E3779B1
    prime2 = 0x85EBCA77
    prime3 = 0xC2B2AE3D
    prime4 = 0x27D4EB2F
    prime5 = 0x165667B1

    if len(data) < 16:
        state = (seed + prime5) & MASK32
        offset = 0
    else:
        lanes = [
            (seed + 0x24234428) & MASK32,
            (seed + prime2) & MASK32,
            seed & MASK32,
            (seed + 0x61C8864F) & MASK32,
        ]
        offset = 0
        while offset + 16 <= len(data):
            for lane, word_offset in enumerate((0, 4, 8, 12)):
                word = int.from_bytes(data[offset + word_offset: offset + word_offset + 4], "little")
                lanes[lane] = (ror32((lanes[lane] + word * prime2) & MASK32, 19) * prime1) & MASK32
            offset += 16
        state = (
                        ror32(lanes[0], 31)
                        + ror32(lanes[1], 25)
                        + ror32(lanes[2], 20)
                        + ror32(lanes[3], 14)
                ) & MASK32

    state = (state + len(data)) & MASK32
    while offset + 4 <= len(data):
        word = int.from_bytes(data[offset: offset + 4], "little")
        state = (ror32((state + word * prime3) & MASK32, 15) * prime4) & MASK32
        offset += 4
    while offset < len(data):
        state = (ror32((state + data[offset] * prime5) & MASK32, 21) * prime1) & MASK32
        offset += 1

    state ^= state >> 15
    state = (state * prime2) & MASK32
    state ^= state >> 13
    state = (state * prime3) & MASK32
    return (state ^ (state >> 16)) & MASK32


def selector5(data: bytes) -> int:
    state = 0
    for offset in range(0, len(data) // 4 * 4, 4):
        word = int.from_bytes(data[offset: offset + 4], "little")
        low = (word * 0xCC9E2D51) & MASK32
        high = (word * 0x16A88000) & MASK32
        mixed = ((high | (low >> 17)) * 0x1B873593) & MASK32
        mixed ^= state
        mixed = (ror32(mixed, 19) + (ror32(mixed, 19) << 2)) & MASK32
        state = (mixed + 0xE6546B64) & MASK32

    tail = data[len(data) // 4 * 4:]
    if tail:
        word = int.from_bytes(tail, "little")
        low = (word * 0xCC9E2D51) & MASK32
        high = (word * 0x16A88000) & MASK32
        state ^= ((high | (low >> 17)) * 0x1B873593) & MASK32

    state ^= len(data)
    state ^= state >> 16
    state = (state * 0x85EBCA6B) & MASK32
    state ^= state >> 13
    state = (state * 0xC2B2AE35) & MASK32
    return (state ^ (state >> 16)) & MASK32


def selector6(data: bytes) -> int:
    state = 0
    block_end = len(data) // 4 * 4

    for offset in range(0, block_end, 4):
        state = (state + int.from_bytes(data[offset: offset + 2], "little")) & MASK32
        mixed = state ^ (int.from_bytes(data[offset + 2: offset + 4], "little") << 11)
        state = ((state << 16) ^ mixed) & MASK32
        state = (state + (state >> 11)) & MASK32

    tail = data[block_end:]
    if len(tail) == 3:
        state = (state + int.from_bytes(tail[:2], "little")) & MASK32
        state ^= (state << 16) & MASK32
        state ^= tail[2] << 18
        state = (state + (state >> 11)) & MASK32
    elif len(tail) == 2:
        state = (state + int.from_bytes(tail, "little")) & MASK32
        state ^= (state << 11) & MASK32
        state = (state + (state >> 17)) & MASK32
    elif len(tail) == 1:
        state = (state + tail[0]) & MASK32
        state ^= (state << 10) & MASK32
        state = (state + (state >> 1)) & MASK32

    state ^= (state << 3) & MASK32
    state = (state + (state >> 5)) & MASK32
    state ^= (state << 4) & MASK32
    state = (state + (state >> 17)) & MASK32
    state ^= (state << 25) & MASK32
    return (state + (state >> 6)) & MASK32


def _sip_round(v0: int, v1: int, v2: int, v3: int) -> tuple[int, int, int, int]:
    v0 = (v0 + v1) & MASK64
    v1 = ror64(v1, 51) ^ v0
    v0 = ror64(v0, 32)
    v2 = (v2 + v3) & MASK64
    v3 = ror64(v3, 48) ^ v2
    v0 = (v0 + v3) & MASK64
    v3 = ror64(v3, 43) ^ v0
    v2 = (v2 + v1) & MASK64
    v1 = ror64(v1, 47) ^ v2
    v2 = ror64(v2, 32)
    return v0, v1, v2, v3


def selector7(data: bytes, seed: int = 0) -> int:
    mix_prime = 0x2127599BF4325C37
    state_prime = 0x880355F21E6D1965
    state = (len(data) * state_prime) & MASK64
    state ^= seed & MASK32

    block_end = len(data) // 8 * 8
    for offset in range(0, block_end, 8):
        word = int.from_bytes(data[offset: offset + 8], "little")
        mixed = ((word ^ (word >> 23)) * mix_prime) & MASK64
        state = ((state ^ mixed ^ (mixed >> 47)) * state_prime) & MASK64

    tail = data[block_end:]
    if tail:
        word = int.from_bytes(tail, "little")
        mixed = ((word ^ (word >> 23)) * mix_prime) & MASK64
        state = ((state ^ mixed ^ (mixed >> 47)) * state_prime) & MASK64

    state = ((state ^ (state >> 23)) * mix_prime) & MASK64
    state ^= state >> 47
    return ((state & MASK32) - (state >> 32)) & MASK32


def selector8(data: bytes) -> int:
    v0 = 0x736F6D6570736575
    v1 = 0x646F72616E646F6D
    v2 = 0x6C7967656E657261
    v3 = 0x7465646279746573

    block_end = len(data) & ~7
    for offset in range(0, block_end, 8):
        message = int.from_bytes(data[offset: offset + 8], "little")
        v3 ^= message
        v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)
        v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)
        v0 ^= message

    final = ((len(data) & 0xFF) << 56) | int.from_bytes(data[block_end:], "little")
    v3 ^= final
    v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)
    v0 ^= final
    v2 ^= 0xFF
    for _ in range(4):
        v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)
    return (v0 ^ v1 ^ v2 ^ v3) & MASK32


def _selector9_round(a: int, b: int, c: int, d: int) -> tuple[int, int, int, int]:
    c = (c + d) & MASK32
    d = ror32(d, 27) ^ c
    c = ror32(c, 16)
    a = (a + b) & MASK32
    b = ror32(b, 24) ^ a
    a = (a + d) & MASK32
    c = (c + b) & MASK32
    d = ror32(d, 19) ^ a
    a = ror32(a, 16)
    b = ror32(b, 25) ^ c
    return a, b, c, d


def selector9(data: bytes) -> int:
    tmp1 = 0x74656462
    tmp2 = 0x6C796765
    tmp3 = 0
    tmp4 = 0

    for offset in range(0, len(data) // 4 * 4, 4):
        word = int.from_bytes(data[offset: offset + 4], "little")
        arg1 = (tmp3 + tmp4) & MASK32
        arg2 = arg1 ^ ror32(tmp3, 27)
        arg3 = ror32(arg1, 16)
        tmp1 ^= word
        tmp2 = (tmp2 + tmp1) & MASK32
        tmp5 = ror32(tmp1, 24) ^ tmp2
        tmp2 = (tmp2 + arg2) & MASK32
        tmp8 = ror32(tmp2, 16)
        tmp2 ^= ror32(arg2, 19)
        arg4 = (arg3 + tmp5) & MASK32
        tmp6 = arg4 ^ ror32(tmp5, 25)
        tmp7 = (arg4 + tmp2) & MASK32
        tmp9 = (tmp6 + tmp8) & MASK32
        tmp10 = tmp7 ^ ror32(tmp2, 27)
        tmp11 = ror32(tmp7, 16)
        tmp12 = tmp9 ^ ror32(tmp6, 24)
        tmp13 = (tmp10 + tmp9) & MASK32
        tmp14 = (tmp11 + tmp12) & MASK32
        tmp3 = (tmp13 ^ ror32(tmp10, 19)) & MASK32
        tmp2 = ror32(tmp13, 16)
        tmp1 = (tmp14 ^ ror32(tmp12, 25)) & MASK32
        tmp4 = tmp14 ^ word

    final = ((len(data) & 0xFF) << 24) | int.from_bytes(data[len(data) // 4 * 4:], "little")
    w11, w9, w12, w10 = tmp1, tmp2, tmp3, tmp4
    w11 ^= final
    w10 = (w10 + w12) & MASK32
    w9 = (w9 + w11) & MASK32
    w12 = w10 ^ ror32(w12, 27)
    w10 = ror32(w10, 16)
    w11 = w9 ^ ror32(w11, 24)
    w9 = (w9 + w12) & MASK32
    w10 = (w10 + w11) & MASK32
    w12 = w9 ^ ror32(w12, 19)
    w9 = ror32(w9, 16)
    w11 = w10 ^ ror32(w11, 25)

    w10 = (w10 + w12) & MASK32
    w9 = (w9 + w11) & MASK32
    w12 = w10 ^ ror32(w12, 27)
    w10 = ror32(w10, 16)
    w11 = w9 ^ ror32(w11, 24)
    w9 = (w12 + w9) & MASK32
    w10 = (w10 + w11) & MASK32
    w12 = w9 ^ ror32(w12, 19)
    w9 = ror32(w9, 16) ^ 0xFF
    w11 = w10 ^ ror32(w11, 25)

    final ^= w10
    for _ in range(4):
        final = (final + w12) & MASK32
        w9 = (w9 + w11) & MASK32
        w10 = final ^ ror32(w12, 27)
        final = ror32(final, 16)
        w11 = w9 ^ ror32(w11, 24)
        final = (final + w11) & MASK32
        w9 = (w10 + w9) & MASK32
        w11 = final ^ ror32(w11, 25)
        w10 = w9 ^ ror32(w10, 19)
        w9 = ror32(w9, 16)
        w12 = w10
    return (w10 ^ w11) & MASK32


SELECTOR_FUNCTIONS = {
    1: selector1, 2: selector2, 3: selector3, 4: selector4, 5: selector5,
    6: selector6, 7: selector7, 8: selector8, 9: selector9,
}
