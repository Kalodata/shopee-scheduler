# -*- coding: utf-8 -*-
"""SAP 变种 MurmurHash3 x86-128 折叠到 32 位。"""
from algorithm.ciphers.primitives import MASK32 as MASK, rol32 as rotl32, utf8


def _fmix(value):
    value &= MASK
    value ^= value >> 16
    value = value * 0x85EBCA6B & MASK
    value ^= value >> 13
    value = value * 0xC2B2AE35 & MASK
    return (value ^ (value >> 16)) & MASK


def murmur128_fold32(data, seed=0):
    """SDK 修改版 x86-128 流程，含其特有的 body/tail 旋转。"""
    data = utf8(data) if isinstance(data, str) else bytes(data)
    h1 = h2 = h3 = h4 = seed & MASK
    full = len(data) - len(data) % 16
    for offset in range(0, full, 16):
        a, b, c, d = [int.from_bytes(data[offset + i:offset + i + 4], "little") for i in (0, 4, 8, 12)]
        a = rotl32(a * 0x239B961B & MASK, 11) * 0xAB0E9789 & MASK
        h1 = ((rotl32(h1 ^ a, 8) + h2) * 5 + 0x561CCD1B) & MASK
        b = rotl32(b * 0xAB0E9789 & MASK, 16) * 0x38B34AE5 & MASK
        h2 = ((rotl32(h2 ^ b, 13) + h3) * 5 + 0x0BCAA747) & MASK
        c = rotl32(c * 0x38B34AE5 & MASK, 17) * 0xA1E38B93 & MASK
        h3 = ((rotl32(h3 ^ c, 16) + h4) * 5 + 0x96CD1C35) & MASK
        d = rotl32(d * 0xA1E38B93 & MASK, 18) * 0x239B961B & MASK
        h4 = ((rotl32(h4 ^ d, 19) + h1) * 5 + 0x32AC3B17) & MASK
    tail = data[full:]
    words = [int.from_bytes(tail[i:i + 4], "little") for i in (0, 4, 8, 12)]
    if len(tail) > 12:
        h4 ^= rotl32(words[3] * 0xA1E38B93 & MASK, 18) * 0x239B961B & MASK
    if len(tail) > 8:
        h3 ^= rotl32(words[2] * 0x38B34AE5 & MASK, 17) * 0xA1E38B93 & MASK
    if len(tail) > 4:
        h2 ^= rotl32(words[1] * 0xAB0E9789 & MASK, 16) * 0x38B34AE5 & MASK
    if tail:
        h1 ^= rotl32(words[0] * 0x239B961B & MASK, 15) * 0xAB0E9789 & MASK
    n = len(data)
    h1 ^= n
    h2 ^= n
    h3 ^= n
    h4 ^= n
    h1 = (h1 + h2 + h3 + h4) & MASK
    h2 = (h2 + h1) & MASK
    h3 = (h3 + h1) & MASK
    h4 = (h4 + h1) & MASK
    h1, h2, h3, h4 = map(_fmix, (h1, h2, h3, h4))
    h1 = (h1 + h2 + h3 + h4) & MASK
    h2 = (h2 + h1) & MASK
    h3 = (h3 + h1) & MASK
    h4 = (h4 + h1) & MASK
    return (h1 ^ h2 ^ h3 ^ h4) & MASK
