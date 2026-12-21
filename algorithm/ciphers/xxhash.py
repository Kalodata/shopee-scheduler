# -*- coding: utf-8 -*-
"""xxHash32 / xxHash64（长值校验、RI hash、SAP 字段共用）。"""
import struct

from algorithm.ciphers.primitives import MASK32, MASK64, rol32

XXH_P1 = 0x9E3779B1
XXH_P2 = 0x85EBCA77
XXH_P3 = 0xC2B2AE3D
XXH_P4 = 0x27D4EB2F
XXH_P5 = 0x165667B1


def xxhash32(data: bytes, seed: int = 0) -> int:
    n = len(data)
    i = 0
    if n >= 16:
        v1 = (seed + XXH_P1 + XXH_P2) & MASK32
        v2 = (seed + XXH_P2) & MASK32
        v3 = seed & MASK32
        v4 = (seed - XXH_P1) & MASK32

        def rnd(acc, lane):
            acc = (acc + lane * XXH_P2) & MASK32
            return (rol32(acc, 13) * XXH_P1) & MASK32

        while i + 16 <= n:
            l = struct.unpack_from("<4I", data, i)
            v1 = rnd(v1, l[0])
            v2 = rnd(v2, l[1])
            v3 = rnd(v3, l[2])
            v4 = rnd(v4, l[3])
            i += 16
        h = (rol32(v1, 1) + rol32(v2, 7) + rol32(v3, 12) + rol32(v4, 18)) & MASK32
    else:
        h = (seed + XXH_P5) & MASK32
    h = (h + n) & MASK32
    while i + 4 <= n:
        k = struct.unpack_from("<I", data, i)[0]
        h = (h + k * XXH_P3) & MASK32
        h = (rol32(h, 17) * XXH_P4) & MASK32
        i += 4
    while i < n:
        h = (h + data[i] * XXH_P5) & MASK32
        h = (rol32(h, 11) * XXH_P1) & MASK32
        i += 1
    h ^= h >> 15
    h = (h * XXH_P2) & MASK32
    h ^= h >> 13
    h = (h * XXH_P3) & MASK32
    h ^= h >> 16
    return h


def _rol64(value: int, shift: int) -> int:
    value &= MASK64
    return ((value << shift) | (value >> (64 - shift))) & MASK64


def xxhash64(data: bytes, seed: int = 0) -> int:
    """SDK D4 xxHash64；返回无符号整数。"""
    p1, p2, p3, p4, p5 = (11400714785074694791, 14029467366897019727,
                          1609587929392839161, 9650029242287828579,
                          2870177450012600261)

    def lane(acc: int, value: int) -> int:
        return (_rol64((acc + value * p2) & MASK64, 31) * p1) & MASK64

    data = bytes(data)
    offset = 0
    if len(data) >= 32:
        a, b, c, d = (seed + p1 + p2) & MASK64, (seed + p2) & MASK64, seed & MASK64, (seed - p1) & MASK64
        while offset + 32 <= len(data):
            a = lane(a, int.from_bytes(data[offset:offset + 8], "little"))
            b = lane(b, int.from_bytes(data[offset + 8:offset + 16], "little"))
            c = lane(c, int.from_bytes(data[offset + 16:offset + 24], "little"))
            d = lane(d, int.from_bytes(data[offset + 24:offset + 32], "little"))
            offset += 32
        value = (_rol64(a, 1) + _rol64(b, 7) + _rol64(c, 12) + _rol64(d, 18)) & MASK64
        for item in (a, b, c, d):
            value = ((value ^ lane(0, item)) * p1 + p4) & MASK64
    else:
        value = (seed + p5) & MASK64
    value = (value + len(data)) & MASK64
    while offset + 8 <= len(data):
        value ^= lane(0, int.from_bytes(data[offset:offset + 8], "little"))
        value = (_rol64(value, 27) * p1 + p4) & MASK64
        offset += 8
    if offset + 4 <= len(data):
        value ^= (int.from_bytes(data[offset:offset + 4], "little") * p1) & MASK64
        value = (_rol64(value, 23) * p2 + p3) & MASK64
        offset += 4
    for byte in data[offset:]:
        value ^= byte * p5
        value = (_rol64(value, 11) * p1) & MASK64
    value ^= value >> 33
    value = (value * p2) & MASK64
    value ^= value >> 29
    value = (value * p3) & MASK64
    return (value ^ (value >> 32)) & MASK64
