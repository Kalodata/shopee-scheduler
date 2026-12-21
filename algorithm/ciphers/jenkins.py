# -*- coding: utf-8 -*-
"""Jenkins one-at-a-time 32 位哈希（SAP gr.QhL）。"""
MASK32 = 0xFFFFFFFF


def jenkins32(data, seed: int = 0) -> int:
    """对 UTF-8 文本或 bytes 做 Jenkins one-at-a-time。"""
    if isinstance(data, str):
        data = data.encode("utf-8")
    value = seed & MASK32
    for byte in data:
        value = (value + byte) & MASK32
        value = (value + (value << 10)) & MASK32
        value ^= value >> 6
    value = (value + (value << 3)) & MASK32
    value ^= value >> 11
    return (value + (value << 15)) & MASK32
