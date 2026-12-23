"""Android / iOS SAP 共用的字节交错及 RI 随机尾部派生。

RI 使用既有 Android 标志位；iOS 编排层覆盖自己的版本和环境检查标志。
"""
from algorithm.ciphers.MT19937 import MT19937
from algorithm.ciphers.primitives import MASK32


def interleave(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise ValueError("interleaved byte strings must have equal length")
    return bytes(value for pair in zip(left, right) for value in pair)


def derive_x_sap_ri_tail(monotonic_ns: int, runtime_flag: int = 1) -> bytes:
    mt = MT19937((monotonic_ns & MASK32) ^ 0xABCDEF12)
    xor_mask = bytes.fromhex("12efcdab")
    tail = bytearray(
        (mt.next_uint32() & 0xFF) ^ xor_mask[index % len(xor_mask)]
        for index in range(22)
    )
    tail[7] = (tail[7] & 0x0F) | 0x10
    tail[8] = runtime_flag & 1
    return bytes(tail)


