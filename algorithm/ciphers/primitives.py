# -*- coding: utf-8 -*-
"""位运算、字节混合与通用编码原语：掩码 / 循环移位 / 仿射 / 格雷码 / 累积 XOR。"""
import struct

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF
MT_XOR_ = bytes.fromhex("12efcdab")
FIXED_PADDING = bytes.fromhex("00000000")


def utf8(value: str) -> bytes:
    """TextEncoder 的 USVString 转换，包含未配对代理项。"""
    return value.encode("utf-16-le", errors="surrogatepass").decode("utf-16-le", errors="replace").encode("utf-8")


def affine_encode(value: int, width: int, multiplier: int, addend: int) -> int:
    """SDK gr.affineEncode，包含 uint32 乘法溢出。"""
    if width not in (8, 16, 32):
        raise ValueError("Affine width must be 8, 16 or 32")
    if not multiplier & 1:
        raise ValueError("Affine multiplier must be odd")
    return ((value & MASK32) * (multiplier & MASK32) + (addend & MASK32)) & ((1 << width) - 1)


def rotate_width(value: int, count: int, width: int, right: bool = False) -> int:
    """SDK QhY/QhJ 等宽度旋转；返回有符号整数。"""
    if width not in (8, 16, 32):
        raise ValueError("Rotation width must be 8, 16 or 32")
    mask = (1 << width) - 1
    value &= mask
    count = (-count if right else count) & (width - 1)
    result = ((value << count) | (value >> ((width - count) & (width - 1)))) & mask
    return result - (1 << width) if result & (1 << (width - 1)) else result


def bit_reverse(value: int, width: int) -> int:
    if width not in (8, 16, 32):
        raise ValueError("Bit reverse width must be 8, 16 or 32")
    return int(format(value & ((1 << width) - 1), "0" + str(width) + "b")[::-1], 2)


def gray_encode(value: int, width: int) -> int:
    if width not in (8, 16, 32):
        raise ValueError("Gray width must be 8, 16 or 32")
    value &= MASK32
    return (value ^ (value >> 1)) & ((1 << width) - 1)


def zigzag_encode(value: int, width: int) -> int:
    if width not in (8, 16, 32):
        raise ValueError("Zigzag width must be 8, 16 or 32")
    mask = (1 << width) - 1
    signed = int(value) & mask
    if signed & (1 << (width - 1)):
        signed -= 1 << width
    result = ((signed << 1) ^ (signed >> (width - 1))) & mask
    return result - (1 << 32) if width == 32 and result & (1 << 31) else result


def read_le(value: bytes, width: int) -> int:
    if width not in (1, 2, 4) or len(value) < width:
        raise ValueError("Invalid SDK little-endian read")
    return int.from_bytes(value[:width], "little")


def float32(value: float) -> float:
    """按 IEEE-754 单精度截断。"""
    return struct.unpack("<f", struct.pack("<f", value))[0]


def spread16(value: int) -> int:
    """低 16 位逐位扩散到偶数位。"""
    return sum(((value >> i) & 1) << (2 * i) for i in range(16))


def salt_mask(salt: int) -> int:
    """SDK 单字节盐：7 - 19 * salt，截 8 位。"""
    return (7 - 19 * salt) & 255


def rol32(value: int, shift: int) -> int:
    value &= MASK32
    shift &= 31
    if shift == 0:
        return value
    return ((value << shift) | (value >> (32 - shift))) & MASK32


def ror32(value: int, shift: int) -> int:
    shift &= 31
    if shift == 0:
        return value & MASK32
    return ((value >> shift) | (value << (32 - shift))) & MASK32


def ror64(value: int, shift: int) -> int:
    shift &= 63
    if shift == 0:
        return value & MASK64
    return ((value >> shift) | (value << (64 - shift))) & MASK64


def uniform_index(random_uint32, upper: int) -> int:
    """返回 [0, upper] 的无偏索引，对应 native sub_249B34。"""
    if upper < 0:
        raise ValueError("upper must be non-negative")

    count = upper + 1
    mask = (1 << (count - 1).bit_length()) - 1
    while True:
        candidate = random_uint32() & mask
        if candidate < count:
            return candidate


def cumulative_xor_encode(arr3: bytes) -> bytes:
    if not arr3:
        return b""

    result = bytearray(len(arr3))
    current = arr3[0]
    for index in range(1, len(arr3)):
        current ^= arr3[index]
        result[index] = current
    result[0] = current ^ arr3[0]
    return bytes(result)


def cumulative_xor_decode(result: bytes) -> bytes:
    if not result:
        return b""

    arr3 = bytearray(len(result))
    arr3[0] = result[-1] ^ result[0]
    arr3[1] = result[1] ^ arr3[0]
    for index in range(2, len(result)):
        arr3[index] = result[index] ^ result[index - 1]
    return bytes(arr3)
