"""设备 ID 派生：预 twist 的 MT19937 前 16 个输出 → UUIDv4。"""
import struct
import uuid


def uuid_from_seed(seed: int) -> str:
    """原 0x1925dc 的 uint32 种子；用于同次 uprobe 捕获校验。"""
    state = [seed & 0xffffffff]
    for i in range(1, 624):
        state.append((1812433253 * (state[-1] ^ (state[-1] >> 30)) + i) & 0xffffffff)
    raw = bytearray()
    mask = struct.pack("<I", 0xabcdef12)
    for i in range(16):
        y = (state[i] & 0x80000000) | (state[i + 1] & 0x7fffffff)
        value = state[i + 397] ^ (y >> 1) ^ ((y & 1) * 0x9908b0df)
        value ^= value >> 11
        value ^= (value << 7) & 0x9d2c5680
        value ^= (value << 15) & 0xefc60000
        value ^= value >> 18
        raw.append((value & 255) ^ mask[i % 4])
    return str(uuid.UUID(bytes=bytes(raw), version=4))
