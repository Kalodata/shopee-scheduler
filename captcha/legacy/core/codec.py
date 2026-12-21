# -*- coding: utf-8 -*-
"""shopee security_data —— a0 序列化层的两套编码原语（已逆向 + 实测验证）。

a0 = Huffman 压缩前的未压缩 TLV 序列化数据（压缩器 u[#599193] 的首参）。
它是**文本式嵌套序列化**，用两套编码：

  1) 字符串编码：每字节 XOR 0x15 → ASCII。
     验证：`47 40 5b 41 5c 58 50` ^0x15 = "RUNTIME"；CLIENTx/XMLHttpRequest/Asia Shanghai/probably 全干净解出。

  2) 整数编码：十进制各位数字，每位 XOR 0x05，大端拼接。
     验证（取自确定性 env 常量）：2→[07]、1728→[04 02 07 0d]、1007→[04 05 05 02]，digit^5 完美吻合。

值在流里的 token 结构：`17 0f <值字节> 19 17`
     0x17 = 字段/字符串标记、0x0f = 值类型标签、0x19 = 元素/记录结束。

序列化标点（XOR 0x15 后）：
     {=0x6e  }=0x68  |(分隔)=0x19  ·(字段标记)=0x17  ~(类型)=0x0f
     (=0x3d  )=0x3c  '=0x32  $=0x31

来源：trace v20-v26 + 本轮(2026-10-17)逆向；详见 tests/shopee/进度.md §D8-D11。
"""

STR_XOR = 0x15   # 字符串层异或key
INT_XOR = 0x05   # 整数位异或key

# 序列化控制字节（原始值） → 语义
TOK_STRMARK = 0x17   # XOR后 0x02，字段名/字符串标记
TOK_TYPE    = 0x0f   # XOR后 0x1a，值类型标签
TOK_SEP     = 0x19   # XOR后 0x0c，元素/记录分隔
TOK_OBJ_OPEN  = 0x6e  # XOR后 '{'
TOK_OBJ_CLOSE = 0x68  # XOR后 '}'


def decode_string(raw: bytes) -> str:
    """字符串字节 → ASCII（每字节 XOR 0x15）。"""
    return bytes(c ^ STR_XOR for c in raw).decode("latin1")


def encode_string(s: str) -> bytes:
    """ASCII → 字符串字节（逆运算）。"""
    return bytes(c ^ STR_XOR for c in s.encode("latin1"))


def decode_int(value_bytes: bytes):
    """值字节 → 整数：每字节 ^0x05 得一位十进制数字，大端。非法返回 None。"""
    if not value_bytes or any((c ^ INT_XOR) > 9 for c in value_bytes):
        return None
    return int("".join(str(c ^ INT_XOR) for c in value_bytes))


def encode_int(n: int) -> bytes:
    """整数 → 值字节（逆运算）：十进制各位 XOR 0x05，大端。"""
    return bytes(int(d) ^ INT_XOR for d in str(n))


def dexor_all(a0: bytes) -> bytes:
    """整段 a0 按字符串层 XOR 0x15 解（数字 token 会变成非 ASCII，用 decode_int 单独解）。"""
    return bytes(c ^ STR_XOR for c in a0)


# ── 统一编码原语（2026-10-21 实锤）：a0 文本层 = 单一 XOR 0x35（key='5'）──
# 逐字节证实：字母的 swapcase+XOR0x15、数字的 digit^5、Date 时区名、anti_bot_tracking_id 分段，
# 全都 ≡ `(charCodeAt(c) & 0xFF) ^ 0x35`。原因：字母 swapcase^0x15 = ^0x35；数字 digit^5 = char^0x35。
# tracking_id 整段 `(ord(c)&0xFF)^0x35` 与 a0 连续区逐字节一致（无分段/无分隔）。'5'=0x35 即 XOR key。
A0_XOR = 0x35


def encode_a0(s: str) -> bytes:
    """真实字符串 → a0 文本字节：每字符 (charCode & 0xFF) XOR 0x35。CJK 只保留低字节（SDK 行为）。"""
    return bytes((ord(c) & 0xFF) ^ A0_XOR for c in s)


def decode_a0(raw: bytes) -> str:
    """a0 文本字节 → 字符串：每字节 XOR 0x35。（CJK 高字节已丢，不可逆还原汉字，只用于 ASCII/校验。）"""
    return bytes(b ^ A0_XOR for b in raw).decode("latin1")


# ── from_env 生成用：真实 env 值 ↔ a0 字节（含大小写翻转）──
# 实锤（2026-10-21，trace 全量 + oracle 验证）：SDK 存串时**先 swapcase 每个字母、再 XOR 0x15**，
# 不是单纯 XOR0x15。证据：'runtime'/'gregory'/'latn'/'probably' 的 swapcase+XOR 字节在 oracle a0 内，
# 纯 XOR 不在。原 encode_string/decode_string 是**字节级**逆运算（A0-4 无损往返用，不含 swapcase）；
# 从真实 env 值生成/读语义值要用下面这两个。
def _swapcase_byte(c: int) -> int:
    if 0x41 <= c <= 0x5a or 0x61 <= c <= 0x7a:   # ASCII 字母才翻转大小写
        return c ^ 0x20
    return c


def encode_env_string(s: str) -> bytes:
    """真实 env 值 → a0 串字节：每字符 swapcase 后 XOR 0x15。"""
    return bytes(_swapcase_byte(b) ^ STR_XOR for b in s.encode("latin1"))


def decode_env_string(raw: bytes) -> str:
    """a0 串字节 → 真实 env 值：每字节 XOR 0x15 后 swapcase（还原原始大小写）。"""
    return bytes(_swapcase_byte(c ^ STR_XOR) for c in raw).decode("latin1")


# ── xxHash32（SDK 的 hash 原语，trace 实锤）──
# 实锤（2026-10-21）：signal 1003 = xxh32(b"5",0)=475484659；avalanche 魔数 P2=0x85ebca77/P3=0xc2b2ae3d、
# 移位 15/13/16 从指令 trace 反解。标准 xxHash32（P1..P5 标准值），seed 默认 0。
_XXP1, _XXP2, _XXP3, _XXP4, _XXP5 = 2654435761, 2246822519, 3266489917, 668265263, 374761393
_XXM = 0xffffffff


def _rotl32(x, r):
    return ((x << r) | (x >> (32 - r))) & _XXM


def xxhash32(data, seed: int = 0) -> int:
    data = bytes(data) if not isinstance(data, (bytes, bytearray)) else bytes(data)
    ln = len(data)
    i = 0
    if ln >= 16:
        v1 = (seed + _XXP1 + _XXP2) & _XXM
        v2 = (seed + _XXP2) & _XXM
        v3 = seed & _XXM
        v4 = (seed - _XXP1) & _XXM
        while i <= ln - 16:
            for j in range(4):
                k = int.from_bytes(data[i:i + 4], "little"); i += 4
                v = (v1, v2, v3, v4)[j]
                v = (v + k * _XXP2) & _XXM
                v = _rotl32(v, 13)
                v = (v * _XXP1) & _XXM
                if j == 0: v1 = v
                elif j == 1: v2 = v
                elif j == 2: v3 = v
                else: v4 = v
        h = (_rotl32(v1, 1) + _rotl32(v2, 7) + _rotl32(v3, 12) + _rotl32(v4, 18)) & _XXM
    else:
        h = (seed + _XXP5) & _XXM
    h = (h + ln) & _XXM
    while i + 4 <= ln:
        k = int.from_bytes(data[i:i + 4], "little"); i += 4
        h = (h + k * _XXP3) & _XXM
        h = _rotl32(h, 17)
        h = (h * _XXP4) & _XXM
    while i < ln:
        h = (h + data[i] * _XXP5) & _XXM
        h = _rotl32(h, 11)
        h = (h * _XXP1) & _XXM
        i += 1
    h ^= h >> 15; h = (h * _XXP2) & _XXM
    h ^= h >> 13; h = (h * _XXP3) & _XXM
    h ^= h >> 16
    return h


# ── 自验 ──
if __name__ == "__main__":
    assert decode_string(bytes([0x47, 0x40, 0x5b, 0x41, 0x5c, 0x58, 0x50])) == "RUNTIME"
    assert encode_string("RUNTIME") == bytes([0x47, 0x40, 0x5b, 0x41, 0x5c, 0x58, 0x50])
    assert decode_int(bytes([0x07])) == 2
    assert decode_int(bytes([0x04, 0x02, 0x07, 0x0d])) == 1728
    assert decode_int(bytes([0x04, 0x05, 0x05, 0x02])) == 1007
    assert encode_int(1728) == bytes([0x04, 0x02, 0x07, 0x0d])
    assert encode_int(600) == bytes([0x03, 0x05, 0x05])
    # from_env swapcase+XOR（oracle a0 实测字节）
    assert encode_env_string("runtime") == bytes.fromhex("47405b415c5850")
    assert encode_env_string("gregory") == bytes.fromhex("524750525a474c")
    assert encode_env_string("latn") == bytes.fromhex("5954415b")
    assert decode_env_string(encode_env_string("Asia/Shanghai")) == "Asia/Shanghai"
    # xxHash32（SDK hash 原语）：signal 1003 = xxh32("5") = 475484659（trace 实锤）
    assert xxhash32(b"5") == 475484659, xxhash32(b"5")
    assert xxhash32(b"") == 46947589   # 标准 xxh32 空串校验（确认实现正确）
    # 统一 XOR0x35：等价于旧 letter(swapcase+XOR0x15)/digit(digit^5)
    assert encode_a0("runtime") == encode_env_string("runtime")   # 字母：和旧一致
    assert encode_a0("1728") == encode_int(1728)                  # 数字：和旧一致
    assert decode_a0(encode_a0("GMT+08:00 (A-b_c)")) == "GMT+08:00 (A-b_c)"  # 含标点/符号往返
    print("codec 自验全绿 ✓  (XOR0x15 / digit^5 / xxHash32[1003] / 统一 XOR0x35 全一致)")
