"""固定 AES 表加密，与原实现的运算顺序一致。"""
import json
from pathlib import Path

tables = json.loads((Path(__file__).resolve().parent / "data/aes_tables.json").read_text())
U_TABLE = tables["u"]
I_TABLE = tables["i"]


def to_signed32(n):
    """JS的位运算是有符号32位"""
    n = n & 0xFFFFFFFF
    if n >= 0x80000000:
        n -= 0x100000000
    return n


def to_unsigned(n):
    return n & 0xFFFFFFFF


# Al() = function i(n): 字符串→Uint8Array
def Al(s):
    return list(s.encode('latin-1') if isinstance(s, str) else s)


# tP() = function f(n, e): Uint8Array XOR Uint8Array
def tP(n, e):
    if len(n) == 0:
        return []
    if len(n) < len(e):
        raise ValueError(f"tP: n({len(n)}) < e({len(e)})")
    result = [0] * len(n)
    for a in range(len(n)):
        u = e[a % len(e)]
        result[a] = n[a] ^ u
    return result


# s() = AES-128 ECB加密 (固定round keys)
def s_encrypt(n):
    """
    AES-128 ECB with hardcoded round keys.
    Input: byte array
    Output: encrypted bytes + 4-byte length suffix
    """
    a = list(n)  # copy
    u = U_TABLE  # round keys (11 x 4)
    i = I_TABLE  # T-tables (4 x 256) + S-box (1 x 256)
    o = []

    # Process 16-byte blocks
    num_blocks = (len(a) + 15) // 16
    for block_s in range(num_blocks):
        f = a[16 * block_s: 16 * block_s + 16]
        # Pad if needed
        while len(f) < 16:
            f.append(0)

        h = [0, 0, 0, 0]
        p = u  # round keys

        # Initial round: pack bytes to 4 x int32 and XOR with round key 0
        for d in range(4):
            h[d] = (f[d << 2] << 24) | (f[1 + (d << 2)] << 16) | (f[2 + (d << 2)] << 8) | f[3 + (d << 2)]
            h[d] = to_signed32(h[d])
            h[d] = to_signed32(h[d] ^ p[0][d])

        # 9 main rounds (w = 1..9)
        v = i  # T-tables
        for w in range(1, 10):
            l = [0, 0, 0, 0]
            for d in range(4):
                l[d] = to_signed32(
                    v[0][to_unsigned(h[d]) >> 24 & 255] ^
                    v[1][to_unsigned(h[(d + 1) & 3]) >> 16 & 255] ^
                    v[2][to_unsigned(h[(d + 2) & 3]) >> 8 & 255] ^
                    v[3][to_unsigned(h[(d + 3) & 3]) & 255] ^
                    p[w][d]
                )
            h = l[:]

        # Final round (uses S-box v[4] instead of T-tables)
        m = []
        D = v[4]  # S-box
        for d in range(4):
            y = p[10][d]
            m.append(255 & (D[to_unsigned(h[d]) >> 24 & 255] ^ (to_unsigned(y) >> 24)))
            m.append(255 & (D[to_unsigned(h[(d + 1) & 3]) >> 16 & 255] ^ (to_unsigned(y) >> 16)))
            m.append(255 & (D[to_unsigned(h[(d + 2) & 3]) >> 8 & 255] ^ (to_unsigned(y) >> 8)))
            m.append(255 & (D[to_unsigned(h[(d + 3) & 3]) & 255] ^ to_unsigned(y)))

        o.extend(m)

    # Append original length as 4 big-endian bytes
    t = len(a)
    length_bytes = [(t >> 24) & 255, (t >> 16) & 255, (t >> 8) & 255, t & 255]

    return o + length_bytes


# VE() = function h(): concat多个Uint8Array
def VE(*arrays):
    result = []
    for arr in arrays:
        result.extend(arr)
    return result


# SM() = function s(): Uint8Array→字符串 (fromCharCode)