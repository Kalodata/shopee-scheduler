"""本版本 report 外层校验：CityHash32 + 定制 SHA-256 轮函数。

来源：原 SO SHA256 687e7200b2e43142754f0e277f2c5decdd34e45e5fb8b83ab7938806734b27f3。
0x1c5ae8 动态材料，0x1c500c IV，0x1bd7c0 压缩，0x612460 CityHash32。
此模块不加载 SO；本地迁移核验见 analysis/report-chain/。
原始/中间值取证保存在同级 shopee/analysis/signature-34/。
"""
import struct

MASK32 = 0xffffffff

def rol(x, n, bits=32):
    n %= bits
    x &= (1 << bits)-1
    return ((x << n) | (x >> ((bits-n) % bits))) & ((1 << bits)-1)

def cityhash32(data):
    """SDK CityHash32 variant: <=4-byte inputs use unsigned bytes."""
    c1,c2=0xcc9e2d51,0x1b873593
    u=lambda x:x&MASK32
    r=lambda x,n:rol(x,-n)
    fetch=lambda p:int.from_bytes(data[p:p+4],'little')
    def fmix(x):
        x=u((x^(x>>16))*0x85ebca6b)
        x=u((x^(x>>13))*0xc2b2ae35)
        return x^(x>>16)
    def mur(a,h):
        a=u(r(a*c1,17)*c2)
        return u(r(h^a,19)*5+0xe6546b64)
    n=len(data)
    if n<=4:
        b,c=0,9
        for v in data:
            b=u(b*c1+v); c^=b
        return fmix(mur(b,mur(n,c)))
    if n<=12:
        a=u(n+fetch(0)); b=u(n*5+fetch(n-4)); c=u(9+fetch((n>>1)&4))
        return fmix(mur(c,mur(b,mur(a,n*5))))
    if n<=24:
        h=n
        for p in [n//2-4,4,n-8,n//2,0,n-4]:h=mur(fetch(p),h)
        return fmix(h)
    return _long_hash(data)


def _long_hash(data: bytes) -> int:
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
    w15 = (ror(w1, 19) * 5) & MASK32
    w12 = (ror(w12, 19) * 5) & MASK32
    w16 = (ror(w14, 19) * 5) & MASK32
    w14 = (w15 + increment) & MASK32
    w12 = (w12 + increment) & MASK32
    w15 = (w16 + increment) & MASK32
    w12 ^= w13
    w13 = w15 ^ w17
    w12 = (ror(w12, 19) * 5 + increment) & MASK32
    w15 = (ror(w13, 19) * 5 + increment) & MASK32

    for offset in range(0, ((length - 1) // 20) * 20, 20):
        w16 = int.from_bytes(data[offset : offset + 4], "little")
        w17 = int.from_bytes(data[offset + 4 : offset + 8], "little")
        w1 = int.from_bytes(data[offset + 8 : offset + 12], "little")
        w2 = int.from_bytes(data[offset + 12 : offset + 16], "little")
        mixed0 = mix_word(w16)
        mixed2 = mix_word(w1)
        mixed3 = mix_word(w2)
        w3 = int.from_bytes(data[offset + 16 : offset + 20], "little")
        w14 = ror((w17 + w14) & MASK32, 19)
        w15 = ror((mixed2 + w15) & MASK32, 18)
        w1 = mixed0 ^ w12
        w12 = (w14 * k1 + mixed0) & MASK32
        w14 = (ror(w1, 18) * 5 + increment) & MASK32
        w15 = (w15 * 5 + increment) & MASK32
        w17 = (mixed3 + w17) & MASK32
        w15 ^= w3
        w14 ^= w17
        w15 = int.from_bytes(w15.to_bytes(4, "little"), "big")
        w16 = ror(w14, 19)
        w14 = (w15 * 5) & MASK32
        w15 = (w16 + w3) & MASK32
        w15 = (w15 * 5 + increment) & MASK32
        w15 = int.from_bytes(w15.to_bytes(4, "little"), "big")

    w11 = ror(w15, 11)
    w13 = ror(w14, 11)
    w11_low = (w11 * k1) & MASK32
    w11 = ((w11 * k2) & MASK32) | (w11_low >> 17)
    w11 = (w11 * k1 + w12) & MASK32
    w11 = (ror(w11, 19) * 5 + increment) & MASK32
    w10 = ((w13 * k2) & MASK32) | (((w13 * k1) & MASK32) >> 17)
    w10 = (ror(w11, 17) + w10) & MASK32
    low = (w10 * k1) & MASK32
    high = (w10 * 0xC5AA2000) & MASK32
    w10 = high | (low >> 19)
    w10 = (w10 * 5 + increment) & MASK32
    return (ror(w10, 17) * k1) & MASK32


# Fixed custom round table, observed module RVA 0x7aa82c; not standard SHA-256 K.
ROUND_CONSTANTS = (
    0x553d090e, 0x4725f35d, 0x51d57053, 0xa531ec35, 0x1e9d5243, 0x284d3e2a, 0x538cb176, 0x722452b2,
    0x4c036ddf, 0x36f530f3, 0xea121a82, 0xc36e9155, 0x01cfa08f, 0x8ed36830, 0x64496aaf, 0x30d5e305,
    0x829b4106, 0x506e12da, 0xf709fd4a, 0xa8301a84, 0x61a21fd2, 0x16b8bab5, 0x05f9756e, 0x25829113,
    0xb9da338f, 0xa5a1e4ff, 0x5ed9a0c7, 0x818833a7, 0x10eacbda, 0xf9c44374, 0x6afcf582, 0x6ac0416c,
    0x1f59a521, 0xe9578f2e, 0x7a13c4c6, 0xfbacb85c, 0x39362d91, 0x3465d362, 0x943afea5, 0x349fb6e7,
    0x98cb424d, 0xa13558dc, 0x6e7f474a, 0x1d92e305, 0x1f66f127, 0xdf0c7f9e, 0x0fef0a59, 0x195ff164,
    0x27c0eded, 0x1ea58921, 0xf659b3a5, 0x69a2b273, 0xb0b449fd, 0xb651a866, 0xe002f111, 0x503fbe86,
    0x0e069819, 0x8d12a22c, 0x5fd23903, 0xc441637a, 0xa4b06be0, 0x92dcca50, 0xe46968b7, 0xca6db6e0,
)

# Native 0x1c500c, stores at packet context +0x60..+0x7c.
INITIAL_STATE = (0x9c588752, 0x8885aa8b, 0x7e6b7157, 0x7aa59dde,
                 0x5f040248, 0x7b8648be, 0x2668f8f6, 0xf63af929)


def ror(x, n):
    return rol(x, -n)


def expand_words(words):
    words = list(words)
    for i in range(16, 64):
        a, b = words[i-15], words[i-2]
        small0 = ror(a, 7) ^ ror(a, 18) ^ (a >> 3)
        small1 = ror(b, 17) ^ ror(b, 19) ^ (b >> 10)
        words.append((words[i-16] + small0 + words[i-7] + small1) & MASK32)
    return words


def is_prime(value):
    """0x1bdbec 的素数判定；这里用确定性试除，避免概率性近似。"""
    if value < 2:
        return False
    if value == 2:
        return True
    if not value & 1:
        return False
    divisor = 3
    while divisor * divisor <= value:
        if value % divisor == 0:
            return False
        divisor += 2
    return True


def sha_a(a, b, c):
    """0x20249c：比较结果控制 majority 是否取反。"""
    majority = (a & b) ^ (a & c) ^ (b & c)
    if c > ((a + b) & MASK32):
        majority ^= MASK32
    return ((ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + majority) & MASK32


def sha_b(a, b, c):
    """0x1eb46c -> 0x1bdbec：b 是否为素数决定 choice 的排列。"""
    choice = ((a & b) ^ (~a & c)) if is_prime(b) else ((c & b) ^ (~c & a))
    return ((ror(a, 6) ^ ror(a, 11) ^ ror(a, 25)) + choice) & MASK32


def derive_outer_words(x_sap_ri):
    seed = x_sap_ri[:16].encode('ascii')
    if len(seed) != 16:
        raise ValueError('RI is too short')
    words = []
    for i in range(16):
        raw = seed[(i % 4)*4:(i % 4+1)*4]
        word = int.from_bytes(raw, 'big')
        if i >= 4:
            word = ror(word, i)
        words.append(int.from_bytes(word.to_bytes(4, 'big'), 'little'))
    return expand_words(words)


def outer_digest(payload_hash, x_sap_ri):
    """4字节 payload CityHash -> 32字节定制摘要，不是 hashlib.sha256。"""
    data = struct.pack('<I', payload_hash) + b'\x80' + bytes(51) + struct.pack('>Q', 32)
    message = expand_words(struct.unpack('>16I', data))
    extra = derive_outer_words(x_sap_ri)
    state = list(INITIAL_STATE)
    for i in range(64):
        a, b, c, d, e, f, g, h = state
        first = (h + sha_b(e, f, g) + ROUND_CONSTANTS[i] + message[i]) & MASK32
        second = sha_a(a, b, c)
        if i % 8 == 7:
            first ^= extra[i]
        else:
            state[6-i % 8] ^= extra[i]
        a, b, c, d, e, f, g, h = state
        state = [(first+second) & MASK32, a, b, c,
                 (d+first) & MASK32, e, f, g]
    return struct.pack('>8I', *[(a+b) & MASK32 for a, b in zip(INITIAL_STATE, state)])


def outer_checksum(masked_tlv_bytes, x_sap_ri):
    return cityhash32(outer_digest(cityhash32(masked_tlv_bytes), x_sap_ri))
