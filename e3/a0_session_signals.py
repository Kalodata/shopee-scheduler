"""5a2382fb 的会话随机字段与顶层 record 跨 key 搬运。

证据：bundle l#932476、i#572066；noopt trace 671044..671150。
保留原 codec 的 decoded 表示，不改变既有 ENV 文件的含义。
"""
from collections import Counter, defaultdict
import secrets

import a0_codec_5a2382fb as C

# ── signal 的 wire 编码：PLAIN（明文）还是 XOR（与 key 异或） ──────────────
# 结论由两份**互相独立**的证据共同确定，两者对 179 个 tag 零分歧：
#   ① emit 证据：一次无优化 trace 的全部 emit `ret` 按序拼接后与本次 a0 逐字节相等
#      （201 条 = 4 条 base + 197 条记录，逐一对应），于是「入参语义字节 vs wire 字节」
#      可逐条比对。见 classify_plain_xor.py。
#   ② 跨会话证据：同 key 不同会话不可判；取 key 不同的 a0 两两比较，恒定 signal 在
#      PLAIN 假设下应满足 `decoded ^ key` 跨会话相等，XOR 假设下 `decoded` 本身相等。
#      见 verify_plain_xor_crosssession.py。
# 历史遗漏两个例外：0x086f（a1 布尔，值 01 未 XOR）与 0x0822（e4 字符串 payload 明文）。
# 2026-10-29 修正前只有 25 个 a 型 tag，且完全没有 e 型 payload 这一维。
PLAIN_A_TAGS = frozenset({
    0x03F5, 0x03F7, 0x03FF, 0x07D0, 0x07D6, 0x07E0, 0x07E5,
    0x07F9, 0x07FC, 0x0808, 0x0812, 0x0825, 0x0826, 0x0831,
    0x0839, 0x0843, 0x085E, 0x086F, 0x0870, 0x0873, 0x0877,
    0x087C, 0x087D, 0x088C, 0x088E, 0x0894,
})
# e 型 payload 里唯一实测为明文的一条（两次 emit 都是明文，跨会话恒定）。
PLAIN_E_TAGS = frozenset({0x0822})
PLAIN_TAGS = PLAIN_A_TAGS | PLAIN_E_TAGS
PAIR_TAGS = frozenset({0x0831, 0x0812})


def is_plain(tag):
    return tag in PLAIN_TAGS


def semantic_value(tag, decoded_value, key):
    """把 codec 解出的 value 还原成语义字节（去 PLAIN 的那层多余 XOR）。

    注意：只负责「wire 是否 XOR」这一层。e 型 payload 的取值/打包语义不在本函数职责内。
    """
    return bytes(b ^ key for b in decoded_value) if tag in PLAIN_TAGS else decoded_value


def value_for_key(tag, value, key):
    return bytes(b ^ key for b in value) if tag in PLAIN_TAGS else value


def transcode_value(tag, value, source_key, target_key):
    return value_for_key(tag, semantic_value(tag, value, source_key), target_key)


def derive_key(base_ts, xxhash32, modulus_hex):
    """base 时间戳 → xxHash32 → 模数 hex 表索引 → 单字节 ASCII key。

    来源：bundle Ux/C；noopt trace 102934..102965；VM PC 87414/87428。
    modulus_hex 必须来自当前 bundle 的公钥，不能拿随机字符代替。
    """
    if type(base_ts) is not int or not 0 <= base_ts < (1 << 64):
        raise ValueError("base_ts 必须是 uint64 毫秒时间戳")
    if len(modulus_hex) != 256 or any(c not in "0123456789abcdef" for c in modulus_hex):
        raise ValueError("当前版本的模数索引表必须是 256 个小写 hex 字符")
    index = xxhash32(base_ts.to_bytes(8, "big")) % len(modulus_hex)
    return ord(modulus_hex[index])


def time_hash(nonce):
    """源码 timeHash：对 Uint32 的四个字节分别 spread8，然后相加。

    不是把整个 Uint32 展成 Uint64；例如 0x01000100 → 2。
    """
    if type(nonce) is not int or not 0 <= nonce <= 0xFFFFFFFF:
        raise ValueError("nonce 必须是 uint32")
    return sum(((byte >> bit) & 1) << (2 * bit)
               for byte in nonce.to_bytes(4, "big") for bit in range(8))


def new_pair(nonce=None):
    nonce = secrets.randbits(32) if nonce is None else nonce
    hashed = time_hash(nonce)
    return {0x0831: nonce.to_bytes(4, "big"),
            0x0812: hashed.to_bytes(4, "big")}


def set_pair(decoded, nonce):
    values = new_pair(nonce)
    counts = Counter(r.tag for r in decoded["records"] if r.tag in PAIR_TAGS)
    if any(counts[t] != 1 for t in PAIR_TAGS):
        raise ValueError(f"随机字段必须各出现一次：{dict(counts)}")
    for r in decoded["records"]:
        if r.tag in values:
            if (r.kind, r.width) != ("a", 4):
                raise ValueError(f"{r.tag:#06x} 不是 a4")
            r.value = value_for_key(r.tag, values[r.tag], decoded["key"])


def replace_pair_only(wire, types, nonce, xxhash32):
    """消融专用：原样保留框架 base/key/结构，只生成两个会话字段。"""
    decoded = C.decode(wire, types, xxhash32=xxhash32)
    original = C.encode(decoded["base"], decoded["records"], decoded["key"])
    if original != wire:
        raise ValueError("codec 无法逐字节往返，禁止提交")
    allowed = set()
    pos = 24
    for r in decoded["records"]:
        if r.tag in PAIR_TAGS:
            allowed.update(range(pos + 2, pos + r.nbytes()))
        pos += r.nbytes()
    set_pair(decoded, nonce)
    out = C.encode(decoded["base"], decoded["records"], decoded["key"])
    changed = [i for i, (a, b) in enumerate(zip(wire, out)) if a != b]
    if len(out) != len(wire) or not set(changed) <= allowed:
        raise AssertionError("随机字段之外出现字节变化")
    return out, {"mode": "framework_pair", "nonce": nonce, "time_hash": time_hash(nonce),
                 "key": decoded["key"], "changed_offsets": changed,
                 "outside_pair_identical": True}


def overlay_values(target, source, selected_tags):
    """按 (tag, occurrence) 覆盖；数量/类型不匹配时拒绝有混杂变量的实验。"""
    selected_tags = set(selected_tags)
    tm, sm = defaultdict(list), defaultdict(list)
    for r in target["records"]:
        tm[r.tag].append(r)
    for r in source["records"]:
        sm[r.tag].append(r)
    for tag in selected_tags:
        if not tm[tag] or len(tm[tag]) != len(sm[tag]):
            raise ValueError(f"{tag:#06x} 记录数不一致：builder={len(tm[tag])} framework={len(sm[tag])}")
        for dst, src in zip(tm[tag], sm[tag]):
            if (dst.kind, dst.width) != (src.kind, src.width):
                raise ValueError(f"{tag:#06x} 编码类型不一致")
    for tag in selected_tags:
        for dst, src in zip(tm[tag], sm[tag]):
            dst.value = transcode_value(tag, src.value, source["key"], target["key"])
