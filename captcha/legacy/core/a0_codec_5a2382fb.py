# -*- coding: utf-8 -*-
"""a0 编解码器 —— bundle 5a2382fb 的序列化器模型（不是启发式猜长度）。

模型（trace emit + 两个会话的 a0 实测锤死，见 FINDINGS §20）：
  base24（明文，XOR 之前就写好）
    03e8 + 8B 时间戳(ms, 大端) | 03e9 + 2B | 03ea + 2B | 03eb + 4B xxhash32(key)
  text 区（整条记录逐字节 XOR 单字节 key）= 记录序列：
    a 型（整数/信号，emit 函数 a）：tag(2) + 定长值     —— 宽度按 signal 注册
    e 型（字符串/JSON，emit 函数 e）：tag(2) + len + 值 —— len 宽度 = e() 的第 1 个参数（1/2/4）
  值的字节长度 = 该 signal 的编码宽度（a）或 len 字段（e）。

SIGNALS 是**结构规格**：记录顺序 + 每个 signal 的编码类型。值不含在这里。
"""
import re
import struct
from pathlib import Path

BASE = ((0x03E8, 8), (0x03E9, 2), (0x03EA, 2), (0x03EB, 4))
TAG_SEGMENTS = ((0x03E8, 0x03FF), (0x0450, 0x04FF), (0x07D0, 0x07FF), (0x0800, 0x08FF))

TYPE_RE = re.compile(r"^\(i\)(\d+)")


def is_tag(t: int) -> bool:
    return any(lo <= t <= hi for lo, hi in TAG_SEGMENTS)


def recover_key(wire: bytes, xxhash32) -> int:
    want = int.from_bytes(wire[20:24], "big")
    for c in range(0x20, 0x7F):
        if xxhash32(bytes([c])) == want:
            return c
    raise ValueError("03eb 与任何可打印单字节 key 的 xxhash32 都不匹配")


class Record:
    __slots__ = ("tag", "kind", "width", "value")

    def __init__(self, tag: int, kind: str, width: int, value: bytes):
        self.tag, self.kind, self.width, self.value = tag, kind, width, value

    def nbytes(self) -> int:
        return 2 + (self.width if self.kind == "e" else 0) + len(self.value)

    def __repr__(self):
        v = self.value
        try:
            s = v.decode("utf-8")
            show = repr(s if len(s) <= 60 else s[:57] + "…")
        except UnicodeDecodeError:
            show = v.hex() if len(v) <= 30 else v.hex()[:27] + "…"
        return f"<{self.tag:#06x} {self.kind}{self.width} {len(v)}B {show}>"


def decode(wire: bytes, types: dict, key: int = None, xxhash32=None) -> dict:
    """wire → {key, base, records}。types: {tag: (kind, width)}；未知 tag 直接报错（不猜）。"""
    if key is None:
        key = recover_key(wire, xxhash32)
    p = 0
    base = {}
    for tag, w in BASE:
        if wire[p:p + 2] != tag.to_bytes(2, "big"):
            raise ValueError(f"base 记录 {tag:#06x} 不在偏移 {p}（读到 {wire[p:p + 2].hex()}）")
        base[tag] = wire[p + 2:p + 2 + w]
        p += 2 + w
    recs = []
    n = len(wire)
    while p < n:
        head = bytes(b ^ key for b in wire[p:p + 12])
        tag = int.from_bytes(head[:2], "big")
        if tag not in types:
            raise ValueError(f"@{p}: 未知 signal {tag:#06x}（类型表未收录，拒绝猜测）")
        kind, w = types[tag]
        if kind == "e":
            L = int.from_bytes(head[2:2 + w], "big")
            if p + 2 + w + L > n:
                raise ValueError(f"@{p}: {tag:#06x} len={L} 越界")
            val = bytes(b ^ key for b in wire[p + 2 + w:p + 2 + w + L])
            p += 2 + w + L
        else:
            val = bytes(b ^ key for b in wire[p + 2:p + 2 + w])
            p += 2 + w
        recs.append(Record(tag, kind, w, val))
    return {"key": key, "base": base, "records": recs}


def encode(base: dict, records, key: int) -> bytes:
    out = bytearray()
    for tag, w in BASE:
        out += tag.to_bytes(2, "big") + bytes(base[tag])[:w]
    for r in records:
        if r.kind == "e":
            plain = r.tag.to_bytes(2, "big") + len(r.value).to_bytes(r.width, "big") + r.value
        else:
            if len(r.value) != r.width:
                raise ValueError(f"{r.tag:#06x} a 型值长 {len(r.value)} != 注册宽度 {r.width}")
            plain = r.tag.to_bytes(2, "big") + r.value
        out += bytes(b ^ key for b in plain)
    return bytes(out)


def types_from_trace(emits, seg, wire: bytes) -> dict:
    """从一次 trace（emit 调用列表 + 分段表）提取类型表。emits[i] 对应 seg[i]。"""
    types = {}
    for e, (tag, off, ln, idx) in zip(emits, seg):
        if e["fn"] == "e":
            m = TYPE_RE.match(e["args"])
            if not m:
                raise ValueError(f"emit args 解析不了: {e['args'][:40]}")
            types[tag] = ("e", int(m.group(1)))
        else:
            types[tag] = ("a", ln - 2)
    return types


def load_types(path) -> dict:
    import json
    raw = json.loads(Path(path).read_text())
    return {int(k, 16): tuple(v) for k, v in raw.items()}
