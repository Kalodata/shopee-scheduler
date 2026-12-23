"""iOS 业务与设备接口签名 System B：对应 ShopeeTW 3.87.12 `genSignWithURL:data:`。

已与 `unidbg-ios`（task-1964.log 20/20 组向量与 task-1733.log）逐字节对齐：
  - `x-sap-ri`: `<4B timestamp_le><22B tail>`，其中 `tail[7] = (b & 0x0F) | 0x20`、`tail[8] = 0x01`
  - 控制头 (`s3`): 名称由path/query计算；12B 头 (`post_flag=3` + 3 个 selector + 8B padding) 经 `rc4_prga(arr3[12:20][::-1], 12)` 掩码 + 8B tail，做 `cumulative_xor_encode` 后APP_ALPHABET Base64
  - 动态 16 进制请求头键名: `hex(IOS_SELECTOR_FUNCTIONS[s](path_and_query + arr3[-6:]))`，其中 selector 1 使用 `cityhash32`
  - `s1`: `IOS_PM ^ chacha20(key32, 0, mix16[:12])[:12]` + `interleave(dyn4, dyn4 ^ ri[:4])`（APP_ALPHABET Base64）
  - `s2`: body 摘要块 `xxhash64(body[:8192]) + len(body[:8192]) + 4B(0)`，经 `out16 = hash_mixer_64bit_bytes(mix16 + dyn4 + ri[:4])` 的 `sum(out16) % 3` 选择 Salsa20 / RC6 / ChaCha20 加密（APP_ALPHABET Base64）
  - `lv` (`pt580`): 32 槽 FlatBuffer，`ver = dyn4[0] % 4` 选择 ChaCha20 / RC6 / Threefish-512 / Salsa20，前置 `<II (len, ver)` 后算 `xxhash32 ^ ri4`，再按 `dyn4[j % 4]` 掩码后APP_ALPHABET Base64
"""

from __future__ import annotations

import os
import struct
import time
from typing import Mapping, Sequence
from urllib.parse import urlsplit

from algorithm.ciphers.sap_hash import cityhash32
from algorithm.ciphers.sap_fields import derive_x_sap_ri_tail, interleave
from algorithm.ciphers.selectors import SELECTOR_FUNCTIONS
from algorithm.ciphers.base64 import APP_ALPHABET, custom_base64_decode, custom_base64_encode
from algorithm.ciphers import (
    MASK32,
    chacha20_block,
    cumulative_xor_decode,
    cumulative_xor_encode,
    derive_shared_key,
    hash_mixer_128bit,
    hash_mixer_64bit_bytes,
    rc4_prga,
    rc6_32_20_32_decrypt_block,
    rc6_32_20_32_encrypt_block,
    salsa20_block,
    stream_xor,
    threefish512_decrypt_block,
    threefish512_encrypt_block,
    xxhash32,
    xxhash64,
)

IOS_DEFAULT_CV = bytes.fromhex(
    "a59588f1359406bc0d04a4766f188a2017ee1229dccfcc7f4514477f02e51394"
)
IOS_PM = bytes.fromhex("e903000002000300cdb87f28")
IOS_SDK_VERSION = 6300
IOS_SELECTOR_FUNCTIONS = {**SELECTOR_FUNCTIONS, 1: cityhash32}

# 根表中各槽的实际排列，0值标量不占对象空间。
_IOS_PT580_SLOT_ORDER = (31, 30, 29, 28, 26, 27, 25, 24, 23, 20, 17, 16,
                         15, 5, 6, 9, 10, 8, 7, 4, 1, 0, 3, 2)


def extract_ios_path(url_or_path: str) -> str:
    """提取带 query 的标准路径（例如 `/api/v4/homepage/get_homepage?a=1`）。"""
    parsed = urlsplit(url_or_path)
    path = parsed.path or (url_or_path if url_or_path.startswith("/") else "/")
    return f"{path}?{parsed.query}" if parsed.query else path


def ios_control_key_name(url_or_path: str) -> str:
    """控制头名称；原生0x105b97bb4的滚动乘数为0x200f1。"""
    value = 0
    for byte in extract_ios_path(url_or_path).encode("utf-8"):
        value = (value * 0x200F1 + byte) & MASK32
    return f"{value & 0x7fffffff:x}"


def generate_ios_x_sap_ri(
    seconds: int | None = None,
    monotonic_ns: int | None = None,
    *,
    is_env_check: bool = True,
) -> str:
    """生成 52-hex-char 的 iOS `x-sap-ri` 请求标识。

    `is_env_check=True` 对应 System B (`genSignWithURL:data:`, `tail[8]=0x01`)；
    `is_env_check=False` 对应 System A (`genSignWithURLWithoutEnvCheck:data:`, `tail[8]=0x03`)。
    """
    sec = int(time.time()) if seconds is None else int(seconds)
    ns = time.monotonic_ns() if monotonic_ns is None else int(monotonic_ns)
    tail = bytearray(derive_x_sap_ri_tail(ns, runtime_flag=1))
    tail[7] = (tail[7] & 0x0F) | 0x20
    tail[8] = 0x01 if is_env_check else 0x03
    return (struct.pack("<I", sec & MASK32) + bytes(tail)).hex()


def encode_ios_control_value(
    selectors: Sequence[int] = (1, 2, 6),
    random_tail6: bytes | None = None,
    *,
    prefix2: bytes | None = None,
    padding8: bytes | None = None,
    post_flag: int = 3,
) -> tuple[str, bytes]:
    """编码 iOS 控制头（名称由path/query计算），返回 `(header_value, random_tail6)`。"""
    if len(selectors) != 3 or len(set(selectors)) != 3 or any(s not in IOS_SELECTOR_FUNCTIONS for s in selectors):
        raise ValueError("selectors must be three distinct integers in 1..9")
    tail6 = os.urandom(6) if random_tail6 is None else bytes(random_tail6)
    pref2 = os.urandom(2) if prefix2 is None else bytes(prefix2)
    pad8 = os.urandom(8) if padding8 is None else bytes(padding8)
    if len(tail6) != 6 or len(pref2) != 2 or len(pad8) != 8:
        raise ValueError("tail6(6B), prefix2(2B), padding8(8B) lengths invalid")

    plain12 = bytes([post_flag & 0xFF, selectors[0] & 0xFF, selectors[1] & 0xFF, selectors[2] & 0xFF]) + pad8
    tail8 = pref2 + tail6
    masked12 = bytes(a ^ b for a, b in zip(plain12, rc4_prga(tail8[::-1], 12)))
    encoded = cumulative_xor_encode(masked12 + tail8)
    return custom_base64_encode(encoded, APP_ALPHABET), tail6


def decode_ios_control_value(value: str) -> dict[str, object]:
    """解码 iOS 控制头（名称由path/query计算）。"""
    raw = custom_base64_decode(value, APP_ALPHABET)
    if len(raw) != 20:
        raise ValueError(f"invalid iOS control decoded length: {len(raw)}")
    arr3 = cumulative_xor_decode(raw)
    hdr = bytes(a ^ b for a, b in zip(arr3[:12], rc4_prga(arr3[12:20][::-1], 12)))
    return {
        "raw": raw.hex(),
        "arr3": arr3.hex(),
        "header": hdr.hex(),
        "post_flag": hdr[0],
        "selectors": (hdr[1], hdr[2], hdr[3]),
        "padding": hdr[4:12].hex(),
        "prefix2": arr3[12:14].hex(),
        "random_tail": arr3[14:20].hex(),
        "rc4_key": arr3[12:20][::-1].hex(),
    }


def ios_selector_key_name(selector: int, path_bytes: bytes, random_tail6: bytes) -> str:
    """按 selector 编号与路径 + 6B 随机尾计算动态请求头名。"""
    fn = IOS_SELECTOR_FUNCTIONS.get(selector)
    if fn is None:
        raise ValueError(f"unknown selector id: {selector}")
    return f"{fn(path_bytes + random_tail6):x}"


def build_ios_pt580(
    *,
    bundle_id: str = "com.beeasy.shopee.tw",
    app_version: str = "3.87.12",
    os_version_short: str = "7.1",
    model: str = "iPhone6,2",
    idfv: str = "5063C7C2-BD10-4FDF-9B3B-949115607FEB",
    idfa: str = "00000000-0000-0000-0000-000000000000",
    mini_uuid: str = "1797278060725-4922BFE0-7134-4ED2-999C-4DA61F99C099",
    spdf: str = "17F279E4-7159-4435-A252-135014143C6B-1797278060590",
    short_dfp: str = "not yet",
    app_dfp: str = "F6BFBCD13A1D4FD0863448AECBC7B221",
    slot_24: str = "0-3743125",
    slot_26: str = "0||0",
    os_ver_bytes: bytes = b"\x07\x02\x00\x00\x00\x00\x00\x00",
    os_major: int = 7,
    sdk_version: int = IOS_SDK_VERSION,
    seq_count: int = 8,
    s1_tail: bytes,
    dynamic_word: bytes,
    ri_prefix: bytes,
    lv_selector: int = 6,
    tail_hash_selector: int = 5,
    slot_20: int | None = None,
    stats: Mapping[str, object] | None = None,
    slot_9: int | None = None,
    slot_4: int = 64,
    slot_7: int = 1,
    slot_0: str = "",
    slot_25: str = "",
    slot_28: str = "",
) -> bytes:
    """构造 32 槽位 iOS System B 设备摘要 FlatBuffer（默认输入下与模拟样本 `pt580` 等长 580B）。"""
    if len(s1_tail) != 8 or len(dynamic_word) != 4 or len(ri_prefix) != 4:
        raise ValueError("s1_tail(8B), dynamic_word(4B), ri_prefix(4B) required")

    f3 = interleave(dynamic_word, bytes(a ^ b for a, b in zip(dynamic_word, ri_prefix)))
    # 0x105809d24 对 f3 另选一次哈希，与长值头名的 selector 无关。
    # lv_selector 保留兼容旧调用；只用于头名，不能据此计算槽20。
    del lv_selector
    if tail_hash_selector not in IOS_SELECTOR_FUNCTIONS:
        raise ValueError(f"unknown tail hash selector: {tail_hash_selector}")
    slot20_val = (IOS_SELECTOR_FUNCTIONS[tail_hash_selector](f3) if slot_20 is None else slot_20) & MASK32
    s9_val = (int.from_bytes(os.urandom(4), "little") if slot_9 is None else slot_9) & MASK32

    def _xmask(raw_bytes: bytes) -> bytes:
        return bytes(b ^ s1_tail[idx % 8] for idx, b in enumerate(raw_bytes))

    scalars = {
        1: sdk_version & MASK32, 4: slot_4 & MASK32, 7: slot_7 & MASK32,
        9: s9_val, 15: os_major & MASK32, 20: slot20_val, 29: seq_count & MASK32,
    }
    present = [slot for slot in _IOS_PT580_SLOT_ORDER if slot not in scalars or scalars[slot] != 0]
    slot_offsets = {slot: 4 + 4 * index for index, slot in enumerate(present)}
    root_off = 0x48
    vtable_size = 68
    obj_size = 4 + 4 * len(present)
    buf = bytearray(root_off + obj_size)

    struct.pack_into("<I", buf, 0, root_off)
    struct.pack_into("<HH", buf, 4, vtable_size, obj_size)
    for slot_idx, foff in slot_offsets.items():
        struct.pack_into("<H", buf, 4 + 4 + slot_idx * 2, foff)
    struct.pack_into("<i", buf, root_off, root_off - 4)  # soffset to vtable

    def _append_aligned(payload: bytes, *, terminate: bool = True) -> int:
        while len(buf) % 4 != 0:
            buf.append(0)
        offset = len(buf)
        buf.extend(struct.pack("<I", len(payload)))
        buf.extend(payload)
        if terminate:
            buf.append(0)  # slot5 是 byte vector，其余是带 NUL 的字符串。
        while len(buf) % 4 != 0:
            buf.append(0)
        return offset

    for slot_idx, val in scalars.items():
        if slot_idx in slot_offsets:
            struct.pack_into("<I", buf, root_off + slot_offsets[slot_idx], val)

    # 按原生输出顺序追加 string / masked binary 向量
    string_specs: list[tuple[int, bytes]] = [
        (31, model.encode("utf-8")),
        (30, os_version_short.encode("utf-8")),
        (26, slot_26.encode("utf-8")),
        (27, spdf.encode("utf-8")),
        (25, slot_25.encode("utf-8")),
        (24, slot_24.encode("utf-8")),
        (23, mini_uuid.encode("utf-8")),
        (28, slot_28.encode("utf-8")),
        (17, _xmask(idfv.encode("utf-8"))),
        (6, _xmask(short_dfp.encode("utf-8"))),
        (5, _xmask(os_ver_bytes)),
        (10, _xmask(idfa.encode("utf-8"))),
        (8, _xmask(app_dfp.encode("utf-8"))),
        (0, slot_0.encode("utf-8")),
        (3, _xmask(app_version.encode("utf-8"))),
        (2, _xmask(bundle_id.encode("utf-8"))),
    ]
    for slot_idx, payload in string_specs:
        field_pos = root_off + slot_offsets[slot_idx]
        target_pos = _append_aligned(payload, terminate=slot_idx != 5)
        struct.pack_into("<I", buf, field_pos, target_pos - field_pos)

    # slot16 子表的槽0为计数，槽1缺席，槽2/3分别位于对象+8/+4。
    while len(buf) % 4 != 0:
        buf.append(0)
    sub_vtable_pos = len(buf)
    buf.extend(struct.pack("<HHHHHH", 12, 16, 12, 0, 8, 4))
    sub_root_pos = len(buf)
    stat_values = stats or {"f1": float(seq_count), "f2": float(seq_count), "seq": seq_count}
    buf.extend(struct.pack("<IffI", sub_root_pos - sub_vtable_pos,
                           float(stat_values["f1"]), float(stat_values["f2"]),
                           int(stat_values["seq"]) & MASK32))
    field16_pos = root_off + slot_offsets[16]
    struct.pack_into("<I", buf, field16_pos, sub_root_pos - field16_pos)

    return bytes(buf)


def parse_ios_pt580(pt: bytes, s1_tail: bytes | None = None) -> dict[int, object]:
    """解析 iOS 32 槽 FlatBuffer `pt580`；传入 `s1_tail` 可自动还原掩码字段。"""
    def check_range(pos: int, size: int) -> None:
        if pos < 0 or size < 0 or pos + size > len(pt):
            raise ValueError("truncated iOS device FlatBuffer")

    if s1_tail is not None and len(s1_tail) != 8:
        raise ValueError("s1_tail must be 8 bytes")
    check_range(0, 4)
    root = struct.unpack_from("<I", pt, 0)[0]
    check_range(root, 4)
    voff = root - struct.unpack_from("<i", pt, root)[0]
    check_range(voff, 4)
    vsize, osize = struct.unpack_from("<HH", pt, voff)
    if vsize != 68 or osize < 4:
        raise ValueError("expected iOS 32-slot device FlatBuffer")
    check_range(voff, vsize)
    check_range(root, osize)
    num_slots = (vsize - 4) // 2
    out: dict[int, object] = {}

    def _unmask(b: bytes) -> bytes:
        if s1_tail is None or len(s1_tail) != 8:
            return b
        return bytes(x ^ s1_tail[idx % 8] for idx, x in enumerate(b))

    scalar_slots = {1, 4, 7, 9, 15, 20, 29}
    masked_slots = {2, 3, 5, 6, 8, 10, 17}
    str_slots = {0, 23, 24, 25, 26, 27, 28, 30, 31}

    for s in range(num_slots):
        foff = struct.unpack_from("<H", pt, voff + 4 + s * 2)[0]
        if foff == 0:
            continue
        if foff < 4 or foff + 4 > osize:
            raise ValueError(f"invalid iOS device slot offset: {s}")
        pos = root + foff
        val = struct.unpack_from("<I", pt, pos)[0]
        if s in scalar_slots:
            out[s] = val
        elif s == 16:
            sub_pos = pos + val
            check_range(sub_pos, 16)
            sub_vtable = sub_pos - struct.unpack_from("<i", pt, sub_pos)[0]
            check_range(sub_vtable, 12)
            if struct.unpack_from("<6H", pt, sub_vtable) != (12, 16, 12, 0, 8, 4):
                raise ValueError("unsupported iOS statistics subtable")
            f1, f2, u3 = struct.unpack_from("<ffI", pt, sub_pos + 4)
            out[s] = {"f1": f1, "f2": f2, "seq": u3}
        elif s in str_slots or s in masked_slots:
            target = pos + val
            check_range(target, 4)
            slen = struct.unpack_from("<I", pt, target)[0]
            check_range(target + 4, slen)
            raw = pt[target + 4 : target + 4 + slen]
            if s in masked_slots:
                unmasked = _unmask(raw)
                out[s] = unmasked if s == 5 else unmasked.decode("utf-8")
            else:
                out[s] = raw.decode("utf-8")
        else:
            out[s] = val
    return out


def encrypt_ios_system_b_lv(
    plaintext: bytes,
    *,
    key32: bytes,
    mix16: bytes,
    dynamic_word: bytes,
    ri_prefix: bytes,
    ver: int | None = None,
) -> tuple[bytes, int]:
    """加密 iOS System B 长值 `lv` 明文并做 xxHash32 + `dyn4` 掩码，返回 `(raw_bytes, ver)`。"""
    _check_material(key32=key32, mix16=mix16, dynamic_word=dynamic_word, ri_prefix=ri_prefix)
    chosen_ver = (dynamic_word[0] % 4) if ver is None else ver
    if chosen_ver not in (0, 1, 2, 3):
        raise ValueError(f"unsupported iOS long-value version: {chosen_ver}")
    if chosen_ver == 0:
        ct = stream_xor(plaintext, chacha20_block, key32[:24] + ri_prefix + dynamic_word, mix16[4:16])
    elif chosen_ver == 1:
        pad = plaintext + bytes(-len(plaintext) % 16)
        rc6_key = key32[:16] + mix16
        ct = b"".join(rc6_32_20_32_encrypt_block(rc6_key, pad[i : i + 16]) for i in range(0, len(pad), 16))
    elif chosen_ver == 2:
        pad = plaintext + bytes(-len(plaintext) % 64)
        k64 = key32 + mix16 + dynamic_word + ri_prefix + mix16[8:16]
        ct = b"".join(threefish512_encrypt_block(k64, mix16, pad[i : i + 64]) for i in range(0, len(pad), 64))
    else:
        ct = stream_xor(plaintext, salsa20_block, key32, mix16[12:16] + dynamic_word)

    tail = struct.pack("<II", len(plaintext), chosen_ver) + ct
    chk = xxhash32(tail, 0) ^ int.from_bytes(ri_prefix, "little")
    raw = struct.pack("<I", chk & MASK32) + tail
    masked = bytes(raw[i] ^ dynamic_word[i % 4] for i in range(len(raw)))
    return masked, chosen_ver


def decrypt_ios_system_b_lv(
    masked_or_b64: bytes | str,
    *,
    url_or_path: str,
    x_sap_ri_hex: str,
    dynamic_word: bytes,
    chaining_value: bytes = IOS_DEFAULT_CV,
) -> tuple[bytes, int]:
    """解密 iOS System B 长值 `lv`，返回 `(plaintext, ver)`。"""
    masked = (
        custom_base64_decode(masked_or_b64, APP_ALPHABET)
        if isinstance(masked_or_b64, str)
        else bytes(masked_or_b64)
    )
    # 此低层解密只消费前4字节；公开请求模型另校验完整52字符RI。
    ri_prefix = bytes.fromhex(x_sap_ri_hex)[:4]
    if len(ri_prefix) != 4:
        raise ValueError("iOS RI must contain at least its 4-byte timestamp")
    _check_material(dynamic_word=dynamic_word, chaining_value=chaining_value)
    if len(masked) < 12:
        raise ValueError("iOS long value must contain a 12-byte header")
    raw = bytes(masked[i] ^ dynamic_word[i % 4] for i in range(len(masked)))
    chk, pt_len, ver = struct.unpack_from("<III", raw, 0)
    if ver not in (0, 1, 2, 3):
        raise ValueError(f"unsupported iOS long-value version: {ver}")
    block_size = (1, 16, 64, 1)[ver]
    expected_size = 12 + (pt_len + block_size - 1) // block_size * block_size
    if len(raw) != expected_size:
        raise ValueError("iOS long-value ciphertext length does not match plaintext length")
    tail = raw[4:]
    expected_chk = xxhash32(tail, 0) ^ int.from_bytes(ri_prefix, "little")
    if chk != expected_chk:
        raise ValueError(f"lv checksum mismatch: {chk:#x} != {expected_chk:#x}")

    mat = extract_ios_path(url_or_path).encode("utf-8") + ri_prefix + dynamic_word
    key32 = derive_shared_key(chaining_value, mat)
    mix16 = hash_mixer_128bit(mat)
    ct = raw[12:]
    if ver == 0:
        plain = stream_xor(ct, chacha20_block, key32[:24] + ri_prefix + dynamic_word, mix16[4:16])
    elif ver == 1:
        rc6_key = key32[:16] + mix16
        plain = b"".join(rc6_32_20_32_decrypt_block(rc6_key, ct[i : i + 16]) for i in range(0, len(ct), 16))
    elif ver == 2:
        k64 = key32 + mix16 + dynamic_word + ri_prefix + mix16[8:16]
        plain = b"".join(threefish512_decrypt_block(k64, mix16, ct[i : i + 64]) for i in range(0, len(ct), 64))
    else:
        plain = stream_xor(ct, salsa20_block, key32, mix16[12:16] + dynamic_word)
    if any(plain[pt_len:]):
        raise ValueError("iOS long-value padding must be zero")
    return plain[:pt_len], ver


def _check_material(**values: bytes) -> None:
    sizes = {"key32": 32, "chaining_value": 32, "mix16": 16, "dynamic_word": 4, "ri_prefix": 4, "s2_suffix4": 4}
    for name, value in values.items():
        if len(value) != sizes[name]:
            raise ValueError(f"{name} must be {sizes[name]} bytes")


def _ri_prefix(value: str) -> bytes:
    ri = bytes.fromhex(value)
    if len(value) != 52 or len(ri) != 26:
        raise ValueError("iOS x-sap-ri must be 52 hex characters")
    return ri[:4]


def sign_ios_system_b(
    url_or_path: str,
    body: bytes | str | None = None,
    *,
    x_sap_ri_hex: str | None = None,
    dynamic_word: bytes | None = None,
    selectors: Sequence[int] = (1, 2, 6),
    random_tail6: bytes | None = None,
    control_prefix2: bytes | None = None,
    control_padding8: bytes | None = None,
    s2_suffix4: bytes | None = None,
    chaining_value: bytes = IOS_DEFAULT_CV,
    pt580_plaintext: bytes | None = None,
    device_fields: Mapping[str, object] | None = None,
    seconds: int | None = None,
    monotonic_ns: int | None = None,
    ver: int | None = None,
) -> dict[str, str]:
    """生成 iOS System B (`genSignWithURL:data:`) 全套请求头。"""
    ri_hex = generate_ios_x_sap_ri(seconds=seconds, monotonic_ns=monotonic_ns, is_env_check=True) if x_sap_ri_hex is None else x_sap_ri_hex
    ri_prefix = _ri_prefix(ri_hex)
    _check_material(chaining_value=chaining_value)
    dyn4 = os.urandom(4) if dynamic_word is None else bytes(dynamic_word)
    if len(dyn4) != 4:
        raise ValueError("dynamic_word must be 4 bytes")

    # unidbg task-1964/task-1733 的 GET 与 POST 向量 post_flag 均为 3。
    post_flag = 3
    s3_val, tail6 = encode_ios_control_value(
        selectors=selectors,
        random_tail6=random_tail6,
        prefix2=control_prefix2,
        padding8=control_padding8,
        post_flag=post_flag,
    )

    path_bytes = extract_ios_path(url_or_path).encode("utf-8")
    k1 = ios_selector_key_name(selectors[0], path_bytes, tail6)
    k2 = ios_selector_key_name(selectors[1], path_bytes, tail6)
    klv = ios_selector_key_name(selectors[2], path_bytes, tail6)

    mat = path_bytes + ri_prefix + dyn4
    key32 = derive_shared_key(chaining_value, mat)
    mix16 = hash_mixer_128bit(mat)

    s1_tail = interleave(dyn4, bytes(a ^ b for a, b in zip(dyn4, ri_prefix)))
    s1_head = bytes(a ^ b for a, b in zip(IOS_PM, chacha20_block(key32, 0, mix16[:12])[:12]))
    s1_val = custom_base64_encode(s1_head + s1_tail, APP_ALPHABET)

    headers: dict[str, str] = {
        "x-sap-ri": ri_hex,
        ios_control_key_name(url_or_path): s3_val,
        k1: s1_val,
    }

    if body:
        body_bytes = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        body_prefix = body_bytes[:8192]
        bp = (
            xxhash64(body_prefix).to_bytes(8, "little")
            + len(body_prefix).to_bytes(4, "little")
            + bytes(4)
        )
        out16 = hash_mixer_64bit_bytes(mix16 + dyn4 + ri_prefix)
        ssum = sum(out16)
        recipe = ssum % 3
        if recipe == 0:
            ks = salsa20_block(key32, 0, ssum.to_bytes(4, "little") + ri_prefix)[:16]
            raw16 = bytes(a ^ b for a, b in zip(bp, ks))
        elif recipe == 1:
            raw16 = rc6_32_20_32_encrypt_block(key32[:16] + out16, bp)
        else:
            ks = chacha20_block(mix16 + out16, 0, out16[:12])[:16]
            raw16 = bytes(a ^ b for a, b in zip(bp, ks))
        sfx4 = os.urandom(4) if s2_suffix4 is None else bytes(s2_suffix4)
        _check_material(s2_suffix4=sfx4)
        headers[k2] = custom_base64_encode(raw16 + sfx4, APP_ALPHABET)

    if pt580_plaintext is None:
        kwargs = dict(device_fields or {})
        # 已在24份原生样本核对，槽9为RI的ASCII文本xxHash32。
        if kwargs.get("slot_9") is None:
            kwargs["slot_9"] = xxhash32(ri_hex.encode("ascii"))
        kwargs.update(
            {
                "s1_tail": s1_tail,
                "dynamic_word": dyn4,
                "ri_prefix": ri_prefix,
                "lv_selector": selectors[2],
            }
        )
        pt_bytes = build_ios_pt580(**kwargs)
    else:
        pt_bytes = bytes(pt580_plaintext)

    lv_masked, _ = encrypt_ios_system_b_lv(
        pt_bytes,
        key32=key32,
        mix16=mix16,
        dynamic_word=dyn4,
        ri_prefix=ri_prefix,
        ver=ver,
    )
    headers[klv] = custom_base64_encode(lv_masked, APP_ALPHABET)
    return headers
