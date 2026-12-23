"""iOS 无环境校验签名 System A：对应 ShopeeTW 3.87.12 `genSignWithURLWithoutEnvCheck:data:`。

已与 `unidbg-ios`（task-1733.log / task-1572.log / task-1964.log /mini/rp 共 8+ 组向量）逐字节对齐：
  - `x-sap-ri`: `<4B timestamp_le><22B tail>`，其中 `tail[7] = (b & 0x0F) | 0x20`、`tail[8] = 0x03`
  - `pt805` (`805B` 默认): 6B 头 `ef e3 <u32>` + 50 条 2B-tag TLV，支持打乱或固定顺序
  - 4 种加密模式 (`mode = 0..3`):
      - `0`: ChaCha20 (`k64[:32]`, `nonce=k64[32:44]`)
      - `1`: RC6-32/20/32 ECB (`k64[:32]`, 零填充至 16B 对齐 -> `816B`)
      - `2`: Threefish-512 ECB (`k64`, `tweak=k64[48:64]`, 零填充至 64B 对齐 -> `832B`)
      - `3`: Salsa20 (`k64[:32]`, `nonce=k64[32:40]`)
  - `x-sap-s` (`APP_ALPHABET Base64`):
      - `[0:8]`: `struct.pack("<Q", ticks_us)` 逐字节异或 `0xF2`
      - `[8:18]`: `f2 00 00 00 00 7e 00 00 00 02`
      - `[18:22]`: `<I len(pt)>` (`805`)
      - `[22:26]`: `<I len(ct)>` (`805 / 816 / 832`)
      - `[26:-4]`: ciphertext
      - `[-4:]`: `<I selector3(ios_digest32(selector3(raw[:-4])))>`
"""

from __future__ import annotations

import os
import random
import struct
import time
from typing import Mapping

from algorithm.ciphers import sap_hash as _sig_hash
from algorithm.ciphers.selectors import selector3
from algorithm.ios.signature.system_b import IOS_SDK_VERSION, generate_ios_x_sap_ri
from algorithm.ciphers import (
    MASK32,
    chacha20_block,
    rc6_32_20_32_decrypt_block,
    rc6_32_20_32_encrypt_block,
    salsa20_block,
    stream_xor,
    threefish512_decrypt_block,
    threefish512_encrypt_block,
)
from algorithm.ciphers.base64 import APP_ALPHABET, custom_base64_decode, custom_base64_encode

IOS_SYSA_K64 = bytes.fromhex(
    "09d1fca2705ad3bbf5eb05dfc0c300221049ee31303b4f140e36cda1a548662e"
    "8b0b687c44740508b46837b71ca69ff1c6d9a9217c2e676d03a5c6f41bb165e2"
)
IOS_SYSA_K16 = bytes.fromhex("96e57e987ff15a448aa7166ad9998580")
_HDR_STATIC10 = bytes.fromhex("f2000000007e00000002")

# 已从 ShopeeTW 实测抓取的 6 组 (75e2, 0226) 白盒排列与对应 32B 摘要
IOS_PT805_HASH_PAIRS: dict[str, str] = {
    "45638-22888-31486-25805-39341-37485-53467-15011-26201-13724": "5d196410793b60c0a464d91297d7c5b92f78ca6c6b3c179bfdfbe2b6a50016e4",
    "45638-22888-31486-25805-53467-15011-39341-37485-26201-13724": "2ce4cedbd69b03fe270f6863198e5ea06a14f9ac1af8781f23a26e77e017694a",
    "45638-22888-39341-37485-31486-25805-53467-15011-26201-13724": "689ab2d41d8ce85c16f1517a3eccbd2988c4eebb0efaa4c0fde7a7ff488c9c97",
    "45638-22888-39341-37485-53467-15011-31486-25805-26201-13724": "d7293765e5a7bec19fefd517e9eeb5d00fda4777f6455648055d8890cdae8dd4",
    "45638-22888-53467-15011-31486-25805-39341-37485-26201-13724": "761b4b1ce42dc4d11a7f90e5a01f3690c395f8cce0db94aebb7ac172eab783a0",
    "45638-22888-53467-15011-39341-37485-31486-25805-26201-13724": "666ec45ad72039dd4d5bd9e5145f3ac061890eb44dfdc7a0d0dc9112c13ce7c8",
}

PT805_STR_TAGS = {
    bytes.fromhex(t)
    for t in (
        "0226", "75e2", "69c3", "6aa5", "9e1c", "0a16", "c684", "473c",
        "01d2", "8ab7", "4227", "8dad", "8664", "ee8f", "3d45", "0201", "e3b6",
    )
}

PT805_FIXED_TAGS: dict[bytes, int] = {
    bytes.fromhex("00a6"): 4,
    bytes.fromhex("7950"): 14,
    bytes.fromhex("5966"): 8,
    bytes.fromhex("d8bf"): 4,
    bytes.fromhex("a3ee"): 4,
    bytes.fromhex("d841"): 4,
    bytes.fromhex("f6d0"): 4,
    bytes.fromhex("8ce3"): 2,
    bytes.fromhex("bff7"): 4,
    bytes.fromhex("bb24"): 4,
    bytes.fromhex("9fed"): 4,
    bytes.fromhex("49a0"): 4,
    bytes.fromhex("342c"): 2,
    bytes.fromhex("a1b5"): 14,
    bytes.fromhex("dbd0"): 8,
    bytes.fromhex("4c07"): 14,
    bytes.fromhex("fe7a"): 8,
    bytes.fromhex("f409"): 2,
    bytes.fromhex("976f"): 8,
    bytes.fromhex("6d92"): 8,
    bytes.fromhex("ad99"): 8,
    bytes.fromhex("c24d"): 8,
    bytes.fromhex("3142"): 4,
    bytes.fromhex("bcd8"): 4,
    bytes.fromhex("1c1a"): 4,
    bytes.fromhex("4b95"): 4,
    bytes.fromhex("c913"): 4,
    bytes.fromhex("8f64"): 8,
    bytes.fromhex("6859"): 8,
    bytes.fromhex("46b2"): 8,
    bytes.fromhex("8944"): 8,
    bytes.fromhex("2262"): 4,
    bytes.fromhex("3262"): 8,
}

# 默认标签顺序（先 0226、75e2，后其余 48 项）
_DEFAULT_TAG_ORDER = (
    "0226", "75e2", "00a6", "7950", "5966", "69c3", "d8bf", "a3ee", "d841", "f6d0",
    "8ce3", "6aa5", "bff7", "9e1c", "0a16", "c684", "bb24", "9fed", "49a0", "473c",
    "342c", "a1b5", "dbd0", "4c07", "fe7a", "01d2", "8ab7", "4227", "8dad", "f409",
    "8664", "ee8f", "976f", "6d92", "ad99", "3d45", "c24d", "0201", "3142", "bcd8",
    "1c1a", "4b95", "c913", "8f64", "6859", "46b2", "e3b6", "8944", "2262", "3262",
)


def ios_digest32(payload_hash: int, k16: bytes = IOS_SYSA_K16) -> bytes:
    """计算 System A 外层 32 字节 SHA256 魔改摘要 (`DIGEST32`)。"""
    if len(k16) != 16:
        raise ValueError(f"k16 must be 16 bytes, got {len(k16)}")
    data = struct.pack("<I", payload_hash & MASK32) + b"\x80" + bytes(51) + struct.pack(">Q", 32)
    message = _sig_hash.expand_words(struct.unpack(">16I", data))
    words = []
    for i in range(16):
        raw = k16[(i % 4) * 4 : (i % 4 + 1) * 4]
        word = int.from_bytes(raw, "big")
        if i >= 4:
            word = _sig_hash.ror(word, i)
        words.append(int.from_bytes(word.to_bytes(4, "big"), "little"))
    extra = _sig_hash.expand_words(words)

    state = list(_sig_hash.INITIAL_STATE)
    for i in range(64):
        a, b, c, d, e, f, g, h = state
        first = (h + _sig_hash.sha_b(e, f, g) + _sig_hash.ROUND_CONSTANTS[i] + message[i]) & _sig_hash.MASK32
        second = _sig_hash.sha_a(a, b, c)
        if i % 8 == 7:
            first ^= extra[i]
        else:
            state[6 - i % 8] ^= extra[i]
        a, b, c, d, e, f, g, h = state
        state = [(first + second) & _sig_hash.MASK32, a, b, c, (d + first) & _sig_hash.MASK32, e, f, g]
    return struct.pack(">8I", *[(a + b) & _sig_hash.MASK32 for a, b in zip(_sig_hash.INITIAL_STATE, state)])


def build_ios_pt805(
    *,
    bundle_id: str = "com.beeasy.shopee.tw",
    app_name: str = "ShopeeTW",
    display_name: str = "蝦皮購物",
    app_version: str = "3.87.12",
    model: str = "iPhone6,2",
    os_version_short: str = "7.1",
    os_full_str: str = "iPhone OS|7.1.2",
    idfv: str = "5063C7C2-BD10-4FDF-9B3B-949115607FEB",
    idfa: str = "00000000-0000-0000-0000-000000000000",
    mini_uuid: str = "1797278060725-4922BFE0-7134-4ED2-999C-4DA61F99C099",
    spdf: str = "17F279E4-7159-4435-A252-135014143C6B-1797278060590",
    app_dfp: str = "9CEF0F5FA04F403B94F3EEBAB5FDFA16",
    sdk_version: int = IOS_SDK_VERSION,
    screen_width: int = 768,
    screen_height: int = 1024,
    ticks_us: int = 0x000001A27772C1E1,
    seq_count: int = 1,
    call_stack_hint: str = "6|eeTW+57c6d7c,eeTW+57c628c,eeTW+56fbcbc,eeTW+5bf6620,eeTW+5be0b10,?+7ffff0000|",
    slot_ee8f: str = "0-3743125",
    slot_8dad: str = "0||0",
    perm_key: str | None = None,
    header_magic: bytes | None = None,
    shuffle: bool = False,
    overrides: Mapping[str, bytes] | None = None,
) -> bytes:
    """构造 iOS System A 50 项 TLV 结构（默认配置下输出精确 805 字节）。"""
    chosen_perm = perm_key or next(iter(IOS_PT805_HASH_PAIRS))
    if chosen_perm in IOS_PT805_HASH_PAIRS:
        digest32_hex = IOS_PT805_HASH_PAIRS[chosen_perm]
    else:
        chosen_perm, digest32_hex = next(iter(IOS_PT805_HASH_PAIRS.items()))

    seq_le4 = struct.pack("<I", seq_count & MASK32)
    seq_f_le4 = struct.pack("<f", float(seq_count))
    values: dict[str, bytes] = {
        "0226": bytes.fromhex(digest32_hex),
        "75e2": chosen_perm.encode("utf-8"),
        "00a6": struct.pack("<I", 8),
        "7950": bytes.fromhex("5ac1476d9c350000000000000000"),
        "5966": bytes.fromhex("58d47c0501000000"),
        "69c3": app_version.encode("utf-8"),
        "d8bf": os.urandom(4),
        "a3ee": struct.pack("<I", screen_height),
        "d841": struct.pack("<I", screen_width),
        "f6d0": seq_le4,
        "8ce3": b"\x00\x00",
        "6aa5": display_name.encode("utf-8"),
        "bff7": struct.pack("<I", sdk_version),
        "9e1c": model.encode("utf-8"),
        "0a16": idfa.encode("utf-8"),
        "c684": idfv.encode("utf-8"),
        "bb24": seq_le4,
        "9fed": struct.pack("<I", 2),
        "49a0": struct.pack("<I", 12),
        "473c": app_dfp.encode("utf-8"),
        "342c": b"\x00\x00",
        "a1b5": bytes.fromhex("35d9d3c9a33a0000000000000000"),
        "dbd0": bytes.fromhex("3094790501000000"),
        "4c07": bytes.fromhex("a183a6e2cd640000000000000000"),
        "fe7a": bytes.fromhex("ec5f790501000000"),
        "01d2": bundle_id.encode("utf-8"),
        "8ab7": os_full_str.encode("utf-8"),
        "4227": spdf.encode("utf-8"),
        "8dad": slot_8dad.encode("utf-8"),
        "f409": b"\x00\x00",
        "8664": mini_uuid.encode("utf-8"),
        "ee8f": slot_ee8f.encode("utf-8"),
        "976f": struct.pack("<Q", 6),
        "6d92": bytes(8),
        "ad99": bytes.fromhex("74cb790501000000"),
        "3d45": app_name.encode("utf-8"),
        "c24d": bytes(8),
        "0201": os_version_short.encode("utf-8"),
        "3142": seq_f_le4,
        "bcd8": seq_f_le4,
        "1c1a": bytes(4),
        "4b95": bytes(4),
        "c913": seq_le4,
        "8f64": struct.pack("<Q", ticks_us),
        "6859": bytes(8),
        "46b2": bytes.fromhex("c44b7b0501000000"),
        "e3b6": call_stack_hint.encode("utf-8"),
        "8944": bytes(8),
        "2262": bytes(4),
        "3262": bytes(8),
    }
    if overrides:
        for k, v in overrides.items():
            values[k] = bytes(v)

    hdr = bytes.fromhex("efe35a010000") if header_magic is None else bytes(header_magic)
    if len(hdr) != 6:
        raise ValueError("pt805 header_magic must be 6 bytes")

    order = list(_DEFAULT_TAG_ORDER)
    if shuffle:
        rest = order[2:]
        random.shuffle(rest)
        order = order[:2] + rest

    out = bytearray(hdr)
    for tag_hex in order:
        tag = bytes.fromhex(tag_hex)
        val = values[tag_hex]
        out.extend(tag)
        if tag in PT805_STR_TAGS:
            out.extend(struct.pack("<H", len(val)))
        else:
            expected_len = PT805_FIXED_TAGS[tag]
            if len(val) != expected_len:
                raise ValueError(f"tag {tag_hex} requires {expected_len} bytes, got {len(val)}")
        out.extend(val)
    return bytes(out)


def parse_ios_pt805(pt: bytes) -> list[tuple[str, int, bytes]]:
    """解析 iOS System A `pt805` TLV 记录列表。"""
    pos = 6
    records: list[tuple[str, int, bytes]] = []
    while pos < len(pt):
        tag = pt[pos : pos + 2]
        if tag in PT805_STR_TAGS:
            sz = struct.unpack_from("<H", pt, pos + 2)[0]
            records.append((tag.hex(), sz, pt[pos + 4 : pos + 4 + sz]))
            pos += 4 + sz
        elif tag in PT805_FIXED_TAGS:
            sz = PT805_FIXED_TAGS[tag]
            records.append((tag.hex(), sz, pt[pos + 2 : pos + 2 + sz]))
            pos += 2 + sz
        else:
            raise ValueError(f"unknown pt805 tag {tag.hex()} at offset {pos}")
    if pos != len(pt):
        raise ValueError(f"pt805 truncated/extra bytes: parsed {pos} != {len(pt)}")
    return records


def encrypt_ios_system_a_payload(
    plaintext: bytes,
    *,
    mode: int = 0,
    k64: bytes = IOS_SYSA_K64,
    k16: bytes = IOS_SYSA_K16,
    ticks_us: int | None = None,
) -> bytes:
    """将 System A 设备明文打包为未编码的二进制体（26B 头 + 密文 + 4B DIG32 尾部）。"""
    if len(k64) != 64:
        raise ValueError("k64 must be 64 bytes")
    if mode not in (0, 1, 2, 3):
        raise ValueError(f"unsupported System A cipher mode: {mode}")

    if mode == 0:
        ct = stream_xor(plaintext, chacha20_block, k64[:32], k64[32:44])
    elif mode == 1:
        pad = plaintext + bytes(-len(plaintext) % 16)
        ct = b"".join(rc6_32_20_32_encrypt_block(k64[:32], pad[i : i + 16]) for i in range(0, len(pad), 16))
    elif mode == 2:
        pad = plaintext + bytes(-len(plaintext) % 64)
        ct = b"".join(threefish512_encrypt_block(k64, k64[48:64], pad[i : i + 64]) for i in range(0, len(pad), 64))
    else:
        ct = stream_xor(plaintext, salsa20_block, k64[:32], k64[32:40])

    ts = int(time.time() * 1_000_000) if ticks_us is None else int(ticks_us)
    ts_masked = bytes(b ^ 0xF2 for b in struct.pack("<Q", ts))
    body_prefix = ts_masked + _HDR_STATIC10 + struct.pack("<II", len(plaintext), len(ct)) + ct
    payload_hash = selector3(body_prefix)
    tail4 = struct.pack("<I", selector3(ios_digest32(payload_hash, k16=k16)))
    return body_prefix + tail4


def decrypt_ios_system_a_payload(
    x_sap_s: str,
    *,
    mode: int = 0,
    k64: bytes = IOS_SYSA_K64,
    k16: bytes = IOS_SYSA_K16,
) -> tuple[bytes, dict[str, object]]:
    """解码并验证 `x-sap-s`，返回 `(plaintext, meta)`。"""
    raw = custom_base64_decode(x_sap_s, APP_ALPHABET)
    if len(raw) < 30:
        raise ValueError(f"x-sap-s decoded too short: {len(raw)}")
    ticks_us = int.from_bytes(bytes(b ^ 0xF2 for b in raw[:8]), "little")
    pt_len, ct_len = struct.unpack_from("<II", raw, 18)
    ct = raw[26:-4]
    if len(ct) != ct_len:
        raise ValueError(f"ciphertext length mismatch: {len(ct)} != {ct_len}")

    expected_tail = struct.pack("<I", selector3(ios_digest32(selector3(raw[:-4]), k16=k16)))
    if raw[-4:] != expected_tail:
        raise ValueError(f"tail4 mismatch: {raw[-4:].hex()} != {expected_tail.hex()}")

    if mode == 0:
        plain = stream_xor(ct, chacha20_block, k64[:32], k64[32:44])
    elif mode == 1:
        plain = b"".join(rc6_32_20_32_decrypt_block(k64[:32], ct[i : i + 16]) for i in range(0, len(ct), 16))
    elif mode == 2:
        plain = b"".join(threefish512_decrypt_block(k64, k64[48:64], ct[i : i + 64]) for i in range(0, len(ct), 64))
    elif mode == 3:
        plain = stream_xor(ct, salsa20_block, k64[:32], k64[32:40])
    else:
        raise ValueError(f"unsupported System A cipher mode: {mode}")

    return plain[:pt_len], {"ticks_us": ticks_us, "pt_len": pt_len, "ct_len": ct_len, "mode": mode}


def sign_ios_system_a(
    url_or_path: str = "",
    body: bytes | str | None = None,
    *,
    mode: int | None = None,
    x_sap_ri_hex: str | None = None,
    pt805_plaintext: bytes | None = None,
    device_fields: Mapping[str, object] | None = None,
    seconds: int | None = None,
    monotonic_ns: int | None = None,
    ticks_us: int | None = None,
    k64: bytes = IOS_SYSA_K64,
    k16: bytes = IOS_SYSA_K16,
) -> dict[str, str]:
    """生成 iOS System A (`genSignWithURLWithoutEnvCheck:data:`) 请求头 (`x-sap-ri`, `x-sap-s`)。"""
    del url_or_path, body
    ri_hex = (
        generate_ios_x_sap_ri(seconds=seconds, monotonic_ns=monotonic_ns, is_env_check=False)
        if x_sap_ri_hex is None
        else x_sap_ri_hex
    )
    ri_prefix = bytes.fromhex(ri_hex)[:4]
    chosen_mode = (ri_prefix[0] % 4) if mode is None else (mode % 4)
    pt = build_ios_pt805(**dict(device_fields or {})) if pt805_plaintext is None else bytes(pt805_plaintext)
    packed = encrypt_ios_system_a_payload(
        pt,
        mode=chosen_mode,
        k64=k64,
        k16=k16,
        ticks_us=ticks_us,
    )
    return {
        "x-sap-ri": ri_hex,
        "x-sap-s": custom_base64_encode(packed, APP_ALPHABET),
    }
