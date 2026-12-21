# -*- coding: utf-8 -*-
"""Shopee security_data —— 干净的加密 envelope（真逆向，被 verify_against_oracle.py 逐字节验证）。

取代旧 security_data.py / build_buffer.py 的错误构造。关键修正（见 进度.md + 本轮审计）：
  · 结构 = header(36) + config_type + randomStr + RSA(128) + payload   —— 旧版漏了整段 config_type
  · sdkVersion = 10419                                                   —— 旧版写死 10418(更老的 bundle)
  · payload = AES_ECB( XOR(fl, aesKey) ) + len4，fl = raw_deflate(a0)   —— 压缩器是标准 raw-deflate
    （wbits=-15，前缀 10B 零；已证 zlib.decompress(fl[10:],-15)==a0）
  · a0 / config_type 来自 v8rt 实时采集（capture_oracle.py），不再照搬冻结模板

字节来源分类见 PROVENANCE.md。
"""
import base64, zlib, struct, os, gzip, time

from .aes_encrypt import Al, tP, s_encrypt, VE   # 真逆向的 crypto（verify 会逐字节证）

# ── RSA-1024 公钥（trace T.setPublic；与 bundle 一致）──
RSA_N = int(
    "c878cbcec66e758ab71d7f574f69a11a44635116e5a4b4f140b766edb3ad38df"
    "7f51b13da3fe5e0f7ddf9544d84bdaebe7e873cc3c52c3d09098dbef5f7dfc58"
    "e80973f174f952791cbdcb7f1ddcfeb249f8905100326acce0a3419e95b1576f"
    "a19ecfe3c84a21abb33b6b0c05940252a434b0d2410707bfa454a4a5b2561f19", 16)
RSA_E = 0x010001
RSA_KEY_SIZE = 128

import pathlib as _pl
_DATA = _pl.Path(__file__).resolve().parent / "data"
SDK_VERSION = int((_DATA / "sdk_version.txt").read_text().strip()) if (_DATA / "sdk_version.txt").exists() else 10419
PROTO_CRYPT_TYPE = 1

# header 字段偏移（bundle u.randomStrLength 的对象字段 + 真样本逐字节锤死，见 verify_against_oracle.py）
OFF_CRYPT_TYPE, OFF_KEY_LEN, OFF_PAY_LEN = 3, 7, 11
OFF_BODYHASH, OFF_SDK_VER, OFF_RAND_LEN = 15, 19, 23   # [15:19]=bodyhash=xxh32(body)（不是时间戳）
OFF_CFG_LEN = 32


# ============================ 原语 ============================

def xxhash32(data, seed=0):
    """标准 xxHash32（与 codec.xxhash32 逐字节一致）。早期版本在 len>=16 时漏加末尾 +len，
    导致 bodyhash 全错（短串恰好对、长 body 错）——已由 trace 实测 header[15:19]=xxh32(body) 锤死并修正。"""
    from .codec import xxhash32 as _xxh
    return _xxh(data, seed)


def rsa_encrypt_bytes(data) -> bytes:
    """RSA-1024 PKCS#1 v1.5 (type 2)，返回 128B。padding 随机 → 每次不同，均为合法密文。"""
    if isinstance(data, str):
        data = data.encode("latin-1")
    k = RSA_KEY_SIZE
    pad_len = k - 3 - len(data)
    if pad_len < 8:
        raise ValueError("message too long for key size")
    ps = bytes(b for b in os.urandom(k * 2) if b != 0)[:pad_len]
    em = b"\x00\x02" + ps + b"\x00" + data
    c = pow(int.from_bytes(em, "big"), RSA_E, RSA_N)
    return c.to_bytes(k, "big")


def gzip_compress(a0: bytes, mtime: int = 0) -> bytes:
    """f.l 压缩器 = 标准 gzip（已证 oracle 的真 collect 为 gzip：1f8b08+mtime+deflate+crc+isize，
    gzip.decompress==a0）。
    ⚠ Python zlib 与 bundle(pako) 的 deflate 编码字节不同 → 产物合法但不逐字节等；
       后端只解压，任何合法 gzip 均可。字节级复刻 pako 不在本轮范围。"""
    return gzip.compress(a0, mtime=mtime)


# ============================ header + 组装 ============================

def build_header(payload_len, bodyhash, rand_len, config_len, encry_time=0) -> bytes:
    """36B header（布局由 bundle 源码 u.randomStrLength 的对象 + 真样本逐字节锤死）：
      [0:3]=magic  [3:7]=cryptType  [7:11]=keyLen  [11:15]=payloadLen
      [15:19]=bodyhash=xxh32(body)  [19:23]=sdkVersion
      [23:26]=randomStrLength(u24 LE)  [26:28]=bodyEncryTime(u16 BE)  [28:32]=0
      [32:36]=configLen
    ⚠ 旧版把 [15:19] 写成 ms 时间戳、把 [23:27] 整段 u32 写 randLen（顺带把 bodyEncryTime 清零）——两处都错。
    """
    h = bytearray(36)
    h[0], h[1], h[2] = 7, 36, 1
    struct.pack_into(">I", h, OFF_CRYPT_TYPE, PROTO_CRYPT_TYPE)
    struct.pack_into(">I", h, OFF_KEY_LEN, RSA_KEY_SIZE)
    struct.pack_into(">I", h, OFF_PAY_LEN, payload_len)
    struct.pack_into(">I", h, OFF_BODYHASH, bodyhash & 0xFFFFFFFF)   # [15:19] = xxh32(body)
    struct.pack_into(">I", h, OFF_SDK_VER, SDK_VERSION)
    h[23:26] = (rand_len & 0xFFFFFF).to_bytes(3, "little")      # randomStrLength u24 LE
    h[26:28] = (encry_time & 0xFFFF).to_bytes(2, "big")         # bodyEncryTime u16 BE
    struct.pack_into(">I", h, OFF_CFG_LEN, config_len)
    return bytes(h)


def build_payload(collect, aes_key: str) -> list:
    """payload = AES_ECB( XOR(collect, aesKey) ) + len4。collect = fl（压缩输出）。"""
    xored = tP(list(collect), Al(aes_key))
    return s_encrypt(xored)


def build(a0: bytes, config_type: bytes, aes_key: str, random_str: str,
          fl_output: bytes = None, rsa_over: bytes = None,
          bodyhash: int = None, encry_time: int = None, mtime: int = 0) -> dict:
    """端到端。
    · fl_output 给定则用之（字节级验证：喂捕获的真 collect）；否则 Python 现 gzip 压 a0（生成场景）。
    · rsa_over 给定则用之（验证时喂捕获的真 RSA，避开随机 padding）；否则现算 RSA(aesKey)。
    · bodyhash=[15:19]，默认现算 xxh32(body)（bundle: l=(m.h)(body)）；验证时可喂捕获值。
    · encry_time=[26:28] bodyEncryTime（bundle: now-start 的加密耗时，u16）。默认取本次加密实测耗时。
    """
    _t0 = time.perf_counter()
    collect = fl_output if fl_output is not None else gzip_compress(a0, mtime)
    payload = build_payload(collect, aes_key)
    rsa = list(rsa_over) if rsa_over is not None else list(rsa_encrypt_bytes(aes_key))
    body = VE(Al(random_str), rsa, payload)              # randomStr + RSA + payload
    if bodyhash is None:
        bodyhash = xxhash32(bytes(body))
    if encry_time is None:
        encry_time = int((time.perf_counter() - _t0) * 1000)
    header = build_header(len(payload), bodyhash, len(random_str), len(config_type), encry_time)
    full = bytes(header) + bytes(config_type) + bytes(body)
    return {
        "security_data": base64.b64encode(full).decode(),
        "decrypt_key": base64.b64encode(bytes(body[:12])).decode(),
        "full": full, "header": header, "payload": bytes(payload),
        "collect": bytes(collect), "body": bytes(body),
        "bodyhash": bodyhash, "encry_time": encry_time,
    }
