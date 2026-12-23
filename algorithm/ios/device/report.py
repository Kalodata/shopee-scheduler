"""iOS report 正文编解码、外层 `12 1b 03` 白盒 GCM 封装、miniToken 与请求头计算。"""
import base64
import json
import os
import struct
import time
import zlib
from typing import Any, Mapping, Sequence

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_der_public_key,
)

from algorithm.ciphers.primitives import MASK64
from algorithm.ios.device.whitebox import (
    IOS_SERVER_ECDH_SPKI_B64,
    custom_crc32_checksum,
    ios_wb_gcm_decrypt,
    ios_wb_gcm_encrypt,
)
from algorithm.ios.signature.system_a import parse_ios_pt805, sign_ios_system_a

IOS_REPORT_HOST = "df.infra.shopee.tw"
IOS_REPORT_PATH = "/v2/shpsec/report"
IOS_REPORT_URL = f"https://{IOS_REPORT_HOST}{IOS_REPORT_PATH}"
IOS_REPORT_CONTENT_TYPE = "text/plain"
IOS_REPORT_MAGIC = b"\x12\x1b\x03"
IOS_SDK_VERSION = 6300
IOS_APP_ID = 1001
IOS_MINI_TOKEN_KEY = b"kkgdy6ihttuhij06"
IOS_MINI_TOKEN_PREFIX = b"\x02\x00\x00\x00\x01"

# 真机 3.87.12 `isThin=0` 完整上行 `OutBuf` 默认写入顺序（106 槽实测线序，末尾 68/18/130/90/65 收尾）
IOS_FULL_WIRE_ORDER: tuple[int, ...] = (
    134, 133, 132, 131, 128, 125, 124, 123, 122, 0, 1, 121, 120, 3, 5, 6, 7, 8, 9,
    10, 11, 12, 13, 14, 17, 19, 119, 118, 117, 116, 115, 113, 112, 111, 110, 109, 108,
    105, 104, 22, 103, 102, 101, 100, 99, 97, 96, 95, 94, 93, 92, 91, 89, 88, 87, 85,
    84, 83, 82, 81, 80, 79, 78, 77, 75, 73, 26, 72, 71, 69, 67, 29, 30, 32, 33, 34,
    66, 35, 36, 37, 38, 39, 40, 41, 43, 44, 46, 47, 48, 64, 60, 49, 51, 52, 53, 54,
    55, 56, 57, 58, 70, 68, 18, 98, 130, 90, 65,
)

# `isThin=1` 轻量模式核心槽位顺序
IOS_THIN_WIRE_ORDER: tuple[int, ...] = (
    0, 1, 6, 7, 8, 9, 10, 11, 12, 13, 14, 17, 19, 26, 29, 30, 32, 33, 34, 35, 36,
    37, 38, 39, 40, 41, 43, 46, 47, 51, 52, 53, 54, 55, 65, 69, 70, 97, 98, 100,
    101, 102, 103, 110, 113, 121, 130,
)


def parse_ios_report_records(data: bytes) -> dict[str, Any]:
    """解析压缩前的记录流：8B时间头、记录列表及8B不透明尾部。

    每条记录包含u64 tag、u32长度及按tag小端字节循环异或的值。
    wire_tag_delta用于跨样本对照；字段语义和尾部校验需另行确认。
    """
    data = bytes(data)
    if len(data) < 16:
        raise ValueError("iOS report record stream needs an 8-byte header and trailer")
    timestamp_us = struct.unpack_from("<Q", data)[0]
    base = (timestamp_us * 10) & MASK64
    end = len(data) - 8
    offset = 8
    records = []
    while offset < end:
        if end - offset < 12:
            raise ValueError(f"truncated iOS report record header at offset {offset}")
        raw_tag, length = struct.unpack_from("<QI", data, offset)
        value_start = offset + 12
        if length > end - value_start:
            raise ValueError(f"iOS report record length exceeds stream at offset {offset}")
        mask = raw_tag.to_bytes(8, "little")
        encoded = data[value_start:value_start + length]
        value = bytes(byte ^ mask[index % 8] for index, byte in enumerate(encoded))
        try:
            text = value.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        records.append({"offset": offset, "raw_tag": raw_tag,
                        "wire_tag_delta": (raw_tag - base) & MASK64, "length": length,
                        "value_hex": value.hex(), "utf8": text})
        offset = value_start + length
    return {"timestamp_us": timestamp_us, "wire_key_base": base, "records": records,
            "records_end": offset, "trailer_hex": data[end:].hex()}


def encode_ios_report_body(raw_report: bytes) -> str:
    """把 SHPSECDataModel 的原始输出编码为正式上报的 Base64 文本。"""
    if not raw_report:
        raise ValueError("iOS report body must not be empty")
    return base64.b64encode(raw_report).decode("ascii")


def parse_ios_risk_token(token: str) -> dict[str, Any]:
    """校验并拆解 riskToken；不合法时抛出 ValueError。"""
    if not isinstance(token, str) or not token:
        raise ValueError("riskToken is empty or not a string")
    parts = token.split("|")
    if len(parts) != 5:
        raise ValueError(f"riskToken must have 5 parts, got {len(parts)}")
    try:
        first = base64.b64decode(parts[0], validate=True)
        payload = base64.b64decode(parts[1], validate=True)
        tag = base64.b64decode(parts[2], validate=True)
    except Exception as exc:  # noqa: BLE001 - normalize to ValueError for callers
        raise ValueError("riskToken has invalid base64 segments") from exc
    if len(first) != 16 or len(tag) != 12:
        raise ValueError(
            f"riskToken segment lengths invalid: iv={len(first)} tag={len(tag)}")
    if len(parts[3]) != 2 or len(parts[4]) != 1:
        raise ValueError(
            f"riskToken tail parts invalid: {len(parts[3])}/{len(parts[4])}")
    return {
        "part_lengths": [len(p) for p in parts],
        "iv_bytes": len(first),
        "payload_bytes": len(payload),
        "tag_bytes": len(tag),
        "version": parts[3],
        "flag": parts[4],
    }


def build_ios_report_headers(
    url: str,
    body_b64: str,
    *,
    timestamp_ms: int | None = None,
    signature_plaintext: bytes | None = None,
) -> dict[str, str]:
    """构造与官方一致的 report 请求头。

    ``szdet`` 对应 createReqeustWithUrlString:stream:method: 中
    ``timeIntervalSince1970 * 1000`` 后按 ``%.0f`` 生成的毫秒时间戳。
    """
    if not isinstance(body_b64, str) or not body_b64:
        raise ValueError("iOS report body must not be empty")
    if signature_plaintext is not None:
        parse_ios_pt805(signature_plaintext)
    ts_ms = int(time.time() * 1000) if timestamp_ms is None else int(timestamp_ms)
    headers = {
        "Content-Type": IOS_REPORT_CONTENT_TYPE,
        "szdet": str(ts_ms),
    }
    headers.update(sign_ios_system_a(url, body_b64, pt805_plaintext=signature_plaintext))
    return headers


_FNV_PRIME_64 = 0x100000001B3
_GOLDEN_64 = 0x9E3779B97F4A7C15
_MAX_RECORD_CHECK_LEN = 0x2328


def compute_ios_outbuf_trailer(timestamp_us: int, raw_records: Sequence[bytes]) -> bytes:
    """复现 ShopeeTH 3.87.12 `0x10fc44930` 增量校验累加器，输出 8 字节小端尾部。"""
    seed = ((int(timestamp_us) & MASK64) * _FNV_PRIME_64) & MASK64
    acc = 0
    for raw_val in raw_records:
        x8 = seed
        for b in raw_val[:_MAX_RECORD_CHECK_LEN]:
            x8 ^= b
        acc = (acc + x8 + _GOLDEN_64) & MASK64
    return struct.pack("<Q", acc)


def encode_ios_report_records(
    records_by_tag: Mapping[int, str | bytes],
    *,
    timestamp_us: int | None = None,
    tag_order: Sequence[int] | None = None,
    trailer: bytes | None = None,
) -> bytes:
    """将 {slot_id: value} 编码为 OutBuf 二进制记录流（8B 微秒头 + <QI 异或记录 + 8B 尾部）。"""
    if not records_by_tag:
        raise ValueError("records_by_tag must not be empty")
    ts_us = int(time.time() * 1_000_000) if timestamp_us is None else int(timestamp_us)
    base = (ts_us * 10) & MASK64
    if tag_order is not None:
        ordered = [t for t in tag_order if t in records_by_tag] + [
            t for t in sorted(records_by_tag) if t not in set(tag_order)
        ]
    else:
        ordered = list(records_by_tag)

    buf = bytearray(struct.pack("<Q", ts_us & MASK64))
    raw_records: list[bytes] = []
    for tag in ordered:
        val = records_by_tag[tag]
        raw_val = val.encode("utf-8") if isinstance(val, str) else bytes(val)
        raw_records.append(raw_val)
        raw_tag = (base + int(tag)) & MASK64
        mask = raw_tag.to_bytes(8, "little")
        encoded = bytes(b ^ mask[i % 8] for i, b in enumerate(raw_val))
        buf.extend(struct.pack("<QI", raw_tag, len(encoded)) + encoded)

    if trailer is None:
        tail = compute_ios_outbuf_trailer(ts_us, raw_records)
    else:
        tail = bytes(trailer)
        if len(tail) != 8:
            raise ValueError(f"iOS OutBuf trailer must be 8 bytes, got {len(tail)}")
    buf.extend(tail)
    return bytes(buf)


def encode_ios_report_body_full(
    outbuf: bytes,
    *,
    risk_token: str = "",
    app_id: int = IOS_APP_ID,
    sdk_version: int = IOS_SDK_VERSION,
    iv16: bytes | None = None,
    client_private_key: ec.EllipticCurvePrivateKey | None = None,
    server_spki_b64: str = IOS_SERVER_ECDH_SPKI_B64,
    zlib_level: int = 9,
) -> tuple[str, bytes]:
    """OutBuf -> zlib -> PKCS#7 -> ECDH + 白盒 AES-GCM -> TLV -> `121b03` 外层封装 -> `(b64, shared_secret)`。"""
    if not outbuf:
        raise ValueError("outbuf must not be empty")
    priv = client_private_key or ec.generate_private_key(ec.SECP256R1())
    spki91 = priv.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    if len(spki91) != 91:
        raise ValueError(f"Expected 91-byte P-256 SPKI, got {len(spki91)}")
    srv_pub = load_der_public_key(base64.b64decode(server_spki_b64))
    shared_secret = priv.exchange(ec.ECDH(), srv_pub)
    mask16 = shared_secret[1::2]

    compressed = zlib.compress(bytes(outbuf), level=zlib_level)
    pad = 16 - (len(compressed) % 16)
    pt_padded = compressed + bytes([pad]) * pad

    iv = os.urandom(16) if iv16 is None else bytes(iv16)
    wire_ct, tag16 = ios_wb_gcm_encrypt(iv, mask16, pt_padded)
    token_bytes = (risk_token.encode("utf-8") + b"\x00") if risk_token else b"\x00"

    tlvs = b"".join(
        struct.pack("<II", t, len(v)) + v
        for t, v in ((5, tag16), (4, iv), (3, wire_ct), (0, token_bytes))
    )
    body_after_hdr = spki91 + tlvs
    crc = custom_crc32_checksum(body_after_hdr)
    hdr = IOS_REPORT_MAGIC + struct.pack(
        ">6I", 6, len(spki91), len(tlvs), crc, int(sdk_version), int(app_id)
    )
    return base64.b64encode(hdr + body_after_hdr).decode("ascii"), shared_secret


def decode_ios_report_body_full(body_b64: str, *, shared_secret: bytes) -> dict[str, Any]:
    """反向校验并解出 iOS `/v2/shpsec/report` 请求体：Header/CRC32/GCM Tag/zlib -> `OutBuf`。"""
    raw = base64.b64decode(body_b64, validate=True)
    if len(raw) < 27 or raw[:3] != IOS_REPORT_MAGIC:
        raise ValueError("Invalid iOS report outer envelope magic/length")
    unk, klen, ctlen, crc, sdk, appid = struct.unpack_from(">6I", raw, 3)
    if crc != custom_crc32_checksum(raw[27:]):
        raise ValueError("iOS report outer CRC32 mismatch")
    spki_end = 27 + klen
    if spki_end > len(raw) or len(raw) - spki_end != ctlen:
        raise ValueError("iOS report outer TLV bounds mismatch")

    p = spki_end
    tlvs: dict[int, bytes] = {}
    while p < len(raw):
        if len(raw) - p < 8:
            raise ValueError("Truncated iOS report TLV header")
        t, ln = struct.unpack_from("<II", raw, p)
        p += 8
        if p + ln > len(raw):
            raise ValueError("Truncated iOS report TLV payload")
        tlvs[t] = raw[p:p + ln]
        p += ln

    mask16 = bytes(shared_secret)[1::2]
    pt_padded = ios_wb_gcm_decrypt(tlvs[4], mask16, tlvs[3], tlvs[5])
    pad = pt_padded[-1]
    if not (1 <= pad <= 16) or pt_padded[-pad:] != bytes([pad]) * pad:
        raise ValueError("Invalid PKCS#7 padding in decrypted iOS report")
    outbuf = zlib.decompress(pt_padded[:-pad])
    tok_raw = tlvs.get(0, b"").rstrip(b"\x00")
    risk_token = tok_raw.decode("utf-8") if tok_raw else ""
    return {
        "unk": unk,
        "sdk_version": sdk,
        "app_id": appid,
        "spki": raw[27:spki_end],
        "risk_token": risk_token,
        "outbuf": outbuf,
        "records": parse_ios_report_records(outbuf),
    }


def encode_ios_mini_token(payload: Mapping[str, Any]) -> str:
    """编码 iOS `slot 101` (`SHPSECminiSDKManager.getMiniToken`)：5B 前缀 + AES-128-GCM(zero IV)。"""
    raw_json = json.dumps(dict(payload), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ct_tag = AESGCM(IOS_MINI_TOKEN_KEY).encrypt(bytes(12), raw_json, b"")
    return base64.b64encode(IOS_MINI_TOKEN_PREFIX + ct_tag).decode("ascii")


def decode_ios_mini_token(token_b64: str) -> dict[str, Any]:
    """解码并验签 iOS `slot 101` (`miniToken`)。"""
    raw = base64.b64decode(token_b64, validate=True)
    if len(raw) < 22 or raw[:5] != IOS_MINI_TOKEN_PREFIX:
        raise ValueError("Invalid iOS miniToken header")
    pt = AESGCM(IOS_MINI_TOKEN_KEY).decrypt(bytes(12), raw[5:], b"")
    return json.loads(pt.decode("utf-8"))
