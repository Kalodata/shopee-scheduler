"""设备正文加密：报告字段 → TLV/XOR → zlib → 白盒 AES-CTR/GHASH → Base64。"""
import base64
import struct
import zlib

from algorithm.ciphers.whitebox import custom_crc32_checksum, encrypt_block

CRC_TAG = bytes([0x64, 0x84])


def calc_xor_key(nonce: bytes, ts: bytes) -> bytes:
    """从 body TLV 中的 nonce(32B) 和 ts(13B) 计算 XOR_KEY(4B, BE)。"""
    key_word = custom_crc32_checksum(CRC_TAG + nonce + ts)
    return key_word.to_bytes(4, "big")


def _ghash(h: bytes, ciphertext: bytes) -> bytes:
    """当前原生 mode3 的 AAD 为空；tag 使用额外 mask 之前的密文。"""
    h = int.from_bytes(h, "big")
    value = 0
    data = ciphertext + bytes(-len(ciphertext) % 16)
    data += struct.pack(">QQ", 0, len(ciphertext) * 8)
    for offset in range(0, len(data), 16):
        x = value ^ int.from_bytes(data[offset:offset + 16], "big")
        product = 0
        v = h
        for bit in range(127, -1, -1):
            if x & (1 << bit):
                product ^= v
            v = (v >> 1) ^ (0xE1000000000000000000000000000000 if v & 1 else 0)
        value = product
    return value.to_bytes(16, "big")


def encrypt_report(iv12: bytes, mask16: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """原生加密入口：压缩/padding 后的明文字节 → (线上密文, 16 字节 tag)。

    参数顺序与 decrypt.decrypt_report 相同。mask 不是普通 AES 密钥。
    """
    if len(iv12) != 12 or len(mask16) != 16:
        raise ValueError("iv需要12字节，mask需要16字节")
    if not plaintext or len(plaintext) % 16:
        raise ValueError("明文需要先压缩并补PKCS#7，长度为16的倍数")
    ciphertext = bytearray()
    for offset in range(0, len(plaintext), 16):
        counter = iv12 + (offset // 16 + 2).to_bytes(4, "big")
        stream = encrypt_block(counter)
        ciphertext.extend(a ^ b for a, b in zip(plaintext[offset:offset + 16], stream))
    auth_key = encrypt_block(bytes(16))
    tag_mask = encrypt_block(iv12 + b"\0\0\0\1")
    tag = bytes(a ^ b for a, b in zip(_ghash(auth_key, ciphertext), tag_mask))
    wire_cipher = bytes(value ^ mask16[i % 16] for i, value in enumerate(ciphertext))
    return wire_cipher, tag


def encode_plaintext(report: dict[str, str], report_nonce: str, timestamp_ms: int) -> bytes:
    """报告字段 → 按编号排序的 TLV/XOR → zlib(level6) → PKCS#7。

    report 使用模型 to_report() 的结果；字符串末尾 NUL 不参与 XOR。
    """
    nonce = report_nonce.encode("ascii")
    timestamp = str(timestamp_ms).encode("ascii")
    if len(nonce) != 32 or any(c not in b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ" for c in nonce):
        raise ValueError("report_nonce需要32位大写字母/数字")
    if len(timestamp) != 13 or not timestamp.isdigit():
        raise ValueError("timestamp_ms需要13位毫秒时间戳")
    fields = {int(key): value for key, value in report.items()}
    if len(fields) != len(report) or not fields:
        raise ValueError("字段编号不能重复，报告不能为空")
    xor_key = calc_xor_key(nonce, timestamp)
    plaintext = bytearray()
    for key, text in sorted(fields.items()):
        if not 0 <= key <= 0xFFFFFFFF or not isinstance(text, str):
            raise ValueError("字段编号需为uint32，值需为报告原格式字符串")
        value = text.encode("utf-8")
        encoded = bytes(b ^ xor_key[i % 4] for i, b in enumerate(value)) + b"\0"
        plaintext.extend(struct.pack("<II", key, len(encoded)) + encoded)
    compressed = zlib.compress(plaintext, level=6)
    padding = 16 - len(compressed) % 16
    return compressed + bytes([padding]) * padding


def encrypt_body(report: dict[str, str], *, report_nonce: str, timestamp_ms: int,
                 iv_hex: str, mask_hex: str, prefix_hex: str) -> str:
    """报告字段 → 完整 Base64 正文。

    prefix_hex 为同次 27 字节外层头 + SPKI + 可选 tag0，不包含原密文/tag。
    重算 payload 长度及 offset15 的定制 CRC32；新材料生成见 materials.py。
    """
    iv, mask = bytes.fromhex(iv_hex), bytes.fromhex(mask_hex)
    prefix = bytearray.fromhex(prefix_hex)
    if len(prefix) < 27 or prefix[:3] != bytes.fromhex("0d1b03"):
        raise ValueError("prefix需要当前版本的外层头和SPKI")
    public_length = struct.unpack_from(">I", prefix, 7)[0]
    public_end = 27 + public_length
    if public_length == 0 or len(prefix) < public_end:
        raise ValueError("SPKI边界不完整")
    extra = prefix[public_end:]
    if extra:
        if len(extra) < 8:
            raise ValueError("可选tag0边界不完整")
        key, size = struct.unpack_from("<II", extra)
        if key != 0 or len(extra) != size + 8:
            raise ValueError("prefix只允许包含可选tag0")
    plaintext = encode_plaintext(report, report_nonce, timestamp_ms)
    ciphertext, tag = encrypt_report(iv, mask, plaintext)
    fields = [(1, report_nonce.encode("ascii")), (2, str(timestamp_ms).encode("ascii")),
              (3, ciphertext), (4, iv), (5, tag)]
    payload = b"".join(struct.pack("<II", key, len(value)) + value for key, value in fields)
    struct.pack_into(">I", prefix, 11, len(extra) + len(payload))
    # Native0x198de0: CRC over SPKI + optional tag0 + encrypted TLVs.
    struct.pack_into(">I", prefix, 15, custom_crc32_checksum(prefix[27:] + payload))
    return base64.b64encode(prefix + payload).decode("ascii")
