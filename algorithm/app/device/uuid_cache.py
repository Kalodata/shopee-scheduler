"""安装绑定的 UUID 缓存：自定义 CRC、TLV 封装、编码/解码与损坏判定。"""
import base64
import struct
from collections.abc import Iterable

from algorithm.ciphers.primitives import salt_mask, spread16
from algorithm.ciphers.whitebox import custom_crc32_checksum


def install_crc(first_install_ms: int) -> int:
    """92/241：自定义反射 CRC，不能替换为 zlib.crc32。"""
    return custom_crc32_checksum(str(first_install_ms).encode("ascii"))


def pack_tlv(items: Iterable[tuple[int, bytes]]) -> bytes:
    return b"\x7fELF" + b"".join(struct.pack("<II", tag, len(raw)) + raw for tag, raw in items)


def unpack_tlv(raw: bytes) -> list[tuple[int, bytes]]:
    if raw[:4] != b"\x7fELF":
        raise ValueError("invalid magic")
    result = []
    offset = 4
    while offset < len(raw):
        if offset + 8 > len(raw):
            raise ValueError("truncated TLV header")
        tag, size = struct.unpack_from("<II", raw, offset)
        offset += 8
        if offset + size > len(raw):
            raise ValueError("truncated TLV payload")
        result.append((tag, raw[offset:offset + size]))
        offset += size
    return result


def encode_uuid_cache(uuid_text: str, first_install_ms: int) -> str:
    """已验证 strict=0 的 1/2/3 包装；UUID 生成/随机源由调用者提供。"""
    crc = install_crc(first_install_ms)
    mask = salt_mask(crc)
    raw = pack_tlv([(1, struct.pack("<Q", crc)),
                    (2, bytes(b ^ mask for b in uuid_text.encode())),
                    (3, struct.pack("<Q", spread16(crc)))])
    return base64.b64encode(raw).decode("ascii")


def decode_uuid_cache(encoded: str, first_install_ms: int) -> str:
    """只解码有效非空缓存；异常/空缓存后的重新生成由调用者处理。"""
    tags = dict(unpack_tlv(base64.b64decode(encoded, validate=True)))
    crc = install_crc(first_install_ms)
    if tags.get(1) != struct.pack("<Q", crc) or tags.get(3) != struct.pack("<Q", spread16(crc)) or not tags.get(2):
        raise ValueError("invalid install-bound UUID cache")
    return bytes(b ^ salt_mask(crc) for b in tags[2]).decode()


def cache_invalid(encoded: str, first_install_ms: int) -> int:
    """241 是校验失败位。空缓存允许首次生成，不等同于校验失败。"""
    if not encoded:
        return 0
    try:
        decode_uuid_cache(encoded, first_install_ms)
    except (ValueError, UnicodeError, struct.error):
        return 1
    return 0
