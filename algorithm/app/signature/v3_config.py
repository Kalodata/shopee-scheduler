"""updateRequestCfg解包与RI工作量证明；输入均为显式配置。"""
import base64
import hashlib
import struct
from itertools import count

from algorithm.app.signature.hashes import xxhash32
from service.models.app.device.RequestConfigModel import RequestConfig


def read_request_config(value: RequestConfig | str | None) -> RequestConfig | None:
    if value is None or isinstance(value, RequestConfig):
        return value
    raw = base64.b64decode(value, validate=True)
    checksum, = struct.unpack_from("<I", raw)
    data = raw[4:]
    if xxhash32(data) != checksum:
        raise ValueError("updateRequestCfg xxHash32不匹配")
    root, = struct.unpack_from("<I", data)
    vt = root - struct.unpack_from("<i", data, root)[0]
    size, = struct.unpack_from("<H", data, vt)

    def field(slot):
        if 4 + slot * 2 >= size:
            return None
        offset, = struct.unpack_from("<H", data, vt + 4 + slot * 2)
        return root + offset if offset else None

    def scalar(slot, fmt):
        pos = field(slot)
        return struct.unpack_from("<" + fmt, data, pos)[0] if pos else 0

    def reference(pos):
        return pos + struct.unpack_from("<I", data, pos)[0] if pos else None

    def vector(pos):
        if pos is None:
            return b""
        length, = struct.unpack_from("<I", data, pos)
        result = data[pos + 4:pos + 4 + length]
        if len(result) != length:
            raise ValueError("updateRequestCfg向量截断")
        return result

    cv = vector(reference(field(1)))
    if len(cv) != 32:
        raise ValueError("updateRequestCfg需要32字节BLAKE3 CV")
    urls = []
    pos = reference(field(7))
    if pos:
        length, = struct.unpack_from("<I", data, pos)
        urls = [vector(reference(pos + 4 + index * 4)).decode() for index in range(length)]
    return RequestConfig(version=scalar(0, "I"), chaining_value=cv.hex(),
                         timestamp=scalar(2, "Q"), difficulty=scalar(3, "I"), url_substrings=urls)


def proof_nonce(ri: str, difficulty: int) -> int:
    prefix = ri.encode("ascii")
    for nonce in count():
        digest = hashlib.sha256(prefix + str(nonce).encode("ascii")).digest()
        if int.from_bytes(digest, "big") >> (256 - difficulty) == 0:
            return nonce
