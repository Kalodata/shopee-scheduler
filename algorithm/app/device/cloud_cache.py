"""安装绑定的kcldcfg缓存编码、解码及过期规则。"""
import base64
import struct
from algorithm.ciphers.primitives import spread16

def encode_cloud_cache(response_base64: str, key: bytes, nonce: bytes,
                       epoch_seconds: int, first_install_ms: int) -> str:
    """原65532成功写缓存格式；响应必须属于本次65533生成的key/nonce。

    tag1取time(NULL)低32位，用LE64存储；tag5=spread16(tag1)。
    tag2直接复用响应密文+16字节tag，3/4分别是key/nonce XOR掩码。
    这是本地缓存封装，不表示响应来自服务器。
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    response = base64.b64decode(response_base64, validate=True)
    if len(key) != 16 or len(nonce) != 12 or len(response) <= 16:
        raise ValueError('expected AES128 key, 12-byte request nonce and nonempty response')
    plaintext = AESGCM(key).decrypt(nonce, response, b'')
    if not plaintext:
        raise ValueError('native writer requires nonempty authenticated plaintext')
    timestamp = epoch_seconds & 0xffffffff
    mask = (7 - 19 * timestamp) & 255
    fields = [(1, struct.pack('<Q', timestamp)), (2, response),
              (3, bytes(x ^ mask for x in key)),
              (4, bytes(x ^ mask for x in nonce)),
              (5, struct.pack('<Q', spread16(timestamp))),
              (6, str(first_install_ms).encode('ascii'))]
    raw = b'\x7fELF' + b''.join(struct.pack('<II', tag, len(value)) + value
                               for tag, value in fields)
    return base64.b64encode(raw).decode('ascii')

def decode_cloud_cache(encoded: str, first_install_ms: int) -> dict:
    """读取本版本kcldcfg六字段；安装绑定/位扩散/GCM均校验，返回实际输入。"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    raw = base64.b64decode(encoded, validate=True)
    if raw[:4] != b'\x7fELF':
        raise ValueError('invalid cloud cache magic')
    fields = {}
    offset = 4
    while offset < len(raw):
        if offset + 8 > len(raw):
            raise ValueError('truncated cloud cache tag header')
        tag, length = struct.unpack_from('<II', raw, offset)
        offset += 8
        if offset + length > len(raw) or tag in fields:
            raise ValueError('truncated/duplicate cloud cache field')
        fields[tag] = raw[offset:offset + length]
        offset += length
    if set(fields) != {1, 2, 3, 4, 5, 6} or len(fields[1]) != 8 or len(fields[5]) != 8:
        raise ValueError('expected the verified six-tag cloud cache layout')
    timestamp = int.from_bytes(fields[1], 'little')
    validation_word = int.from_bytes(fields[5], 'little')
    if validation_word != spread16(timestamp):
        raise ValueError('cloud cache validation word mismatch')
    if fields[6] != str(first_install_ms).encode('ascii'):
        raise ValueError('cloud cache belongs to another installation')
    mask = (7 - 19 * timestamp) & 255
    key = bytes(x ^ mask for x in fields[3])
    nonce = bytes(x ^ mask for x in fields[4])
    plaintext = AESGCM(key).decrypt(nonce, fields[2], b'')
    return dict(epoch_seconds=timestamp, validation_word=validation_word,
                first_install_ms=first_install_ms, key_hex=key.hex(), nonce_hex=nonce.hex(),
                response_base64=base64.b64encode(fields[2]).decode('ascii'),
                plaintext=plaintext.decode('utf-8'))

def cloud_response(plaintext: str, key: bytes, nonce: bytes) -> str:
    """明确的本地诊断响应；key/nonce由当前请求生成，不是从手机固定复制。"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return base64.b64encode(AESGCM(key).encrypt(nonce, plaintext.encode(), b'')).decode('ascii')

def cloud_needs_refresh(cache_epoch_seconds: int, ttl: int, now_epoch_seconds: int) -> bool:
    """原188a60：timestamp+uint32(ttl)>=time(NULL)时关闭刷新，边界含等号。

    这是已成功加载配置之后的时间判定；过期不清除当前配置。
    """
    return cache_epoch_seconds + (ttl & 0xffffffff) < now_epoch_seconds
