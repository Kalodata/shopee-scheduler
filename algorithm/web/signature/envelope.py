# -*- coding: utf-8 -*-
"""RI / 外层 envelope / 指标编码 / URL 与请求体规范化。"""
import math
import secrets
import struct
import time
from urllib.parse import urlencode, urlsplit, urlunsplit

from algorithm.ciphers.base64 import SAP_ALPHABET, custom_base64_encode
from algorithm.ciphers.xxhash import xxhash32
from algorithm.web.signature.constants import SAP_VERSION
from algorithm.web.signature.runtime import utf8


def build_ri(timestamp_seconds=None, entropy=None):
    """g6.QR3 (VM 111338:111734), with explicit entropy/time for oracle tests.

    Normal SDK entropy comes from crypto.getRandomValues; callers can provide
    its observed 22 bytes. Default entropy is OS randomness, not a V8 PRNG.
    """
    if timestamp_seconds is None:
        timestamp_seconds = int(time.time())
    if entropy is None:
        entropy = secrets.token_bytes(22)
    if len(entropy) != 22:
        raise ValueError('RI requires exactly 22 entropy bytes')
    result = bytearray(struct.pack('<I', timestamp_seconds & 0xffffffff) + bytes(entropy))
    result[11] = (result[11] & 15) | (3 << 4)  # O3.QDV = 3
    result[12] = 18                           # encodeVersion
    result[13] = 1                            # O3.QDY = supportCors
    return bytes(result)


def encode_envelope(ri, payload, version=SAP_VERSION):
    """g6.QR6 outer codec; inner payload must already have been calculated."""
    if isinstance(ri, str):
        ri = bytes.fromhex(ri)
    if len(ri) != 26:
        raise ValueError('Expected a 26-byte RI')
    payload = bytes(payload)
    if len(payload) > 65535:
        raise ValueError('SAP payload exceeds uint16 length')
    major, minor, patch = version
    version_word = major * 10_000_000 + minor * 10_000 + patch
    tail = struct.pack('<IH', version_word, len(payload)) + payload
    plain = struct.pack('<I', xxhash32(tail)) + tail
    masked = bytes(value ^ ri[4] for value in plain)
    return custom_base64_encode(masked, SAP_ALPHABET)


def generate_enc_dat(random_values=None) -> str:
    """SFU J()/R(): hex(floor(256*r[0])), ..., hex(floor(256*r[7])).

    Pass eight observed Math.random results for byte-exact reconstruction. With
    no argument, use eight OS random bytes with the same output shape; this
    does not reproduce V8's PRNG sequence or its seed.
    """
    if random_values is None:
        return secrets.token_hex(8)
    values = list(random_values)
    if len(values) != 8 or any(not math.isfinite(value) or not 0 <= value < 1 for value in values):
        raise ValueError("Expected exactly eight finite random values in [0, 1)")
    return bytes(math.floor(256 * value) for value in values).hex()


def encode_metrics(values):
    result=bytearray()
    for item in values:
        value=int(item)
        if value<0:value&=0xffffffff
        while value>=128:
            result.append((value&127)|128);value>>=7
        result.append(value)
    return result


def decode_metrics(data):
    result=[];value=shift=0
    for byte in data:
        value|=(byte&127)<<shift
        if byte&128:
            shift+=7
            if shift>63:raise ValueError('Oversized SDK metric')
        else:result.append(value);value=shift=0
    if shift:raise ValueError('Truncated SDK metric')
    return result


def request_parts(url,method,body):
    try:url.encode('ascii')
    except UnicodeEncodeError:raise ValueError('Supply a normalized ASCII URL')from None
    if any(ord(c)<=32 or ord(c)==127 for c in url)or'\\'in url:
        raise ValueError('Supply a browser-normalized URL')
    parsed=urlsplit(url)
    if parsed.scheme not in('http','https')or not parsed.hostname:raise ValueError('Absolute HTTP(S) URL required')
    path=parsed.path or'/'
    if any(p in('.','..')for p in path.split('/')):raise ValueError('Normalize URL dot segments first')
    if method.upper()=='GET'or body is None or body=='':body_bytes=None
    elif isinstance(body,str):body_bytes=utf8(body)
    elif isinstance(body,(bytes,bytearray,memoryview)):body_bytes=bytes(body)
    else:raise TypeError('Supply exact body string/bytes, not an implicitly serialized object')
    return parsed,path,path+('?'+parsed.query if parsed.query else''),body_bytes


def _url_with_params(url, params):
    if not params:
        return url
    if isinstance(params, (str, bytes)):
        query = params.decode('ascii') if isinstance(params, bytes) else params
    else:
        pairs = []
        for key, values in (params.items() if hasattr(params, 'items') else params):
            if isinstance(values, (str, bytes)) or not hasattr(values, '__iter__'):
                values = (values,)
            pairs.extend((key, value) for value in values if value is not None)
        query = urlencode(pairs, doseq=True)
    if not query:
        return url
    parsed = urlsplit(url)
    query = parsed.query + '&' + query if parsed.query else query
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or '/', query, parsed.fragment))
