"""Standalone pure-Python buyer signer for Shopee (`x-sap-ri`, `x-sap-sec`, `d-nonptcha-sync`, `af-ac-enc-dat`).

Self-contained single-file bundle merging:
  - rh_crypto_2_65_40
  - nonptcha_2_64_102
  - xsap_2_65_40_signer
  - canonical_encoder_spec_2_65_40.json (zlib + base64 embedded)
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import random
import re
import struct
import sys
import time
import uuid
import uuid as _uuid_mod
import zlib
from collections import deque
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

rc = sys.modules[__name__]

DEFAULT_SPEC_PATH = "__embedded__"
_SPEC_CACHE: dict[str, dict[str, Any]] = {}
_EMBEDDED_SPEC_ZLIB_B64 = """
    eNrNnVtzGzeyx9+3ar9Dyk+bOj4u3Bs4b06cjRUmthPLmzinTqkoibrEshjrktjZ2u9+htRwAE03DDYkzcyDyjQpEf0bYHr+aDQa
    //7737744tEfi4vL0+X5o//54pF64uwTI/774tHj9Ufv58enB80HSjgrhBE3756eydUvW60O/eHR/NHmXdW8qzf/0c1/5M1/Lk73
    9j9dLeT6c9v+wtX13sni4+p7nBSgDw78fN8d2KOD/YMD5+ZS7O8fHMIhaLAWtDGHi/m+MotD5304PADr5eG+BR/2Tdv+8vpqcbF3
    sLw+v9r7uLxovtk4LXX64dV8/2yxtzw6an9BgnOQ/sLl2fJq7/388t1l8+n/rj744gsZ1OObV862LwwIu3mtRfcqyOA2v+GD2ryv
    pHO6fR3C5k29eeW1734TNl9llNi8lk5uXgmx+dwG1/2uAGfa15vPnWq+dWNK02+y97mWSuru9eaPpAubP7LWR1oVYGOsVU5u3veb
    PwTX2W+hg958vzPGdr/QEaqNyZuPLABsLrTUXmxeG6vspiEjrUGoWtlNU9b47nul7F/yzV9IH7ou1VrGay5h88fK+tA1GmT3XZ2F
    OhrbWaeUERtLjDbguza8766riRdVhHjZZNdbofsF5zuW2Bfd5TW+GyAydCNQOdGNUd+NK9ldtcbC+G5nVfc3trmaG9QOq/t2Ybrx
    bXUw3bVo7kjRDWvddbDv2dzh2ADdmG7I/eaLVHdFumunulZMMzpFZ5tVq1f/1793k9v23zf/rFzN4crNbP62eePd4tPK77zcE3uL
    35/snPgnO7utF1l//vvK5VmrlIzvvV9cnSwPV3+28+tx8ruXp38tOk+3fuds9f+ri+tFfOvG2zza2bXJXy4+Xl3Mm7fPr8/O4rvH
    i6sGZvXbpGkn88u906sVz9H87HJx8/5/HtPIkkCWEdlhZD0RZFeLrAhktUZ+N3uy8+sbjGyUIpGffY+RzXbIwERGprGQNYGsb5BP
    nuy8+QYjW6WrkdcG3Qdz3zYWsyGYzQ3zN83w8ZjZKUMzv8DMartuDlzkvmksZEsg2zXyUj7ZefYUI4OyYyMj01jIjkB2N/5rp/n5
    CyP7kBnZrzDybbvP8Fsd9Q5B3fhE+4+dX6H5cf/4+LiRa18+tl8+VhBC85gMSn35X7f/sOfl+gCsCwPEhYGb4f+6uei/4gsTAozt
    2JFpLGRPIPub4d94kuUVQnZifGRkGgs5EMgh3vFLjCyDH92xI9t4koWSafJGp+0eNz8fMbXKUA/Y0cg0HjQp1G6U2rtnzTcvMLQO
    YXTZ0jeNB01JNXmj1U5U883ELW0y0EPK075pPGhKrMkbtba8bBTRcwxtx4dGpvGgKbUmzWZ4Hy7fz0/PMTdIN9CzvDDIkYE8ekq4
    SRsfXVjGOJ+Zhg3qx/u28agp7Sbd3uun379+qsTe6zdfyT6301nu+i6//V6n3jJ2dJfg9p/x0Cl1JiHOyP7A4EHL0b1537QIvWqh
    wEzJM+njjOwZYjZCq0nMyJ5Vj3FKoMkQJyh/YmiZG+F/1XU0Pbw/+wDrW8aLr1D6TIkoVXYxs7pDhOXewg1923jUlEBTNwLt15+a
    63mNqXWGesDHNjKNB03G0lScgJxhaDOByBKyjUdNKTSVxNPeYWqbiy0N7L3fVUNTCk2ZKEtPMbS7Q3Qp19WhRpeeVlNTykzZ+NCa
    YWpQbnRqZBuPmlJmysXo0W+Y2meoh44e/VYNTWkyBfFRfYGhw/jQyDQeNCXKlI8zbNzTVigY3YEj23jUlCpTIS57PcXUUsEklr2q
    I+WakmU6Wd78GkMrGYaZbBWxv67GpnSZlvG2/oCxdUaiDH1bf6iGpnSZVlGMfoOhzfjQyDQeNLnKqSP0TxjaTgT6p2poSpZpExX4
    JYZ2d9Ci96rAL6upKVmmbfRlxPiewFInMo0HTaky7SL0AYbOqbIBpx3INB40pcp0osq+w9BBjx9MQLZxQmWaUmXad57sjUDQTowe
    NUKW8Tqa0mT6RpO9e9p88++YWWo/hfB/3zpemgoly4yIM8zXmFvZMAXuvnU8bkqXmSRehmfWTrtpPK2rJ9aG0mVGxcgRjpc540Zf
    ukamcZyZoWSZ0XFxi7ixrb3feTXfmSHLeP1MJp+ZyPwDZnagJ3BTI+t43JQuM+1C5qtG8VnMDX4C8eC+bawBTuky46IEx2J0tUFh
    bF2GTGMxU7LMQGTGazwgxBQW65F1vAFOKTPj4wB/jrlzkaOBufvW8bgpdWZCFxE+wTc2KC2nEBE+sdXptJQ0syJ2NmBofYcV63tb
    8ujbxqOmhJlN9gTg3AQwWk0iOPpHNTQlzKyK0DiMAlaP/+BCtvGoKWlmdfTiWJqB0xMJHlWLM0uJM5usZOKFHgBtx6fu28ajJjcH
    JDlmbzG1TyenI6ZHv61UKZZSZtbFOSaOmEE2eDTkkgcyjtfVlDizEAf4VwjbCw3TGOBfVVNT0sz6zpntKkwt9fj5/33TeNCULrMh
    BhTwop5X2k8iFaV6Sc9Ruszd6LKZaH5w2qjXevQoCjKNB03JMifjvkUcJ/RmfGhkGg+akmVORU/mMbTVYRqerHobn6NkmUtkGc6U
    9U6HKXiyZ9WZso5SZc7EhZ5/YWjI6JMhV7f6pvGgKVHmbLeVaUY8s7yRo88wkW08anLTZrJr8yWmDkZOIiXjZTU0JcocxK7WCDoI
    o6bR1bqamhJlznfz6pnB1NJMItNqZipnHY7SZC6k+1rQbQ0BhB9+X4u6530tQCkzEPHOfoHBvdTTWK1/Ub3VmpJmILskytk5pg5S
    T2Gb4qx6zxpQ0gxUjCegnS1eiPGhkWk8aEqZQVRmuxJDS2mmUGJht3rmAZQyAxOjKGcYWsnx42XINh41Jc3ARuo3mFpLNw3q6kIx
    QEkziJn/JwZTGzmJzP+T6hpIQNbKSHZjLjG0Hb8KEjKNI1KAEmYQd2POvsPMbgLMfdN4HU0pM4h5/7MfMDRMo9zVrDonw1OazIsY
    TSCg/QS2YyLbeNSUJvOJJvsdUwd5vzusK7Y69C3jMVOSzCfRMlTNzUsh5SQqR1RXc/OUJPM6OrKfMLScwBOrbxrHeXtKkfkkVjbH
    zEpOY6vavLqjKUHmY87/7FsMrfUUcuqQdTxuSpJ5F+/qnzF3LvA/5JyjbxoNnZTovLzel3uXV4vfyQqdqw96JTpPz9dUZ4vzvQ/X
    i+u0zFB7oV7Ltn7nWiud4CoqIV0WJ/BX331zCayOVXxzg4HQZyf8bm9JJSY9Oru+pCC8K3yXwt91eTA/m1+Qlyx5YgTUGgj7sPEa
    YhiF6ouoWeDxqbG7j8HlA4siIrt+vxrcsMBNLJ72iQAPD5oGQpRJ+1TNbVncyUb+I8yd3WbxcB1+VA3uWOBJdvIMg+uH3etM6PxZ
    NTewuCFWoXlOcIcH3S1HlJt5Xs3tWdxJGcxTzG1ADMeNjNhO+bbYgYUdol/7EWNbowf2az/WYkvB4pbJkstbDO4edi5AqP631eCS
    B55sIPuDAPd2uIGOjGDqP55ok8nSyz8xOdgBxzoygknOU21tbcz1DUaQ+4cN4BF3+R3IebItFsjc2SXcem6T0YOQIyOY5Dzh1hbH
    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
"""


def _load_spec_cached(spec_path: str | Path = DEFAULT_SPEC_PATH) -> dict[str, Any]:
    if str(spec_path) == DEFAULT_SPEC_PATH:
        spec = _SPEC_CACHE.get(DEFAULT_SPEC_PATH)
        if spec is None:
            raw = zlib.decompress(base64.b64decode("".join(_EMBEDDED_SPEC_ZLIB_B64.split())))
            spec = json.loads(raw.decode("utf-8"))
            _SPEC_CACHE[DEFAULT_SPEC_PATH] = spec
        return spec
    key = str(Path(spec_path).resolve())
    spec = _SPEC_CACHE.get(key)
    if spec is None:
        spec = json.loads(Path(key).read_text("utf-8"))
        _SPEC_CACHE[key] = spec
    return spec

# ====== rh_crypto_2_65_40 ======

CBASE64_ALPHABET_2_65_40 = (
    "shopEeSHOPkrIJ45KL02/376BM+NQcdRntquvU1VW89XDFTACGYwxZabfgijlmyz"
)

ITU_DEFAULT_2_65_40 = bytes([
    97, 7, 60, 200, 171, 108, 95, 203,
    204, 102, 161, 11, 188, 215, 215, 55,
    85, 115, 68, 222, 171, 36, 237, 104,
    137, 220, 117, 129, 219, 87, 137, 180,
])

MAGIC_2_65_40 = 0x013B1838  # 20650040 (even)
IL1_2_65_40 = "532d8dfa"
IL2_2_65_40 = 3
IL3_2_65_40 = 1


def _width_mask(width: int) -> int:
    if width == 8:
        return 0xFF
    if width == 16:
        return 0xFFFF
    if width == 32:
        return 0xFFFFFFFF
    raise ValueError(f"Unsupported width: {width}")


def _to_signed(val: int, width: int) -> int:
    m = _width_mask(width)
    val &= m
    sign = 1 << (width - 1)
    return val - (1 << width) if (val & sign) else val


def _rotl32(x: int, r: int) -> int:
    r &= 31
    x &= 0xFFFFFFFF
    if r == 0:
        return x
    return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF


def _rotr32(x: int, r: int) -> int:
    r &= 31
    x &= 0xFFFFFFFF
    if r == 0:
        return x
    return ((x >> r) | (x << (32 - r))) & 0xFFFFFFFF


def _rotl64(x: int, r: int) -> int:
    r &= 63
    x &= 0xFFFFFFFFFFFFFFFF
    if r == 0:
        return x
    return ((x << r) | (x >> (64 - r))) & 0xFFFFFFFFFFFFFFFF


# ---------------------------------------------------------------------------
# Custom Base64 (eY.IjW)
# ---------------------------------------------------------------------------

def ijw_b64encode(data: bytes, alphabet: str = CBASE64_ALPHABET_2_65_40) -> str:
    n = len(data)
    out = []
    i = 0
    while i + 3 <= n:
        v = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2]
        out.append(alphabet[(v >> 18) & 63])
        out.append(alphabet[(v >> 12) & 63])
        out.append(alphabet[(v >> 6) & 63])
        out.append(alphabet[v & 63])
        i += 3
    rem = n - i
    if rem == 1:
        v = data[i]
        out.append(alphabet[v >> 2])
        out.append(alphabet[(v << 4) & 63])
        out.append("==")
    elif rem == 2:
        v = (data[i] << 8) + data[i + 1]
        out.append(alphabet[v >> 10])
        out.append(alphabet[(v >> 4) & 63])
        out.append(alphabet[(v << 2) & 63])
        out.append("=")
    return "".join(out)


def ijw_b64decode(s: str, alphabet: str = CBASE64_ALPHABET_2_65_40) -> bytes:
    inv = {ch: idx for idx, ch in enumerate(alphabet)}
    if s.endswith("=="):
        s = s[:-2]
    elif s.endswith("="):
        s = s[:-1]
    out = bytearray()
    i = 0
    n = len(s)
    while i + 4 <= n:
        v = (inv[s[i]] << 18) | (inv[s[i + 1]] << 12) | (inv[s[i + 2]] << 6) | inv[s[i + 3]]
        out.append((v >> 16) & 0xFF)
        out.append((v >> 8) & 0xFF)
        out.append(v & 0xFF)
        i += 4
    rem = n - i
    if rem == 3:
        v = (inv[s[i]] << 18) | (inv[s[i + 1]] << 12) | (inv[s[i + 2]] << 6)
        out.append((v >> 16) & 0xFF)
        out.append((v >> 8) & 0xFF)
    elif rem == 2:
        v = (inv[s[i]] << 18) | (inv[s[i + 1]] << 12)
        out.append((v >> 16) & 0xFF)
    elif rem != 0:
        raise ValueError(f"Invalid custom base64 remainder length: {rem}")
    return bytes(out)


# ---------------------------------------------------------------------------
# Hashing: xxHash32 (ym / ed.IZq), xxHash64 (y2 / ed.IZa), Jenkins (ed.IkF)
# ---------------------------------------------------------------------------

_XX32_P1 = 2654435761
_XX32_P2 = 2246822519
_XX32_P3 = 3266489917
_XX32_P4 = 668265263
_XX32_P5 = 374761393


def xxh32(data: bytes | str, seed: int = 0) -> int:
    if isinstance(data, str):
        data = data.encode("utf-8")
    seed &= 0xFFFFFFFF
    n = len(data)
    i = 0
    if n >= 16:
        v1 = (seed + _XX32_P1 + _XX32_P2) & 0xFFFFFFFF
        v2 = (seed + _XX32_P2) & 0xFFFFFFFF
        v3 = seed
        v4 = (seed - _XX32_P1) & 0xFFFFFFFF
        limit = n - 16
        while i <= limit:
            w1, w2, w3, w4 = struct.unpack_from("<IIII", data, i)
            v1 = (_rotl32((v1 + w1 * _XX32_P2) & 0xFFFFFFFF, 13) * _XX32_P1) & 0xFFFFFFFF
            v2 = (_rotl32((v2 + w2 * _XX32_P2) & 0xFFFFFFFF, 13) * _XX32_P1) & 0xFFFFFFFF
            v3 = (_rotl32((v3 + w3 * _XX32_P2) & 0xFFFFFFFF, 13) * _XX32_P1) & 0xFFFFFFFF
            v4 = (_rotl32((v4 + w4 * _XX32_P2) & 0xFFFFFFFF, 13) * _XX32_P1) & 0xFFFFFFFF
            i += 16
        h = (_rotl32(v1, 1) + _rotl32(v2, 7) + _rotl32(v3, 12) + _rotl32(v4, 18)) & 0xFFFFFFFF
    else:
        h = (seed + _XX32_P5) & 0xFFFFFFFF
    h = (h + n) & 0xFFFFFFFF
    while i + 4 <= n:
        k1 = struct.unpack_from("<I", data, i)[0]
        h = (_rotl32((h + k1 * _XX32_P3) & 0xFFFFFFFF, 17) * _XX32_P4) & 0xFFFFFFFF
        i += 4
    while i < n:
        h = (_rotl32((h + data[i] * _XX32_P5) & 0xFFFFFFFF, 11) * _XX32_P1) & 0xFFFFFFFF
        i += 1
    h ^= h >> 15
    h = (h * _XX32_P2) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * _XX32_P3) & 0xFFFFFFFF
    h ^= h >> 16
    return h & 0xFFFFFFFF


_XX64_P1 = 11400714785074694791
_XX64_P2 = 14029467366897019727
_XX64_P3 = 1609587929392839161
_XX64_P4 = 9650029242287828579
_XX64_P5 = 2870177450012600261
_M64 = 0xFFFFFFFFFFFFFFFF


def _xx64_round(acc: int, lane: int) -> int:
    acc = (acc + lane * _XX64_P2) & _M64
    acc = _rotl64(acc, 31)
    return (acc * _XX64_P1) & _M64


def xxh64(data: bytes | str, seed: int = 0) -> int:
    if isinstance(data, str):
        data = data.encode("utf-8")
    seed &= _M64
    n = len(data)
    i = 0
    if n >= 32:
        v1 = (seed + _XX64_P1 + _XX64_P2) & _M64
        v2 = (seed + _XX64_P2) & _M64
        v3 = seed
        v4 = (seed - _XX64_P1) & _M64
        limit = n - 32
        while i <= limit:
            w1, w2, w3, w4 = struct.unpack_from("<QQQQ", data, i)
            v1 = _xx64_round(v1, w1)
            v2 = _xx64_round(v2, w2)
            v3 = _xx64_round(v3, w3)
            v4 = _xx64_round(v4, w4)
            i += 32
        h = (_rotl64(v1, 1) + _rotl64(v2, 7) + _rotl64(v3, 12) + _rotl64(v4, 18)) & _M64
        for v in (v1, v2, v3, v4):
            h ^= _xx64_round(0, v)
            h = (h * _XX64_P1 + _XX64_P4) & _M64
    else:
        h = (seed + _XX64_P5) & _M64
    h = (h + n) & _M64
    while i + 8 <= n:
        k1 = struct.unpack_from("<Q", data, i)[0]
        h ^= _xx64_round(0, k1)
        h = (_rotl64(h, 27) * _XX64_P1 + _XX64_P4) & _M64
        i += 8
    while i + 4 <= n:
        k1 = struct.unpack_from("<I", data, i)[0]
        h ^= (k1 * _XX64_P1) & _M64
        h = (_rotl64(h, 23) * _XX64_P2 + _XX64_P3) & _M64
        i += 4
    while i < n:
        h ^= (data[i] * _XX64_P5) & _M64
        h = (_rotl64(h, 11) * _XX64_P1) & _M64
        i += 1
    h ^= h >> 33
    h = (h * _XX64_P2) & _M64
    h ^= h >> 29
    h = (h * _XX64_P3) & _M64
    h ^= h >> 32
    return h & _M64


def ikf_hash(data: bytes | str, init: int = 0) -> int:
    """ed.IkF (Jenkins one-at-a-time hash)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    n = init & 0xFFFFFFFF
    for b in data:
        n = (n + b) & 0xFFFFFFFF
        n = (n + ((n << 10) & 0xFFFFFFFF)) & 0xFFFFFFFF
        n ^= n >> 6
    n = (n + ((n << 3) & 0xFFFFFFFF)) & 0xFFFFFFFF
    n ^= n >> 11
    n = (n + ((n << 15) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return n


# ---------------------------------------------------------------------------
# Stream & Block Ciphers: Iug (yC), Salsa20 (ey/IZM), ChaCha20 (et/IZJ), RC4 (er/IZn), RC6 (IZV)
# ---------------------------------------------------------------------------

def iug_xor(data: bytes | str, key: bytes) -> bytes:
    """ed.Iug (yC): cyclic XOR with key."""
    if data is None:
        data = b""
    elif isinstance(data, str):
        data = data.encode("utf-8")
    kl = len(key)
    return bytes(data[i] ^ key[i % kl] for i in range(len(data)))


def salsa20_encrypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """ed.IZM (ey): 20-round Salsa20 with 32B key, 8B nonce."""
    if len(key) != 32:
        raise ValueError(f"Salsa20 key must be 32 bytes, got {len(key)}")
    if len(nonce) != 8:
        raise ValueError(f"Salsa20 nonce must be 8 bytes, got {len(nonce)}")
    k = struct.unpack("<8I", key)
    n0, n1 = struct.unpack("<2I", nonce)
    # ey constructor sets IkJ = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
    param = [
        0x61707865, k[0], k[1], k[2],
        k[3], 0x3320646E, n0, n1,
        0, 0, 0x79622D32, k[4],
        k[5], k[6], k[7], 0x6B206574,
    ]
    out = bytearray(len(data))
    off = 0
    total = len(data)
    while off < total:
        x = list(param)
        for _ in range(10):  # 20 rounds = 10 double-rounds
            x[4] ^= _rotl32(x[0] + x[12], 7)
            x[8] ^= _rotl32(x[4] + x[0], 9)
            x[12] ^= _rotl32(x[8] + x[4], 13)
            x[0] ^= _rotl32(x[12] + x[8], 18)

            x[9] ^= _rotl32(x[5] + x[1], 7)
            x[13] ^= _rotl32(x[9] + x[5], 9)
            x[1] ^= _rotl32(x[13] + x[9], 13)
            x[5] ^= _rotl32(x[1] + x[13], 18)

            x[14] ^= _rotl32(x[10] + x[6], 7)
            x[2] ^= _rotl32(x[14] + x[10], 9)
            x[6] ^= _rotl32(x[2] + x[14], 13)
            x[10] ^= _rotl32(x[6] + x[2], 18)

            x[3] ^= _rotl32(x[15] + x[11], 7)
            x[7] ^= _rotl32(x[3] + x[15], 9)
            x[11] ^= _rotl32(x[7] + x[3], 13)
            x[15] ^= _rotl32(x[11] + x[7], 18)

            x[1] ^= _rotl32(x[0] + x[3], 7)
            x[2] ^= _rotl32(x[1] + x[0], 9)
            x[3] ^= _rotl32(x[2] + x[1], 13)
            x[0] ^= _rotl32(x[3] + x[2], 18)

            x[6] ^= _rotl32(x[5] + x[4], 7)
            x[7] ^= _rotl32(x[6] + x[5], 9)
            x[4] ^= _rotl32(x[7] + x[6], 13)
            x[5] ^= _rotl32(x[4] + x[7], 18)

            x[11] ^= _rotl32(x[10] + x[9], 7)
            x[8] ^= _rotl32(x[11] + x[10], 9)
            x[9] ^= _rotl32(x[8] + x[11], 13)
            x[10] ^= _rotl32(x[9] + x[8], 18)

            x[12] ^= _rotl32(x[15] + x[14], 7)
            x[13] ^= _rotl32(x[12] + x[15], 9)
            x[14] ^= _rotl32(x[13] + x[12], 13)
            x[15] ^= _rotl32(x[14] + x[13], 18)

        ks = struct.pack("<16I", *((x[i] + param[i]) & 0xFFFFFFFF for i in range(16)))
        chunk = min(64, total - off)
        for j in range(chunk):
            out[off + j] = data[off + j] ^ ks[j]
        off += 64
        param[8] = (param[8] + 1) & 0xFFFFFFFF
        if param[8] == 0:
            param[9] = (param[9] + 1) & 0xFFFFFFFF
    return bytes(out)


salsa20_decrypt = salsa20_encrypt


def chacha20_encrypt(key: bytes, nonce: bytes, data: bytes, counter: int = 0) -> bytes:
    """ed.IZJ (et): 20-round ChaCha20 with 32B key, 12B nonce."""
    if len(key) != 32:
        raise ValueError("ChaCha20 key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("ChaCha20 nonce must be 12 bytes")
    k = struct.unpack("<8I", key)
    n = struct.unpack("<3I", nonce)
    state = [
        0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
        k[0], k[1], k[2], k[3],
        k[4], k[5], k[6], k[7],
        counter & 0xFFFFFFFF, n[0], n[1], n[2],
    ]

    def qr(s: list[int], a: int, b: int, c: int, d: int) -> None:
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl32(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl32(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl32(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl32(s[b] ^ s[c], 7)

    out = bytearray(len(data))
    off = 0
    while off < len(data):
        w = list(state)
        for _ in range(10):
            qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13); qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15)
            qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12); qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14)
        ks = struct.pack("<16I", *((w[i] + state[i]) & 0xFFFFFFFF for i in range(16)))
        chunk = min(64, len(data) - off)
        for j in range(chunk):
            out[off + j] = data[off + j] ^ ks[j]
        off += 64
        state[12] = (state[12] + 1) & 0xFFFFFFFF
    return bytes(out)


chacha20_decrypt = chacha20_encrypt


_MOD_RC4_S0 = [
    41, 82, 74, 163, 214, 66, 204, 104, 1, 87, 212, 142, 77, 75, 15, 37,
    80, 210, 235, 160, 247, 40, 232, 3, 198, 124, 219, 157, 20, 166, 192, 11,
    229, 94, 236, 78, 88, 114, 253, 122, 61, 125, 138, 209, 105, 251, 139, 147,
    165, 123, 244, 38, 26, 65, 100, 115, 151, 71, 218, 137, 140, 191, 85, 46,
    190, 42, 81, 179, 22, 211, 56, 51, 92, 167, 93, 245, 184, 112, 116, 32,
    144, 145, 111, 95, 33, 132, 84, 103, 199, 6, 195, 24, 18, 68, 158, 196,
    19, 222, 48, 129, 16, 155, 53, 59, 186, 220, 153, 148, 187, 161, 130, 213,
    72, 248, 73, 227, 45, 216, 205, 29, 101, 230, 5, 79, 23, 76, 91, 21,
    156, 208, 223, 149, 243, 28, 201, 181, 9, 60, 13, 136, 135, 169, 90, 62,
    241, 108, 159, 34, 168, 164, 98, 174, 133, 215, 221, 154, 49, 7, 143, 55,
    128, 225, 240, 183, 30, 12, 31, 126, 234, 200, 110, 182, 162, 70, 239, 206,
    43, 170, 89, 120, 86, 58, 180, 25, 172, 173, 252, 121, 10, 83, 47, 217,
    141, 231, 178, 197, 39, 113, 57, 226, 233, 238, 175, 188, 14, 69, 224, 67,
    117, 246, 36, 99, 102, 27, 189, 44, 50, 17, 203, 2, 54, 35, 63, 177,
    194, 134, 176, 249, 150, 118, 0, 107, 146, 171, 228, 96, 202, 64, 131, 4,
    207, 254, 185, 242, 255, 250, 193, 106, 237, 8, 152, 52, 127, 97, 119, 109,
]


def mod_rc4_encrypt(data: bytes, key: bytes) -> bytes:
    """ed.IZn (er)."""
    s = list(_MOD_RC4_S0)
    i = 0
    j = 0
    kl = len(key)
    out = bytearray(len(data))
    for n, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + (s[i] ^ key[i % kl])) & 0xFF
        s[j], s[i] = s[i], s[j]
        e = ((s[j] ^ key[i % kl]) + (s[i] ^ key[j % kl])) & 0xFF
        ks = s[e] ^ key[e % kl]
        out[n] = b ^ ks
    return bytes(out)


mod_rc4_decrypt = mod_rc4_encrypt


def _pad_to_mult(b: bytes, align: int) -> bytes:
    rem = len(b) % align
    return b if rem == 0 else b + b"\x00" * (align - rem)


def rc6_encrypt(key: bytes, data: bytes) -> bytes:
    """ed.IZV: 20-round RC6 ECB."""
    key = _pad_to_mult(key, 4)
    data = _pad_to_mult(data, 16)
    rounds = 20
    c_words = max(1, len(key) // 4)
    L = list(struct.unpack(f"<{c_words}I", key)) if len(key) else [0]
    t = 2 * rounds + 4
    S = [0] * t
    S[0] = 0xB7E15163
    for idx in range(1, t):
        S[idx] = (S[idx - 1] + 0x9E3779B9) & 0xFFFFFFFF
    v = 3 * max(t, len(L))
    A = B = i_idx = j_idx = 0
    for _ in range(v):
        A = S[i_idx] = _rotl32((S[i_idx] + A + B) & 0xFFFFFFFF, 3)
        B = L[j_idx] = _rotl32((L[j_idx] + A + B) & 0xFFFFFFFF, (A + B) & 31)
        i_idx = (i_idx + 1) % t
        j_idx = (j_idx + 1) % len(L)
    out = bytearray(len(data))
    for blk in range(0, len(data), 16):
        A, B, C, D = struct.unpack_from("<4I", data, blk)
        B = (B + S[0]) & 0xFFFFFFFF
        D = (D + S[1]) & 0xFFFFFFFF
        for r in range(1, rounds + 1):
            t_val = _rotl32((B * ((2 * B + 1) & 0xFFFFFFFF)) & 0xFFFFFFFF, 5)
            u_val = _rotl32((D * ((2 * D + 1) & 0xFFFFFFFF)) & 0xFFFFFFFF, 5)
            A = (_rotl32(A ^ t_val, u_val & 31) + S[2 * r]) & 0xFFFFFFFF
            C = (_rotl32(C ^ u_val, t_val & 31) + S[2 * r + 1]) & 0xFFFFFFFF
            A, B, C, D = B, C, D, A
        A = (A + S[2 * rounds + 2]) & 0xFFFFFFFF
        C = (C + S[2 * rounds + 3]) & 0xFFFFFFFF
        struct.pack_into("<4I", out, blk, A, B, C, D)
    return bytes(out)


def rc6_decrypt(key: bytes, data: bytes) -> bytes:
    key = _pad_to_mult(key, 4)
    rounds = 20
    c_words = max(1, len(key) // 4)
    L = list(struct.unpack(f"<{c_words}I", key)) if len(key) else [0]
    t = 2 * rounds + 4
    S = [0] * t
    S[0] = 0xB7E15163
    for idx in range(1, t):
        S[idx] = (S[idx - 1] + 0x9E3779B9) & 0xFFFFFFFF
    v = 3 * max(t, len(L))
    A = B = i_idx = j_idx = 0
    for _ in range(v):
        A = S[i_idx] = _rotl32((S[i_idx] + A + B) & 0xFFFFFFFF, 3)
        B = L[j_idx] = _rotl32((L[j_idx] + A + B) & 0xFFFFFFFF, (A + B) & 31)
        i_idx = (i_idx + 1) % t
        j_idx = (j_idx + 1) % len(L)
    out = bytearray(len(data))
    for blk in range(0, len(data), 16):
        A, B, C, D = struct.unpack_from("<4I", data, blk)
        C = (C - S[2 * rounds + 3]) & 0xFFFFFFFF
        A = (A - S[2 * rounds + 2]) & 0xFFFFFFFF
        for r in range(rounds, 0, -1):
            A, B, C, D = D, A, B, C
            t_val = _rotl32((B * ((2 * B + 1) & 0xFFFFFFFF)) & 0xFFFFFFFF, 5)
            u_val = _rotl32((D * ((2 * D + 1) & 0xFFFFFFFF)) & 0xFFFFFFFF, 5)
            C = _rotr32((C - S[2 * r + 1]) & 0xFFFFFFFF, t_val & 31) ^ u_val
            A = _rotr32((A - S[2 * r]) & 0xFFFFFFFF, u_val & 31) ^ t_val
        D = (D - S[1]) & 0xFFFFFFFF
        B = (B - S[0]) & 0xFFFFFFFF
        struct.pack_into("<4I", out, blk, A, B, C, D)
    return bytes(out)


# ---------------------------------------------------------------------------
# ed.* Bit / Byte / String Transforms + Exact Mathematical Inverses
# ---------------------------------------------------------------------------

def ed_Iks(t: int, width: int, shift: int) -> int:
    m = _width_mask(width)
    n = int(t) & 0xFFFFFFFF
    return (((n << shift) & m) ^ n) & m


def inv_Iks(c: int, width: int, shift: int) -> int:
    m = _width_mask(width)
    x = int(c) & m
    if shift <= 0:
        raise ValueError(f"Unsupported Iks shift: {shift}")
    s = shift
    while s < width:
        x = (x ^ ((x << s) & m)) & m
        s <<= 1
    return x


def ed_IZ0(t: int, width: int) -> int:
    m = _width_mask(width)
    e = int(t) & 0xFFFFFFFF
    half = width // 2
    f = 0
    for r in range(half):
        f |= ((e >> (2 * r)) & 1) << r
        f |= ((e >> (2 * r + 1)) & 1) << (half + r)
    return f & m


def inv_IZ0(f: int, width: int) -> int:
    m = _width_mask(width)
    f = int(f) & m
    half = width // 2
    e = 0
    for r in range(half):
        e |= ((f >> r) & 1) << (2 * r)
        e |= ((f >> (half + r)) & 1) << (2 * r + 1)
    return e & m


def ed_IZ1(t: int, width: int) -> int:
    m = _width_mask(width)
    return (-(int(t) & 0xFFFFFFFF)) & m


inv_IZ1 = ed_IZ1


def ed_IZ5(data: bytes, seed: int, inverse: bool = False) -> bytes:
    n = len(data)
    out = bytearray(n)
    r = int(seed) & 0xFFFFFFFF
    d = 0
    i_chunk = 0
    while d < n:
        h = min(4, n - d)
        e = ((r >> (8 * (i_chunk & 3))) & 3) % h
        for c in range(h):
            idx = (c + e) % h if inverse else (c + h - e) % h
            out[d + c] = data[d + idx]
        d += 4
        i_chunk += 1
    return bytes(out)


def inv_IZ5(data: bytes, seed: int) -> bytes:
    return ed_IZ5(data, seed, True)


def ed_IZ6(data: bytes, iv: int) -> bytes:
    out = bytearray(len(data))
    n = int(iv) & 0xFF
    for f, b in enumerate(data):
        r = (n ^ b) & 0xFF
        out[f] = r
        n = r
    return bytes(out)


def inv_IZ6(data: bytes, iv: int) -> bytes:
    out = bytearray(len(data))
    n = int(iv) & 0xFF
    for f, b in enumerate(data):
        out[f] = (b ^ n) & 0xFF
        n = b & 0xFF
    return bytes(out)


def ed_IZ7(data: bytes, rot: int) -> bytes:
    n = int(rot) & 7
    ln = len(data)
    out = bytearray(ln)
    for f in range(ln):
        r = data[f + 1] & 0xFF if f + 1 < ln else 0
        d = r if n == 0 else (((r << n) | (r >> (8 - n))) & 0xFF)
        out[f] = (d ^ data[f]) & 0xFF
    return bytes(out)


def inv_IZ7(data: bytes, rot: int) -> bytes:
    n = int(rot) & 7
    ln = len(data)
    out = bytearray(ln)
    for f in range(ln - 1, -1, -1):
        r = out[f + 1] & 0xFF if f + 1 < ln else 0
        d = r if n == 0 else (((r << n) | (r >> (8 - n))) & 0xFF)
        out[f] = (data[f] ^ d) & 0xFF
    return bytes(out)


def ed_IZ8(s: str, count: int | float) -> str:
    if not isinstance(s, str):
        return s
    ln = len(s)
    if ln < 2:
        return s
    c = math.trunc(count)
    r = ((c % ln) + ln) % ln
    return s if r == 0 else s[r:] + s[:r]


def inv_IZ8(s: str, count: int | float) -> str:
    return ed_IZ8(s, -math.trunc(count))


def ed_IZ9(s: str) -> str:
    return s[::-1] if isinstance(s, str) else s


inv_IZ9 = ed_IZ9


def ed_IZt(t: int, y: int) -> int:
    e = int(y) & 7
    g = int(t) & 0xFF
    return _to_signed(((g << e) | (g >> (8 - e))) & 0xFF, 8) if e else _to_signed(g, 8)


def ed_IZb(t: int, y: int) -> int:
    e = int(y) & 7
    g = int(t) & 0xFF
    return _to_signed(((g >> e) | (g << (8 - e))) & 0xFF, 8) if e else _to_signed(g, 8)


def ed_IZy(t: int, y: int) -> int:
    e = int(y) & 15
    g = int(t) & 0xFFFF
    return _to_signed(((g << e) | (g >> (16 - e))) & 0xFFFF, 16) if e else _to_signed(g, 16)


def ed_IZf(t: int, y: int) -> int:
    e = int(y) & 15
    g = int(t) & 0xFFFF
    return _to_signed(((g >> e) | (g << (16 - e))) & 0xFFFF, 16) if e else _to_signed(g, 16)


def ed_IZH(t: int, y: int) -> int:
    e = int(y) & 31
    g = int(t) & 0xFFFFFFFF
    val = ((g << e) | (g >> (32 - e))) & 0xFFFFFFFF if e else g
    return _to_signed(val, 32)


def ed_IZX(t: int, y: int) -> int:
    e = int(y) & 31
    g = int(t) & 0xFFFFFFFF
    val = ((g >> e) | (g << (32 - e))) & 0xFFFFFFFF if e else g
    return _to_signed(val, 32)


def ed_IZQ(t: int, width: int) -> int:
    m = _width_mask(width)
    e = int(t) & 0xFFFFFFFF
    g = 0
    for _ in range(width):
        g = (g << 1) | (e & 1)
        e >>= 1
    return g & m


inv_IZQ = ed_IZQ


def ed_IZF(t: int, width: int) -> int:
    m = _width_mask(width)
    e = int(t) & 0xFFFFFFFF
    return ((e >> 1) ^ e) & m


def inv_IZF(g: int, width: int) -> int:
    m = _width_mask(width)
    x = int(g) & m
    s = 1
    while s < width:
        x ^= x >> s
        s <<= 1
    return x & m


def ed_IZi(t: int, width: int, mul: int, add: int) -> int:
    m = _width_mask(width)
    d = int(t) & m
    n = int(mul) & 0xFFFFFFFF
    a = int(add) & 0xFFFFFFFF
    return (d * n + a) & m


def inv_IZi(c: int, width: int, mul: int, add: int) -> int:
    m = _width_mask(width)
    mod = 1 << width
    n = int(mul) & 0xFFFFFFFF
    a = int(add) & 0xFFFFFFFF
    inv_n = pow(n, -1, mod)
    return (((int(c) & m) - a) * inv_n) & m


def ed_IZm(a: int, b: int) -> int:
    e = 0
    g = int(a) & 0xFF
    n = int(b) & 0xFF
    for _ in range(8):
        if n & 1:
            e ^= g
        hi = g & 128
        g = (g << 1) & 0xFF
        if hi:
            g ^= 27
        n >>= 1
    return e & 0xFF


def ed_IZB(y: int) -> int:
    y &= 0xFF
    if y == 0:
        return 0
    e = 1
    g = y
    for _ in range(7):
        g = ed_IZm(g, g)
        e = ed_IZm(e, g)
    return e & 0xFF


def ed_IZO(t: int, width: int, mul: int) -> int:
    m = _width_mask(width)
    n = int(mul) & 0xFF
    if n == 0:
        raise ValueError("gf8_mul multiplier cannot be 0")
    d = int(t) & m
    h = 0
    for shift in range(0, width, 8):
        h |= ed_IZm(d & 0xFF, n) << shift
        d >>= 8
    return h & m


def inv_IZO(c: int, width: int, mul: int) -> int:
    return ed_IZO(c, width, ed_IZB(int(mul) & 0xFF))


def ed_IZw(t: int, width: int, mul: int, add: int) -> int:
    m = _width_mask(width)
    r = int(mul) & 0xFF
    if r == 0:
        raise ValueError("gf8_inv multiplier cannot be 0")
    d = int(add) & 0xFF
    e = int(t) & m
    c = 0
    for shift in range(0, width, 8):
        v = shift // 8
        p = ed_IZB(e & 0xFF)
        byte_out = ((91 * v) & 0xFF) ^ d ^ ed_IZm(p, r)
        c |= (byte_out & 0xFF) << shift
        e >>= 8
    return c & m


def inv_IZw(c: int, width: int, mul: int, add: int) -> int:
    m = _width_mask(width)
    r = int(mul) & 0xFF
    inv_r = ed_IZB(r)
    d = int(add) & 0xFF
    val = int(c) & m
    out = 0
    for shift in range(0, width, 8):
        v = shift // 8
        b_out = (val >> shift) & 0xFF
        mp = b_out ^ ((91 * v) & 0xFF) ^ d
        p = ed_IZm(mp, inv_r)
        b_in = ed_IZB(p)
        out |= b_in << shift
    return out & m


def ed_IZW(t: int, mask: int) -> int:
    e = int(t) & mask
    for _ in range(5):
        e = (e * ((2 - (int(t) * e)) & 0xFFFFFFFF)) & mask
    return e & 0xFFFFFFFF


def ed_IZP(t: int, width: int, mul: int) -> int:
    m = _width_mask(width)
    r = int(t) & m
    if r == 0:
        return 0
    d = 0
    while not ((r >> d) & 1):
        d += 1
    I = r >> d
    h = ed_IZW(I, m)
    return (((h * (int(mul) & m)) & m) << d) & m


def inv_IZP(c: int, width: int, mul: int) -> int:
    m = _width_mask(width)
    c = int(c) & m
    if c == 0:
        return 0
    if (int(mul) & 1) == 0:
        raise ValueError(f"Non-odd mul in IZP inverse not uniquely invertible: {mul}")
    d = 0
    while not ((c >> d) & 1):
        d += 1
    rem_w = width - d
    rem_mod = 1 << rem_w
    rem_mask = rem_mod - 1
    h = ((c >> d) * pow(int(mul) & rem_mask, -1, rem_mod)) & rem_mask
    I = pow(h, -1, rem_mod)
    return ((I << d) & m)


def ed_IZr(t: int, width: int, c: int, i: int) -> int:
    m = _width_mask(width)
    r = width // 2
    d = (1 << r) - 1
    I = int(t) & m
    lo = I & d
    cc = int(c) & d
    ii = int(i) & d
    v = ((I >> r) + cc * lo) & d
    out_lo = (ii * v + lo) & d
    return ((v << r) | out_lo) & m


def inv_IZr(out: int, width: int, c: int, i: int) -> int:
    m = _width_mask(width)
    r = width // 2
    d = (1 << r) - 1
    out = int(out) & m
    v = (out >> r) & d
    out_lo = out & d
    cc = int(c) & d
    ii = int(i) & d
    lo = (out_lo - ii * v) & d
    hi = (v - cc * lo) & d
    return ((hi << r) | lo) & m


def ed_IZd(t: int, width: int, e: int, g: int) -> int:
    m = _width_mask(width)
    n = width // 4
    r = int(t) & m
    eu = int(e) & 0xFFFFFFFF
    gu = int(g) & 0xFFFFFFFF
    out = 0
    carry = 0
    for h in range(n):
        mult = ((h * eu + gu) % 8) * 2 + 1
        nib = (r >> (h << 2)) & 15
        c = nib * mult + carry
        out |= (c & 15) << (h << 2)
        carry = c >> 4
    return out & m


def inv_IZd(out: int, width: int, e: int, g: int) -> int:
    m = _width_mask(width)
    n = width // 4
    val = int(out) & m
    eu = int(e) & 0xFFFFFFFF
    gu = int(g) & 0xFFFFFFFF
    res = 0
    carry = 0
    for h in range(n):
        mult = ((h * eu + gu) % 8) * 2 + 1
        out_nib = (val >> (h << 2)) & 15
        nib = ((out_nib - carry) * pow(mult, -1, 16)) & 15
        res |= nib << (h << 2)
        carry = (nib * mult + carry) >> 4
    return res & m


def ed_IZN(t: int, width: int, e: int, g: int) -> int:
    m = _width_mask(width)
    f = int(t) & m
    wgt = f.bit_count()
    rot = (((int(e) & 0xFFFFFFFF) * wgt + (int(g) & 0xFFFFFFFF)) & 0xFFFFFFFF) % width
    if rot == 0:
        return f
    return ((f << rot) | (f >> (width - rot))) & m


def inv_IZN(out: int, width: int, e: int, g: int) -> int:
    m = _width_mask(width)
    f = int(out) & m
    wgt = f.bit_count()
    rot = (((int(e) & 0xFFFFFFFF) * wgt + (int(g) & 0xFFFFFFFF)) & 0xFFFFFFFF) % width
    if rot == 0:
        return f
    return ((f >> rot) | (f << (width - rot))) & m


def ed_IZL(t: int, width: int, e: int, g: int, n: int, f: int, I: int, h: int, c: int) -> int:
    m = _width_mask(width)
    def rolw(v: int, r: int) -> int:
        r %= width
        return ((v << r) | (v >> (width - r))) & m if r else (v & m)
    p = int(t) & m
    p = ((p ^ (p >> h)) * (int(e) & 0xFFFFFFFF)) & m
    p = (rolw(p, f) + (int(g) & 0xFFFFFFFF)) & m
    p = ((p ^ (p >> c)) * (int(n) & 0xFFFFFFFF)) & m
    return rolw(p, I)


def _undo_xor_rshift(val: int, shift: int, width: int) -> int:
    m = _width_mask(width)
    x = val & m
    if shift <= 0:
        return x
    s = shift
    while s < width:
        x ^= x >> s
        s <<= 1
    return x & m


def inv_IZL(out: int, width: int, e: int, g: int, n: int, f: int, I: int, h: int, c: int) -> int:
    m = _width_mask(width)
    mod = 1 << width
    def rorw(v: int, r: int) -> int:
        r %= width
        return ((v >> r) | (v << (width - r))) & m if r else (v & m)
    p = rorw(int(out) & m, I)
    p = (p * pow(int(n) & m, -1, mod)) & m
    p = _undo_xor_rshift(p, c, width)
    p = (p - (int(g) & 0xFFFFFFFF)) & m
    p = rorw(p, f)
    p = (p * pow(int(e) & m, -1, mod)) & m
    p = _undo_xor_rshift(p, h, width)
    return p


def _iz_masks(width: int, e: int, n: int) -> list[int]:
    d = width.bit_length() - 1
    # Note Math.imul(n >>> 0, 0x9e3779b1)
    nn = int(n) & 0xFFFFFFFF
    ee = int(e) & 0xFFFFFFFF
    h = (ee ^ ((nn * 0x9E3779B1) & 0xFFFFFFFF) | 1) & 0xFFFFFFFF
    masks = []
    for _ in range(d):
        y = h & 0xFFFFFFFF
        y = ((y << 13) ^ y) & 0xFFFFFFFF
        y = (y ^ (y >> 17)) & 0xFFFFFFFF
        y = ((y << 5) ^ y) & 0xFFFFFFFF
        h = y
        masks.append(h)
    return masks


def ed_IZz(t: int, width: int, e: int, n: int) -> int:
    m = _width_mask(width)
    masks = _iz_masks(width, e, n)
    d = len(masks)
    c = int(t) & m
    for i in range(d):
        v = 1 << i
        P = masks[i]
        j = c
        for K in range(0, width, v << 1):
            for x in range(v):
                if (P >> ((K >> 1) + x)) & 1:
                    H = K + x
                    B = H + v
                    if ((c >> H) & 1) != ((c >> B) & 1):
                        j ^= (1 << H) | (1 << B)
        c = j
    return c & m


def inv_IZz(out: int, width: int, e: int, n: int) -> int:
    m = _width_mask(width)
    masks = _iz_masks(width, e, n)
    d = len(masks)
    c = int(out) & m
    for i in range(d - 1, -1, -1):
        v = 1 << i
        P = masks[i]
        j = c
        for K in range(0, width, v << 1):
            for x in range(v):
                if (P >> ((K >> 1) + x)) & 1:
                    H = K + x
                    B = H + v
                    if ((c >> H) & 1) != ((c >> B) & 1):
                        j ^= (1 << H) | (1 << B)
        c = j
    return c & m


def ed_IZY(t: int, width: int) -> int:
    m = _width_mask(width)
    f = _to_signed(int(t), width)
    return ((f << 1) ^ (f >> (width - 1))) & m


def inv_IZY(out: int, width: int, signed: bool = False) -> int:
    m = _width_mask(width)
    u = int(out) & m
    val = (u >> 1) ^ -(u & 1)
    return val if signed else (val & m)


# ---------------------------------------------------------------------------
# Envelope, x-sap-ri, Key Schedule (eA.IKl), and FlatBuffer Pack/Unpack
# ---------------------------------------------------------------------------

def parse_sap_ri(ri_hex: str) -> dict[str, Any]:
    raw = bytes.fromhex(ri_hex)
    if len(raw) != 26:
        raise ValueError(f"Expected 26-byte x-sap-ri, got {len(raw)}")
    return {
        "raw": raw,
        "ts": struct.unpack_from("<I", raw, 0)[0],
        "ijq": raw[4],
        "version_nibble": (raw[11] >> 4) & 0xF,
        "magic_b12": raw[12],
        "magic_b13": raw[13],
    }


def make_sap_ri(
    ts: int | None = None,
    rand_bytes: bytes | None = None,
    il2: int = IL2_2_65_40,
    il3: int = IL3_2_65_40,
) -> tuple[str, bytes]:
    if ts is None:
        ts = int(time.time())
    if rand_bytes is None:
        rand_bytes = os.urandom(22)
    if len(rand_bytes) != 22:
        raise ValueError("rand_bytes must be 22 bytes")
    buf = bytearray(26)
    struct.pack_into("<I", buf, 0, ts & 0xFFFFFFFF)
    buf[4:26] = rand_bytes
    buf[11] = (buf[11] & 0x0F) | ((il2 & 0x0F) << 4)
    buf[12] = 35
    buf[13] = il3 & 0xFF
    return buf.hex(), bytes(buf)


def unpack_sap_sec_envelope(sec_b64: str, ijq: int, expected_magic: int = MAGIC_2_65_40) -> bytes:
    """Decode x-sap-sec -> un-XOR Ijq -> verify xxh32 & magic -> return outer payload."""
    raw = ijw_b64decode(sec_b64)
    unxored = bytes(b ^ (ijq & 0xFF) for b in raw)
    if len(unxored) < 10:
        raise ValueError(f"Envelope too short: {len(unxored)}")
    csum, magic, plen = struct.unpack_from("<IIH", unxored, 0)
    calc_csum = xxh32(unxored[4:], 0)
    if csum != calc_csum:
        raise ValueError(f"xxh32 mismatch: got 0x{csum:08x}, expected 0x{calc_csum:08x}")
    if magic != expected_magic:
        raise ValueError(f"magic mismatch: got 0x{magic:08x}, expected 0x{expected_magic:08x}")
    if 10 + plen != len(unxored):
        raise ValueError(f"payload length mismatch: header={plen}, actual={len(unxored) - 10}")
    return unxored[10:]


def pack_sap_sec_envelope(payload: bytes, ijq: int, magic: int = MAGIC_2_65_40) -> str:
    buf = bytearray(10 + len(payload))
    struct.pack_into("<IH", buf, 4, magic & 0xFFFFFFFF, len(payload) & 0xFFFF)
    buf[10:] = payload
    csum = xxh32(bytes(buf[4:]), 0)
    struct.pack_into("<I", buf, 0, csum)
    xored = bytes(b ^ (ijq & 0xFF) for b in buf)
    return ijw_b64encode(xored)


def derive_ikl_keys(
    ts: int,
    iup: bytes,
    r_b1_8: bytes | None = None,
    itu: bytes = ITU_DEFAULT_2_65_40,
    magic: int = MAGIC_2_65_40,
) -> dict[str, Any]:
    """Mirror eA.IKl (83070..84220) when IZK is generated or provided."""
    if len(iup) != 8:
        raise ValueError("IUP must be 8 bytes")
    if r_b1_8 is None:
        rb = bytearray(os.urandom(4))
        for k in range(4):
            if rb[k] == 0:
                rb[k] = (1 + k + (magic % 240)) & 0xFF
        r_b1_8 = bytes(rb)
    else:
        rb = bytearray(r_b1_8)
        for k in range(4):
            if rb[k] == 0:
                rb[k] = (1 + k + (magic % 240)) & 0xFF
        r_b1_8 = bytes(rb)

    ts_bytes = struct.pack("<I", ts & 0xFFFFFFFF)
    r_b1_7 = bytes(ts_bytes[k] ^ r_b1_8[k] for k in range(4))
    izk = bytearray(8)
    even_flag = (magic % 2) == 0
    for k in range(4):
        if even_flag:
            izk[2 * k] = r_b1_8[k]
            izk[2 * k + 1] = r_b1_7[k]
        else:
            izk[2 * k] = r_b1_7[k]
            izk[2 * k + 1] = r_b1_8[k]
    izk_bytes = bytes(izk)
    return make_key_schedule(izk_bytes, iup, itu=itu, magic=magic, ts_expected=ts)


def make_key_schedule(
    izk: bytes,
    iup: bytes,
    itu: bytes = ITU_DEFAULT_2_65_40,
    magic: int = MAGIC_2_65_40,
    ts_expected: int | None = None,
) -> dict[str, Any]:
    if len(izk) != 8 or len(iup) != 8:
        raise ValueError("IZK and IUP must be 8 bytes each")
    even_flag = (magic % 2) == 0
    iti = iup if even_flag else izk
    it7_src = izk if even_flag else iup
    it5_src = iup if even_flag else izk

    it7 = struct.unpack_from("<I", it7_src, 0)[0]
    it9 = struct.unpack_from("<H", it7_src, 0)[0]
    it5 = it5_src[0]

    # Recover embedded ts inside IZK: even_flag -> even=r8, odd=r7; ts = r7 ^ r8
    ts_rec_bytes = bytes(izk[2 * k] ^ izk[2 * k + 1] for k in range(4))
    ts_rec = struct.unpack_from("<I", ts_rec_bytes, 0)[0]
    if ts_expected is not None and ts_rec != (ts_expected & 0xFFFFFFFF):
        raise ValueError(f"IZK ts mismatch: {ts_rec} != {ts_expected}")

    salsa_key = izk + itu[16:32] + iup
    salsa_nonce = itu[0:8]

    return {
        "ITU": itu,
        "IUP": iup,
        "IKu": iup[4:8],
        "IZK": izk,
        "ITI": iti,
        "IT7": it7,
        "IT9": it9,
        "IT5": it5,
        "ts_izk": ts_rec,
        "salsa_key": salsa_key,
        "salsa_nonce": salsa_nonce,
    }


# ---------------------------------------------------------------------------
# FlatBuffer Outer / Sub2 / Sub1 Unpackers & Packers
# ---------------------------------------------------------------------------

def unpack_outer_flatbuffer(payload: bytes, spec: dict[str, Any]) -> tuple[list[bytes], int]:
    slot_cnt = struct.unpack_from("<H", payload, 0)[0] ^ spec["outer_count_xor"]
    table_off = struct.unpack_from("<H", payload, 2)[0] ^ spec["outer_table_off_xor"]
    masks = spec["outer_slot_masks"]
    if slot_cnt != len(masks):
        raise ValueError(f"Outer slot count {slot_cnt} != {len(masks)}")
    slots: list[bytes] = []
    for i, m in enumerate(masks):
        ln_m, end_m = struct.unpack_from("<HH", payload, table_off + 4 * i)
        ln = ln_m ^ m
        end = end_m ^ m
        off = end - ln + 1
        if off < 4 or off + ln > table_off:
            raise ValueError(f"Outer slot {i} bounds bad: off={off} ln={ln} table_off={table_off}")
        slots.append(payload[off : off + ln])
    return slots, table_off


def pack_outer_flatbuffer(slots: list[bytes], spec: dict[str, Any]) -> bytes:
    masks = spec["outer_slot_masks"]
    if len(slots) != len(masks):
        raise ValueError(f"Expected {len(masks)} outer slots, got {len(slots)}")
    offs = []
    lens = []
    body = bytearray()
    pos = 4
    for s in slots:
        offs.append(pos)
        lens.append(len(s))
        body.extend(s)
        pos += len(s)
    table_off = pos
    out = bytearray(table_off + 4 * len(masks))
    struct.pack_into("<HH", out, 0, len(masks) ^ spec["outer_count_xor"], table_off ^ spec["outer_table_off_xor"])
    out[4:table_off] = body
    for i, m in enumerate(masks):
        ln = lens[i]
        off = offs[i]
        struct.pack_into("<HH", out, table_off + 4 * i, (ln ^ m) & 0xFFFF, ((off + ln - 1) ^ m) & 0xFFFF)
    return bytes(out)


def unpack_sub2_flatbuffer(plain: bytes, spec: dict[str, Any]) -> list[bytes]:
    cnt = struct.unpack_from(">H", plain, 0)[0] ^ spec["sub2_count_xor"]
    entries = spec["sub2_dir"]
    if cnt != len(entries):
        raise ValueError(f"Sub2 slot count {cnt} != {len(entries)}")
    slots: list[bytes] = []
    for i, ent in enumerate(entries):
        base = 2 + 7 * i
        off = struct.unpack_from("<H" if ent["off_le"] else ">H", plain, base)[0]
        tag = plain[base + 2]
        chk = struct.unpack_from("<H", plain, base + 3)[0]
        ln = struct.unpack_from(">H", plain, base + 5)[0]
        if tag != ent["tag_byte"]:
            raise ValueError(f"Sub2[{i}] tag byte {tag} != {ent['tag_byte']}")
        expected_chk = (off ^ ln) ^ ent["xor_mask"]
        if chk != expected_chk:
            raise ValueError(f"Sub2[{i}] dir chk {chk} != {expected_chk} (off={off}, ln={ln})")
        if off < 2 + 7 * cnt or off + ln > len(plain):
            raise ValueError(f"Sub2[{i}] bounds bad: off={off} ln={ln} len={len(plain)}")
        slots.append(plain[off : off + ln])
    return slots


def pack_sub2_flatbuffer(slots: list[bytes], spec: dict[str, Any]) -> bytes:
    entries = spec["sub2_dir"]
    if len(slots) != len(entries):
        raise ValueError(f"Expected {len(entries)} sub2 slots, got {len(slots)}")
    pos = 2 + 7 * len(entries)
    offs = []
    lens = []
    body = bytearray()
    for s in slots:
        offs.append(pos)
        lens.append(len(s))
        body.extend(s)
        pos += len(s)
    out = bytearray(pos)
    struct.pack_into(">H", out, 0, len(entries) ^ spec["sub2_count_xor"])
    out[2 + 7 * len(entries) :] = body
    for i, ent in enumerate(entries):
        base = 2 + 7 * i
        off = offs[i]
        ln = lens[i]
        struct.pack_into("<H" if ent["off_le"] else ">H", out, base, off & 0xFFFF)
        out[base + 2] = ent["tag_byte"] & 0xFF
        struct.pack_into("<H", out, base + 3, ((off ^ ln) ^ ent["xor_mask"]) & 0xFFFF)
        struct.pack_into(">H", out, base + 5, ln & 0xFFFF)
    return bytes(out)


def unpack_sub1_backward(plain: bytes, spec: dict[str, Any]) -> list[dict[str, Any]]:
    """Decode Sub1 backward-packed byte stream strictly mirroring eA r_B1_398."""
    cursor = len(plain)
    queue: list[tuple[int, int, str]] = []  # (len_val, len_xor, getter)
    results: list[dict[str, Any]] = []
    for step in spec["sub1_steps"]:
        kind = step["kind"]
        if kind == "scalar":
            sz = step["size"]
            cursor -= sz
            if cursor < 0:
                raise ValueError(f"Sub1 scalar underflow at {step['getter']}")
            results.append({
                "idx": len(results),
                "kind": "scalar",
                "size": sz,
                "le": step["le"],
                "raw": plain[cursor : cursor + sz],
                "step": step,
            })
        elif kind == "len_queue":
            cursor -= 2
            if cursor < 0:
                raise ValueError(f"Sub1 len underflow at {step['getter']}")
            raw_len = struct.unpack_from("<H" if step["le"] else ">H", plain, cursor)[0]
            str_len = raw_len ^ step["len_xor"]
            queue.append((str_len, step["len_xor"], step["getter"]))
            # placeholder keeps exact call order if desired, or we attach string at flush
            results.append({
                "idx": len(results),
                "kind": "string_queued",
                "size": str_len,
                "le": step["le"],
                "raw": None,  # filled on flush
                "step": step,
            })
        elif kind == "flush":
            for q_len, _, q_getter in queue:
                cursor -= q_len
                if cursor < 0:
                    raise ValueError(f"Sub1 string underflow at {q_getter} (len={q_len})")
                chunk = plain[cursor : cursor + q_len]
                # Find matching pending entry
                matched = False
                for r in results:
                    if r["kind"] == "string_queued" and r["raw"] is None and r["step"]["getter"] == q_getter:
                        r["raw"] = chunk
                        matched = True
                        break
                if not matched:
                    raise RuntimeError(f"Unmatched Sub1 queue item {q_getter}")
            queue.clear()
        else:
            raise ValueError(f"Unknown sub1 step kind: {kind}")
    if cursor != 0 or queue:
        raise ValueError(f"Sub1 unpack did not consume cleanly: remaining={cursor}, queue={len(queue)}")
    return results


def pack_sub1_backward(field_bytes: dict[str, bytes], spec: dict[str, Any]) -> bytes:
    """Pack Sub1 backward stream given raw masked bytes per step key (`getter` or `step_idx`)."""
    buf = bytearray(6454)
    cursor = len(buf)
    queue: list[bytes] = []
    for step in spec["sub1_steps"]:
        kind = step["kind"]
        if kind == "scalar":
            raw = field_bytes[step["key"]]
            if len(raw) != step["size"]:
                raise ValueError(f"Sub1 {step['key']} expected {step['size']}B, got {len(raw)}B")
            cursor -= step["size"]
            buf[cursor : cursor + step["size"]] = raw
        elif kind == "len_queue":
            raw = field_bytes[step["key"]]
            cursor -= 2
            struct.pack_into(
                "<H" if step["le"] else ">H",
                buf,
                cursor,
                (len(raw) ^ step["len_xor"]) & 0xFFFF,
            )
            queue.append(raw)
        elif kind == "flush":
            for raw in queue:
                cursor -= len(raw)
                buf[cursor : cursor + len(raw)] = raw
            queue.clear()
        else:
            raise ValueError(f"Unknown sub1 step kind: {kind}")
    return bytes(buf[cursor:])


# ---------------------------------------------------------------------------
# LEB128 Unsigned Varint Stream (O_85 / tD) & 28-byte _sapid Cookie Helpers
# ---------------------------------------------------------------------------

def encode_leb128_u(val: int) -> bytes:
    v = int(val)
    if v < 0:
        v &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def encode_leb128_stream(vals: list[int]) -> bytes:
    return b"".join(encode_leb128_u(v) for v in vals)


def decode_leb128_stream(data: bytes) -> list[int]:
    vals: list[int] = []
    i = 0
    n = len(data)
    while i < n:
        v = 0
        s = 0
        while True:
            b = data[i]
            i += 1
            v |= (b & 0x7F) << s
            if not (b & 0x80):
                break
            s += 7
        vals.append(v)
    return vals


def parse_sapid(sapid_hex: str) -> str:
    """Validate 56-char _sapid cookie & extract lowercase UUIDv4 string."""
    raw = bytes.fromhex(sapid_hex.strip())
    if len(raw) != 28:
        raise ValueError(f"Expected 28-byte _sapid, got {len(raw)} bytes")
    key4 = raw[:4]
    plain = iug_xor(raw[4:], key4)
    crc_calc = xxh32(plain, 0)
    if struct.pack("<I", crc_calc) != key4:
        raise ValueError("_sapid xxh32 checksum mismatch")
    u16 = plain[8:24]
    return f"{u16[0:4].hex()}-{u16[4:6].hex()}-{u16[6:8].hex()}-{u16[8:10].hex()}-{u16[10:16].hex()}"


def generate_sapid(
    uid_str: str | None = None,
    ts_sec: float | None = None,
    ua_plus_webgl_hash: int | None = None,
) -> tuple[str, str]:
    """Generate a valid (uuid_str, sapid_hex) pair identically to eF (32492..33383)."""
    if not uid_str:
        uid_obj = _uuid_mod.uuid4()
        uid_str = str(uid_obj)
    else:
        uid_obj = _uuid_mod.UUID(uid_str)
    if ts_sec is None:
        ts_sec = time.time()
    if ua_plus_webgl_hash is None:
        ua_plus_webgl_hash = xxh32(b"", 0)  # 0x02cc5d05
    buf = bytearray(28)
    struct.pack_into("<I", buf, 4, int(ts_sec) & 0xFFFFFFFF)
    struct.pack_into("<I", buf, 8, ua_plus_webgl_hash & 0xFFFFFFFF)
    buf[12:28] = uid_obj.bytes
    crc = xxh32(bytes(buf[4:]), 0)
    key4 = struct.pack("<I", crc)
    buf[0:4] = key4
    buf[4:28] = iug_xor(bytes(buf[4:28]), key4)
    return uid_str, buf.hex()

# ====== nonptcha_2_64_102 ======

# Exact protected pathname tables (_, Z, D) from sfu-latest
NONPTCHA_PROTECTED_PATHS: frozenset[str] = frozenset({
    # Item (_)
    "/api/v2/item/get",
    "/api/v4/item/get",
    "/api/v4/pdp/get",
    "/api/v4/pdp/get_pc",
    "/api/v4/pdp/get_rw",
    # Search (Z)
    "/api/v4/search/search_facet",
    "/api/v4/search/search_items",
    "/api/v4/search/search_page_common",
    "/api/v4/search/get_ymal_items",
    "/api/v4/search/search_filter_config",
    "/api/v4/search/search_mart_items",
    "/api/v4/search/search_user",
    # Shop (D)
    "/api/v4/shop/get_shop_detail",
    "/api/v4/shop/get_categories",
    "/api/v4/shop/get_shop_tab",
    "/api/v4/shop/rcmd_items",
    "/api/v4/shop/get_shop_base",
    "/api/v4/shop/get_shop_seo",
    "/api/v4/shop/get_products_tab_data",
    "/api/v4/shop/get_membership_data",
    "/api/v4/shop/get_campaign_preview",
    "/api/v4/shop/get_top_products",
    "/api/v4/shop/get_shop_seller_show",
    "/api/v4/shop/get_shop_seller_info",
    "/api/v4/shop/is_show",
    "/api/v4/shop/get_shop_by_user",
    "/api/v4/shop/get_follow_prize_campaign",
    "/api/v4/shop/get_shop_base_preview",
    "/api/v4/shop/search_items",
    "/api/v4/shop/get_shop_core_info",
    "/api/v4/shop/get_popup_data",
    "/api/v4/shop/get_campaign_tab_data",
    "/api/v4/shop/block_user",
    "/api/v4/shop/get_scp_list",
    "/api/v4/shop/get_shop_tab_preview",
    "/api/v4/shop/unfollow",
    "/api/v4/shop/follow",
})

OPERATION_MAP = {"view": 1, "auto_view": 2, "click": 3, "impression": 4, "other": 5}
TARGET_TYPE_MAP = {
    "item": 1, "shop": 2, "voucher": 3, "banner": 4, "category": 5,
    "skinny_banner": 6, "cluster": 7, "tab": 8, "other": 9,
}


def is_nonptcha_route(url: str) -> bool:
    """Return True iff the URL pathname triggers `d-nonptcha-sync` in sfu-latest."""
    path = urlparse(url).path.rstrip("/") or "/"
    return path in NONPTCHA_PROTECTED_PATHS


def generate_af_ac_enc_dat(rand8: bytes | None = None) -> str:
    """Equivalent to `L()` in sfu-latest: 8 random bytes as 16 lowercase hex chars."""
    b = rand8 if rand8 is not None else os.urandom(8)
    if len(b) != 8:
        raise ValueError("af-ac-enc-dat requires exactly 8 bytes")
    return b.hex()


@dataclass
class TrackEvent:
    """Represents `class og` (34 bytes BE)."""
    operation: int
    timestamp_offset: int
    civid: str = ""
    page_type: str = ""
    page_section: str = ""
    target_type: int = 0
    last_civ_id: str = ""
    item_id: int = 0
    shop_id: int = 0

    def serialize(self, civid_list: list[str]) -> bytes:
        buf = bytearray(34)
        buf[0] = self.operation & 0xFF
        struct.pack_into(">I", buf, 1, self.timestamp_offset & 0xFFFFFFFF)
        c_idx = civid_list.index(self.civid) if self.civid in civid_list else 255
        buf[5] = c_idx & 0xFF
        for i, ch in enumerate(self.page_type[:5]):
            buf[6 + i] = ord(ch) & 0xFF
        for i, ch in enumerate(self.page_section[:5]):
            buf[11 + i] = ord(ch) & 0xFF
        buf[16] = self.target_type & 0xFF
        lc_idx = civid_list.index(self.last_civ_id) if self.last_civ_id in civid_list else 255
        buf[17] = lc_idx & 0xFF
        item_hi, item_lo = divmod(int(self.item_id), 1_000_000_000)
        shop_hi, shop_lo = divmod(int(self.shop_id), 1_000_000_000)
        struct.pack_into(">4I", buf, 18, item_hi & 0xFFFFFFFF, item_lo & 0xFFFFFFFF, shop_hi & 0xFFFFFFFF, shop_lo & 0xFFFFFFFF)
        return bytes(buf)


@dataclass
class PointerEvent:
    """Represents `class oY` (8 bytes BE): mousemove/click/touchmove/touchend."""
    x: int
    y: int
    timestamp: int

    def serialize(self) -> bytes:
        return struct.pack(">HHI", int(self.x) & 0xFFFF, int(self.y) & 0xFFFF, int(self.timestamp) & 0xFFFFFFFF)


@dataclass
class KeyEvent:
    """Represents `class od` (6 bytes BE): keydown."""
    key_code: int
    timestamp: int

    def serialize(self) -> bytes:
        return struct.pack(">HI", int(self.key_code) & 0xFFFF, int(self.timestamp) & 0xFFFFFFFF)


def rle_compress_b64(b64_str: str) -> str:
    """Exact mirror of sfu-latest RLE: collapse runs >= 5 into `'A|<count>|'`."""
    if not b64_str:
        return ""
    out: list[str] = []
    run = 1
    n = len(b64_str)
    for i in range(n):
        ch = b64_str[i]
        if i + 1 < n and ch == b64_str[i + 1]:
            run += 1
        else:
            if run >= 5:
                out.append(f"A|{run}|")
            else:
                out.append(ch * run)
            run = 1
    return "".join(out)


def rle_expand_b64(sync_str: str) -> str:
    """Expand `'A|<count>|'` back into standard Base64."""
    return re.sub(r"A\|(\d+)\|", lambda m: "A" * int(m.group(1)), sync_str)


def encode_nonptcha_sync(
    time_origin_ms: int,
    perf_now_ms: int,
    nonce: bytes | None = None,
    events: list[TrackEvent] | None = None,
    click_events: list[TrackEvent] | None = None,
    orbits: list[PointerEvent] | None = None,
    keys: list[KeyEvent] | None = None,
) -> str:
    """Exact pure-Python implementation of `oR()` in `sfu-latest`."""
    to = int(time_origin_ms)
    if to < 10_000_000_000:
        to *= 1000
    ts_hi = to // 1_000_000_000
    ts_lo = to % 1_000_000_000

    ev_list = list(events or [])
    cev_list = list(click_events or [])
    orb_list = list(orbits or [])
    key_list = list(keys or [])

    civid_list: list[str] = []
    for ev in ev_list + cev_list:
        if ev.civid and ev.civid not in civid_list:
            civid_list.append(ev.civid)
        if ev.last_civ_id and ev.last_civ_id not in civid_list:
            civid_list.append(ev.last_civ_id)

    cividmap_bytes = "".join(civid_list).encode("latin-1")
    nv = nonce if nonce is not None else os.urandom(8)
    if len(nv) != 8:
        raise ValueError("nonce must be 8 bytes")

    buf = bytearray()
    buf.extend(struct.pack(">IIBBB", ts_hi & 0xFFFFFFFF, ts_lo & 0xFFFFFFFF, len(civid_list) & 0xFF, (len(ev_list) + len(cev_list)) & 0xFF, len(orb_list) & 0xFF))
    buf.extend(cividmap_bytes)
    buf.extend(struct.pack(">I", int(perf_now_ms) & 0xFFFFFFFF))
    buf.extend(nv)

    for ev in ev_list:
        buf.extend(ev.serialize(civid_list))
    for ev in cev_list:
        buf.extend(ev.serialize(civid_list))
    for orb in orb_list:
        buf.extend(orb.serialize())
    for k in key_list:
        buf.extend(k.serialize())

    b64 = base64.b64encode(bytes(buf)).decode("ascii")
    return rle_compress_b64(b64)


def decode_nonptcha_sync(sync_str: str) -> dict:
    """Decode `d-nonptcha-sync` header back to exact fields & event lists."""
    b64 = rle_expand_b64(sync_str)
    raw = base64.b64decode(b64)
    if len(raw) < 23:
        raise ValueError(f"Decoded d-nonptcha-sync too short: {len(raw)} bytes")

    ts_hi, ts_lo, civid_cnt, ev_len, orb_len = struct.unpack_from(">IIBBB", raw, 0)
    time_origin_ms = ts_hi * 1_000_000_000 + ts_lo
    # Assume each civid entry is 32 hex chars if present (UUID without dashes)
    civid_bytes_len = civid_cnt * 32
    if len(raw) < 23 + civid_bytes_len + 34 * ev_len + 8 * orb_len:
        # Fallback: infer civid_bytes_len directly if keys == 0
        rem = len(raw) - (23 + 34 * ev_len + 8 * orb_len)
        civid_bytes_len = rem if rem >= 0 else 0
    cividmap = raw[11 : 11 + civid_bytes_len].decode("latin-1", errors="replace")
    perf_now_ms = struct.unpack_from(">I", raw, 11 + civid_bytes_len)[0]
    nonce = raw[15 + civid_bytes_len : 23 + civid_bytes_len]

    pos = 23 + civid_bytes_len
    events_raw = []
    for _ in range(ev_len):
        op, off, cidx = struct.unpack_from(">BIB", raw, pos)
        pt = raw[pos + 6 : pos + 11].rstrip(b"\x00").decode("latin-1", errors="replace")
        ps = raw[pos + 11 : pos + 16].rstrip(b"\x00").decode("latin-1", errors="replace")
        ttype, lcidx, i_hi, i_lo, s_hi, s_lo = struct.unpack_from(">BBIIII", raw, pos + 16)
        events_raw.append({
            "operation": op, "timestamp_offset": off,
            "civid_idx": cidx, "page_type": pt, "page_section": ps,
            "target_type": ttype, "last_civ_idx": lcidx,
            "item_id": i_hi * 1_000_000_000 + i_lo,
            "shop_id": s_hi * 1_000_000_000 + s_lo,
        })
        pos += 34

    orbits = []
    for _ in range(orb_len):
        x, y, pts = struct.unpack_from(">HHI", raw, pos)
        orbits.append(PointerEvent(x=x, y=y, timestamp=pts))
        pos += 8

    keys = []
    while pos + 6 <= len(raw):
        kc, kts = struct.unpack_from(">HI", raw, pos)
        keys.append(KeyEvent(key_code=kc, timestamp=kts))
        pos += 6

    return {
        "time_origin_ms": time_origin_ms,
        "civid_count": civid_cnt,
        "cividmap": cividmap,
        "perf_now_ms": perf_now_ms,
        "nonce": nonce,
        "events": events_raw,
        "orbits": orbits,
        "keys": keys,
        "raw_bytes": raw,
    }


class NonptchaSyncSession:
    """Stateful generator synchronized with browser `performance.timeOrigin` / `performance.now()`."""

    def __init__(self, time_origin_ms: int | None = None, simulate_pointer: bool = False):
        self.time_origin_ms = time_origin_ms if time_origin_ms is not None else int(time.time() * 1000) - random.randint(1500, 4500)
        self.simulate_pointer = simulate_pointer
        self.events_v: deque[TrackEvent] = deque(maxlen=20)
        self.events_h: deque[TrackEvent] = deque(maxlen=5)
        self.orbits: deque[PointerEvent] = deque(maxlen=21)
        self.keys: deque[KeyEvent] = deque(maxlen=5)

    def simulate_human_scroll_or_click(
        self,
        now_ms: int | None = None,
        viewport_w: int = 1905,
        viewport_h: int = 920,
        clicked: bool = True,
    ) -> None:
        t_ms = now_ms if now_ms is not None else int(time.time() * 1000)
        perf_ms = max(100, t_ms - self.time_origin_ms)
        base_x = random.randint(max(50, viewport_w // 6), max(100, (viewport_w * 5) // 6))
        base_y = random.randint(max(50, viewport_h // 6), max(100, (viewport_h * 5) // 6))
        steps = random.randint(2, 5)
        cur_t = max(10, perf_ms - random.randint(120, 600))
        for _ in range(steps):
            base_x = max(1, min(viewport_w - 1, base_x + random.randint(-45, 45)))
            base_y = max(1, min(viewport_h - 1, base_y + random.randint(-35, 35)))
            self.orbits.append(PointerEvent(base_x, base_y, cur_t))
            cur_t += random.randint(12, 48)
        if clicked:
            # Desktop click encodes clientX + 10000 (`oY(o.clientX + 1e4, o.clientY, E)`)
            self.orbits.append(PointerEvent(base_x + 10000, base_y, max(cur_t, perf_ms - random.randint(5, 40))))

    def build_headers(
        self,
        url: str,
        now_ms: int | None = None,
        force_nonptcha: bool = False,
        viewport_w: int = 1905,
        viewport_h: int = 920,
    ) -> dict[str, str]:
        """Return `af-ac-enc-dat` and (if protected route) `d-nonptcha-sync` headers."""
        t_ms = now_ms if now_ms is not None else int(time.time() * 1000)
        hdrs = {"af-ac-enc-dat": generate_af_ac_enc_dat()}
        if force_nonptcha or is_nonptcha_route(url):
            if self.simulate_pointer and (len(self.orbits) == 0 or random.random() < 0.7):
                self.simulate_human_scroll_or_click(t_ms, viewport_w=viewport_w, viewport_h=viewport_h)
            perf_ms = max(1, t_ms - self.time_origin_ms)
            hdrs["d-nonptcha-sync"] = encode_nonptcha_sync(
                time_origin_ms=self.time_origin_ms,
                perf_now_ms=perf_ms,
                events=list(self.events_v),
                click_events=list(self.events_h),
                orbits=list(self.orbits),
                keys=list(self.keys),
            )
        return hdrs

# ====== xsap_2_65_40_signer ======

# Trailing 47-entry timing salt table extracted verbatim from vm_bytecode_N.json[126393..126439]
VMP_J_TAIL_2_65_40 = [
    725, 163, 751, 527, 724, 382, 654, 272, 431, 642, 840, 567, 296, 463, 763, 803,
    459, 186, 700, 296, 847, 207, 544, 192, 401, 416, 777, 784, 333, 349, 459, 456,
    100, 293, 400, 149, 609, 549, 224, 637, 157, 379, 546, 728, 898, 306, 560,
]

# Exact execution order & relative VM tick deltas (V - V_e$) observed in clean Chrome captures (slot 7..8 Ik3 stays unset)
_VMP_REL_SCHEDULE = [
    (25, 0, 0.20),
    (45, 216, 0.35),
    (35, 2190, 0.65),
    (3, 2314, 0.72),
    (5, 2594, 0.82),
    (41, 2609, 0.84),
    (9, 2614, 0.84),
    (27, 2619, 0.85),
    (15, 2945, 0.90),
    (37, 2950, 0.91),
    (13, 2955, 0.91),
    (21, 3080, 0.98),
    (19, 3084, 0.99),
    (31, 3086, 0.99),
    (33, 3135, 1.00),
    (43, 3137, 1.00),
    (17, 3138, 1.00),
    (39, 3142, 1.00),
    (1, 3144, 1.00),
    (23, 3146, 1.00),
    (29, 3147, 1.00),
    (11, 3148, 1.00),
]

# Clean SAP fetch wrapper prefix when Ijh() owns window.fetch (zero ruyitrace eval artifacts)
CLEAN_SAP_FETCH_PREFIX = "function(i,v){try{t9[50]++,ep."
CLEAN_NATIVE_FETCH_PREFIX = "function fetch() { [native cod"


@dataclass
class BrowserProfile:
    """Browser hardware, DOM, WebGL and localization profile."""

    screen_width: int = 1920
    screen_height: int = 1080
    avail_width: int = 1920
    avail_height: int = 1040
    outer_width: int = 1920
    outer_height: int = 1040
    inner_width: int = 1905
    inner_height: int = 920
    screen_left: int = 0
    screen_top: int = 0
    color_depth: int = 24
    pixel_depth: int = 24
    device_pixel_ratio: int = 1
    hardware_concurrency: int = 16
    max_touch_points: int = 0
    js_heap_size_limit: int = 4294705152
    platform: str = "Win32"
    webgl_renderer: str = (
        "ANGLE (Intel, Intel(R) Arc(TM) A750 Graphics Direct3D11 vs_5_0 ps_5_0), or similar"
    )
    webgl_vendor: str = "Google Inc. (Intel)"
    audio_can_play_mask: int = 1633
    voices_cnt: int = 22
    brands_len: int = 3
    ua_he_mask: int = 2  # Chrome desktop getHighEntropyValues: only model=="" bit1 set
    s2_46_env_mask: int = 61  # 1|4|8|16|32 (chrome + runtime + Google voice + mp4 + userAgentData)
    resolved_voices_cnt: int | None = None
    resolved_s2_46_env_mask: int | None = None
    resolved_ua_he_mask: int | None = None
    browser_engine_flags: int = 0  # 0=Chrome, 1=InstallTrigger (FF), 2=Safari
    locale_code: str = "ID"
    language: str = "en-US"
    fetch_to_string_prefix: str = CLEAN_SAP_FETCH_PREFIX
    has_focus: bool = True
    visibility: str = "visible"  # "visible" | "hidden" | "other"
    title_non_empty: bool = True
    o45_flags: int | None = None
    cdp_console_hits: int = 0  # yy[51]: 0=clean Chrome (34953), 1=DevTools/CDP console probe hit (34954)
    o65_plugin_flags: int = 8  # bit3: application/x-google-chrome-pdf
    s1_90_ext_flags: int = 0
    s2_40_webdriver_flags: int = 0
    s2_52_ai_agent_flags: int = 0
    style_cnt: int = 86
    script_cnt: int = 75
    img_cnt: int = 90
    div_cnt: int = 850
    button_cnt: int = 25
    link_cnt: int = 12
    svg_cnt: int = 45
    qsa_search_cnt: int = 0
    win_keys_cnt: int = 330
    stack_lines: int = 40
    has_perf_nav_timing: bool = True
    has_focus_event_related: bool = True
    has_channel_splitter: bool = True


def _encode_field_bytes(val: Any, sp: dict[str, Any], ks: dict[str, Any]) -> bytes:
    method = sp.get("method")
    le = sp.get("le")
    xor = sp.get("xor")
    extra = sp.get("extra")

    if method == "IZg":
        v = int(val) & 0xFF
        if xor == "IT5":
            v ^= ks["IT5"]
        return bytes([v])
    if method == "IDN":
        v = int(val) & 0xFFFF
        if xor == "IT9":
            v ^= ks["IT9"]
        return struct.pack("<H" if le else ">H", v)
    if method == "IDL":
        v = int(val) & 0xFFFFFFFF
        if xor == "IT7":
            v ^= ks["IT7"]
        return struct.pack("<I" if le else ">I", v)
    if method == "IDz":
        if isinstance(val, dict) and "hex" in val:
            return bytes.fromhex(val["hex"])
        return struct.pack("<f" if le else ">f", float(val))

    if isinstance(val, str):
        raw_plain = val.encode("utf-8")
    elif isinstance(val, dict) and "hex" in val:
        raw_plain = bytes.fromhex(val["hex"])
    else:
        raw_plain = bytes(val)

    if extra == "IZ5(IZ7(IZ6(x,207),5),2799049922)+ITI":
        raw_plain = rc.ed_IZ5(rc.ed_IZ7(rc.ed_IZ6(raw_plain, 207), 5), 2799049922)
        return rc.iug_xor(raw_plain, ks["ITI"])
    if xor == "ITI":
        return rc.iug_xor(raw_plain, ks["ITI"])
    return raw_plain


class CanonicalEncoder26540:
    """Low-level binary serializer driven verbatim by canonical_encoder_spec_2_65_40.json."""

    def __init__(self, spec_path: str | Path = DEFAULT_SPEC_PATH):
        self.spec = _load_spec_cached(spec_path)
        self.magic: int = self.spec["magic"]
        self.alphabet: str = self.spec.get("cbase64_alphabet", rc.CBASE64_ALPHABET_2_65_40)
        self.itu: bytes = bytes.fromhex(self.spec["itu_hex"])
        self.il2: int = self.spec["il2"]
        self.il3: int = self.spec["il3"]
        self.s1_steps: list[dict[str, Any]] = [
            s for s in self.spec["sub1_steps"] if s["kind"] != "flush"
        ]

    def build_outer(
        self,
        outer_vals: dict[int, Any],
        sub1_vals: dict[str, Any],
        sub2_vals: dict[int, Any],
        iup: bytes,
        izk: bytes,
    ) -> bytes:
        ks = rc.make_key_schedule(izk, iup, itu=self.itu, magic=self.magic)

        s1_fields = {
            sp["key"]: _encode_field_bytes(sub1_vals[sp["key"]], sp, ks)
            for sp in self.s1_steps
        }
        s1_plain = rc.pack_sub1_backward(s1_fields, self.spec)
        s1_ct = rc.salsa20_encrypt(ks["salsa_key"], ks["salsa_nonce"], s1_plain)

        s2_raw = [
            _encode_field_bytes(sub2_vals[sp["idx"]], sp, ks)
            for sp in self.spec["sub2_slots"]
        ]
        s2_plain = rc.pack_sub2_flatbuffer(s2_raw, self.spec)
        s2_ct = rc.salsa20_encrypt(ks["salsa_key"], ks["salsa_nonce"], s2_plain)

        outer_raw: list[bytes] = []
        for sp in self.spec["outer_slots"]:
            idx = sp["idx"]
            if idx == 16:
                outer_raw.append(s1_ct)
            elif idx == 69:
                outer_raw.append(s2_ct)
            else:
                outer_raw.append(_encode_field_bytes(outer_vals[idx], sp, ks))
        return rc.pack_outer_flatbuffer(outer_raw, self.spec)

    def build_headers(
        self,
        ts_sec: int,
        ri_rand22: bytes | None,
        iup: bytes,
        izk: bytes,
        outer_vals: dict[int, Any],
        sub1_vals: dict[str, Any],
        sub2_vals: dict[int, Any],
    ) -> dict[str, str]:
        ri_hex, ri_bytes = rc.make_sap_ri(ts_sec, ri_rand22, self.il2, self.il3)
        payload = self.build_outer(outer_vals, sub1_vals, sub2_vals, iup, izk)
        sec_b64 = rc.pack_sap_sec_envelope(payload, ri_bytes[4], self.magic)
        return {
            "x-sap-ri": ri_hex,
            "x-sap-sec": sec_b64,
        }

    def default_const_maps(self) -> tuple[dict[int, Any], dict[str, Any], dict[int, Any]]:
        """Return all 170 CONST baseline slot values from verified Chrome 2.65.40-r capture."""
        outer_c: dict[int, Any] = {
            7: 46, 8: 254, 9: 3127255084, 10: 199, 12: 87, 13: 146,
            14: "shopee.co.id", 17: 4185978258, 20: 1417902338, 21: 37,
            23: 721410764, 24: 42775, 26: 180, 27: 78, 28: 480447019,
            29: 222, 31: 3, 32: 245, 33: 233, 41: 240, 42: 172, 44: "eliv",
            46: 359892076, 47: "{}", 48: "", 49: 72, 50: 2779, 51: 219,
            52: 361217930, 53: 3395201332, 55: 50, 57: 1505009495, 58: 214,
            60: 172, 61: 224, 62: 2514309911, 63: 157, 65: 48080, 66: 75,
            67: 39266, 68: 91, 71: 165, 72: 194, 75: 729192210, 76: 248,
            77: 25, 78: 18, 79: 162, 80: 328132735, 82: 56, 83: 152, 84: 231,
        }
        sub1_c: dict[str, Any] = {
            "S1_0_ep.Ikh.IUh": "[]", "S1_2_ep.Ios.IU9": 3937245984,
            "S1_4_ep.ITg.ITy": 101, "S1_6_ep.Io1.IDK": 139, "S1_9_ep.ITg.ITQ": 242,
            "S1_10_ep.IhI.IhY": 14, "S1_11_ep.IZR.Ihv": 1738573034,
            "S1_12_ep.Ioh.IoF": 247, "S1_13_ep.ITg.ITF": 206, "S1_14_ep.IkD.ITi": 112,
            "S1_15_ep.IkK.IZC": 76, "S1_16_ep.IkE.ITm": 6, "S1_17_ep.IkE.ITO": 62,
            "S1_19_ep.IoP.ID3": "", "S1_20_ep.ITg.ITB": "", "S1_22_ep.ITg.ITw": 35399,
            "S1_23_ep.IkS.Ihx": 198, "S1_24_ep.Ios.IUd": 45627,
            "S1_25_ep.Ios.IUw": 2269029167, "S1_26_ep.ITg.ITW": "",
            "S1_28_ep.Ios.IUm": 53, "S1_29_ep.Ioh.Iom": 173, "S1_30_ep.IkD.ITP": 52,
            "S1_31_ep.ITr.ITd": "", "S1_32_ep.IkA.uuid": "",
            "S1_34_ep.IhI.IhQ": 67, "S1_35_ep.Ih2.ITN": "[]",
            "S1_37_ep.IZR.Ihj": 102, "S1_39_ep.IoP.IDy": 109,
            "S1_40_ep.Ih8.ITz": 53724, "S1_41_ep.Ios.IUN": 84,
            "S1_42_ep.Ih2.ITY": 77, "S1_43_ep.IoP.IDe": 226, "S1_44_ep.Ikh.IUZ": 18,
            "S1_45_ep.IoP.IDg": 0, "S1_47_ep.IoP.IDf": 222, "S1_49_ep.IhI.IhP": 136,
            "S1_52_ep.Ih2.ITq": 214, "S1_53_ep.IZR.IhD": 231,
            "S1_54_ep.IkK.Io0": 56, "S1_55_ep.Ih8.ITa": 276943311,
            "S1_57_ep.IkS.Iol": 10090, "S1_58_ep.IkS.Iou": 163,
            "S1_60_ep.IkK.IZk": 4207762997, "S1_61_ep.IkK.Io5": 116,
            "S1_63_ep.Ikh.IUj": 26, "S1_65_ep.Io1.IDq": 1, "S1_66_ep.IkS.Iht": 65,
            "S1_67_ep.IkD.ITn": 1266283591, "S1_69_ep.Io1.IDU": 3210628864,
            "S1_71_ep.IkE.ITM": 245, "S1_72_ep.IkD.ITp": 40, "S1_76_ep.IZR.IhC": 24,
            "S1_77_ep.IkA.IUR": "", "S1_80_ep.IkE.ITG": 251, "S1_81_ep.ITg.ITl": 120,
            "S1_83_ep.Ikh.IUS": 120, "S1_84_ep.Io1.IDC": 2126,
            "S1_87_ep.Ioh.IoH": 178, "S1_88_ep.IkK.IZc": 49,
            "S1_90_ep.IkE.ITZ": 31008, "S1_91_ep.IkK.IZv": 90,
            "S1_93_ep.IkS.Ioc": 3184277642, "S1_94_ep.IkS.IoD": 210,
            "S1_95_ep.Ih8.ITo": 4018883301, "S1_97_ep.Ih2.ITh": 6,
            "S1_98_ep.IhI.Ihf": 156, "S1_99_ep.IoP.ID6": 248,
        }
        sub2_c: dict[int, Any] = {
            1: 79, 2: 106, 3: 92, 4: 111, 5: 221, 6: 190, 7: 224, 8: 46,
            9: 136, 10: 125, 11: 0, 12: 32, 13: 134, 14: 5, 15: 138, 16: 94,
            17: 108, 18: 54, 19: 121, 20: 139, 21: 66, 22: 107, 23: 204, 24: 29,
            25: 68, 26: 147, 27: 35, 28: 188, 29: 26, 30: 66, 31: 104, 32: 127,
            34: 2, 35: 40, 40: 12447, 41: 51436, 43: 18635, 48: 28230,
            49: 15644, 51: 3140612292, 52: 568137384, 56: 2048755649,
            60: 1620091872, 61: 1286418305, 64: 2615872473, 66: 2085708524,
            72: "", 77: "", 78: "ID", 79: "in32W",
        }
        return outer_c, sub1_c, sub2_c


# ---------------------------------------------------------------------------
# Formula, Watermark & VMP Telemetry Helpers
# ---------------------------------------------------------------------------

def infer_locale_from_host(host: str) -> str:
    h = (host or "").lower()
    if h.endswith(".co.id"):
        return "ID"
    if h.endswith(".com.my"):
        return "MY"
    if h.endswith(".sg"):
        return "SG"
    if h.endswith(".co.th"):
        return "TH"
    if h.endswith(".vn"):
        return "VN"
    if h.endswith(".ph"):
        return "PH"
    if h.endswith(".tw"):
        return "TW"
    if h.endswith(".com.br"):
        return "BR"
    if h.endswith(".com.mx"):
        return "MX"
    if h.endswith(".cl"):
        return "CL"
    if h.endswith(".com.co"):
        return "CO"
    return "ID"


def infer_page_flags(page_url: str) -> int:
    u = urlparse(page_url or "")
    p = u.path or "/"
    q = u.query or ""
    flags = 0
    if p in ("/", ""):
        flags |= 1
    if p in ("/search", "/mall/search") or "/search" in p:
        flags |= (2 | 4 | 256)
    if "-i." in p or ("shop_id=" in q and "item_id=" in q):
        flags |= (8 | 16)
        if "shop_id=" in q and "item_id=" in q:
            flags |= 32
    if p.startswith("/shop/") or (len(p.strip("/").split("/")) == 1 and p != "/" and "-i." not in p and "search" not in p):
        flags |= 64
    return flags


def watermark_date_ms(raw_ms: int, t9_21: int, magic: int = rc.MAGIC_2_65_40) -> int:
    """Mirror yr_4270 Date.prototype.valueOf watermark (used by S2_69, S2_75)."""
    m1 = (magic % 7) + 2  # 7
    m2 = (magic % 3) + 5  # 7
    t = (raw_ms // 100) * 10 + (t9_21 % m1)
    return t * 10 + (t % m2)


def watermark_math_rand_1e9(rand_val: float, t9_21: int, magic: int = rc.MAGIC_2_65_40) -> int:
    """Mirror yr_4270 Math.random watermark (used by S1_3)."""
    m1 = (magic % 5) + 4  # 4
    m2 = (magic % 7) + 3  # 8
    r_b1 = math.floor(rand_val * 10.0)
    c1 = (rand_val * 10.0 - r_b1) + (t9_21 % m1)
    val = ((c1 / 10.0) + (math.floor(c1 * 10_000_000.0) % m2)) / 10.0
    return int(math.floor(val * 1_000_000_000.0))


def watermark_perf_now_x10(perf_now_ms: float, t9_7_path_cnt: int) -> int:
    """Mirror yr_4270 performance.now watermark (used by S2_54)."""
    b = math.floor(perf_now_ms)
    frac = perf_now_ms - b
    f2 = (frac * 10.0 - math.floor(frac * 10.0)) + ((b + t9_7_path_cnt) % 7)
    return int(math.floor((b + f2 / 10.0) * 10.0))


def make_o85_ikg_bytes(
    prev_n_ms: int,
    elapsed_ms: int,
    base_v: int | None = None,
) -> bytes:
    """Build authentic 47-varint VM timing telemetry payload O_85 (ep.Ih8.IKG)."""
    arr = list(VMP_J_TAIL_2_65_40)
    arr[0] = prev_n_ms
    tL = prev_n_ms % VMP_J_TAIL_2_65_40[0]
    v0 = base_v if base_v is not None else random.randint(210, 480)
    dt_total = max(4, int(elapsed_ms))
    for slot, rel_v, frac in _VMP_REL_SCHEDULE:
        V = v0 + rel_v
        arr[slot] = V + tL + slot
        ta = (tL + V) % VMP_J_TAIL_2_65_40[slot]
        dt_s = max(1, int(round(dt_total * frac)))
        arr[slot + 1] = dt_s ^ ta
    return rc.encode_leb128_stream(arr)


def encode_outer_dynamic(
    iup: bytes,
    izk: bytes,
    ri_hex: str,
    prof: BrowserProfile,
    now_ms: int,
    body_bytes: bytes | None,
    ikt: int,
    diff_42_44: int,
    event_counts_delta: int,
    t9_31_cnt: int,
    dt_from_t9_52_sec: int,
    dt_from_iu1_sec: int,
    sfuc_pre: int,
    t9_47_page_uuid: str,
    t9_43_cnt: int,
    ill_sign_dur_ms: int,
    yy_30_init_sec: int,
    yy_0_charging: int,
    yy_37_battery_pct: int,
    t9_8_paths_cnt: int,
    o85_bytes: bytes,
    domain: str,
    has_body: bool = True,
) -> dict[int, Any]:
    d: dict[int, Any] = {}
    d[0] = rc.ed_IZt(203 if prof.has_perf_nav_timing else 202, 6 + iup[6]) & 0xFF
    d[1] = rc.ed_IZb(67 if prof.has_focus_event_related else 64, 6 + izk[6]) & 0xFF
    d[2] = rc.ed_IZX(192329679 ^ ((ikt + 250) & 0xFFFFFFFF), 14 + izk[6]) & 0xFFFFFFFF
    d[3] = rc.ed_IZH(((diff_42_44 + 228) & 0xFFFFFFFF) ^ 335020337, 22 + iup[6]) & 0xFFFFFFFF
    d[4] = rc.ed_IZf((((prof.inner_width + 235) & 0xFFFF) ^ 39196), 1 + izk[1]) & 0xFFFF
    d[5] = rc.ed_IZf((48925 ^ ((prof.screen_top + 217) & 0xFFFF)), 2 + izk[2]) & 0xFFFF
    d[6] = struct.pack("<Q", now_ms)
    d[11] = ((event_counts_delta + 230) & 0xFFFFFFFF) ^ 67077535
    d[14] = domain
    d[15] = (((rc.ed_IZO(rc.ed_IZr(t9_31_cnt & 0xFFFFFFFF, 32, 1755062981, 1515466957), 32, 172)) + 246) & 0xFFFFFFFF) ^ 2625730604
    d[18] = 40401 ^ (((rc.ed_IZY(rc.ed_IZO(rc.ed_IZL(prof.style_cnt & 0xFFFF, 16, 743636203, 2534390129, 1795503957, 11, 15, 14, 3), 16, 175), 16)) + 226) & 0xFFFF)
    d[19] = (60.0 * ikt) / max(60, dt_from_t9_52_sec)
    d[22] = 4036817154 ^ ((rc.xxh32(ri_hex.encode("utf-8"), 0) + 271) & 0xFFFFFFFF)
    d[25] = 52615 ^ ((prof.svg_cnt + 231) & 0xFFFF)
    d[30] = iup
    d[34] = 3909280172 ^ ((t9_43_cnt + 253) & 0xFFFFFFFF)
    d[35] = 13802 ^ (((rc.ed_IZN(rc.ed_Iks(prof.div_cnt & 0xFFFF, 16, 3), 16, 1728308231, 381397867)) + 252) & 0xFFFF)
    d[36] = (((rc.ed_IZ1(prof.js_heap_size_limit & 0xFFFFFFFF, 32)) + 231) & 0xFFFFFFFF) ^ 3206000835
    d[37] = 3926041160 ^ ((sfuc_pre + 218) & 0xFFFFFFFF)
    d[38] = (60.0 * ikt) / max(60, dt_from_iu1_sec)
    d[39] = t9_47_page_uuid
    d[40] = prof.webgl_vendor
    d[43] = yy_0_charging
    o45 = prof.o45_flags if prof.o45_flags is not None else (0 if prof.has_focus else (1 << 30))
    d[45] = (((o45 & 0xFFFFFFFF) + 276) & 0xFFFFFFFF) ^ 2647723253
    d[50] = (((prof.outer_height + 227) & 0xFFFF) ^ 3772)
    d[54] = ((ill_sign_dur_ms + 234) & 0xFFFFFFFF) ^ 3520693344
    d[56] = izk
    if has_body and body_bytes is not None and len(body_bytes) > 0:
        d[59] = ((min(len(body_bytes), 8192) + 218) & 0xFFFFFFFF) ^ 1651812028
    else:
        d[59] = 1651811942
    d[64] = (((rc.ed_IZz(yy_30_init_sec & 0xFFFFFFFF, 32, 3024219710, 2340990748)) + 277) & 0xFFFFFFFF) ^ 1173592412
    d[65] = 47885 ^ ((prof.o65_plugin_flags + 221) & 0xFFFF)
    d[67] = 40385 ^ ((prof.avail_height + 275) & 0xFFFF)
    d[70] = 4051350080 ^ ((max(0, dt_from_t9_52_sec) + 234) & 0xFFFFFFFF)
    d[73] = ((yy_37_battery_pct + 259) & 0xFFFF) ^ 30496
    d[74] = 1071829686 ^ (((rc.ed_IZ0(rc.ed_IZY(rc.ed_Iks(t9_8_paths_cnt & 0xFFFFFFFF, 32, 13), 32), 32)) + 219) & 0xFFFFFFFF)
    d[81] = 876792490 ^ ((rc.ikf_hash(izk) + 277) & 0xFFFFFFFF)
    d[85] = o85_bytes
    d[86] = rc.ed_IZy(7152 ^ ((rc.ed_IZQ(prof.outer_width & 0xFFFF, 16) + 250) & 0xFFFF), 8 + iup[0]) & 0xFFFF
    return d


def encode_sub1_dynamic(
    iuq: bytes,
    prof: BrowserProfile,
    page_url: str,
    referrer: str,
    sapid_uid: str,
    sz_token: str,
    math_rand_wm_1e9: int | None,
    t9_53_resp_cnt: int,
    t9_18_xhr_page_cnt: int,
    t9_41_flag: int,
    clock_skew_ms: int,
    perf_now_x10: int,
    t9_29_mut_cnt: int,
    izd: int,
    rand_1e9_s82: int,
    ikt_consec: int,
    ila_mut_delta: int,
) -> dict[str, Any]:
    d: dict[str, Any] = {}
    if math_rand_wm_1e9 is None:
        d["S1_3_ep.IkE.ITb"] = (-1972601038) & 0xFFFFFFFF
    else:
        d["S1_3_ep.IkE.ITb"] = 2322366000 ^ ((math_rand_wm_1e9 + 258) & 0xFFFFFFFF)
    d["S1_5_ep.IkE.ITf"] = 1411632717 ^ ((t9_53_resp_cnt + 237) & 0xFFFFFFFF)
    d["S1_7_ep.IkD.ITH"] = 4276320892 ^ ((t9_18_xhr_page_cnt + 253) & 0xFFFFFFFF)
    d["S1_8_ep.Ioh.Ioi"] = ((prof.audio_can_play_mask + 252) & 0xFFFFFFFF) ^ 1287032246
    d["S1_18_ep.Ikh.IUc"] = ((prof.voices_cnt + 224) & 0xFFFF) ^ 52002
    if referrer:
        ru = urlparse(referrer)
        rhp = (ru.netloc + ru.path)[:300]
        d["S1_19_ep.IoP.ID3"] = rhp
    else:
        d["S1_19_ep.IoP.ID3"] = ""
    d["S1_22_ep.ITg.ITw"] = ((prof.color_depth + 232) & 0xFFFF) ^ 35655
    d["S1_24_ep.Ios.IUd"] = 46828 ^ ((prof.screen_height + 279) & 0xFFFF)
    d["S1_31_ep.ITr.ITd"] = sz_token or ""
    d["S1_32_ep.IkA.uuid"] = rc.ed_IZ9(rc.ed_IZ8(sapid_uid, 6))
    d["S1_38_ep.Ih8.ITL"] = ((prof.stack_lines + 236) & 0xFFFFFFFF) ^ 4244036636
    d["S1_46_ep.Io1.IDv"] = ((t9_41_flag + 275) & 0xFF) ^ 79
    d["S1_48_ep.IoP.IDx"] = (((rc.ed_IZQ(prof.link_cnt & 0xFFFF, 16)) + 254) & 0xFFFF) ^ 3277
    d["S1_50_ep.Ikh.IUD"] = page_url[:500]
    d["S1_56_ep.IkD.ITV"] = 161 ^ ((rc.ed_IZQ(prof.inner_height & 0xFFFF, 16) + 264) & 0xFFFF)
    d["S1_57_ep.IkS.Iol"] = 28195 ^ (((rc.ed_IZQ(rc.ed_IZw(prof.avail_width & 0xFFFF, 16, 28, 18), 16)) + 236) & 0xFFFF)
    d["S1_59_ep.Ios.IUx"] = 2911669112 ^ (((rc.ed_Iks(rc.ed_IZ1(rc.ed_IZr(clock_skew_ms & 0xFFFFFFFF, 32, 452688767, 1002547909), 32), 32, 3)) + 255) & 0xFFFFFFFF)
    d["S1_62_ep.Ios.IUf"] = (((rc.ed_IZz(rc.ed_IZr(rc.ed_IZN(perf_now_x10 & 0xFFFFFFFF, 32, 658599869, 1891467085), 32, 3549982022, 140103539), 32, 4253130262, 1885690363)) + 223) & 0xFFFFFFFF) ^ 627405271
    d["S1_64_ep.Ios.IU5"] = ((t9_29_mut_cnt + 272) & 0xFFFFFFFF) ^ 1198903070
    d["S1_68_ep.Ih2.ITJ"] = 134 if prof.title_non_empty else 135
    d["S1_70_ep.Ikh.IUK"] = ((prof.cdp_console_hits + 245) & 0xFFFF) ^ 34940
    d["S1_73_ep.IoP.IDQ"] = 739571417 ^ ((izd + 223) & 0xFFFFFFFF)
    d["S1_74_ep.Ih8.ITR"] = hex(rc.ikf_hash(iuq))[2:]
    d["S1_78_ep.Ios.IUX"] = hex(rc.xxh32(iuq, 0))[2:]
    d["S1_82_ep.Ios.IUg"] = (((rc.ed_IZ0(rc.ed_IZi(rc.ed_IZL(rand_1e9_s82 & 0xFFFFFFFF, 32, 2868997917, 439307899, 194292657, 4, 24, 13, 31), 32, 4107289391, 1319475803), 32)) + 237) & 0xFFFFFFFF) ^ 282640721
    d["S1_84_ep.Io1.IDC"] = 2194 ^ ((int(prof.device_pixel_ratio) + 218) & 0xFFFF)
    d["S1_85_ep.Ih2.ITu"] = rc.ed_IZ8(rc.ed_IZ9(prof.fetch_to_string_prefix[:30]), 14)
    d["S1_89_ep.Ih8.ITk"] = 2270345804 ^ (((rc.ed_IZ0(rc.ed_IZL(rc.ed_Iks(ikt_consec & 0xFFFFFFFF, 32, 6), 32, 4013379239, 2305064252, 3347526177, 20, 10, 15, 6), 32)) + 240) & 0xFFFFFFFF)
    d["S1_90_ep.IkE.ITZ"] = ((prof.s1_90_ext_flags + 244) & 0xFFFF) ^ 31188
    d["S1_92_ep.IkD.Ila"] = ((ila_mut_delta + 251) & 0xFFFFFFFF) ^ 3009513500
    d["S1_96_ep.IkS.IoU"] = 8878 ^ ((prof.brands_len + 279) & 0xFFFF)
    return d


def encode_sub2_dynamic(
    iup: bytes,
    body_bytes: bytes | None,
    prof: BrowserProfile,
    sapid_hex: str,
    t9_68_flag: int,
    t9_1_fetch_page_cnt: int,
    s2_54_perf_x10: int | None,
    ij6_minus_counts_delta: int,
    perf_entries_delta: int,
    distinct_eps: int,
    t9_60_cnt: int,
    t9_50_fetch_cnt: int,
    t9_36_xhr_cnt: int,
    io8_val: int,
    page_flags: int,
    perf_entries_len: int,
    s2_69_ms: int,
    prev_pathname: str,
    s2_75_ms: int | None,
    has_body: bool = True,
    ws_hosts_json: str = "[]",
) -> dict[int, Any]:
    d: dict[int, Any] = {}
    d[0] = rc.ed_IZt(188 if prof.has_channel_splitter else 180, 7 + iup[7]) & 0xFF
    d[33] = 1 if t9_68_flag else 0
    d[36] = 28987 ^ ((prof.button_cnt + 220) & 0xFFFF)
    d[37] = (((rc.ed_IZY(rc.ed_IZ1(prof.img_cnt & 0xFFFF, 16), 16)) + 243) & 0xFFFF) ^ 57288
    d[38] = 11982 ^ (((rc.ed_IZL(prof.ua_he_mask & 0xFFFF, 16, 2163173439, 833750601, 3994875335, 7, 15, 13, 6)) + 229) & 0xFFFF)
    d[39] = 2389 ^ ((prof.script_cnt + 231) & 0xFFFF)
    d[40] = ((prof.s2_40_webdriver_flags + 260) & 0xFFFF) ^ 12699
    d[41] = 50884 ^ ((rc.ed_IZF(rc.ed_IZP(prof.color_depth & 0xFFFF, 16, 2378425235), 16) + 220) & 0xFFFF)
    d[42] = (((rc.ed_IZO(prof.win_keys_cnt & 0xFFFF, 16, 201)) + 234) & 0xFFFF) ^ 5860
    d[43] = ((prof.pixel_depth + 253) & 0xFFFF) ^ 18910
    d[44] = 11698 ^ (((rc.ed_IZi(prof.screen_left & 0xFFFF, 16, 2502722787, 4155902960)) + 250) & 0xFFFF)
    d[45] = 17411 ^ ((prof.browser_engine_flags + 269) & 0xFFFF)
    d[46] = 16033 ^ ((prof.s2_46_env_mask + 241) & 0xFFFF)
    d[47] = 28569 if prof.max_touch_points == 0 else (28299 ^ ((prof.max_touch_points + 275) & 0xFFFF))
    d[48] = (((rc.ed_IZr(rc.ed_IZw(rc.ed_IZY(prof.screen_width & 0xFFFF, 16), 16, 4, 250), 16, 1764319947, 4048648391)) + 222) & 0xFFFF) ^ 63725
    d[49] = 1754 ^ ((rc.ed_IZP(rc.ed_IZN(prof.hardware_concurrency & 0xFFFF, 16, 3486528041, 1069980823), 16, 1858056447) + 222) & 0xFFFF)
    d[50] = ((prof.qsa_search_cnt + 273) & 0xFFFF) ^ 48185
    d[52] = ((prof.s2_52_ai_agent_flags + 261) & 0xFFFFFFFF) ^ 568137645
    d[53] = 3163035796 ^ (((rc.ed_IZL(rc.ed_IZQ(t9_1_fetch_page_cnt & 0xFFFFFFFF, 32), 32, 1702137177, 3500117523, 2442295857, 18, 4, 18, 27)) + 277) & 0xFFFFFFFF)
    if s2_54_perf_x10 is None:
        d[54] = (-1972601038) & 0xFFFFFFFF
    else:
        d[54] = 2123096552 ^ ((s2_54_perf_x10 + 265) & 0xFFFFFFFF)
    d[55] = (((rc.ed_IZ1((ij6_minus_counts_delta + 140) & 0xFFFFFFFF, 32)) + 231) & 0xFFFFFFFF) ^ 1401386713
    d[57] = 3526853753 ^ (((rc.ed_IZ0(perf_entries_delta & 0xFFFFFFFF, 32)) + 261) & 0xFFFFFFFF)
    d[58] = ((distinct_eps + 257) & 0xFFFFFFFF) ^ 1727087704
    d[59] = ((t9_60_cnt + 273) & 0xFFFFFFFF) ^ 1676954056
    d[62] = (((rc.ed_IZ0(rc.ed_IZP(t9_50_fetch_cnt & 0xFFFFFFFF, 32, 2957698701), 32)) + 260) & 0xFFFFFFFF) ^ 2277990474
    d[63] = 4094709114 ^ ((t9_36_xhr_cnt + 274) & 0xFFFFFFFF)
    d[65] = ((io8_val + 216) & 0xFFFFFFFF) ^ 2180191812
    d[67] = 714369052 ^ (((rc.ed_IZ0(page_flags & 0xFFFFFFFF, 32)) + 269) & 0xFFFFFFFF)
    d[68] = (((rc.ed_IZO(perf_entries_len & 0xFFFFFFFF, 32, 75)) + 240) & 0xFFFFFFFF) ^ 1214974866
    d[69] = f"k9{s2_69_ms}"
    d[70] = rc.ed_IZ9(prev_pathname[:500]) if prev_pathname else ""
    d[71] = rc.ed_IZ8(prof.webgl_renderer, 25)
    d[73] = prof.language
    d[74] = ws_hosts_json
    d[75] = "" if s2_75_ms is None else str(s2_75_ms)
    if has_body and body_bytes is not None and len(body_bytes) > 0:
        d[76] = rc.xxh64(body_bytes[:8192], 0).to_bytes(8, "little")
    else:
        d[76] = b""
    d[77] = sapid_hex
    d[78] = prof.locale_code
    d[79] = rc.ed_IZ8(prof.platform, 16)
    return d


# ---------------------------------------------------------------------------
# High-level Stateful Session Signer & Per-Account Profile Generator
# ---------------------------------------------------------------------------

_DESKTOP_WIN_PROFILES = [
    (
        1920, 1080, 1920, 1040, 1920, 1040, 1905, 920, 16,
        "ANGLE (Intel, Intel(R) Arc(TM) A750 Graphics Direct3D11 vs_5_0 ps_5_0), or similar",
        "Google Inc. (Intel)", 22, 1,
    ),
    (
        1920, 1080, 1920, 1032, 1720, 980, 1704, 861, 12,
        "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0), or similar",
        "Google Inc. (NVIDIA)", 22, 1,
    ),
    (
        2560, 1440, 2560, 1392, 1920, 1040, 1904, 921, 16,
        "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0), or similar",
        "Google Inc. (NVIDIA)", 22, 1,
    ),
    (
        1536, 960, 1536, 912, 1366, 900, 1353, 754, 22,
        "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0), or similar",
        "Google Inc. (Intel)", 22, 2,
    ),
    (
        1920, 1080, 1920, 1040, 1600, 960, 1584, 845, 8,
        "ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0), or similar",
        "Google Inc. (AMD)", 22, 1,
    ),
]

_DESKTOP_MAC_PROFILES = [
    (
        1728, 1117, 1728, 1055, 1512, 945, 1512, 834, 10,
        "ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Pro, Unspecified Version)",
        "Google Inc. (Apple)", 18, 2,
    ),
    (
        1440, 900, 1440, 840, 1380, 820, 1380, 712, 8,
        "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)",
        "Google Inc. (Apple)", 18, 2,
    ),
]


def profile_for_account(
    account_id: str,
    headers: dict[str, str] | None = None,
    domain: str = "shopee.co.id",
) -> BrowserProfile:
    """Deterministically build an isolated, self-consistent clean desktop BrowserProfile per account."""
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    ua = hdrs.get("user-agent", "")
    lang_hdr = hdrs.get("accept-language", "en-US")
    primary_lang = lang_hdr.split(",")[0].strip() if lang_hdr else "en-US"
    if primary_lang == "en":
        primary_lang = "en-US"

    is_mac = "Macintosh" in ua or "Mac OS" in ua
    pool = _DESKTOP_MAC_PROFILES if is_mac else _DESKTOP_WIN_PROFILES
    plat = "MacIntel" if is_mac else "Win32"

    seed = int.from_bytes(hashlib.sha256(str(account_id).encode("utf-8")).digest()[:8], "big")
    rng = random.Random(seed)
    p = pool[seed % len(pool)]

    return BrowserProfile(
        screen_width=p[0],
        screen_height=p[1],
        avail_width=p[2],
        avail_height=p[3],
        outer_width=p[4],
        outer_height=p[5],
        inner_width=p[6],
        inner_height=p[7],
        screen_left=rng.choice([0, 2, 4, 10]),
        screen_top=rng.choice([0, 2, 4, 10]),
        color_depth=24,
        pixel_depth=24,
        device_pixel_ratio=p[12],
        hardware_concurrency=p[8],
        max_touch_points=0,
        js_heap_size_limit=100663296 if is_mac else 4294705152,
        platform=plat,
        webgl_renderer=p[9],
        webgl_vendor=p[10],
        voices_cnt=p[11],
        locale_code=infer_locale_from_host(domain),
        language=primary_lang or "en-US",
        fetch_to_string_prefix=CLEAN_SAP_FETCH_PREFIX,
        has_focus=True,
        visibility="visible",
        o45_flags=0,
        cdp_console_hits=0,
        o65_plugin_flags=8,
        s1_90_ext_flags=0,
        s2_40_webdriver_flags=0,
        s2_52_ai_agent_flags=0,
        style_cnt=rng.randint(72, 108),
        script_cnt=rng.randint(62, 92),
        img_cnt=rng.randint(70, 125),
        div_cnt=rng.randint(620, 1150),
        button_cnt=rng.randint(18, 42),
        link_cnt=rng.randint(8, 24),
        svg_cnt=rng.randint(32, 68),
        win_keys_cnt=rng.randint(326, 338),
        stack_lines=rng.randint(36, 44),
    )


class XSap26540Signer:
    """Stateful browser session signer for Shopee SAP 2.65.40-r."""

    def __init__(
        self,
        page_url: str = "https://shopee.co.id/",
        referrer: str = "",
        sapid: str | None = None,
        sz_token: str = "",
        profile: BrowserProfile | None = None,
        spec_path: str | Path = DEFAULT_SPEC_PATH,
        now_ms: int | None = None,
        calibrate_now: bool = False,
    ):
        self.encoder = CanonicalEncoder26540(spec_path)
        self.outer_consts, self.sub1_consts, self.sub2_consts = self.encoder.default_const_maps()

        u_page = urlparse(page_url or "https://shopee.co.id/")
        self.page_url = page_url
        self.domain = u_page.netloc or "shopee.co.id"
        self.referrer = referrer
        if profile is None:
            self.profile = BrowserProfile(locale_code=infer_locale_from_host(self.domain))
        else:
            self.profile = replace(profile)
            if not self.profile.locale_code:
                self.profile.locale_code = infer_locale_from_host(self.domain)
        self.sz_token = sz_token

        t0 = now_ms if now_ms is not None else int(time.time() * 1000)
        self.init_ms = t0
        self.yy_30_init_sec = t0 // 1000
        self.perf_origin_ms = t0 - random.randint(1200, 3200)
        self.vmp_prev_n_ms = t0 - random.randint(350, 950)
        self.t9_52_first_ms = 0

        if sapid:
            try:
                self.sapid_uid = rc.parse_sapid(sapid)
                self.sapid = sapid.strip()
            except ValueError:
                self.sapid_uid, self.sapid = rc.generate_sapid(ts_sec=t0 / 1000.0)
        else:
            self.sapid_uid, self.sapid = rc.generate_sapid(ts_sec=t0 / 1000.0)

        # Internal t9 / yy session state mirroring yr / eA / ec / eV
        self.t9_47_page_uuid = str(uuid.uuid4())
        self.t9_21 = 0
        self.t9_31 = 0
        self.t9_43 = 0
        self.t9_50 = 1  # bootstrap config/fetch calls before first API call
        self.t9_36 = 0
        self.t9_53 = 0
        self.t9_29 = 0
        self.t9_60 = 0
        self.t9_41 = 0
        self.t9_68 = 0
        self.t9_42 = 0
        self.t9_44 = 0
        self.t9_7: dict[str, int] = {}
        self.t9_1: dict[str, int] = {}
        self.t9_18: dict[str, int] = {}
        self.t9_46: dict[str, int] = {}
        self.t9_8: dict[str, int] = {self.page_url: 1}
        self.t9_12: dict[str, dict[str, Any]] = {}
        self.last_ep: str = ""
        self.t9_28 = u_page.path or "/"
        self.t9_45_prev_path = ""
        self.ws_hosts: list[str] = []
        self.sfuc = 0
        self.perf_entries_len = random.randint(45, 95)
        self.yy_0_charging = 0
        self.yy_37_battery_pct = 65535
        self.calibrate_clock = calibrate_now
        self.clock_base_ms = 0

    @property
    def page_perf_origin_ms(self) -> int:
        return self.perf_origin_ms

    def set_page_url(self, new_page_url: str, referrer: str | None = None) -> None:
        if referrer is not None:
            self.referrer = referrer
        up = urlparse(new_page_url)
        new_path = up.path or "/"
        if new_path != self.t9_28:
            self.t9_45_prev_path = self.t9_28
            self.t9_28 = new_path
        self.page_url = new_page_url
        self.t9_8[new_page_url] = self.t9_8.get(new_page_url, 0) + 1
        if up.netloc:
            self.domain = up.netloc
            if self.profile.locale_code == "ID" or infer_locale_from_host(up.netloc) != "ID":
                self.profile.locale_code = infer_locale_from_host(up.netloc)

    def record_ws_host(self, host: str) -> None:
        h = (host or "").strip()
        if h and h not in self.ws_hosts:
            self.ws_hosts.append(h)

    def record_response(
        self,
        resp_headers: dict[str, Any] | None = None,
        url: str | None = None,
        cur_ms: int | None = None,
    ) -> None:
        """Advance response/clock state cleanly after an HTTP response completes."""
        self.t9_53 += 1
        self.perf_entries_len += random.randint(1, 3)
        ep_path = urlparse(url).path if url else self.last_ep
        if ep_path and ep_path in self.t9_12:
            self.t9_12[ep_path]["Io8"] += 1
        if resp_headers:
            import email.utils

            hdrs = {str(k).lower(): v for k, v in resp_headers.items()}
            date_str = hdrs.get("date")
            if date_str:
                try:
                    dt = email.utils.parsedate_to_datetime(str(date_str))
                    now_actual = cur_ms if cur_ms is not None else int(time.time() * 1000)
                    self.clock_base_ms = int(dt.timestamp() * 1000) - now_actual
                    self.calibrate_clock = True
                except Exception:
                    pass
        if self.t9_21 >= 1:
            self.t9_41 = 1
            self.t9_68 = 1
            self.yy_0_charging = 1
            self.yy_37_battery_pct = 100

    def sign(
        self,
        url: str,
        method: str = "POST",
        body: bytes | str = b"",
        page_url: str | None = None,
        page_flags: int | None = None,
        ts_ms: int | None = None,
        transport: str = "fetch",
        dom_growth: bool = True,
    ) -> dict[str, str]:
        """Generate `x-sap-ri` and `x-sap-sec` headers for one API call."""
        if page_url:
            self.set_page_url(page_url)

        has_body = body is not None and body != "" and body != b""
        if isinstance(body, str):
            body_bytes = body.encode("utf-8")
        else:
            body_bytes = bytes(body or b"")

        cur_ms = ts_ms if ts_ms is not None else int(time.time() * 1000)
        if ts_ms is None and cur_ms <= self.vmp_prev_n_ms:
            cur_ms = self.vmp_prev_n_ms + random.randint(3, 12)
        ts_sec = cur_ms // 1000

        parsed = urlparse(url)
        urlpath = parsed.path or "/"
        url_and_params = parsed.path + ("?" + parsed.query if parsed.query else "")

        # Interceptor increments (fetch / XHR) + yr() increment
        if transport.lower() == "xhr":
            self.t9_36 += 1
            self.t9_18[self.page_url] = self.t9_18.get(self.page_url, 0) + 1
        else:
            self.t9_50 += 1
            self.t9_1[self.page_url] = self.t9_1.get(self.page_url, 0) + 1

        sfuc_pre = self.sfuc
        self.sfuc += 1
        self.t9_21 += 1
        self.t9_7[urlpath] = self.t9_7.get(urlpath, 0) + 1
        self.t9_31 += 1
        self.t9_43 += 1

        if self.t9_21 >= 2:
            self.yy_0_charging = 1
            self.yy_37_battery_pct = 100
            self.t9_41 = 1
        if self.t9_21 >= 3:
            self.t9_68 = 1

        # Simulate realistic DOM mutation & performance entry growth across session calls
        if self.t9_21 > 1:
            self.t9_29 += random.randint(8, 45)
            self.perf_entries_len += random.randint(1, 4)
            if dom_growth:
                self.profile.img_cnt += random.randint(0, 4)
                self.profile.div_cnt += random.randint(0, 12)
                self.profile.link_cnt += random.randint(0, 2)
                self.profile.svg_cnt += random.randint(0, 2)
                self.profile.voices_cnt = (
                    self.profile.resolved_voices_cnt
                    if self.profile.resolved_voices_cnt is not None
                    else 22
                )
                self.profile.s2_46_env_mask = (
                    self.profile.resolved_s2_46_env_mask
                    if self.profile.resolved_s2_46_env_mask is not None
                    else 61
                )
                self.profile.ua_he_mask = (
                    self.profile.resolved_ua_he_mask
                    if self.profile.resolved_ua_he_mask is not None
                    else 2
                )
        else:
            # First call before async promises resolve matches natural startup ordering
            self.profile.voices_cnt = 0
            self.profile.s2_46_env_mask = 57
            self.profile.ua_he_mask = 0

        ep_rec = self.t9_12.get(urlpath)
        event_counts_delta = 36
        if ep_rec is None:
            if self.t9_52_first_ms == 0:
                self.t9_52_first_ms = cur_ms
            ep_rec = {
                "IZD": 1,
                "IU1": cur_ms,
                "IU2": 1,
                "IKT": 1,
                "Io8": 0,
                "ID9": 0,
                "pref_entries": 0,
            }
            self.t9_12[urlpath] = ep_rec
        else:
            event_counts_delta = 0
            ep_rec["IU2"] += 1
            if cur_ms - ep_rec["IU1"] > 120000:
                ep_rec["IZD"] = 1
                ep_rec["IU1"] = cur_ms
            else:
                ep_rec["IZD"] += 1
            ep_rec["IKT"] = (ep_rec["IKT"] + 1) if urlpath == self.last_ep else 1
        self.last_ep = urlpath

        perf_entries_delta = self.perf_entries_len - ep_rec["pref_entries"]
        ep_rec["pref_entries"] = self.perf_entries_len

        ila_mut_delta = self.t9_29 - self.t9_46.get(urlpath, 0)
        self.t9_46[urlpath] = self.t9_29

        iup = os.urandom(8)
        ks = rc.derive_ikl_keys(ts_sec, iup, itu=self.encoder.itu, magic=self.encoder.magic)
        izk = ks["IZK"]
        ri_rand22 = os.urandom(22)
        ri_hex, _ = rc.make_sap_ri(ts_sec, ri_rand22, self.encoder.il2, self.encoder.il3)
        iuq = iup[4:8] + url_and_params.encode("utf-8")

        perf_now_ms = float(cur_ms - self.perf_origin_ms) + random.random()
        perf_now_x10 = int(perf_now_ms * 10.0)
        dt_from_t9_52_sec = max(1, (cur_ms - self.t9_52_first_ms) // 1000)
        dt_from_iu1_sec = max(1, (cur_ms - ep_rec["IU1"]) // 1000)
        sign_dur_ms = random.randint(6, 14) if self.t9_21 > 1 else random.randint(90, 220)
        pflags = page_flags if page_flags is not None else infer_page_flags(self.page_url)

        # yr() watermarked fields (Date.prototype.valueOf, Math.random, performance.now)
        s2_69_ms = watermark_date_ms(cur_ms, self.t9_21, self.encoder.magic)
        s2_75_ms = watermark_date_ms(cur_ms + 2, self.t9_21, self.encoder.magic)
        math_rand_wm = watermark_math_rand_1e9(random.random(), self.t9_21, self.encoder.magic)
        s2_54_perf_x10 = watermark_perf_now_x10(perf_now_ms + 3.0, self.t9_7[urlpath])
        clock_skew_ms = self.clock_base_ms if self.calibrate_clock else random.randint(-80, 80)

        elapsed_vmp = max(6, cur_ms - self.vmp_prev_n_ms)
        o85_bytes = make_o85_ikg_bytes(self.vmp_prev_n_ms, elapsed_vmp)
        self.vmp_prev_n_ms = cur_ms + sign_dur_ms

        ij6_raw = self.t9_21 + self.t9_7[urlpath] + self.t9_50 + self.t9_36 + random.randint(0, 3)

        outer_dyn = encode_outer_dynamic(
            iup=iup,
            izk=izk,
            ri_hex=ri_hex,
            prof=self.profile,
            now_ms=cur_ms + 1,
            body_bytes=body_bytes,
            ikt=ep_rec["IU2"],
            diff_42_44=self.t9_42 - self.t9_44,
            event_counts_delta=event_counts_delta,
            t9_31_cnt=self.t9_31,
            dt_from_t9_52_sec=dt_from_t9_52_sec,
            dt_from_iu1_sec=dt_from_iu1_sec,
            sfuc_pre=sfuc_pre,
            t9_47_page_uuid=self.t9_47_page_uuid,
            t9_43_cnt=self.t9_43,
            ill_sign_dur_ms=sign_dur_ms,
            yy_30_init_sec=self.yy_30_init_sec,
            yy_0_charging=self.yy_0_charging,
            yy_37_battery_pct=self.yy_37_battery_pct,
            t9_8_paths_cnt=len(self.t9_8),
            o85_bytes=o85_bytes,
            domain=self.domain,
            has_body=has_body,
        )
        sub1_dyn = encode_sub1_dynamic(
            iuq=iuq,
            prof=self.profile,
            page_url=self.page_url,
            referrer=self.referrer,
            sapid_uid=self.sapid_uid,
            sz_token=self.sz_token,
            math_rand_wm_1e9=math_rand_wm,
            t9_53_resp_cnt=self.t9_53,
            t9_18_xhr_page_cnt=self.t9_18.get(self.page_url, 0),
            t9_41_flag=self.t9_41,
            clock_skew_ms=clock_skew_ms,
            perf_now_x10=perf_now_x10,
            t9_29_mut_cnt=self.t9_29,
            izd=ep_rec["IZD"],
            rand_1e9_s82=random.randint(0, 999_999_999),
            ikt_consec=ep_rec["IKT"],
            ila_mut_delta=ila_mut_delta,
        )
        sub2_dyn = encode_sub2_dynamic(
            iup=iup,
            body_bytes=body_bytes,
            prof=self.profile,
            sapid_hex=self.sapid,
            t9_68_flag=self.t9_68,
            t9_1_fetch_page_cnt=self.t9_1.get(self.page_url, 0),
            s2_54_perf_x10=s2_54_perf_x10,
            ij6_minus_counts_delta=ij6_raw - self.t9_21 - self.t9_7[urlpath],
            perf_entries_delta=perf_entries_delta,
            distinct_eps=len(self.t9_12),
            t9_60_cnt=self.t9_60,
            t9_50_fetch_cnt=self.t9_50,
            t9_36_xhr_cnt=self.t9_36,
            io8_val=ep_rec["Io8"],
            page_flags=pflags,
            perf_entries_len=self.perf_entries_len,
            s2_69_ms=s2_69_ms,
            prev_pathname=self.t9_45_prev_path,
            s2_75_ms=s2_75_ms,
            has_body=has_body,
            ws_hosts_json=json.dumps(self.ws_hosts, separators=(",", ":")) if self.ws_hosts else "[]",
        )

        outer_all = {**self.outer_consts, **outer_dyn}
        sub1_all = {**self.sub1_consts, **sub1_dyn}
        sub2_all = {**self.sub2_consts, **sub2_dyn}
        return self.encoder.build_headers(
            ts_sec=ts_sec,
            ri_rand22=ri_rand22,
            iup=iup,
            izk=izk,
            outer_vals=outer_all,
            sub1_vals=sub1_all,
            sub2_vals=sub2_all,
        )

    def sign_with_exact_state(
        self,
        ts_sec: int,
        ri_rand22: bytes,
        iup: bytes,
        izk: bytes,
        outer_overrides: dict[int, Any],
        sub1_overrides: dict[str, Any],
        sub2_overrides: dict[int, Any],
    ) -> dict[str, str]:
        """Deterministic encoder accepting exact per-slot values for 100% byte-for-byte replay."""
        outer_all = {**self.outer_consts, **outer_overrides}
        sub1_all = {**self.sub1_consts, **sub1_overrides}
        sub2_all = {**self.sub2_consts, **sub2_overrides}
        return self.encoder.build_headers(
            ts_sec=ts_sec,
            ri_rand22=ri_rand22,
            iup=iup,
            izk=izk,
            outer_vals=outer_all,
            sub1_vals=sub1_all,
            sub2_vals=sub2_all,
        )


def session_from_headers_and_cookies(
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    page_url: str | None = None,
    referrer: str = "",
    profile: BrowserProfile | None = None,
    spec_path: str | Path = DEFAULT_SPEC_PATH,
    account_id: str | None = None,
    calibrate_now: bool = False,
) -> XSap26540Signer:
    """Create a properly populated XSap26540Signer from HTTP headers and cookies dict."""
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    cks = dict(cookies or {})

    if not page_url:
        page_url = hdrs.get("referer") or (hdrs.get("origin", "https://shopee.co.id").rstrip("/") + "/")

    sapid = cks.get("_sapid")
    sz_token = (
        cks.get("shopee_webUnique_ccd")
        or hdrs.get("af-ac-enc-sz-token")
        or cks.get("af-ac-enc-sz-token")
        or ""
    )
    if "%" in sz_token:
        from urllib.parse import unquote

        sz_token = unquote(sz_token)

    host = urlparse(page_url).netloc or "shopee.co.id"
    if profile is None:
        if account_id is not None:
            profile = profile_for_account(account_id, headers=hdrs, domain=host)
        else:
            lang_hdr = hdrs.get("accept-language", "en-US")
            primary_lang = lang_hdr.split(",")[0].strip() if lang_hdr else "en-US"
            if primary_lang == "en":
                primary_lang = "en-US"
            ua = hdrs.get("user-agent", "")
            plat = "Win32"
            if "Macintosh" in ua or "Mac OS" in ua:
                plat = "MacIntel"
            elif "Linux" in ua and "Android" not in ua:
                plat = "Linux x86_64"
            profile = BrowserProfile(
                locale_code=infer_locale_from_host(host),
                language=primary_lang or "en-US",
                platform=plat,
            )

    return XSap26540Signer(
        page_url=page_url,
        referrer=referrer,
        sapid=sapid,
        sz_token=sz_token,
        profile=profile,
        spec_path=spec_path,
        calibrate_now=calibrate_now,
    )


MOBILE_DEVICE_PROFILES: list[dict[str, Any]] = [
    {"model": "Pixel 8", "android_ver": "14", "screen": (412, 915), "inner": (412, 795), "avail_h": 915, "dpr": 3, "hc": 8, "jhl": 2172649472, "gpu": "ANGLE (ARM, Mali-G715, OpenGL ES 3.2)", "vendor": "ARM"},
    {"model": "SM-S921B", "android_ver": "14", "screen": (360, 780), "inner": (360, 668), "avail_h": 780, "dpr": 3, "hc": 8, "jhl": 2172649472, "gpu": "ANGLE (Qualcomm, Adreno (TM) 750, OpenGL ES 3.2)", "vendor": "Qualcomm"},
    {"model": "SM-S918B", "android_ver": "14", "screen": (384, 824), "inner": (384, 704), "avail_h": 824, "dpr": 3, "hc": 8, "jhl": 2172649472, "gpu": "ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)", "vendor": "Qualcomm"},
    {"model": "SM-A546E", "android_ver": "14", "screen": (360, 780), "inner": (360, 668), "avail_h": 780, "dpr": 3, "hc": 8, "jhl": 2172649472, "gpu": "ANGLE (ARM, Mali-G68, OpenGL ES 3.2)", "vendor": "ARM"},
    {"model": "SM-A346E", "android_ver": "13", "screen": (360, 800), "inner": (360, 686), "avail_h": 800, "dpr": 3, "hc": 8, "jhl": 2172649472, "gpu": "ANGLE (ARM, Mali-G68 MC4, OpenGL ES 3.2)", "vendor": "ARM"},
    {"model": "23127PN0CG", "android_ver": "14", "screen": (393, 873), "inner": (393, 755), "avail_h": 873, "dpr": 3, "hc": 8, "jhl": 2172649472, "gpu": "ANGLE (Qualcomm, Adreno (TM) 750, OpenGL ES 3.2)", "vendor": "Qualcomm"},
    {"model": "2211133G", "android_ver": "14", "screen": (393, 873), "inner": (393, 755), "avail_h": 873, "dpr": 3, "hc": 8, "jhl": 2172649472, "gpu": "ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)", "vendor": "Qualcomm"},
    {"model": "2312DRA50G", "android_ver": "13", "screen": (393, 873), "inner": (393, 755), "avail_h": 873, "dpr": 3, "hc": 8, "jhl": 2172649472, "gpu": "ANGLE (Qualcomm, Adreno (TM) 710, OpenGL ES 3.2)", "vendor": "Qualcomm"},
    {"model": "23021RAA2Y", "android_ver": "13", "screen": (393, 851), "inner": (393, 735), "avail_h": 851, "dpr": 2, "hc": 8, "jhl": 1073741824, "gpu": "ANGLE (Qualcomm, Adreno (TM) 610, OpenGL ES 3.2)", "vendor": "Qualcomm"},
    {"model": "Pixel 7", "android_ver": "14", "screen": (412, 915), "inner": (412, 795), "avail_h": 915, "dpr": 3, "hc": 8, "jhl": 2172649472, "gpu": "ANGLE (ARM, Mali-G710, OpenGL ES 3.2)", "vendor": "ARM"},
    {"model": "CPH2531", "android_ver": "13", "screen": (360, 800), "inner": (360, 686), "avail_h": 800, "dpr": 3, "hc": 8, "jhl": 2172649472, "gpu": "ANGLE (Qualcomm, Adreno (TM) 730, OpenGL ES 3.2)", "vendor": "Qualcomm"},
    {"model": "V2250", "android_ver": "14", "screen": (360, 800), "inner": (360, 686), "avail_h": 800, "dpr": 3, "hc": 8, "jhl": 2172649472, "gpu": "ANGLE (Qualcomm, Adreno (TM) 642L, OpenGL ES 3.2)", "vendor": "Qualcomm"},
    {"model": "CPH2581", "android_ver": "14", "screen": (412, 915), "inner": (412, 795), "avail_h": 915, "dpr": 3, "hc": 8, "jhl": 2172649472, "gpu": "ANGLE (Qualcomm, Adreno (TM) 750, OpenGL ES 3.2)", "vendor": "Qualcomm"},
    {"model": "SM-A536E", "android_ver": "13", "screen": (360, 800), "inner": (360, 686), "avail_h": 800, "dpr": 3, "hc": 8, "jhl": 2172649472, "gpu": "ANGLE (ARM, Mali-G68, OpenGL ES 3.2)", "vendor": "ARM"},
]


def mobile_device_for(sapid: str = "", ua_major: int = 131) -> dict[str, Any]:
    """Deterministically select the matching Android mobile device spec keyed by _sapid."""
    seed = hashlib.sha256(("device:" + str(sapid or "")).encode("utf-8")).hexdigest()
    rng = random.Random(int(seed[8:20], 16))
    prof = dict(MOBILE_DEVICE_PROFILES[int(seed[:8], 16) % len(MOBILE_DEVICE_PROFILES)])
    prof["screen_w"], prof["screen_h"] = prof["screen"]
    prof["inner_w"], prof["inner_h"] = prof["inner"]
    prof["outer_w"], prof["outer_h"] = prof["inner_w"], prof["inner_h"]
    prof["ua"] = (
        f"Mozilla/5.0 (Linux; Android {prof['android_ver']}; {prof['model']}) "
        f"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{ua_major}.0.0.0 Mobile Safari/537.36"
    )
    prof["sec_ch_ua"] = f'"Google Chrome";v="{ua_major}", "Chromium";v="{ua_major}", "Not_A Brand";v="24"'
    prof["sec_ch_ua_mobile"] = "?1"
    prof["sec_ch_ua_platform"] = '"Android"'
    prof["voices_cnt"] = rng.randint(5, 14)
    return prof


def mobile_profile_for_account(
    sapid: str = "",
    headers: dict[str, str] | None = None,
    domain: str = "shopee.co.id",
    ua_major: int = 131,
) -> BrowserProfile:
    """Build an Android Chrome Mobile BrowserProfile consistent with shopee_web_register."""
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    lang_hdr = hdrs.get("accept-language", "en-US")
    primary_lang = lang_hdr.split(",")[0].strip() if lang_hdr else "en-US"
    if primary_lang == "en":
        primary_lang = "en-US"
    dev = mobile_device_for(sapid, ua_major=ua_major)
    rng = random.Random(
        int(hashlib.sha256(("profile:" + str(sapid or "")).encode("utf-8")).hexdigest()[:16], 16)
    )
    return BrowserProfile(
        screen_width=dev["screen_w"],
        screen_height=dev["screen_h"],
        avail_width=dev["screen_w"],
        avail_height=dev["avail_h"],
        outer_width=dev["outer_w"],
        outer_height=dev["outer_h"],
        inner_width=dev["inner_w"],
        inner_height=dev["inner_h"],
        device_pixel_ratio=int(dev["dpr"]),
        hardware_concurrency=dev["hc"],
        max_touch_points=5,
        js_heap_size_limit=dev["jhl"],
        platform="Linux armv8l",
        webgl_renderer=dev["gpu"],
        webgl_vendor=dev["vendor"],
        voices_cnt=dev["voices_cnt"],
        resolved_voices_cnt=dev["voices_cnt"],
        brands_len=3,
        ua_he_mask=17,
        resolved_ua_he_mask=17,
        s2_46_env_mask=61,
        resolved_s2_46_env_mask=61,
        o65_plugin_flags=0,
        locale_code=infer_locale_from_host(domain),
        language=primary_lang or "en-US",
        fetch_to_string_prefix=CLEAN_SAP_FETCH_PREFIX,
        has_focus=True,
        visibility="visible",
        o45_flags=0,
        cdp_console_hits=0,
        s1_90_ext_flags=0,
        s2_40_webdriver_flags=0,
        s2_52_ai_agent_flags=0,
        style_cnt=rng.randint(45, 85),
        script_cnt=rng.randint(35, 65),
        img_cnt=rng.randint(15, 42),
        div_cnt=rng.randint(180, 380),
        button_cnt=rng.randint(5, 16),
        link_cnt=rng.randint(4, 10),
        svg_cnt=rng.randint(8, 24),
        win_keys_cnt=rng.randint(286, 304),
        stack_lines=rng.randint(40, 75),
    )
