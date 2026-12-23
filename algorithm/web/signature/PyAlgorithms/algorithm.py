"""兼容入口：实现已拆分到 algorithm.web.signature.*。

保留旧路径 `algorithm.web.signature.PyAlgorithms.algorithm` 的公开名字。
新代码请直接从 algorithm.web.signature.core / envelope / sign_helper 导入。
"""
from algorithm.ciphers.jenkins import jenkins32
from algorithm.ciphers.murmur import murmur128_fold32
from algorithm.ciphers.primitives import (
    affine_encode,
    bit_reverse,
    gray_encode,
    read_le,
    rol32 as rotl32,
    rotate_width,
    zigzag_encode,
)
from algorithm.ciphers.rc6 import rc6_crypt as rc6
from algorithm.ciphers.xxhash import xxhash32, xxhash64
from algorithm.web.signature.constants import (
    CIPHER_MATERIAL,
    DATE_SUFFIX,
    DEBUG_TIME_MODULUS,
    DYNAMIC_NUMERIC,
    DYNAMIC_PLAIN,
    SAP_ALPHABET,
    SAP_VERSION,
    SDK_SHA256,
    SELF_CHECK_SOURCE,
    VERSION_WORD,
)
from algorithm.web.signature.core import sign, sign_sap
from algorithm.web.signature.encrypt import prepare_context
from algorithm.web.signature.envelope import (
    _url_with_params,
    build_ri,
    decode_metrics,
    encode_envelope,
    encode_metrics,
    generate_enc_dat,
    request_parts,
)
from algorithm.web.signature.generated.fields import FIELD_ENCODERS
from algorithm.web.signature.generated.payload import pack_payload
from algorithm.web.signature.profile import PROFILE as _PROFILE
from algorithm.web.signature.runtime import (
    UNDEFINED,
    ByteWriter,
    FieldReference,
    PayloadRuntime,
    _binary,
    _get,
    _unary,
    rol8,
    rol16,
    rol32,
    ror8,
    ror16,
    ror32,
    utf8,
)
from algorithm.web.signature.sign_helper import ProbeSnapshot

MASK32 = 0xFFFFFFFF
MASK = MASK32

__all__ = [
    "_PROFILE", "UNDEFINED", "ByteWriter", "FieldReference", "FIELD_ENCODERS",
    "PayloadRuntime", "ProbeSnapshot", "SAP_ALPHABET", "SAP_VERSION", "build_ri",
    "decode_metrics", "encode_envelope", "encode_metrics", "generate_enc_dat",
    "pack_payload", "prepare_context", "sign", "sign_sap",
]
