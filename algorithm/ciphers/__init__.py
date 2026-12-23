# -*- coding: utf-8 -*-
"""算法层：位运算 / Base64 / RC4 / MT19937 / BLAKE3 / 流密码 / RC6 / ARX / 哈希 / 混合器。

app、ios 与 web 共用；密钥编排、版本选择、组包和校验等流程在各自的 signature 包。
"""
from algorithm.ciphers.CustomBase64 import custom_base64_decode, custom_base64_encode
from algorithm.ciphers.CustomRc4 import rc4_prga
from algorithm.ciphers.MT19937 import MT19937
from algorithm.ciphers.arx import ARXBlockInverter, arx_block, arx_body
from algorithm.ciphers.base64 import (
    APP_ALPHABET,
    SAP_ALPHABET,
    STANDARD_ALPHABET,
    custom_base64_decode as base64_decode,
    custom_base64_encode as base64_encode,
)
from algorithm.ciphers.blake3 import blake3_compress, derive_shared_key
from algorithm.ciphers.jenkins import jenkins32
from algorithm.ciphers.mixers import (
    hash_body_prefix,
    hash_mixer_128bit,
    hash_mixer_64bit,
    hash_mixer_64bit_bytes,
)
from algorithm.ciphers.murmur import murmur128_fold32
from algorithm.ciphers.primitives import (
    FIXED_PADDING,
    MASK32,
    MASK64,
    MT_XOR_,
    affine_encode,
    bit_reverse,
    cumulative_xor_decode,
    cumulative_xor_encode,
    float32,
    gray_encode,
    read_le,
    rol32,
    ror32,
    ror64,
    rotate_width,
    salt_mask,
    spread16,
    uniform_index,
    utf8,
    zigzag_encode,
)
from algorithm.ciphers.rc6 import (
    derive_rc6_key,
    rc6_32_20_32_decrypt_block,
    rc6_32_20_32_encrypt_block,
    rc6_crypt,
)
from algorithm.ciphers.stream import (
    build_chacha_prefix_material,
    chacha20_block,
    derive_chacha_static_word,
    salsa20_block,
    stream_xor,
)
from algorithm.ciphers.xxhash import xxhash32, xxhash64
from algorithm.ciphers.threefish import threefish512_decrypt_block, threefish512_encrypt_block
from algorithm.ciphers.whitebox import (
    custom_crc32,
    custom_crc32_checksum,
    encrypt_block as whitebox_encrypt_block,
)

__all__ = [
    "APP_ALPHABET", "ARXBlockInverter", "FIXED_PADDING", "MASK32", "MASK64", "MT19937",
    "MT_XOR_", "SAP_ALPHABET", "STANDARD_ALPHABET", "affine_encode", "arx_block",
    "arx_body", "base64_decode", "base64_encode", "bit_reverse", "blake3_compress",
    "build_chacha_prefix_material", "chacha20_block", "cumulative_xor_decode",
    "cumulative_xor_encode", "custom_base64_decode", "custom_base64_encode",
    "custom_crc32", "custom_crc32_checksum", "derive_chacha_static_word",
    "derive_rc6_key", "derive_shared_key", "float32", "gray_encode",
    "hash_body_prefix", "hash_mixer_128bit", "hash_mixer_64bit",
    "hash_mixer_64bit_bytes", "jenkins32", "murmur128_fold32", "rc4_prga",
    "rc6_32_20_32_decrypt_block", "rc6_32_20_32_encrypt_block", "rc6_crypt", "read_le",
    "rol32", "ror32", "ror64", "rotate_width", "salt_mask", "salsa20_block",
    "spread16", "stream_xor", "threefish512_decrypt_block", "threefish512_encrypt_block",
    "uniform_index", "utf8", "whitebox_encrypt_block",
    "xxhash32", "xxhash64", "zigzag_encode",
]
