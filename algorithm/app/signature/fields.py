# -*- coding: utf-8 -*-
"""字段级派生: 运行时时钟->随机量 / 控制值 / 字段名(selector) / 两短值 / x-sap-ri /
长值 ARX 状态。算法实现全部在 algorithm.ciphers, 这里只做加密流程编排。"""
import struct
from urllib.parse import urlsplit

from algorithm.ciphers import (
    FIXED_PADDING,
    MASK32,
    MASK64,
    MT19937,
    MT_XOR_,
    build_chacha_prefix_material,
    chacha20_block,
    cumulative_xor_decode,
    cumulative_xor_encode,
    custom_base64_decode,
    custom_base64_encode,
    derive_chacha_static_word,
    derive_rc6_key,
    derive_shared_key,
    hash_body_prefix,
    hash_mixer_128bit,
    hash_mixer_64bit_bytes,
    rc4_prga,
    rc6_32_20_32_encrypt_block,
    salsa20_block,
    uniform_index,
)
from algorithm.app.signature.hashes import SELECTOR_FUNCTIONS

ARX_STATE9_SEED = 0x1BD11BDAA9FC1A22


def extract_path(plaintext: str) -> str:
    if plaintext.startswith(("http://", "https://")):
        parts = urlsplit(plaintext)
        return f"{parts.path}?{parts.query}" if parts.query else parts.path
    return plaintext


def calculate_key(path: str) -> str:
    value = 0
    for byte in path.encode("utf-8"):
        value = (value * 0x334B + byte) & 0xFFFFFFFF
    return f"{value & 0x7FFFFFFF:x}"


def generate_selectors(realtime_us: int) -> tuple[int, int, int]:
    """由 sub_681ED8 的 CLOCK_REALTIME 微秒返回值生成三个 selector。"""
    mt = MT19937(realtime_us & 0xFFFFFFFF)
    values = list(range(1, 10))

    for position in range(8):
        selected = position + uniform_index(mt.next_uint32, 8 - position)
        values[position], values[selected] = values[selected], values[position]

    return tuple(values[:3])


def generate_dynamic_bytes(monotonic_ns: int, count: int = 16) -> bytes:
    """生成控制结构使用的 VM 动态字节流。"""
    seed = ((monotonic_ns & 0xFFFFFFFF) ^ 0xABCDEF12) & 0xFFFFFFFF
    mt = MT19937(seed)
    xor_bytes = (MT_XOR_ * 4)[:count]
    return bytes(
        (mt.next_uint32() & 0xFF) ^ xor_bytes[index]
        for index in range(count)
    )


def generate_control_material(monotonic_ns: int) -> tuple[bytes, bytes, bytes]:
    """返回 header 动态尾部、RC4 前缀和五字节 random_tail。"""
    dynamic = generate_dynamic_bytes(monotonic_ns)
    return dynamic[4:8], dynamic[8:11], dynamic[11:16]


def decode_control_value(value: str) -> dict:
    result_arr = custom_base64_decode(value)
    if len(result_arr) != 20:
        raise ValueError("4740a8b7 control value must decode to 20 bytes")

    arr3 = cumulative_xor_decode(result_arr)
    rc4_key = arr3[12:20][::-1]
    header = bytes(
        left ^ right for left, right in zip(arr3[:12], rc4_prga(rc4_key, 12))
    )
    return {
        "raw": result_arr.hex(),
        "arr3": arr3.hex(),
        "rc4_key": rc4_key.hex(),
        "header": header.hex(),
        "post_flag": header[0],
        "selectors": tuple(header[1:4]),
        "padding": header[4:12].hex(),
        "random_tail": arr3[15:20].hex(),
    }


def encode_control_value(header: bytes, arr3_tail: bytes) -> str:
    if len(header) != 12 or len(arr3_tail) != 8:
        raise ValueError("header must be 12 bytes and arr3_tail must be 8 bytes")

    rc4_key = arr3_tail[::-1]
    prefix = bytes(left ^ right for left, right in zip(header, rc4_prga(rc4_key, 12)))
    return custom_base64_encode(cumulative_xor_encode(prefix + arr3_tail))


def generate_control_value(realtime_us: int, monotonic_ns: int) -> str:
    selectors = generate_selectors(realtime_us)
    dynamic = generate_dynamic_bytes(monotonic_ns)
    header = bytes((0x03, *selectors)) + FIXED_PADDING + dynamic[4:8]
    return encode_control_value(header, dynamic[8:16])


def build_key_input(url_or_path: str, random_tail: bytes) -> bytes:
    path = extract_path(url_or_path)
    return path.encode("utf-8") + random_tail


def generate_key_names(data: bytes, selectors: tuple[int, ...]) -> tuple[str, ...]:
    return tuple(f"{SELECTOR_FUNCTIONS[selector](data):x}" for selector in selectors)


def generate_dynamic_key_names(
        url_or_path: str, random_tail: bytes, selectors: tuple[int, ...]
) -> tuple[str, ...]:
    return generate_key_names(build_key_input(url_or_path, random_tail), selectors)


def generate_dynamic_key_names_from_control_value(
        url_or_path: str, control_value: str
) -> tuple[str, ...]:
    decoded = decode_control_value(control_value)
    return generate_dynamic_key_names(
        url_or_path,
        bytes.fromhex(decoded["random_tail"]),
        decoded["selectors"],
    )


def generate_dynamic_key_names_from_runtime(
        url_or_path: str, realtime_us: int, monotonic_ns: int
) -> tuple[str, ...]:
    selectors = generate_selectors(realtime_us)
    _, _, random_tail = generate_control_material(monotonic_ns)
    return generate_dynamic_key_names(url_or_path, random_tail, selectors)


def derive_external_word(seconds: int) -> bytes:
    return ((seconds - 1) & 0xFFFFFFFF).to_bytes(4, "little")


def derive_dynamic_word(monotonic_ns: int) -> bytes:
    return generate_dynamic_bytes(monotonic_ns, count=4)


def derive_suffix_word(monotonic_ns: int) -> bytes:
    """第二短值尾部 4 字节：CLOCK_MONOTONIC 播种的动态字（同 control 动态字家族）。"""
    return derive_dynamic_word(monotonic_ns)


def derive_chacha_nonce(path: bytes, dynamic_word: bytes, external_word: bytes) -> bytes:
    if len(dynamic_word) != 4 or len(external_word) != 4:
        raise ValueError("dynamic and external words must be four bytes")
    mixed = hash_mixer_128bit(path + dynamic_word)
    return mixed[:8] + external_word


def interleave(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise ValueError("interleaved byte strings must have equal length")
    return bytes(value for pair in zip(left, right) for value in pair)


def encode_value(raw: bytes) -> str:
    return custom_base64_encode(raw)


def decode_value(encoded: str) -> bytes:
    return custom_base64_decode(encoded)


def _extract_path_bytes(url_or_path: str) -> bytes:
    return extract_path(url_or_path).encode("utf-8")


def build_chacha_short_value(
        key: bytes,
        nonce: bytes,
        prefix_material: bytes,
        dynamic_word: bytes,
        external_word: bytes,
        counter: int = 0,
) -> bytes:
    if len(prefix_material) != 12:
        raise ValueError("prefix material must be 12 bytes")
    if len(dynamic_word) != 4 or len(external_word) != 4:
        raise ValueError("dynamic and external words must be 4 bytes")

    block = chacha20_block(key, counter, nonce)
    prefix = bytes(left ^ right for left, right in zip(prefix_material, block[:12]))
    paired_word = bytes(left ^ right for left, right in zip(dynamic_word, external_word))
    return prefix + interleave(dynamic_word, paired_word)


def compute_recipe_material(
        path: bytes, dynamic_word: bytes, external_word: bytes
) -> tuple[bytes, bytes, int, int]:
    """构造第二短值 recipe 选择所需材料。

    返回 (mixed16, out16, ssum, recipe)。
      mixed16 = hash_mixer_128bit(path + dynamic_word)           (16B)
      v22     = mixed16 + dynamic_word + external_word            (24B)
      out16   = hash_mixer_64bit(v22)  -- 三重复用                (16B)
      ssum    = sum(out16 字节)
      recipe  = ssum % 3
    out16 三重复用：sum%3 选 recipe；out16[0:8]=Salsa nonce；out16=ChaCha16 key 前缀 C。
    """
    mixed16 = hash_mixer_128bit(path + dynamic_word)
    v22 = mixed16 + dynamic_word + external_word
    out16 = hash_mixer_64bit_bytes(v22)
    ssum = sum(out16)
    return mixed16, out16, ssum, ssum % 3


def second_value_keystream16(
        shared_key: bytes,
        mixed16: bytes,
        out16: bytes,
        ssum: int,
        recipe: int,
        rc6_key: bytes | None = None,
        rc6_block: bytes | None = None,
) -> bytes:
    """按 recipe 生成第二短值的 16 字节 keystream。"""
    if recipe == 0:  # Salsa20
        return salsa20_block(shared_key, 0, out16[:8])[:16]
    if recipe == 2:  # ChaCha16
        key = out16 + shared_key[:16]
        nonce = mixed16[:8] + struct.pack("<I", ssum & MASK32)
        return chacha20_block(key, 0, nonce)[:16]
    if recipe == 1:
        key = derive_rc6_key(shared_key, out16) if rc6_key is None else rc6_key
        if rc6_block is None:
            raise ValueError("mod1 RC6 需要 16 字节 body prefix")
        return rc6_32_20_32_encrypt_block(key, rc6_block)
    raise ValueError(f"未知的第二短值 recipe: {recipe}")


def build_second_short_value(
        body: bytes,
        shared_key: bytes,
        path: bytes,
        dynamic_word: bytes,
        external_word: bytes,
        suffix: bytes,
        body_prefix_material: bytes | None = None,
        rc6_key: bytes | None = None,
) -> tuple[int, bytes]:
    """生成第二短值的 20 字节原文，返回 (recipe, raw20)。

    recipe 0/2: raw20 = (hash_body_prefix(body) XOR keystream16) + suffix4
    recipe 1:   raw20 = RC6-32/20/32(rc6_key, mixed16) + suffix4
    """
    if len(suffix) != 4:
        raise ValueError("第二短值 suffix 必须为 4 字节")
    mixed16, out16, ssum, recipe = compute_recipe_material(path, dynamic_word, external_word)
    body_prefix = hash_body_prefix(body) if body_prefix_material is None else body_prefix_material
    if len(body_prefix) != 16:
        raise ValueError("body_prefix_material 必须为 16 字节")
    keystream = second_value_keystream16(
        shared_key,
        mixed16,
        out16,
        ssum,
        recipe,
        rc6_key=rc6_key,
        rc6_block=body_prefix,
    )
    if recipe == 1:
        return recipe, keystream + suffix
    xored = bytes(a ^ b for a, b in zip(body_prefix, keystream))
    return recipe, xored + suffix


def generate_short_values(
        url_or_path: str,
        body: bytes,
        dynamic_word_monotonic_ns: int,
        realtime_seconds: int,
        blake3_chaining_value: bytes,
        suffix_monotonic_ns: int,
        chacha_secret: bytes,
        field_names: tuple[str, str] = ("d23f09b3", "926e2e17"),
        chacha_prefix_material: bytes | None = None,
        chacha_nonce_override: bytes | None = None,
        body_prefix_material: bytes | None = None,
        rc6_key: bytes | None = None,
) -> dict[str, str]:
    """生成两个短值。

    field_names = (第一短值名, 第二短值名)。
      第一短值 = 12B ChaCha (variant A)，固定。
      第二短值 = recipe (mod0 Salsa / mod1 RC6 / mod2 ChaCha16)，见 build_second_short_value。
    """
    if len(blake3_chaining_value) != 32:
        raise ValueError("blake3_chaining_value must be 32 bytes")
    if len(field_names) != 2:
        raise ValueError("field_names must contain the first and second short-value names")

    path = _extract_path_bytes(url_or_path)
    dynamic_word = derive_dynamic_word(dynamic_word_monotonic_ns)
    external_word = derive_external_word(realtime_seconds)
    shared_key = derive_shared_key(blake3_chaining_value, path + dynamic_word)
    chacha_nonce = (
        derive_chacha_nonce(path, dynamic_word, external_word)
        if chacha_nonce_override is None
        else chacha_nonce_override
    )
    chacha_prefix = (
        build_chacha_prefix_material(derive_chacha_static_word(chacha_secret))
        if chacha_prefix_material is None
        else chacha_prefix_material
    )
    if len(chacha_prefix) != 12:
        raise ValueError("chacha_prefix_material must be 12 bytes")

    suffix = derive_suffix_word(suffix_monotonic_ns)

    first_value = encode_value(build_chacha_short_value(
        key=shared_key,
        nonce=chacha_nonce,
        prefix_material=chacha_prefix,
        dynamic_word=dynamic_word,
        external_word=external_word,
    ))
    if not body:
        return {field_names[0]: first_value}
    _, second_raw = build_second_short_value(
        body=body,
        shared_key=shared_key,
        path=path,
        dynamic_word=dynamic_word,
        external_word=external_word,
        suffix=suffix,
        body_prefix_material=body_prefix_material,
        rc6_key=rc6_key,
    )
    return {field_names[0]: first_value, field_names[1]: encode_value(second_raw)}


def derive_x_sap_ri_tail(monotonic_ns: int, runtime_flag: int = 1) -> bytes:
    mt = MT19937((monotonic_ns & MASK32) ^ 0xABCDEF12)
    xor_mask = bytes.fromhex("12efcdab")
    tail = bytearray(
        (mt.next_uint32() & 0xFF) ^ xor_mask[index % len(xor_mask)]
        for index in range(22)
    )
    tail[7] = (tail[7] & 0x0F) | 0x10
    tail[8] = runtime_flag & 1
    return bytes(tail)


def generate_x_sap_ri(realtime_seconds: int, tail: bytes) -> str:
    if not 0 <= realtime_seconds <= MASK32:
        raise ValueError("realtime_seconds must be an unsigned 32-bit value")
    if len(tail) != 22:
        raise ValueError("x-sap-ri tail must be 22 bytes")
    return (realtime_seconds.to_bytes(4, "little") + tail).hex()


def generate_dynamic_x_sap_ri(
        realtime_seconds: int,
        monotonic_ns: int,
        runtime_flag: int = 1,
) -> str:
    return generate_x_sap_ri(
        realtime_seconds,
        derive_x_sap_ri_tail(monotonic_ns, runtime_flag),
    )


def derive_arx_state(path: str, dynamic_word: bytes, sdk=None) -> list[int]:
    """现场推导 ARX 初始 state（21 长度，下标对齐 result[]）。

    完全由 {chacha_secret 常量, blake3_cv 常量, path, dynamic_word} 算出：
      state[0]     = 0x200
      state[1..4]  = chacha_static_secret (4×u64 小端)
      state[5..8]  = derive_shared_key(cv, path+dw)[:32]，尾 4 字节替换为 dynamic_word
      state[18]    = MurmurHash3_x64_128(path+dw) 低 64
      state[19]    = 高 64
      state[20]    = state[18] ^ state[19]
      state[9]     = ARX_STATE9_SEED ^ (state[1]^...^state[8])
    """
    if sdk is None:
        from algorithm.app.context import SDKConfig
        sdk = SDKConfig()
    if len(dynamic_word) != 4:
        raise ValueError("dynamic_word 必须 4 字节")
    state = [0] * 21
    state[0] = 0x200
    secret = sdk.chacha_static_secret
    for index in range(4):
        state[1 + index] = int.from_bytes(secret[index * 8:index * 8 + 8], "little")
    material = path.encode("utf-8") + dynamic_word
    shared = bytearray(derive_shared_key(sdk.blake3_chaining_value, material)[:32])
    shared[28:32] = dynamic_word
    for index in range(4):
        state[5 + index] = int.from_bytes(shared[index * 8:index * 8 + 8], "little")
    mmh = hash_mixer_128bit(material)
    h1 = int.from_bytes(mmh[0:8], "little")
    h2 = int.from_bytes(mmh[8:16], "little")
    state[18] = h1
    state[19] = h2
    state[20] = h1 ^ h2
    fold = 0
    for index in range(1, 9):
        fold ^= state[index]
    state[9] = (ARX_STATE9_SEED ^ fold) & MASK64
    return state
