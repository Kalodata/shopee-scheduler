"""app 场景的 Base64 别名：默认 alphabet 固定为 APP_ALPHABET。"""
from algorithm.ciphers.base64 import (
    APP_ALPHABET,
    STANDARD_ALPHABET,
    custom_base64_decode as _decode,
    custom_base64_encode as _encode,
)


def custom_base64_encode(
        data: bytes,
        standard_alphabet: str = STANDARD_ALPHABET,
        custom_alphabet: str = APP_ALPHABET,
) -> str:
    return _encode(data, alphabet=custom_alphabet, standard_alphabet=standard_alphabet)


def custom_base64_decode(
        value: str,
        standard_alphabet: str = STANDARD_ALPHABET,
        custom_alphabet: str = APP_ALPHABET,
) -> bytes:
    return _decode(value, alphabet=custom_alphabet, standard_alphabet=standard_alphabet)
