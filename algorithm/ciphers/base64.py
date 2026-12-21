# -*- coding: utf-8 -*-
"""自定义 Base64：标准编码后按 alphabet 置换；app / web 只是 alphabet 不同。"""
import base64

STANDARD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
APP_ALPHABET = "shopEeSHOPDFTACGkrIJ45KLBM+NQcdRU1VW89XYwxZabfgijlmntquvyz02/376"
SAP_ALPHABET = "shopEeSHOPkrIJ45KL02/376BM+NQcdRntquvU1VW89XDFTACGYwxZabfgijlmyz"


def custom_base64_encode(data: bytes, alphabet: str = APP_ALPHABET,
                         standard_alphabet: str = STANDARD_ALPHABET) -> str:
    standard = base64.b64encode(data).decode("ascii")
    return standard.translate(str.maketrans(standard_alphabet, alphabet))


def custom_base64_decode(value: str, alphabet: str = APP_ALPHABET,
                         standard_alphabet: str = STANDARD_ALPHABET) -> bytes:
    standard = value.translate(str.maketrans(alphabet, standard_alphabet))
    return base64.b64decode(standard, validate=True)
