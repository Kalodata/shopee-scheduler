"""四版本长值解密及结构读取；保留原decrypt_long_value返回格式。"""
import struct

from algorithm.ciphers import custom_base64_decode
from algorithm.app.context import SDKConfig
from algorithm.app.signature import flatbuffer
from algorithm.app.signature.long_value import _recover_dynamic_word, decrypt_value



def detect_version(long_value: str, x_sap_ri_hex: str) -> dict:
    candidates = _recover_dynamic_word(custom_base64_decode(long_value), x_sap_ri_hex)
    if len(candidates) != 1:
        raise ValueError("无法唯一恢复动态字：长值或同次RI不匹配")
    word, version, length, checksum, _ = candidates[0]
    return dict(version=version, dynamic_word=word.hex(), body_len=length, checksum=checksum, candidates=1)


def decrypt_long_value(long_value: str, path: str, sdk: SDKConfig = None,
                       x_sap_ri_hex: str = None) -> tuple[bytes, dict]:
    if x_sap_ri_hex is None:
        raise ValueError("四版本解密需要同次x-sap-ri")
    plain, info = decrypt_value(long_value, path, x_sap_ri_hex, sdk)
    try:
        fields = flatbuffer.deserialize_full(plain)
    except (ValueError, UnicodeError, struct.error, IndexError) as error:
        raise ValueError("明文结构不匹配，请检查同次完整path/query与请求配置") from error
    fields["_meta"] = {"version": info["version"], "dynamic_word": info["dynamic_word"], "body_len": len(plain)}
    return plain, fields
