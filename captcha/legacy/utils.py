import base64
import hashlib
import json
from dataclasses import dataclass, field

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad


@dataclass
class CaptchaInfo:
    tracking_id: str = None
    business: str = None


@dataclass
class Response:
    action_type: int = -1
    tracking_uuid: str = None
    is_login: bool = False
    unknow: int = -1
    challenge_type: int = -1
    is_customized: bool = False
    captcha_extra_info: CaptchaInfo = field(default_factory=CaptchaInfo)
    is_app: bool = False
    error: str = None


def get_web_url(tracking_id, region: str = "id"):
    url = f"https://shopee.co.{region}/verify/captcha?anti_bot_tracking_id={tracking_id}&app_key=Cart.PC&client_id=1&next=https%3A%2F%2Fshopee.co.{region}%2Fverify%2Ftraffic%3F%3Fclient_id%3D%26next%3Dhttps%253A%252F%252Fshopee.co.{region}%252F%26redirect_type%3D2%26should_replace_history%3Dtrue&redirect_type=2&scene=crawler_item&should_replace_history=true"
    return url


def derive_key_and_iv(password: bytes, salt: bytes, key_length=32, iv_length=16):
    d = d_i = b''
    while len(d) < key_length + iv_length:
        d_i = hashlib.md5(d_i + password + salt).digest()
        d += d_i
    return d[:key_length], d[key_length:key_length + iv_length]


def decrypt_cryptojs(encrypted_base64: str, password: str):
    try:
        encrypted_bytes = base64.b64decode(encrypted_base64)
    except Exception as e:
        return f"Base64 解码失败: {e}"
    if encrypted_bytes[:8] != b'Salted__':
        raise ValueError("数据格式不正确，缺少 'Salted__' 头")
    salt = encrypted_bytes[8:16]
    ciphertext = encrypted_bytes[16:]
    key, iv = derive_key_and_iv(password.encode('utf-8'), salt, key_length=32, iv_length=16)
    try:
        cipher = AES.new(key, AES.MODE_CBC, iv)
        decrypted_padded = cipher.decrypt(ciphertext)
        decrypted_data = unpad(decrypted_padded, AES.block_size)
        return decrypted_data.decode('utf-8')
    except Exception as e:
        return f"解密失败: {e}"


def base64_to_image(base64_str: str, save_path: str):
    """
    将Base64编码转为图片并保存
    :param base64_str: 图片的Base64编码字符串（可带/不带data:image前缀）
    :param save_path: 图片保存路径（如"output.png"、"images/shopee.jpg"）
    :return: 成功返回True，失败返回False
    """
    try:
        if "," in base64_str:
            base64_str = base64_str.split(",")[1]
        img_data = base64.b64decode(base64_str)
        with open(save_path, "wb") as f:
            f.write(img_data)
        return True
    except (base64.binascii.Error, IOError, TypeError) as e:
        print(f"转换失败: {e}")
        return False


class ParseResponse:
    _region = "id"
    _response = Response()
    _resp = ""

    def __init__(self, response: str | dict):
        self._resp = response

        if isinstance(response, str):
            response = json.loads(response)
        captcha_info = response.get("6", {})
        self._response = Response(
            action_type=response.get("0", -1),
            tracking_uuid=response.get("1", None),
            is_login=response.get("2", False),
            unknow=response.get("3", -1),
            challenge_type=response.get("4", -1),
            is_customized=response.get("5", False),
            captcha_extra_info=CaptchaInfo(
                tracking_id=captcha_info.get("0", None),
                business=captcha_info.get("1", None)
            ),
            is_app=response.get("7", False),
            error=response.get("error", None)
        )

    def verify(self) -> str:
        if self._response.challenge_type == 1:
            return get_web_url(self._response.captcha_extra_info.tracking_id, self._region)
        else:
            return ""

    def text(self) -> str | dict:
        return self._resp
