"""兼容转发：实现已迁移到 captcha.legacy.<name>。

不要在这里实现逻辑；所有验证码实现统一放在 E:\verify\captcha 下。
"""
from captcha.legacy import generate as _mod

globals().update({_k: _v for _k, _v in vars(_mod).items() if not _k.startswith("__")})
