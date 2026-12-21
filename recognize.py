"""兼容转发：实现已迁移到 captcha.legacy.recognize。"""
from captcha.legacy import recognize as _mod

globals().update({_k: _v for _k, _v in vars(_mod).items() if not _k.startswith("__")})
