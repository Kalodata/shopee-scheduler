"""兼容转发：实现已迁移到 captcha.legacy.distance。"""
from captcha.legacy import distance as _mod

globals().update({_k: _v for _k, _v in vars(_mod).items() if not _k.startswith("__")})
