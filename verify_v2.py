"""兼容转发：实现已迁移到 captcha.legacy.verify_v2。"""
from captcha.legacy import verify_v2 as _mod

globals().update({_k: _v for _k, _v in vars(_mod).items() if not _k.startswith("__")})
