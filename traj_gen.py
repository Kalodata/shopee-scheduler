"""兼容转发：实现已迁移到 captcha.legacy.traj_gen。"""
from captcha.legacy import traj_gen as _mod

globals().update({_k: _v for _k, _v in vars(_mod).items() if not _k.startswith("__")})
