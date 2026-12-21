"""验证码统一入口（兼容 shim）。

真实实现已迁移到 captcha.solve；所有验证码相关代码统一放在 E:\verify\captcha 下。
"""
from captcha.solve import solve_captcha, run  # noqa: F401
