"""兼容转发：core 包已迁移到 captcha.legacy.core。

保留此包是为了兼容 `from core.envelope import ...` / `import core.codec`
之类的旧引用（如 e3/run_e3.py）。真实的包内容在 captcha/legacy/core。
"""
import pathlib as _pl

__path__ = [str(_pl.Path(__file__).resolve().parent.parent / "captcha" / "legacy" / "core")]
