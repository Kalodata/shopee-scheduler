"""平台适配模型：纯数据，新增平台只加一个文件。"""
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PlatformProfile:
    name: str
    mode: str                          # "web" | "h5"
    app_key_suffixes: tuple[str, ...]
    config_type_path: Path
    page_path: str
    user_agent: str | None             # None = 使用指纹里的 UA
    sign_engine: str                   # "pure" | "v8"
    sample_url: str = ""               # 回查用：抓包/样本页面
