"""SAP 签名使用的本地 V8 运行时。

扩展按「平台-架构」分别打包，同名目录下共存：

    _native.macos-arm64.abi3.so
    _native.linux-x86_64.abi3.so

导入时按当前进程的 ``sys.platform`` + ``platform.machine()`` 选对应的那份，
所以同一份代码在 macOS 开发机和 Linux 服务器上都不用改。
"""
import importlib.util
import platform
import sys
from importlib.machinery import ExtensionFileLoader
from pathlib import Path

_MODULE = "_native"
_DIRECTORY = Path(__file__).resolve().parent

# 文件名里统一用 x86_64 / arm64 两种写法
_MACHINE = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "arm64": "arm64",
    "aarch64": "arm64",
}.get(platform.machine().lower(), platform.machine().lower())

if sys.platform == "darwin":
    _PLATFORM = "macos"
elif sys.platform.startswith("linux"):
    _PLATFORM = "linux"
else:
    _PLATFORM = sys.platform


def _candidates():
    """先找当前平台专用的那份，再回退到老布局的单份 ``_native.abi3.so``。"""
    yield _DIRECTORY / f"{_MODULE}.{_PLATFORM}-{_MACHINE}.abi3.so"
    yield _DIRECTORY / f"{_MODULE}.abi3.so"


def _load_native():
    for path in _candidates():
        if path.is_file():
            # 文件名带平台后缀，正常 import 机制加载不了，用 loader 显式指定模块名
            loader = ExtensionFileLoader(_MODULE, str(path))
            spec = importlib.util.spec_from_file_location(_MODULE, str(path), loader=loader)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            # 让 `import sap.v8rt._native` 也拿到同一个模块对象
            sys.modules[f"{__name__}.{_MODULE}"] = module
            return module
    expected = _candidates().__next__().name
    found = sorted(p.name for p in _DIRECTORY.glob(f"{_MODULE}*.so"))
    raise ImportError(
        "找不到当前平台的 V8 扩展 %s（平台 %s-%s）；目录里现有：%s"
        % (expected, _PLATFORM, _MACHINE, found or "无")
    )


_native = _load_native()

Runtime = _native.Runtime
