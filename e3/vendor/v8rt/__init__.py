"""v8rt —— 可配置浏览器式 V8 宿主运行时。

用 Rust 实现，把浏览器式 JS 环境暴露给 Python。所有环境参数
（UA / 屏幕 / 时区 / 语言 / 硬件 / 指纹）声明式可替换，且内部自洽。

    >>> import v8rt
    >>> rt = v8rt.Runtime()   # 内置 default 即真测 Chrome 154 / macOS
    >>> with rt.session() as s:
    ...     s.load_files("app.js")          # 按浏览器语义加载（依次执行）
    ...     s.eval("navigator.userAgent")

时区是 V8 的进程级状态：一个 Runtime 绑定一种环境。多环境需多进程。

配置表（``Runtime(profile=...)``）的键与含义见 ``v8rt.config_doc()`` /
``v8rt.describe()``，等价于 JS 端 ``__v8rt_env.<键>``——换 profile 即换指纹，无需改代码。
"""
from pathlib import Path as _Path

from ._native import (
    JsError,
    Runtime,
    Session,
    __version__,
    builtin_presets,
    resolve_env,
)

# config_doc：新构建里由 Rust 提供（键名取自 resolve()，权威）；老 .so 退回内置说明。
try:
    from ._native import config_doc as _config_doc_native
except ImportError:  # pragma: no cover - 老扩展兜底
    _config_doc_native = None

__all__ = [
    "Runtime",
    "Session",
    "JsError",
    "builtin_presets",
    "resolve_env",
    "presets",
    "config_doc",
    "describe",
    "__version__",
]


def presets() -> list[str]:
    """列出所有内置预设名（可直接传给 ``Runtime(preset=...)``）。"""
    return builtin_presets()


# ── 配置参数说明（中文）──────────────────────────────────────────────
_CONFIG_DOC_FALLBACK: list[tuple[str, str]] = [
    ("userAgent", "navigator.userAgent（值来自 identity/browser 推导；可直接覆盖）"),
    ("appVersion", "navigator.appVersion（随 UA 变化）"),
    ("platform", "navigator.platform（由 identity.os 推导）"),
    ("vendor", "navigator.vendor（由 browser.vendor 推导）"),
    ("language", "navigator.language（来自 locale.language）"),
    ("languages", "navigator.languages（来自 locale.language 的列表）"),
    ("timezone", "Intl 时区（来自 locale.timezone；进程级：一个 Runtime 一种）"),
    ("timezoneOffsetMin", "getTimezoneOffset()（由 timezone 推导）"),
    ("screen", "screen.*（width/height/avail*/colorDepth/dpr，来自 display.*）"),
    ("hardware", "hardwareConcurrency/deviceMemory/maxTouchPoints（来自 hardware.*）"),
    ("uaData", "navigator.userAgentData（由 identity/browser 推导；可整体覆盖）"),
    ("scriptBase", "error.stack 的脚本来源前缀（避免暴露宿主绝对路径，T4）"),
    ("entropySeed", "熵源种子（固定种子 → 结果可复现）"),
    ("surface", "window 表面树：navigator/screen/location 等的**值**（递归装进 window，最贴近真机 dump）"),
    ("behavior", "接口对象的值：permissions/webgl/audio/canPlayType…（形状/行为在 JS，**值**在此；换此即换指纹）"),
    ("scripts", "页面 <script src> 来源列表（合成 <script> 元素）"),
    ("pageUrl", "页面 URL（location 源，≈ window.location.href）"),
    ("realFetch", "是否真发网络（fetch/XHR 走真实网络；Runtime(real_fetch=True) 置位）"),
    ("hostFetch", "host-pending：fetch/XHR 挂起交 Python 宿主回填（Runtime(host_fetch=True) 置位）"),
]


def config_doc() -> list[tuple[str, str, str]]:
    """列出 Runtime 配置表的 ``[(键, 默认值JSON串, 中文说明), ...]``。

    键名与 JS 端 ``__v8rt_env.<键>`` 一致（同源，换名不会漏）。
    """
    if _config_doc_native is not None:
        return _config_doc_native()
    return [(k, "", d) for k, d in _CONFIG_DOC_FALLBACK]


def describe() -> None:
    """打印配置表的中文说明（键 / 含义）。"""
    print("v8rt 配置表（Runtime(profile=...) 的键；等价 JS 端 __v8rt_env.<键>）：\n")
    for name, _default, doc in config_doc():
        print(f"  {name:<18} {doc}")
    print("\n提示：所有**值**都可放 profile；指纹类值集中在 profile['behavior'].* 与 profile['surface']。")
    print("换 profile 即换整套指纹，无需改代码。")


# ── 脚本加载（浏览器语义：依次执行；异常默认不中断）──────────────────
_native_load_files = getattr(Session, "load_files", None)


def _coerce_paths(paths) -> list[str]:
    """接受 单文件 / 多文件 / 目录（目录展开为该目录下 ``*.js``，按名排序）。"""
    if isinstance(paths, (str, _Path)):
        paths = [paths]
    out: list[str] = []
    for p in paths:
        p = _Path(p)
        if p.is_dir():
            out.extend(sorted(str(x) for x in p.glob("*.js")))
        else:
            out.append(str(p))
    return out


def _load_files(self, paths, continue_on_error: bool = True,
                drain: bool = False, drain_timeout: float | None = None):
    """按**浏览器语义**依次加载并执行 JS 文件。

    每个文件 = 一个 ``<script>``：**依次执行**、来源标签=文件名；脚本未捕获的异常
    **默认不中断**（一个 ``<script>`` 报错不影响后续）。返回 ``[(文件名, 错误或None), ...]``。

    Args:
        paths: 单个路径 / 路径列表 / 目录（目录展开为该目录下 ``*.js``，按名排序）。
        continue_on_error: 出错是否继续（默认 True，对齐浏览器）。
        drain: 加载后是否排空事件循环（默认 False，对齐浏览器——脚本执行完才进事件循环）。
        drain_timeout: ``drain`` 的超时秒数。
    """
    plist = _coerce_paths(paths)
    if _native_load_files is not None:
        res = _native_load_files(self, plist, continue_on_error)
    else:  # 老扩展：Python 回退（语义一致）
        res = []
        for p in plist:
            name = _Path(p).name
            try:
                self.run(p)
                res.append((name, None))
            except Exception as e:  # noqa: BLE001
                if not continue_on_error:
                    raise
                res.append((name, str(e)))
    if drain:
        self.drain(timeout=drain_timeout)
    return res


Session.load_files = _load_files
