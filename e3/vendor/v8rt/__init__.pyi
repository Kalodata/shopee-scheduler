"""v8rt 类型存根。"""

from typing import Any, Callable, Optional, Union
from typing_extensions import TypedDict  # noqa: F401  (3.13 已内置，保留兼容)

JsonValue = Union[None, bool, int, float, str, list["JsonValue"], dict[str, "JsonValue"]]

class EnvProfile(TypedDict, total=False):
    identity: dict[str, Any]
    browser: dict[str, Any]
    display: dict[str, Any]
    locale: dict[str, Any]
    hardware: dict[str, Any]
    entropy: dict[str, Any]

class JsError(Exception):
    """JS 执行期错误（含调用栈）。"""

class Session:
    """JS 执行环境，支持 with 语法。"""

    def eval(self, code: str) -> JsonValue:
        """求值一段 JS，返回 Python 原生值。"""
        ...

    def eval_host(self, code: str) -> JsonValue:
        """宿主工具求值：可引用框架内部 __v8rt_*（__v8rt_mock / __v8rt_network_log /
        __v8rt_realm_ns(win) 等），页面脚本与 eval 看不到。声明只在本次求值内有效。"""
        ...

    def eval_sync(self, code: str) -> JsonValue:
        """求值并同步排空事件循环（跑完 await/timer 后再取结果）。"""
        ...

    def run_file(self, path: str) -> str:
        """运行一个 JS 文件，返回其完成值的 JSON 字符串。"""
        ...

    def run(self, path: str, dump: Optional[str] = None) -> JsonValue:
        """运行文件并排空事件循环；给了 dump 表达式则返回其求值结果。"""
        ...

    def call(self, name: str, args: Optional[list[JsonValue]] = None) -> JsonValue:
        """调用一个全局 JS 函数，参数与返回值自动转换。"""
        ...

    def drain(self, timeout: Optional[float] = None) -> bool:
        """排空事件循环直到空闲或超时。返回是否空闲。"""
        ...

    def pump(self, timeout: Optional[float] = None) -> str:
        """推进事件循环，暴露 host-pending 状态：返回 "idle" / "timeout" / "waiting_host"。

        host_fetch=True 时，JS 的 fetch/异步 XHR 被挂起等宿主回填。宿主循环范式：
            while s.pump(0.2) == "waiting_host":
                for r in s.pending_requests():
                    resp = my_transport(r)
                    s.complete_request(r["id"], resp.status, resp.headers, resp.body)
        """
        ...

    def pending_requests(self) -> list[dict]:
        """host-pending：取出等待宿主处理的请求。每项 {id, method, url, headers(dict), body(bytes)}。"""
        ...

    def complete_request(
        self,
        id: int,
        status: int,
        headers: Optional[dict] = None,
        body: Optional[str] = None,
        status_text: Optional[str] = None,
    ) -> None:
        """host-pending：回填一条成功响应（下次 pump/drain 投递回 JS，resolve 对应 Promise）。"""
        ...

    def fail_request(self, id: int, error: str) -> None:
        """host-pending：回填一条失败（JS 侧 fetch reject / 异步 XHR 空响应）。"""
        ...

    def load_page(
        self,
        url: Optional[str] = None,
        html: Optional[str] = None,
        timeout: float = 30.0,
        fetcher: Optional[Callable[[dict], Optional[dict]]] = None,
    ) -> dict:
        """浏览器式**整页加载**：取 HTML → 建 DOM 树 → 按文档序加载/执行 <script>
        （遵守 defer/async 顺序）→ 派发 DOMContentLoaded/load。内部用 pump 循环推进事件循环。

        - url / html：二选一（都给则用 html，url 仅作文档 URL 与相对资源基准）。
        - timeout：整页加载总预算（秒）。load 触发后即使还有残留定时器/beacon 也会停。
        - fetcher：**host_fetch 模式**下的回填回调 fn(req: dict) -> dict | None——
          req = {id, method, url, headers, body}；返回 {status, headers?, body?, status_text?}，
          返回 None 或抛异常 → 该请求判失败。mock / real_fetch 模式无需传。

        返回 {"readyState", "loadFired", "timedOut", "network_log"}。

        限制：不支持 ES 模块（type=module 跳过）；HTML 为正则级解析；子资源（css/img）仅记
        网络出口 + 派发元素 load，不做真实渲染。
        """
        ...

    def describe_env(self) -> str:
        """环境快照（JSON 字符串），用于自检/回归。"""
        ...

    def missing(self) -> list[str]:
        """本次运行中访问到的未实现属性（去重、已排序）。

        运行中这些访问会红色告警到 stderr 并继续执行。
        数据类缺失可用配置 overrides/surface 补齐（无需重编译）；
        行为类缺失需补代码。
        """
        ...

    def network_log(self) -> list[dict]:
        """网络出口日志：每次 fetch / XMLHttpRequest.send / navigator.sendBeacon 的记录。

        每项形如 {kind, method, url, headers, body, stack, time}。框架**不真发请求**，
        但加密结果最终都要经出口提交——`stack` 是调用栈，从出口反查即可定位加密入口。
        """
        ...

    def env_trace(self) -> list[dict]:
        """环境访问轨迹（诊断模式）：脚本对 navigator/screen/location/document/history 的每次访问。

        每项形如 {path, kind, value}，kind 为 read（读到值）/ behavior（函数）/ missing（未实现）。
        这就是「环境检测流」：反爬读了什么属性、读到什么值，全程可见，用来和真实浏览器对比、
        定位环境检测点。非诊断模式返回空列表。
        """
        ...

    def missing_classified(self) -> dict[str, list[str]]:
        """同 missing()，但按**该怎么补**分成两类，键为 behavior/data。

        - data     目标是**可读的值**（字符串/数字/布尔/null/数据对象）→ **dump**
                   （`Runtime(dump=True)` 生成采集脚本，或改配置）；
        - behavior **接口/行为对象**（是对象或函数，JSON 存不下）→ **不 dump**，需写 JS 源码模拟。

        判据是"能不能 dump"，不是"值会不会变"。判据表见 `crates/v8rt-config/src/classify.rs`。
        """
        ...

    @staticmethod
    def set_global_read_trace(on: bool) -> None:
        """引擎层「全局读未命中」记录（裸标识符/`window.X` 未命中）。

        先设 `V8RT_GLOBAL_READ_LOG=<path>` 指定日志（未设则 stdout）。
        被动 IC 钩子，不装 Proxy、不改对象图。
        """
        ...

    @staticmethod
    def set_member_read_trace(on: bool) -> None:
        """引擎层「**成员属性**读未命中」记录（`obj.missing`）——比全局未命中更接近
        "内层 VM 读到 undefined 的环境缺口"的真实形态（属性链）。

        先设 `V8RT_MEMBER_READ_LOG=<path>` 指定日志（未设则 stdout）。
        日志带 **receiver 构造器名 + InstanceType**，可直接回答"缺的是哪个接口的哪个成员"。
        被动 IC 钩子，不装 Proxy、不改对象图、零破绽。
        """
        ...

    def __enter__(self) -> "Session": ...
    def __exit__(self, *exc: Any) -> None: ...

class Runtime:
    """运行时工厂。一个实例绑定一份环境配置。"""

    def __init__(
        self,
        profile: Optional[Union[EnvProfile, str]] = None,
        preset: Optional[str] = None,
        budget: Optional[float] = None,
        frozen_time: Optional[float] = None,
        pure: bool = False,
        script_timeout: Optional[float] = None,
        dump: bool = False,
        html: Optional[str] = None,
        debug: bool = False,
        real_fetch: bool = False,
        host_fetch: bool = False,
        track_missing: bool = False,
        virtual_time: bool = False,
    ) -> None:
        """html: 一段 HTML 文本；给了就用它装载 DOM（document.links 等元素集合
        随之反映真实页面），不给则用空壳 <html><head></head><body></body></html>。

        debug: 调试开关。开启后把**已实现能力**的访问（DOM 查询/事件、env 读取）按发生顺序打到
        stderr——这些日志都在**实现处**（dom.js 的 __v8rt_dbg、surface.js/location.js 的 getter），
        **不包任何 Proxy、不改被测对象、零破绽**（铁律 #9）。关闭（默认）则完全静默。
        ⚠️ debug **不会**开启缺失追踪 Proxy（见 track_missing）——"[未实现]属性"告警需同时开 track_missing。
        **dump 也受 debug 控制**：debug=False 时即使 dump=True 也不生成采集脚本。

        track_missing: 缺失属性追踪开关。开启后给 navigator/document/screen/history 装
        Proxy 记录**未实现**成员访问（供 missing()/missing_classified()/collect/dump 用——
        抓未实现属性是 Proxy 唯一不可替代的能力：属性没实现、实现处无钩子可埋）。
        **代价**：Proxy 会让方法每次返回新 bound 函数，document.querySelector 不自等、
        不等于 Document.prototype.querySelector——是一眼识破的指纹破绽（铁律 #9）。
        所以**默认关**，实战/过检测运行必须关（navigator/document 保持 raw 对象、身份真机化）；
        **仅 dump 或显式 track_missing 时开启；debug 单独开不碰 Proxy**。"""
        ...

def builtin_presets() -> list[str]:
    """列出内置预设名。"""
    ...

def presets() -> list[str]:
    """列出所有内置预设名。"""
    ...

def resolve_env(profile: Union[EnvProfile, str]) -> str:
    """校验一份配置，返回归一化后的环境 JSON（不建 V8，快）。"""
    ...

__version__: str
