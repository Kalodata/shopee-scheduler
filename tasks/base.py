"""任务插件统一抽象基类：所有变化的业务链接、拉取接口与提交接口均收口在单个任务 .py 文件中。"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from service.models.app.device.AppContextModel import AppContext


@dataclass
class ValidateOutcome:
    """validate() 返回结果。
    status 取值：
      - "ok"             合规，payload_bytes 可直接调用 submit() 提交
      - "captcha"        账号触发 418 action=3，需要推入过码队列并切换账号
      - "denied"         账号永久风控/封号，需淘汰账号并重放任务
      - "transport_dead" 代理/连接异常，需重绑代理或换号
      - "retry"          临时失败，将任务退回队列重跑
    """
    status: str
    reason: str = ""
    payload_bytes: bytes = b""
    captcha_body: dict[str, Any] | None = None


class BaseTaskPlugin(ABC):
    name: str = "base"
    region: str = "th"
    app_key: str = "PDP.PC"
    requires_login: bool = True

    def create_guest_context(self, proxy_provider: str = "") -> AppContext:
        """非登任务（requires_login=False）覆盖此方法以初始化内存游客上下文。"""
        raise NotImplementedError(f"{self.name} 未实现 create_guest_context()")

    def fetch_remote_stats(self, date_str: str = "") -> dict[str, int] | None:
        """可选：查询上游远端统计（如 {"doing": N, "done": M}），用于按真实结算数核算收益。"""
        return None

    @abstractmethod
    def claim_tasks(self, limit: int = 500) -> list[dict[str, Any]]:
        """从上游任务 API 领取一批任务，返回标准字典列表。"""

    @abstractmethod
    def execute(self, ac: AppContext, task: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """使用账号上下文 ac 执行单条任务，返回 (http_status, raw_body_dict)。"""

    @abstractmethod
    def validate(self, task: dict[str, Any], http_status: int, raw_body: dict[str, Any]) -> ValidateOutcome:
        """校验任务执行结果并打包待提交字节。"""

    @abstractmethod
    def submit(self, task: dict[str, Any], payload_bytes: bytes) -> tuple[bool, int, str]:
        """直连上游结果 API 提交成果，返回 (accepted, http_status, message)。"""
