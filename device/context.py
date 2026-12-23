"""设备会话上下文的统一生命周期门面（创建、初始化、动态演进、持久化与业务请求绑定）。

封装对底层 AppContext、设备环境生成器与多端协议入口的统一编排，
既可作为面向对象的单设备会话句柄，也完整透传底层 AppContext 模型以兼容全部函数式接口。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import random
from typing import Any

from device.environment.realistic import evolve_environment
from device.generated.generate_app_context import generate_app_context
from device.main import initialize_device, load_context, refresh_device_risk_token, save_context
from device.pdp import build_pdp_request, context_from_saved
from service.models.app.device.AppContextModel import AppContext, TransportSettings
from service.models.app.device.RegionProfileModel import RegionProfile


@dataclass
class DeviceContext:
    """单台虚拟设备全生命周期句柄：持有一个完整的 AppContext 会话实例。"""

    app: AppContext  # 底层持久化协议与签名上下文状态

    @classmethod
    def create(
        cls,
        *,
        region_code: str = "th",
        seed: int | None = None,
        now_ms: int | None = None,
        field_inputs: dict | None = None,
        region_profile: RegionProfile | None = None,
        anti_cluster: bool | None = None,
        device_profile: str | None = None,
        transport: TransportSettings | None = None,
    ) -> "DeviceContext":
        """按目标地区与防聚类策略实例化一台全新虚拟设备上下文。"""
        ac = generate_app_context(
            region_code=region_code,
            seed=seed,
            now_ms=now_ms,
            field_inputs=field_inputs,
            region_profile=region_profile,
            anti_cluster=anti_cluster,
            device_profile=device_profile,
        )
        if transport is not None:
            ac.transport = transport
        return cls(app=ac)

    @classmethod
    def load(cls, path: str | Path, *, verify_region: bool = True) -> "DeviceContext":
        """从本地 JSON 上下文快照恢复设备句柄，支持校验地区身份字段一致性。"""
        target = Path(path)
        if verify_region:
            return cls(app=load_context(target))
        return cls(app=AppContext.model_validate_json(target.read_text(encoding="utf-8")))

    @classmethod
    def from_saved(
        cls,
        saved: dict,
        *,
        region_code: str = "th",
        transport: TransportSettings | None = None,
    ) -> "DeviceContext":
        """从已保存账号字典（{app} 或 {cookies, algorithm}）重建设备会话句柄。"""
        return cls(app=context_from_saved(saved, region_code=region_code, transport=transport))

    def save(self, path: str | Path) -> str:
        """将当前设备与算法状态持久化为标准 JSON 快照文件并返回输出路径。"""
        return str(save_context(self.app, Path(path)))

    def initialize(self, *, pn_token: str = "", force: bool = False) -> Any:
        """执行完整设备上行初始化链路（homepage -> config -> report -> ClientStats -> mini_report）。"""
        return initialize_device(self.app, pn_token=pn_token, force=force)

    def refresh_risk_token(self, *, now_ms: int | None = None, refresh_homepage: bool = False) -> str:
        """在切换出口代理或风控衰减后，按增量环境演化结果刷新 riskToken 与短时缓存。"""
        return refresh_device_risk_token(self.app, now_ms=now_ms, refresh_homepage=refresh_homepage)

    def evolve(self, delta_ms: int, *, rng: random.Random | None = None) -> None:
        """推演经过 delta_ms 毫秒后的物理状态演进（电量、内存、存储、流量与传感器噪声）。"""
        evolve_environment(self.app, delta_ms, rng=rng)

    def build_pdp_request(
        self,
        item_id: str,
        shop_id: str = "",
        *,
        language: str | None = None,
        rich_params: bool = False,
    ) -> tuple[str, dict[str, str], dict[str, str]]:
        """生成已签名并同步原生统计状态的一套 /api/v4/pdp/get 请求三元组 (url, headers, cookies)。"""
        return build_pdp_request(self.app, item_id, shop_id, language=language, rich_params=rich_params)


__all__ = ["DeviceContext"]
