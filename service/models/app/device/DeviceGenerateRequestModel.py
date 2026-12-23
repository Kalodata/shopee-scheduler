from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class DeviceGenerateRequest(BaseModel):
    """设备生成请求；对应 device.main.main。"""

    model_config = ConfigDict(extra="forbid")

    region: str = Field("br", description="地区代码：br / id / tw / th / vn")
    seed: int | None = Field(None, description="随机种子；为空则随机")
    proxy: str = Field("", description="HTTP 代理；为空直连")
    tcp_interface: str = Field("", description="原生 TCP 出口网卡；如 en0")
    tcp_dns_mode: Literal['system', 'doh'] = Field('system', description='TCP直连DNS来源；doh跳过系统DNS')
    tcp_send_sni: bool = Field(True, description='是否发送TLS SNI；关闭后仍校验证书链和目标域名')
