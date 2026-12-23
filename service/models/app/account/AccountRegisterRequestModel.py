from pydantic import BaseModel, ConfigDict, Field


class AccountRegisterRequest(BaseModel):
    """账号注册请求；固定邮箱或按示范地址派生动态邮箱。"""

    model_config = ConfigDict(extra="forbid")

    region: str = Field("br", description="地区：br / id / th / tw / vn")
    email: str = Field(
        "", description="固定模式为注册邮箱；动态模式为示范邮箱（只取 @ 后的域名）")
    mail_endpoint: str = Field(
        "", description="固定模式为接码地址；动态模式为带 email 查询参数的示范地址")
    password: str = Field("", description="注册密码；为空读取系统设置")
    dynamic_email: bool = Field(
        False, description="true=按示范 URL 派生 count 个邮箱，各自建一个注册任务")
    count: int = Field(1, ge=1, le=200, description="动态模式生成并注册的数量；固定模式必须为 1")
    proxy: str = Field("", description="HTTP 代理；为空读取系统设置")
    tcp_interface: str = Field("", description="TCP 出口网卡；为空读取系统设置")
    mail_timeout: int = Field(120, ge=1, description="接码超时秒数")
