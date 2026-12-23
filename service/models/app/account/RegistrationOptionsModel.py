from pydantic import BaseModel, Field

from service.models.app.device.AppContextModel import TransportSettings


class RegistrationOptions(BaseModel):
    transport: TransportSettings = Field(default_factory=TransportSettings)
    manual_code: bool = True
    mail_platform: str = "lambda"
    mail_endpoint: str = ""
    mail_token: str = Field("", repr=False)
    mail_options: dict = Field(default_factory=dict)
    mail_timeout: int = Field(120, ge=1)
    captcha_attempts: int = Field(3, ge=1)
    visit_homepage_after_login: bool = False
    homepage_daily_discover: bool = True
    solve_homepage_captcha: bool = True
    captcha_gate_attempts: int = Field(3, ge=1)
    # None 表示按地区默认（TH 默认开启，对齐原版登录后重发 ClientStats 及有 pn_token 时发 SetUserInfo）
    sync_clientstats_after_login: bool | None = None
    register_push_token: bool | None = None
