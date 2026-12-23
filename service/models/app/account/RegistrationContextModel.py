from pydantic import BaseModel, Field, PrivateAttr

from service.models.app.account.AccountModel import AccountResult
from service.models.app.account.RegistrationOptionsModel import RegistrationOptions
from service.models.app.device.AppContextModel import AppContext


class OtpState(BaseModel):
    need_captcha: bool = False
    initialized: bool = False
    app_key: str = "User.APP"
    scene: str = "signup_email"
    captcha_signature: str = Field("", repr=False)
    mail_baseline: dict | None = None
    code: str = Field("", repr=False)
    email_otp_token: str = Field("", repr=False)


class RegistrationContext(BaseModel):
    app: AppContext
    email: str
    password: str = Field(repr=False)
    options: RegistrationOptions = Field(default_factory=RegistrationOptions)
    otp: OtpState = Field(default_factory=OtpState)
    account: AccountResult = Field(default_factory=AccountResult)
    _tcp_session: object = PrivateAttr(default=None)
    _mail_platform: object = PrivateAttr(default=None)
    _on_email_consumed: object = PrivateAttr(default=None)

    def close(self):
        if self._tcp_session is not None:
            self._tcp_session.close()
            self._tcp_session = None
