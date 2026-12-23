"""识别接口请求模型：背景图 + 代数 + 曲线参数。"""
from pydantic import BaseModel, Field


class CaptchaRecognizeRequest(BaseModel):
    """直接识别一张验证码背景图。"""

    type: int = Field(ge=0, le=255, description="验证码代数：当前支持 5 / 10")
    bg_img: str = Field(description="背景图 base64 或 data URI")
    args: list[float | int] | None = Field(
        default=None, description="本次 generate 的 5/6 个曲线参数；type 5/10 均需要，五参数二代会重新换算距离")
    puzzle_img: str | None = Field(default=None, description="拼图 base64；不传时用检测框尺寸近似")

    def to_kwargs(self) -> dict:
        """直接展开给 captcha.recognize.api.recognize_payload。"""
        return {
            "bg_img": self.bg_img,
            "captcha_type": self.type,
            "puzzle_img": self.puzzle_img,
            "args": self.args,
        }
