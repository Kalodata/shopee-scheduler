"""三代自由拖放：返回整块图片相对280×150底图的目标左上角。"""
import base64
from io import BytesIO
from typing import Literal

from PIL import Image
from pydantic import BaseModel, ConfigDict

from captcha import config


class PieceTarget(BaseModel):
    model_config = ConfigDict(frozen=True)

    x: int
    y: int
    width: int
    height: int
    grade: Literal['low','medium','high','exact_bank']
    confidence: float | None = None


_model = None


def load_model():
    global _model
    if _model is None:
        import torch
        from captcha.recognize.type11_model import Type11Recognizer

        if config.TYPE11_DEVICE == "cpu":
            torch.set_num_threads(config.TYPE11_CPU_THREADS)
        _model = Type11Recognizer(config.TYPE11_MODEL, device=config.TYPE11_DEVICE, tta=True)
    return _model


def recognize(captcha: dict) -> PieceTarget | None:
    body = captcha.get("captcha_body") or {}
    required = ("bg_img", "puzzle_img", "y_coordinate")
    if any(name not in body for name in required):
        raise ValueError("type11需要本次generate的bg_img、puzzle_img、y_coordinate")
    prediction = load_model().locate(body["bg_img"], body["puzzle_img"], body["y_coordinate"])
    if prediction is None:
        return None
    raw = base64.b64decode(body["puzzle_img"].split(",")[-1])
    with Image.open(BytesIO(raw)) as image:
        width, height = image.size
    return PieceTarget(x=prediction["x"], y=prediction["y_top"], width=width, height=height,
                       grade=prediction["grade"], confidence=prediction.get("model_conf"))
