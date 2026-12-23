"""第 5 代（滑块）：YOLO 缺口检测 + generate 曲线映射。

只有识别入口分派到 type == 5 时才导入本模块并加载 YOLO 权重。
"""
from pathlib import Path

from captcha import config
from captcha.recognize import detector

_model = None


def load_model(model_path: str | Path | None = None):
    global _model
    if _model is None:
        _model = detector.load_model(model_path or config.TYPE5_YOLO_MODEL)
    return _model


def recognize(captcha: dict) -> int | None:
    """返回滑块需要拖拽的距离（int）；未识别出目标返回 None。"""
    result = detector.recognize_captcha(load_model(), captcha)
    if result is None:
        return None
    return int(result["handle_distance"])
