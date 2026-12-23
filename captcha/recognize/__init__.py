"""验证码识别入口：按 captcha_type 分代，按需加载对应模型。

5/10使用recognize返回手柄位移；11使用locate_piece返回二维目标及块图尺寸。
"""
import threading

from captcha.recognize.api import identify_payload, recognize_payload
from captcha.recognize.geometry import position

__all__ = ["identify", "identify_payload", "recognize", "recognize_payload", "locate_piece"]

# 模型推理不保证线程安全；只串行识别，网络等待仍可并行。
_RECOGNIZE_LOCK = threading.Lock()


def _detector(captcha_type: int):
    """按代数返回识别模块；模型只在首次调用时加载。"""
    if captcha_type == 5:
        from captcha.recognize import type5
        return type5
    if captcha_type == 10:
        from captcha.recognize import type10
        return type10
    raise ValueError("不支持的验证码代数：%r（当前仅支持 5 / 10）" % (captcha_type,))


def recognize(captcha: dict, captcha_type: int | None = None) -> int | None:
    """返回滑块拖拽距离（int）或 None；只加载当前代数需要的模型。"""
    if captcha_type is None:
        captcha_type = captcha.get("captcha_type")
    with _RECOGNIZE_LOCK:
        return _detector(captcha_type).recognize(captcha)


def recognize_redis(captcha: dict, captcha_type: int | None = None) -> int | None:
    """优先查历史轨迹库；只有 type 10 有独立 Redis 路径，其余仍走本地识别。"""
    if captcha_type is None:
        captcha_type = captcha.get("captcha_type")
    with _RECOGNIZE_LOCK:
        detector = _detector(captcha_type)
        if captcha_type == 10:
            return detector.recognize_redis(captcha)
        return detector.recognize(captcha)


def identify(captcha: dict, captcha_type: int | None = None) -> dict | None:
    """返回拼图目标终点坐标 {"x", "y"}；识别失败返回 None。

    距离仍由 recognize 决定；坐标取本次 args 曲线上该距离对应的拼图位置。
    """
    if captcha_type is None:
        captcha_type = captcha.get("captcha_type")
    if captcha_type == 11:
        target = locate_piece(captcha)
        return None if target is None else {"x": target.x, "y": target.y}
    distance = recognize(captcha, captcha_type)
    if distance is None:
        return None
    args = (captcha.get("captcha_body") or {}).get("args") or []
    x, y, _angle = position(distance, args)
    return {"x": float(x), "y": float(y)}


def locate_piece(captcha: dict):
    """三代独立入口；没有单一手柄位移，也不读取args曲线。"""
    from captcha.recognize import type11

    with _RECOGNIZE_LOCK:
        return type11.recognize(captcha)
