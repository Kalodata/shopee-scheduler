"""第 10 代（题库）：图片 MD5 / ResNet 特征匹配。

只有识别入口分派到 type == 10 时才导入本模块并加载题库与 ResNet 权重。
"""
from pathlib import Path
import math

from captcha import config
from captcha.recognize import question_bank
from captcha.recognize.geometry import handle_distance_from_piece_x
from loguru import logger

_bank = None


def load_bank(bank_path: str | Path | None = None,
              model_path: str | Path | None = None) -> dict:
    global _bank
    if _bank is None:
        _bank = question_bank.load_question_bank(
            bank_path or config.TYPE10_QUESTION_BANK,
            model_path or config.TYPE10_RESNET_MODEL,
        )
    return _bank


def recognize(captcha: dict) -> int | None:
    """曲线相同的六参数保留n；其余按图库x与本次args换算。"""
    args = (captcha.get("captcha_body") or {}).get("args") or []
    if len(args) not in (5, 6):
        raise ValueError("二代识别需要本次 generate 的 5/6 个 args，不能仅凭背景图复用旧 n")
    result = question_bank.recognize_type10(
        load_bank(), captcha, config.TYPE10_QUESTION_BANK_THRESHOLD)
    if result is None:
        return None
    recorded_args = result.get('recorded_args')
    if len(args) == 6:
        if recorded_args is None:
            # 兼容只返回历史n的旧调用方；真实新题库记录均带曲线元数据。
            return int(result['handle_distance'])
        if len(recorded_args) == 6 and all(
                math.isclose(float(old),float(current),rel_tol=0,abs_tol=1e-9)
                for old,current in zip(recorded_args,args)):
            return int(result['handle_distance'])

    target_x = result.get("recorded_x")
    if isinstance(target_x, bool) or not isinstance(target_x, (int, float)):
        logger.warning("二代命中记录的曲线不同或为五参数，且缺少有效x，停止提交")
        return None
    mapping = handle_distance_from_piece_x(target_x, args)
    if not mapping.reachable:
        logger.warning("图库 x={} 超出当前曲线范围 [{}, {}]，最近误差={}，停止提交",
                       target_x, mapping.min_piece_x, mapping.max_piece_x, mapping.x_error)
        return None
    logger.debug("二代{}参数：图库x={} → h={}，实际拼图x={}，误差={}",
                 len(args),target_x,mapping.handle_distance,mapping.piece_x,mapping.x_error)
    return mapping.handle_distance


def recognize_redis(captcha: dict) -> int | None:
    """五参数用本地库 x；六参数保留 Redis 历史距离路径。"""
    args = (captcha.get("captcha_body") or {}).get("args") or []
    if len(args) == 5:
        # Redis 旧记录只有历史手柄距离，缺少本次曲线所需的拼图 x。
        return recognize(captcha)
    if len(args) != 6:
        raise ValueError("二代识别需要本次 generate 的 5/6 个 args")
    result = question_bank.recognize_type10_redist(captcha)
    if result is not None:
        # 与已验证项目一致：轨迹位移取整后再作为手柄距离
        return int(round(result["handle_distance"]))
    return recognize(captcha)
