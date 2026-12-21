"""generate 的六个 args：手柄位移 → 拼图位置和旋转角度。"""
import math


def position(distance, args):
    if len(args) != 6:
        raise ValueError("当前一代、二代需要 6 个 args")
    if not 0 <= distance <= 236:
        raise ValueError("手柄位移必须在 0 到 236 之间")

    a, b, c, k, p, direction = args
    x = min(300 * (-math.expm1(-k * distance)) ** p, 236)
    y = min(max(a * distance * distance + b * distance + c, 0), 200)
    if direction:
        y = 100 - y
    angle = 0.9 * distance
    return x, y, angle
