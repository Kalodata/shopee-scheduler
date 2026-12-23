"""generate 的 args：手柄位移 → 拼图位置和旋转角度。"""
import math
from decimal import Decimal, ROUND_HALF_UP

from pydantic import BaseModel


class PieceMapping(BaseModel):
    target_x: float
    handle_distance: int
    piece_x: float
    piece_y: float
    angle: float
    x_error: float
    min_piece_x: float
    max_piece_x: float
    reachable: bool
    equivalent_handles: list[int]


def position(distance, args):
    if not 0 <= distance <= 236:
        raise ValueError("手柄位移必须在 0 到 236 之间")

    if len(args) == 5:
        return mobile_position(distance, args)
    if len(args) != 6:
        raise ValueError("需要 generate 返回的 5 或 6 个曲线参数")

    a, b, c, k, p, direction = args
    x = min(300 * (-math.expm1(-k * distance)) ** p, 236)
    y = min(max(a * distance * distance + b * distance + c, 0), 200)
    if direction:
        y = 100 - y
    angle = 0.9 * distance
    return x, y, angle


def mobile_position(distance, args):
    """五参数曲线（PC/H5 均可能返回）；保留旧函数名供现有调用方使用。"""
    a, b, c, d, direction = args
    heights = []
    for i in range(251):
        y = min(max(a * (i * i) + b * i + c, 0), 200)
        heights.append(100 - y if direction else y)

    lengths = []
    total = 0
    for i in range(250):
        dy = heights[i + 1] - heights[i]
        total += math.sqrt(1.2 + 1.5 * dy * dy)
        # 原 JS 用 XOR 保存/读取，等价于向零截断为整数。
        lengths.append(math.trunc(total))

    left = 0
    right = distance
    while right - left > 1:
        middle = math.floor((left + right) / 2 + 0.5)
        if lengths[middle] < distance:
            left = middle
        else:
            right = middle
    index = math.floor((left + right) / 2 + 0.5)

    scale = 1
    if d:
        # 原 JS：d.toFixed(6)，取小数点后第 4 位，再映射到 [0.4, 1.6]。
        text = format(Decimal(d).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP), ".6f")
        digit = int(text[text.index(".") + 4])
        scale = 0.4 + digit / 9 * (1.6 - 0.4)
    x = min(scale * index, 236)
    if distance == int(distance):
        y = math.trunc(heights[int(distance)])
    else:
        y = min(max(a * distance * distance + b * distance + c, 0), 200)
        if direction:
            y = 100 - y
    return x, y, 0.9 * distance


def handle_distance_from_piece_x(target_x: float, args: list) -> PieceMapping:
    """以本次 args 搜索 0..236 的离散曲线；范围外仅返回诊断，不夹成答案。"""
    if (isinstance(target_x, bool) or not isinstance(target_x, (int, float))
            or not math.isfinite(target_x) or not 0 <= target_x <= 236):
        raise ValueError("图库拼图 x 必须是 0 到 236 之间的有限数值")
    if len(args) not in (5, 6) or not all(math.isfinite(value) for value in args):
        raise ValueError("需要 generate 返回的 5 或 6 个有限曲线参数")
    curve = [position(distance, args) for distance in range(237)]
    distance = min(range(237), key=lambda h: abs(curve[h][0] - target_x))
    x, y, angle = curve[distance]
    min_x = min(point[0] for point in curve)
    max_x = max(point[0] for point in curve)
    return PieceMapping(
        target_x=target_x, handle_distance=distance, piece_x=x, piece_y=y,
        angle=angle, x_error=abs(x - target_x), min_piece_x=min_x, max_piece_x=max_x,
        reachable=min_x <= target_x <= max_x,
        equivalent_handles=[h for h, point in enumerate(curve) if point[0] == x],
    )
