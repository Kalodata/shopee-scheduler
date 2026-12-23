# -*- coding: utf-8 -*-
"""人形拖动轨迹生成器 —— 依据 20 组真人采集统计拟合。

真人特征(实测)：
  · 采样 ~60fps（dt 中位 16.7ms，偶有 33ms 合并）；y 抖动 std≈3px
  · 速度先快加速后慢减速，峰值约在时长 34% 处
  · 时长随距离增长(中位~1.9s @ ~61px)，有 overshoot(≤~40px)后回拉，少量回退样本
"""
import random
import time

from captcha.protocol.type11 import js_round

FPS = 60
A_EXP, B_EXP = 1.7, 3.3
Y_STD = 3.0
OVERSHOOT_PROB = 0.30
OVERSHOOT_RANGE = (5, 38)
DT_JITTER = 2.0
COALESCE_PROB = 0.35


def _dur_for(dx: float, rng: random.Random) -> float:
    duration = 800 + 16.0 * dx + rng.gauss(0, 350)
    return max(600.0, min(4500.0, duration))


def _vel_profile(tau: float) -> float:
    return (tau ** A_EXP) * ((1 - tau) ** B_EXP) if 0 < tau < 1 else 0.0


def _cum_positions(n_steps: int) -> list[float]:
    """把速度剖面离散化并积分成 0..1 的归一化位置。"""
    xs = [0.0]
    acc = 0.0
    for i in range(1, n_steps + 1):
        acc += _vel_profile(i / n_steps)
        xs.append(acc)
    total = xs[-1] or 1.0
    return [x / total for x in xs]


def gen_traj(dx: float, dur_ms: float | None = None, seed: int | None = None,
             jitter: bool = True) -> list[dict]:
    """生成到达 dx 的人形轨迹。返回 [{'x':offset(float),'y':offset,'t':ms}]，末点 x≈dx。"""
    rng = random.Random(seed)
    dx = float(dx)
    dur = float(dur_ms) if dur_ms else _dur_for(dx, rng)

    over = rng.uniform(*OVERSHOOT_RANGE) if (jitter and rng.random() < OVERSHOOT_PROB and dx > 20) else 0.0
    x_target = dx + over

    ts = [0.0]
    while ts[-1] < dur:
        dt = 1000.0 / FPS
        if jitter:
            dt += rng.gauss(0, DT_JITTER)
            if rng.random() < COALESCE_PROB:
                dt += 1000.0 / FPS
        dt = max(4.0, dt)
        ts.append(min(dur, ts[-1] + dt))
    n = len(ts) - 1

    pos = _cum_positions(n)
    y = 0.0
    out = []
    for i, t in enumerate(ts):
        frac = i / n
        if over and frac > 0.82:
            back = (frac - 0.82) / 0.18
            x = x_target + (dx - x_target) * back
        else:
            x = pos[i] * x_target
        if jitter:
            x += rng.gauss(0, 0.35)
            y += rng.gauss(0, 0.8)
            y = max(-Y_STD * 3, min(Y_STD * 3, y))
        out.append({"x": round(x, 2), "y": round(y, 2), "t": round(t, 1)})

    out[-1]["x"] = dx
    return out


def to_a0_keyframes(pts: list[dict], x0: float = 484, y0: float = 419,
                    base_ts: int | None = None) -> list[tuple[int, int, int, int]]:
    """把 gen_traj 的偏移轨迹转成 a0 关键帧 [(x, y, ts_13digit, flag), ...]。"""
    if base_ts is None:
        base_ts = int(time.time() * 1000)
    n = len(pts)
    out = []
    for i, p in enumerate(pts):
        x = round(x0 + p["x"])
        y = round(y0 + p["y"])
        ts = base_ts + round(p["t"])
        flag = 0 if i == 0 else (2 if i == n - 1 else 1)
        out.append((x, y, ts, flag))
    return out


def dragdrop_keyframes(start_x: float, start_y: float, end_x: float, end_y: float,
                      press_timestamp: int) -> list[tuple[int, int, int, int]]:
    """原生对照已通过的二维输入：24步/720ms，末点80ms后松开。"""
    frames=[(js_round(start_x),js_round(start_y),press_timestamp,0)]
    for step in range(1,25):
        fraction=step/24
        frames.append((js_round(start_x+(end_x-start_x)*fraction),
                       js_round(start_y+(end_y-start_y)*fraction),press_timestamp+30*step,1))
    frames.append((js_round(end_x),js_round(end_y),press_timestamp+800,2))
    return frames
