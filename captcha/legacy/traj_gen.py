# -*- coding: utf-8 -*-
"""人形拖动轨迹生成器 —— 依据 20 组真人采集(cdp_collect_traj.mjs → trajs.json)统计拟合。

真人特征(实测)：
  · 采样 ~60fps（dt 中位 16.7ms，偶有 33ms 合并）；y 抖动 std≈3px
  · 速度先快加速后慢减速，峰值约在时长 34% 处
  · 时长随距离增长(中位~1.9s @ ~61px)，有 overshoot(≤~40px)后回拉，少量回退样本
用法：
  from traj_gen import gen_traj, to_cdp_points
  pts = gen_traj(dx=88)                 # [{'x':offset,'y':offset,'t':ms}, ...] 末点 x==dx
  abs = to_cdp_points(pts, x0=464, y0=399)  # 绝对 client 坐标(供 CDP 派发)
"""
import math, random

# —— 拟合参数(可调) ——
FPS = 60
A_EXP, B_EXP = 1.7, 3.3          # 速度 beta 形状 → 峰值在 a/(a+b)=0.34
Y_STD = 3.0
OVERSHOOT_PROB = 0.30
OVERSHOOT_RANGE = (5, 38)
DT_JITTER = 2.0                  # dt 抖动 ±ms
COALESCE_PROB = 0.35            # 偶发 2 帧合并(≈33ms)


def _dur_for(dx, rng):
    # 时长≈800 + 16*dx + 噪声，clip
    d = 800 + 16.0 * dx + rng.gauss(0, 350)
    return max(600.0, min(4500.0, d))


def _vel_profile(tau):
    # beta 型速度：先快加速、后慢减速
    return (tau ** A_EXP) * ((1 - tau) ** B_EXP) if 0 < tau < 1 else 0.0


def _cum_positions(n_steps):
    """把速度剖面离散化并积分成 0..1 的归一化位置。"""
    xs = [0.0]
    acc = 0.0
    prev = 0.0
    for i in range(1, n_steps + 1):
        tau = i / n_steps
        v = _vel_profile(tau)
        acc += v
        xs.append(acc)
    total = xs[-1] or 1.0
    return [x / total for x in xs]


def gen_traj(dx, dur_ms=None, seed=None, jitter=True):
    """生成到达 dx 的人形轨迹。返回 [{'x':offset(float),'y':offset,'t':ms}]，末点 x≈dx。"""
    rng = random.Random(seed)
    dx = float(dx)
    dur = float(dur_ms) if dur_ms else _dur_for(dx, rng)

    # 目标：可能先 overshoot 再回拉
    over = rng.uniform(*OVERSHOOT_RANGE) if (jitter and rng.random() < OVERSHOOT_PROB and dx > 20) else 0.0
    x_target = dx + over

    # 采样时间轴（~60fps + 抖动 + 偶发合并）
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

    pos = _cum_positions(n)          # 0..1
    y = 0.0
    out = []
    for i, t in enumerate(ts):
        frac = i / n
        # 位置：progress*目标；overshoot 时最后 18% 回拉到 dx
        if over and frac > 0.82:
            back = (frac - 0.82) / 0.18
            x = x_target + (dx - x_target) * back
        else:
            x = pos[i] * x_target
        # 微抖动
        if jitter:
            x += rng.gauss(0, 0.35)
            y += rng.gauss(0, 0.8)
            y = max(-Y_STD * 3, min(Y_STD * 3, y))
        out.append({"x": round(x, 2), "y": round(y, 2), "t": round(t, 1)})

    # 末点精确落到目标
    out[-1]["x"] = dx
    return out


def to_cdp_points(pts, x0, y0):
    """把偏移轨迹转成绝对 client 坐标 (供 Input.dispatchMouseEvent 的 x/y)。"""
    return [{"x": round(x0 + p["x"], 2), "y": round(y0 + p["y"], 2), "t": p["t"]} for p in pts]


def to_a0_keyframes(pts, x0=484, y0=419, base_ts=None):
    """把 gen_traj 的偏移轨迹转成 a0 关键帧 4-tuple [(x, y, ts_13digit, flag), ...]。

    x0, y0: 滑块起点绝对坐标。
    base_ts: 13位毫秒时间戳基准；None=当前时间。
    flag: 0=mousedown(首点), 1=mousemove, 2=mouseup(末点)。
    """
    import time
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


def stats(pts):
    xs = [p["x"] for p in pts]; ys = [p["y"] for p in pts]; ts = [p["t"] for p in pts]
    dts = [ts[i] - ts[i - 1] for i in range(1, len(ts))]
    ystd = math.sqrt(sum((v - sum(ys) / len(ys)) ** 2 for v in ys) / len(ys))
    return {"n": len(pts), "dx": round(xs[-1] - xs[0], 1),
            "dur": round(ts[-1] - ts[0], 1),
            "dt_med": round(sorted(dts)[len(dts) // 2], 1), "ystd": round(ystd, 2)}


if __name__ == "__main__":
    print("生成样例（对比真人: dt~16.7, ystd~3, 峰值~34%, 偶发 overshoot）:")
    for dx in (45, 65, 90, 160):
        p = gen_traj(dx, seed=dx)
        s = stats(p)
        peak_i = max(range(len(p)), key=lambda i: (p[i]["x"] - p[i - 1]["x"]) / max(0.001, p[i]["t"] - p[i - 1]["t"]) if i else 0)
        pf = round(p[peak_i]["t"] / (p[-1]["t"] or 1), 2)
        print(f"  dx={dx:3} -> {s}  峰值时刻比~{pf}")
