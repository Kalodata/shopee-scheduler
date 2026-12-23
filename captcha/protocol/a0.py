# -*- coding: utf-8 -*-
"""a0 结构化生成入口：同为 SDK 10420 的修订仍需分别选择布局。

PC 69831830 / aabe2701 交给 pc_current，H5 交给 a0_h5；下方保留旧 PC 5a2382fb。
Session.protocol_revision 由提交使用的 config_type 识别，不由 args 长度推断。

旧 PC 实现分三层：
  1. 结构  a0_types_5a2382fb.json / a0_order_5a2382fb.json
     —— signal 的编码类型（a 定长 / e + 长度宽度）与记录顺序。改结构只改这两份。
  2. 环境  a0_env.py
     —— A0Profile 提供 UA、屏幕、WebGL、音频、字体等跨会话值；未映射项沿用抓包基线。
     —— 表内值使用 ENV_KEY 的 codec 表示，构建时转码到由 base_ts 派生的本次 key。
  3. 会话  本文件现算：base 时间戳、轨迹、mousedown、事件时间线、captcha_json、URL、tid/cid。

时间线锚定 base（SDK 初始化时刻）；captcha_start 为 mousedown 前 1000ms。
"""
import json
import math
import pathlib
import secrets
import time

from . import a0_codec as C
from . import a0_env
from .revisions import revision_by_name

_DATA = pathlib.Path(__file__).resolve().parent / "data"
TYPES = C.load_types(_DATA / "a0_types_5a2382fb.json")
ORDER = json.loads((_DATA / "a0_order_5a2382fb.json").read_text())
# build() 每次重新取，运行时改 a0_env.PROFILE 后立即生效。
PLAIN_TAGS = a0_env.PLAIN_TAGS

# 验证码元素内的鼠标偏移；屏幕/窗口几何统一来自本次设备指纹。
VIEW_OFFSET = dict(offset_x=12, offset_y=12)
CAPTCHA = dict(top_left_x=436, top_left_y=157, box_w=328, box_h=354,
               slider_x=464, slider_y=399, slider_w=40, slider_h=40)


def captcha_geometry(profile, client_mode="web", protocol_revision="pc_5a2382fb"):
    """按设备指纹的视口宽度计算验证码和滑块位置。

    默认 1200px 视口下结果与抓包一致（436/464，手柄 484/419）；
    视口变宽时验证码水平居中，轨迹起点随之移动。
    """
    if client_mode == "h5":
        # App popup 页面实测：body 默认边距 8px，手柄位于 (8,197)。
        return dict(top_left_x=8, top_left_y=8,
                    box_w=profile.inner_width - 16, box_h=275,
                    slider_x=8, slider_y=197, slider_w=40, slider_h=40,
                    handle_x=28, handle_y=217)
    revision = revision_by_name(protocol_revision)
    if revision.pc_spec is not None:
        from .pc_current import get_spec
        geometry = get_spec(protocol_revision)['geometry']
        if geometry == 'inline_pc':
            return dict(top_left_x=8, top_left_y=8, box_w=profile.inner_width - 16, box_h=266,
                        slider_x=8, slider_y=196, slider_w=40, slider_h=40, handle_x=28, handle_y=216)
        if geometry != 'centered_pc':
            raise ValueError('未核对的 PC 布局：' + geometry)
    top_left_x = (profile.inner_width - CAPTCHA["box_w"]) // 2
    delta = top_left_x - CAPTCHA["top_left_x"]
    slider_x = CAPTCHA["slider_x"] + delta
    return dict(
        top_left_x=top_left_x, top_left_y=CAPTCHA["top_left_y"],
        box_w=CAPTCHA["box_w"], box_h=CAPTCHA["box_h"],
        slider_x=slider_x, slider_y=CAPTCHA["slider_y"],
        slider_w=CAPTCHA["slider_w"], slider_h=CAPTCHA["slider_h"],
        handle_x=slider_x + CAPTCHA["slider_w"] // 2,
        handle_y=CAPTCHA["slider_y"] + CAPTCHA["slider_h"] // 2,
    )


PRESS_LEAD_MS = 1000          # 验证码出现 → 按下
SLIDER_LEAD_MS = 3            # base → 滑块出现（真机 28 份实测 2~4ms）
# 页面导航 → SDK 初始化的间隔。真机 28 份实测 1881~9471ms（中位约 2.5s）。
# 它决定 mousedown.timeStamp = kf0 - time_origin，所以必须作为会话参数传进来。
DEFAULT_TIME_ORIGIN_LAG_MS = 2500

# SDK module 6325: KS.WIDTH=280, d$.WIDTH=40, yP=4。
# module 472 / 1528 使用 KS.WIDTH-d$.WIDTH-yP；不是 DOM captcha_box_width。
SLIDER_TRAVEL_MAX = 280 - 40 - 4

# 28 份真机产物去掉 a1 插值后的 280 个原始采样，不能把控制值混入 FPS 分布。
FPS_HISTOGRAM = ((60, 181), (58, 14), (62, 10), (63, 10), (57, 9), (61, 8),
                 (64, 8), (59, 7), (66, 7), (67, 6), (54, 5), (56, 5),
                 (55, 4), (65, 3), (68, 3))


def _date_str(ts_ms):
    """Date.toString() 按 SDK 的写出方式落盘：每个字符取 charCode 低 8 位。

    证据：真机 0x0481 payload 42B = 'Thu Oct 29 2026 11:33:44 GMT+0800 (' 35B
    + '中国标准时间' 6 个 charCode 的低字节 2d fd 07 c6 f6 f4 + ')'。
    （trace 里 `(b)hex:` 打印的是同一字符串的 UTF-16BE 形式 48B，只是显示方式不同。）
    """
    head = time.strftime("%a %b %d %Y %H:%M:%S GMT+0800 (", time.localtime(ts_ms / 1000))
    return bytes(ord(c) & 0xFF for c in head + "中国标准时间)")


def _captcha_json(s, t_start, t_end, geo):
    d = {"captcha": {
        "captcha_top_left_x": geo["top_left_x"], "captcha_top_left_y": geo["top_left_y"],
        "captcha_box_width": geo["box_w"], "captcha_box_height": geo["box_h"],
        "captcha_start_timestamp": t_start, "captcha_end_timestamp": t_end + 1,
        "captcha_refresh_num": s.refresh_num,
        "slider_start_pos": geo["slider_x"], "slider_start_x": geo["slider_x"],
        "slider_start_y": geo["slider_y"],
        "slider_box_width": geo["slider_w"], "slider_box_height": geo["slider_h"],
        "slider_end_pos": geo["slider_x"],
        "slider_start_timestamp": s.base_ts + SLIDER_LEAD_MS,
        "slider_end_timestamp": 0, "captcha_move_type": "mouse",
        "captcha_id": s.cid, "captcha_source": 0, "has_slidable_puzzle": True},
        "gp": "v"}
    return json.dumps(d, separators=(",", ":")).encode()


def _mousedown(s, kf0, profile):
    d = {
        "isTrusted": True, "screenX": profile.screen_x, "screenY": profile.screen_y,
        "clientX": kf0[0], "clientY": kf0[1],
        "ctrlKey": False, "shiftKey": False, "altKey": False, "metaKey": False,
        "button": 0, "buttons": 1,
        "pageX": kf0[0], "pageY": kf0[1], "x": kf0[0], "y": kf0[1],
        "offsetX": VIEW_OFFSET["offset_x"], "offsetY": VIEW_OFFSET["offset_y"],
        "movementX": 0, "movementY": 0,
        "layerX": VIEW_OFFSET["offset_x"], "layerY": VIEW_OFFSET["offset_y"],
        "detail": 1, "which": 1, "type": "mousedown", "eventPhase": 3,
        "bubbles": True, "cancelable": True, "defaultPrevented": True, "composed": True,
        "timeStamp": round(kf0[2] - s.time_origin, 1),
        "returnValue": False, "cancelBubble": False,
        "NONE": 0, "CAPTURING_PHASE": 1, "AT_TARGET": 2, "BUBBLING_PHASE": 3,
        "devicePixelRatio": profile.dpr,
        "innerHeight": profile.inner_height, "innerWidth": profile.inner_width,
        "outerHeight": profile.outer_height, "outerWidth": profile.outer_width,
        "oe": "v"}
    return json.dumps(d, separators=(",", ":")).encode()


def _events(s, t_captcha_start, t_end):
    """0x07DC 生命周期事件日志。

    真机 28 份（refresh=0、单次 verify）实测结构固定 22 条，锚点如下
    （Δcs 为相对 captcha_start 的毫秒偏移，多份一致到 ±2ms）：
      [4][10][8] base+17  [9] base+18  [5] base+44
      [12] cs-74  [13] cs-64  [11] cs-63  [14] cs-63  [18] cs+3
      [19][18] cs+~300
      [2][1][3][20] 各 base-1300/-1521/-1549/-1883，整组重复一次
      末组 [19][18] t_end+48（= captcha_end + 47）
    刷新会追加一组 [16][10][8][9][12][13][11][14] 并把前面的时间整体前移，
    这里只实现 refresh=0 的形态。
    """
    cs, base = t_captcha_start, s.base_ts
    late = [[2, base - 1300], [1, base - 1521], [3, base - 1549], [20, base - 1883]]
    ev = ([[4, base + 17], [10, base + 17], [8, base + 17], [9, base + 18],
           [5, base + 44],
           [12, cs - 74], [13, cs - 64], [11, cs - 63], [14, cs - 63],
           [18, cs + 3],
           [19, cs + 300], [18, cs + 302]]
          + late + late
          + [[19, t_end + 48], [18, t_end + 48]])
    return json.dumps(ev, separators=(",", ":")).encode()


def _timeline(t_captcha_start, t_end):
    cs = t_captcha_start
    return json.dumps([[0, 0, 0, cs + 50], [0, 0, 0, cs + 326], [0, 0, 0, cs + 1005],
                       [0, 0, 0, cs + 1272], [0, 0, 0, cs + 1373], [0, 0, 0, cs + 1377],
                       [0, 0, 0, t_end + 63]], separators=(",", ":")).encode()


def _fps_samples(n=10, samples=None):
    """0x0861：10 个原始 FPS + 确定性插值。samples 可传实际观测。

    未传样本时，按真机的原始数据分布生成测试输入；然后执行原 a1 的固定 42 变换。
    这不是 11 次独立采样；例如十个 60 编码为 [60×9,54,60]。
    """
    from .event_state import encode_fps_samples
    pool = [v for v, w in FPS_HISTOGRAM for _ in range(w)]
    raw = [secrets.choice(pool) for _ in range(n)] if samples is None else list(samples)
    return json.dumps(encode_fps_samples(raw),
                      separators=(",", ":")).encode()


class Session:
    def __init__(self, url, tid, cid, keyframes, base_ts=None,
                 refresh_num=0, time_origin=None, observed_mouse_events=None,
                 environment_counts=None, collection_timestamps=None, fps_samples=None,
                 captcha_type=10, client_mode="web", protocol_revision="pc_5a2382fb",
                 drag_drop=None):
        if type(captcha_type) is not int or not 0 <= captcha_type <= 255:
            raise ValueError("captcha_type 必须是 uint8")
        self.captcha_type = captcha_type
        self.client_mode = client_mode
        self.protocol_revision = protocol_revision
        self.drag_drop = drag_drop
        if captcha_type == 11 and drag_drop is None:
            raise ValueError("三代提交需要明确的二维答案与拖放时间线")
        self.url, self.tid, self.cid = url, tid, cid
        self.keyframes = [tuple(k) for k in keyframes]
        self.base_ts = int(base_ts if base_ts is not None else time.time() * 1000)
        # performance.timeOrigin（页面导航时刻）。mousedown.timeStamp 相对它计时，
        # 所以 base_ts 与它的差值必须显式给出，不能用固定常数顶替。
        self.time_origin = (time_origin if time_origin is not None
                            else self.base_ts - DEFAULT_TIME_ORIGIN_LAG_MS)
        self._has_time_origin = time_origin is not None
        self.refresh_num = refresh_num
        self.observed_mouse_events = observed_mouse_events
        self.environment_counts = environment_counts
        # Date signal 是两次环境采集时的时钟读数，不是 captcha_start / mouseup。
        self.collection_timestamps = collection_timestamps
        self.fps_samples = fps_samples
        self.t_start = self.keyframes[0][2]
        self.t_end = self.keyframes[-1][2]
        self.t_captcha_start = self.t_start - PRESS_LEAD_MS
        if drag_drop is not None:
            self.t_captcha_start = drag_drop.appear_timestamp
            self.t_end = drag_drop.verify_timestamp


def _nonce_pair(nonce, key):
    # bundle l#932476: crypto.getRandomValues(new Uint32Array(1))[0]。
    # i#572066(timeHash): 每个字节独立位展开，再相加；不是整字展开。
    if type(nonce) is not int or not 0 <= nonce <= 0xFFFFFFFF:
        raise ValueError("nonce 必须是 uint32")
    raw = nonce.to_bytes(4, "big")
    hashed = sum(((b >> bit) & 1) << (2 * bit) for b in raw for bit in range(8))
    # 两者 wire value 为 PLAIN；现有 codec.encode 会再 XOR key，需要预处理。
    return {(0x0831, 0): bytes(b ^ key for b in raw),
            (0x0812, 0): bytes(b ^ key for b in hashed.to_bytes(4, "big"))}


def _slider_answer(keyframes):
    """单次完整拖动的 03f7：最终水平位移，经 SDK clamp 后写 Uint32。

    原函数 e#947378 为 min(max(dx, 0), 236)，P#518690 不改值。
    noopt trace 600126..600150 将结果交给 a(1015, value)。
    48 份框架 + 28 份真机产物吻合；不使用路径总长或中途最大位移。
    """
    if len(keyframes) < 2:
        raise ValueError("完整拖动至少需要起止两个点")
    dx = keyframes[-1][0] - keyframes[0][0]
    if not math.isfinite(dx):
        raise ValueError("滑动位移必须是有限数值")
    return int(min(max(dx, 0), SLIDER_TRAVEL_MAX))


def _session_key(base_ts):
    # Ux/C 是 bundle 的 RSA 模数 hex 表；VM PC87414/87428 为 hash%length 与 table[index]。
    from .hash import xxhash32
    from .envelope import RSA_N
    table = format(RSA_N, "0256x")
    if type(base_ts) is not int or not 0 <= base_ts < (1 << 64):
        raise ValueError("base_ts 必须是 uint64 毫秒时间戳")
    return ord(table[xxhash32(base_ts.to_bytes(8, "big")) % len(table)])


def build(s, nonce=None, strict=True, profile=None):
    """构建 a0。

    profile 是本次流程统一使用的设备指纹（a0_env.A0Profile）；
    未传时读取 a0_env.PROFILE。一次流程只生成一次，随后逐层传递。
    keyframes 的起点应与 captcha_geometry(profile) 返回的手柄坐标一致。
    """
    # strict=True 要求完整的原始会话观测。
    # 当前纯 HTTP 入口使用 strict=False，并在结果中标明默认/合成观测的来源。
    if strict:
        missing = [name for name in ('observed_mouse_events', 'environment_counts',
                    'collection_timestamps', 'fps_samples') if getattr(s, name) is None]
        if not s._has_time_origin:
            missing.append('time_origin')
        if missing:
            raise ValueError('正式构建缺少原始会话观测: ' + ', '.join(missing))
        if len(s.fps_samples) != 10 or len(s.collection_timestamps) != 2:
            raise ValueError('正式构建要求 10 个原始 RAF 样本和 2 个 Date 采集时刻')
        if any(type(v) not in (int, float) or not math.isfinite(v)
               for v in [s.time_origin, *s.collection_timestamps]):
            raise ValueError('会话时钟必须是有限数值')
    if s.client_mode == "h5":
        from .a0_h5 import build as build_h5
        return build_h5(s, nonce=nonce, profile=profile)
    if revision_by_name(s.protocol_revision).pc_spec is not None:
        from .pc_current import build as build_current
        return build_current(s, nonce=nonce, profile=profile)
    key = _session_key(s.base_ts)
    device = profile if profile is not None else a0_env.PROFILE
    geo = captcha_geometry(device)
    env = a0_env.get_env(device)
    kf = s.keyframes
    tcs = s.t_captcha_start
    t_end = s.t_end
    dyn = {
        (0x03E8, 0): s.base_ts.to_bytes(8, "big"),
        (0x03EE, 0): json.dumps([list(k) for k in kf], separators=(",", ":")).encode(),
        # 03f5 是 generate 的 captcha_type；PLAIN 字段在 codec 前先补偿本次 key。
        (0x03F5, 0): bytes([s.captcha_type ^ key]),
        (0x03F0, 0): _timeline(tcs, t_end),
        (0x03F6, 0): s.cid.encode() + b"kq",
        # 03f7 payload 是 PLAIN，codec.encode 统一 XOR，需预先按本次 key 表示。
        (0x03F7, 0): bytes(b ^ key for b in _slider_answer(kf).to_bytes(4, "big")),
        (0x03FA, 0): _captcha_json(s, tcs, t_end, geo),
        (0x047A, 0): json.dumps([[3, s.t_start - 1]], separators=(",", ":")).encode(),
        (0x0481, 0): _date_str(s.collection_timestamps[0] if s.collection_timestamps is not None else tcs),
        (0x0481, 1): _date_str(s.collection_timestamps[1] if s.collection_timestamps is not None else t_end),
        (0x07DC, 0): _events(s, tcs, t_end),
        (0x085D, 0): json.dumps([s.url], separators=(",", ":")).encode(),
        (0x085F, 0): s.url.encode(),
        (0x0861, 0): _fps_samples(samples=s.fps_samples),
        (0x0890, 0): _mousedown(s, kf[0], device),
        (0x03FE, 0): s.tid.encode(),
    }
    dyn.update(_nonce_pair(secrets.randbits(32) if nonce is None else nonce, key))
    if s.observed_mouse_events is not None:
        from .event_state import trust_counts
        counts = trust_counts(s.observed_mouse_events)
        dyn[(0x07ED, 0)] = counts['trusted'].to_bytes(4, 'big')
    if s.environment_counts is not None:
        # p#450783 / s#450893：Object.keys(window / contextWindow).length。
        # 两个 signal 都是 PLAIN a1；DataView.setUint8 会取模 256。
        for tag, name in ((0x088C, 'window'), (0x0839, 'isolated_window')):
            count = s.environment_counts[name]
            if type(count) is not int or count < 0:
                raise ValueError('环境键数必须是非负整数')
            dyn[(tag, 0)] = bytes([(count & 0xFF) ^ key])
    base = {0x03E8: dyn[(0x03E8, 0)],
            0x03E9: env.base[0x03E9],
            0x03EA: env.base[0x03EA],
            0x03EB: _xxh32(key)}

    env_vals = env.values
    occ = {}
    records = []
    for tag, kind, width in ORDER:
        i = occ.get(tag, 0)
        occ[tag] = i + 1
        if (tag, i) in dyn:
            v = dyn[(tag, i)]
        else:
            v = env_vals[tag][i]
            # PLAIN payload 的 codec.value 带源 key；先去源 key，再加目标 key。
            if tag in PLAIN_TAGS:
                v = bytes(b ^ env.key ^ key for b in v)
        records.append(C.Record(tag, kind, width, v))
    return C.encode(base, records, key)


def _xxh32(key):
    from .hash import xxhash32
    return xxhash32(bytes([key])).to_bytes(4, "big")
