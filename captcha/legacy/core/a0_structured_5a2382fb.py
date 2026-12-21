# -*- coding: utf-8 -*-
"""a0 结构化生成（bundle 5a2382fb / SDK 10420）—— 按序列化器模型，不做模板字节替换。

三层（对应 trace 逆出的模型，见 verify_bundle/FINDINGS_2026-10-27.md §20）：
  1. 结构  a0_types_5a2382fb.json / a0_order_5a2382fb.json
     —— signal 的编码类型（a 定长 / e + 长度宽度）与记录顺序。改结构只改这两份。
  2. 环境  a0_env_5a2382fb.json
     —— 跨会话不变的值（UA、屏幕、WebGL、音频、字体……），来源是真机/框架实测。
     —— 表内值使用 ENV.key 的 codec 表示，构建时转码到由 base_ts 派生的本次 key。
  3. 会话  本文件现算：base 时间戳、轨迹、mousedown、事件时间线、captcha_json、URL、tid/cid。

时间线一律锚 base（页面加载时刻），与真机一致（captcha_start 不再是 mousedown-750）。
"""
import json
import math
import pathlib
import secrets
import time

from core import a0_codec_5a2382fb as C

_DATA = pathlib.Path(__file__).resolve().parent / "data"
TYPES = C.load_types(_DATA / "a0_types_5a2382fb.json")
ORDER = json.loads((_DATA / "a0_order_5a2382fb.json").read_text())
ENV = json.loads((_DATA / "a0_env_5a2382fb.json").read_text())
PLAIN_TAGS = frozenset(int(tag, 16) for tag in json.loads(
    (_DATA / "a0_plain_tags_5a2382fb.json").read_text()))

# 真机实测的界面几何（cdp 探针，Chrome 155 / 1200x876 视口）
VIEW = dict(screen_x=2515, screen_y=595, inner_w=1200, inner_h=876,
            outer_w=1200, outer_h=963, dpr=2, offset_x=12, offset_y=12)
CAPTCHA = dict(top_left_x=436, top_left_y=157, box_w=328, box_h=354,
               slider_x=464, slider_y=399, slider_w=40, slider_h=40)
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


def _date_str(ts_ms: int) -> bytes:
    """Date.toString() 按 SDK 的写出方式落盘：每个字符取 charCode 低 8 位。

    证据：真机 0x0481 payload 42B = 'Thu Oct 29 2026 11:33:44 GMT+0800 (' 35B
    + '中国标准时间' 6 个 charCode 的低字节 2d fd 07 c6 f6 f4 + ')'。
    （trace 里 `(b)hex:` 打印的是同一字符串的 UTF-16BE 形式 48B，只是显示方式不同。）
    """
    head = time.strftime("%a %b %d %Y %H:%M:%S GMT+0800 (", time.localtime(ts_ms / 1000))
    return bytes(ord(c) & 0xFF for c in head + "中国标准时间)")


def _captcha_json(s, t_start, t_end) -> bytes:
    d = {"captcha": {
        "captcha_top_left_x": CAPTCHA["top_left_x"], "captcha_top_left_y": CAPTCHA["top_left_y"],
        "captcha_box_width": CAPTCHA["box_w"], "captcha_box_height": CAPTCHA["box_h"],
        "captcha_start_timestamp": t_start, "captcha_end_timestamp": t_end + 1,
        "captcha_refresh_num": s.refresh_num,
        "slider_start_pos": CAPTCHA["slider_x"], "slider_start_x": CAPTCHA["slider_x"],
        "slider_start_y": CAPTCHA["slider_y"],
        "slider_box_width": CAPTCHA["slider_w"], "slider_box_height": CAPTCHA["slider_h"],
        "slider_end_pos": CAPTCHA["slider_x"],
        "slider_start_timestamp": s.base_ts + SLIDER_LEAD_MS,
        "slider_end_timestamp": 0, "captcha_move_type": "mouse",
        "captcha_id": s.cid, "captcha_source": 0, "has_slidable_puzzle": True},
        "gp": "v"}
    return json.dumps(d, separators=(",", ":")).encode()


def _mousedown(s, kf0) -> bytes:
    d = {
        "isTrusted": True, "screenX": VIEW["screen_x"], "screenY": VIEW["screen_y"],
        "clientX": kf0[0], "clientY": kf0[1],
        "ctrlKey": False, "shiftKey": False, "altKey": False, "metaKey": False,
        "button": 0, "buttons": 1,
        "pageX": kf0[0], "pageY": kf0[1], "x": kf0[0], "y": kf0[1],
        "offsetX": VIEW["offset_x"], "offsetY": VIEW["offset_y"],
        "movementX": 0, "movementY": 0,
        "layerX": VIEW["offset_x"], "layerY": VIEW["offset_y"],
        "detail": 1, "which": 1, "type": "mousedown", "eventPhase": 3,
        "bubbles": True, "cancelable": True, "defaultPrevented": True, "composed": True,
        "timeStamp": round(kf0[2] - s.time_origin, 1),
        "returnValue": False, "cancelBubble": False,
        "NONE": 0, "CAPTURING_PHASE": 1, "AT_TARGET": 2, "BUBBLING_PHASE": 3,
        "devicePixelRatio": VIEW["dpr"], "innerHeight": VIEW["inner_h"], "innerWidth": VIEW["inner_w"],
        "outerHeight": VIEW["outer_h"], "outerWidth": VIEW["outer_w"], "oe": "v"}
    return json.dumps(d, separators=(",", ":")).encode()


def _events(s, t_captcha_start: int, t_end: int) -> bytes:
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


def _timeline(t_captcha_start: int, t_end: int) -> bytes:
    cs = t_captcha_start
    return json.dumps([[0, 0, 0, cs + 50], [0, 0, 0, cs + 326], [0, 0, 0, cs + 1005],
                       [0, 0, 0, cs + 1272], [0, 0, 0, cs + 1373], [0, 0, 0, cs + 1377],
                       [0, 0, 0, t_end + 63]], separators=(",", ":")).encode()


def _fps_samples(n: int = 10, samples=None) -> bytes:
    """0x0861：10 个原始 FPS + 确定性插值。samples 可传实际观测。

    未传样本时，按真机的原始数据分布生成测试输入；然后执行原 a1 的固定 42 变换。
    这不是 11 次独立采样；例如十个 60 编码为 [60×9,54,60]。
    """
    from core.a0_event_state_5a2382fb import encode_fps_samples
    pool = [v for v, w in FPS_HISTOGRAM for _ in range(w)]
    raw = [secrets.choice(pool) for _ in range(n)] if samples is None else list(samples)
    return json.dumps(encode_fps_samples(raw),
                      separators=(",", ":")).encode()


class Session:
    def __init__(self, url: str, tid: str, cid: str, keyframes, base_ts: int = None,
                 refresh_num: int = 0, time_origin: int = None, observed_mouse_events=None,
                 environment_counts=None, collection_timestamps=None, fps_samples=None,
                 captcha_type: int = 10):
        if type(captcha_type) is not int or not 0 <= captcha_type <= 255:
            raise ValueError("captcha_type 必须是 uint8")
        self.captcha_type = captcha_type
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

    @property
    def t_start(self):
        return self.keyframes[0][2]

    @property
    def t_end(self):
        return self.keyframes[-1][2]

    @property
    def t_captcha_start(self):
        return self.t_start - PRESS_LEAD_MS


def _nonce_pair(nonce: int, key: int) -> dict:
    # bundle l#932476: crypto.getRandomValues(new Uint32Array(1))[0]。
    # i#572066(timeHash): 每个字节独立位展开，再相加；不是整字展开。
    if type(nonce) is not int or not 0 <= nonce <= 0xFFFFFFFF:
        raise ValueError("nonce 必须是 uint32")
    raw = nonce.to_bytes(4, "big")
    hashed = sum(((b >> bit) & 1) << (2 * bit) for b in raw for bit in range(8))
    # 两者 wire value 为 PLAIN；现有 codec.encode 会再 XOR key，需要预处理。
    return {(0x0831, 0): bytes(b ^ key for b in raw),
            (0x0812, 0): bytes(b ^ key for b in hashed.to_bytes(4, "big"))}


def _slider_answer(keyframes) -> int:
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


def _session_key(base_ts: int) -> int:
    # Ux/C 是 bundle 的 RSA 模数 hex 表；VM PC87414/87428 为 hash%length 与 table[index]。
    from core.codec import xxhash32
    from core.envelope import RSA_N
    table = format(RSA_N, "0256x")
    if type(base_ts) is not int or not 0 <= base_ts < (1 << 64):
        raise ValueError("base_ts 必须是 uint64 毫秒时间戳")
    return ord(table[xxhash32(base_ts.to_bytes(8, "big")) % len(table)])


def build(s: Session, *, nonce: int = None, strict: bool = True) -> bytes:
    # 正式构建不再把旧 ENV/FPS 分布或拟合时间伪装成当前会话的实测值。
    # strict=False 仅供老数据的离线单字段测试，不作为线上验收。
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
    key = _session_key(s.base_ts)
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
        (0x03FA, 0): _captcha_json(s, tcs, t_end),
        (0x047A, 0): json.dumps([[3, s.t_start - 1]], separators=(",", ":")).encode(),
        (0x0481, 0): _date_str(s.collection_timestamps[0] if s.collection_timestamps is not None else tcs),
        (0x0481, 1): _date_str(s.collection_timestamps[1] if s.collection_timestamps is not None else t_end),
        (0x07DC, 0): _events(s, tcs, t_end),
        (0x085D, 0): json.dumps([s.url], separators=(",", ":")).encode(),
        (0x085F, 0): s.url.encode(),
        (0x0861, 0): _fps_samples(samples=s.fps_samples),
        (0x0890, 0): _mousedown(s, kf[0]),
        (0x03FE, 0): s.tid.encode(),
    }
    dyn.update(_nonce_pair(secrets.randbits(32) if nonce is None else nonce, key))
    if s.observed_mouse_events is not None:
        from core.a0_event_state_5a2382fb import trust_counts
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
            0x03E9: bytes.fromhex(ENV["base"]["03e9"]),
            0x03EA: bytes.fromhex(ENV["base"]["03ea"]),
            0x03EB: _xxh32(key)}

    env_vals = ENV["values"]
    occ = {}
    records = []
    for tag, kind, width in ORDER:
        i = occ.get(tag, 0)
        occ[tag] = i + 1
        if (tag, i) in dyn:
            v = dyn[(tag, i)]
        else:
            v = bytes.fromhex(env_vals[f"{tag:04x}"][i])
            # PLAIN payload 的 codec.value 带源 key；先去源 key，再加目标 key。
            if tag in PLAIN_TAGS:
                v = bytes(b ^ ENV["key"] ^ key for b in v)
        records.append(C.Record(tag, kind, width, v))
    return C.encode(base, records, key)


def _xxh32(key: int) -> bytes:
    from core.codec import xxhash32
    return xxhash32(bytes([key])).to_bytes(4, "big")
