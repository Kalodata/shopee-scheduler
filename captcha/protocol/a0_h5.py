"""移动端 SDK 10420 的 a0。字段表独立，压缩和加密与 Web 共用。

a0_h5.json 来自原 SDK 类型表与原始 a0，保留静态环境基线；
验证码 ID、tracking、答案、轨迹和会话时间都在这里生成。
"""
import json
import secrets
from pathlib import Path

from . import a0_codec as codec
from . import a0_env
from .a0 import _date_str, _events, _fps_samples, _session_key, _slider_answer, _xxh32
from .a0 import captcha_geometry
from .event_state import trust_counts

_DATA_DIR = Path(__file__).parent / "data"
_H5_10420_SPEC = json.loads((_DATA_DIR / "a0_h5.json").read_text())
_H5_870E141_SPEC = json.loads((_DATA_DIR / "a0_h5_870e141.json").read_text())
SIGNALS = _H5_10420_SPEC["signals"]


def _get_h5_spec(revision_name: str | None) -> tuple[list[dict], dict[str, str], str, str]:
    if revision_name == "h5_870e141":
        return (
            _H5_870E141_SPEC["signals"],
            _H5_870E141_SPEC["suffixes"],
            _H5_870E141_SPEC["captcha_marker"],
            _H5_870E141_SPEC["mouse_marker"],
        )
    return (
        SIGNALS,
        {
            "UA": "zm",
            "AppKey": "ph",
            "Scene": "cy",
            "Platform": "gj",
            "Browser": "vx",
            "FirstLang": "oa",
            "WebGLGpu": "xn",
            "CaptchaId": "zx",
        },
        "qw",
        "zo",
    )


def _json(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def _captcha_info(s, geo, marker: str = "qw"):
    return _json({"captcha": {
        "captcha_top_left_x": geo["top_left_x"], "captcha_top_left_y": geo["top_left_y"],
        "captcha_box_width": geo["box_w"], "captcha_box_height": geo["box_h"],
        "captcha_start_timestamp": s.t_captcha_start, "captcha_end_timestamp": s.t_end + 1,
        "captcha_refresh_num": s.refresh_num,
        "slider_start_pos": geo["slider_x"], "slider_start_x": geo["slider_x"],
        "slider_start_y": geo["slider_y"], "slider_box_width": 40, "slider_box_height": 40,
        "slider_end_pos": geo["slider_x"], "slider_start_timestamp": s.t_captcha_start - 500,
        "slider_end_timestamp": 0, "captcha_move_type": "mouse", "captcha_id": s.cid,
        "captcha_source": 1, "has_slidable_puzzle": True}, marker: "v"})


def _mousedown(s, p, marker: str = "zo"):
    x, y, ts = s.keyframes[0][:3]
    return _json({
        "isTrusted": True, "detail": 1, "which": 1,
        "screenX": p.screen_x + x,
        "screenY": p.screen_y + p.outer_height - p.inner_height + y,
        "clientX": x, "clientY": y, "pageX": x, "pageY": y,
        "offsetX": 0, "offsetY": 0, "movementX": 0, "movementY": 0,
        "button": 0, "buttons": 1, "ctrlKey": False, "shiftKey": False,
        "altKey": False, "metaKey": False, "x": x, "y": y,
        "type": "mousedown", "eventPhase": 2, "bubbles": True, "cancelable": True,
        "defaultPrevented": True, "composed": True, "timeStamp": round(ts - s.time_origin, 1),
        "returnValue": False, "cancelBubble": False, "devicePixelRatio": p.dpr,
        "innerHeight": p.inner_height, "innerWidth": p.inner_width,
        "outerHeight": p.outer_height, "outerWidth": p.outer_width, marker: "v"})


def build(s, nonce=None, profile=None):
    p = profile or a0_env.PROFILE
    signals, suffixes, captcha_marker, mouse_marker = _get_h5_spec(getattr(s, "protocol_revision", None))
    geo = captcha_geometry(p, "h5")
    key = _session_key(s.base_ts)
    if nonce is None:
        nonce = secrets.randbits(32)
    if type(nonce) is not int or not 0 <= nonce <= 0xffffffff:
        raise ValueError("nonce 必须是 uint32")
    nonce_bytes = nonce.to_bytes(4, "big")
    nonce_hash = sum(((b >> bit) & 1) << (2 * bit) for b in nonce_bytes for bit in range(8))
    counts = trust_counts(s.observed_mouse_events or [])
    window_counts = s.environment_counts or {"window": 168, "isolated_window": 146}
    dates = s.collection_timestamps or [s.t_captcha_start, s.t_end]
    values = {
        "UA": p.ua + suffixes["UA"], "AppKey": p.app_key + suffixes["AppKey"], "Scene": p.scene + suffixes["Scene"],
        "AppVersion": p.app_version, "Platform": p.platform + suffixes["Platform"],
        "IframePlatform": p.platform, "Browser": p.browser_name + suffixes["Browser"],
        "IframeBrowser": p.browser_name, "FirstLang": p.language + suffixes["FirstLang"],
        "IframeFirstLang": p.language, "InframeUseragent": p.ua,
        "Origin": p.origin, "Herf": s.url, "Screen": _json(p.screen()),
        "DeviceMemory": p.device_memory, "ColorDepth": p.color_depth,
        "LanguageLength": len(p.language), "WebGLGpu": p.webgl_renderer + suffixes["WebGLGpu"],
        "BatteryInfo": _json(p.battery),
        "Connection": f"{p.network_type};{p.network_downlink};{p.network_rtt}",
        "WindowGeometrySummary": _json(p.window()), "InputCapabilityVector": _json(p.touch()),
        "MainIframeEnvSummary": _json(p.iframe()),
        "TrackingId": s.tid, "CaptchaType": s.captcha_type, "CaptchaId": s.cid + suffixes["CaptchaId"],
        "SlideXPixels": _slider_answer(s.keyframes), "UserAction": _captcha_info(s, geo, marker=captcha_marker),
        "MouseEvent": _json([list(k) for k in s.keyframes]),
        "DeviceEventData": _mousedown(s, p, marker=mouse_marker), "MouseTime": s.keyframes[0][2],
        "Ctiming": _events(s, s.t_captcha_start, s.t_end),
        "Frate": _fps_samples(samples=s.fps_samples),
        "EventTrustedCount": counts["trusted"], "EventNonTrustedCount": counts["nonTrusted"],
        "EventMissingTrustedCount": counts["missing"],
        "WindowKeyLen": window_counts["window"] % 256,
        "IframeWindowKeyLen": window_counts["isolated_window"] % 256,
        "Tag0": 78, "Nonce": nonce, "NonceHash": nonce_hash,
    }
    records = []
    date_index = 0
    for signal in signals:
        name = signal["name"]
        value = values.get(name, signal["value"])
        if name == "Dts":
            value = _date_str(dates[date_index])
            date_index += 1
        if value is None:
            raise ValueError("移动端字段没有生成：" + name)
        if signal["kind"] == "a":
            raw = int(value).to_bytes(signal["width"], "big")
        else:
            raw = value if isinstance(value, bytes) else value.encode()
        if signal["plain"]:
            raw = bytes(b ^ key for b in raw)
        records.append(codec.Record(signal["tag"], signal["kind"], signal["width"], raw))
    base = {0x03e8: s.base_ts.to_bytes(8, "big"), 0x03e9: b"\0\1",
            0x03ea: b"\0\1", 0x03eb: _xxh32(key)}
    return codec.encode(base, records, key)
