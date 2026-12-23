"""PC SDK 10420 revisions, using each observed field layout and suffixes.

Unknown environment probes retain their explicitly recorded SDK baseline.
Session data and supported A0Profile fields are generated for each submission.
"""
import json
from pathlib import Path
import secrets

from . import a0_codec as codec
from . import a0_env
from .a0 import _date_str, _events, _fps_samples, _session_key, _slider_answer, _xxh32, captcha_geometry
from .event_state import trust_counts
from .revisions import REVISIONS, revision_by_name

SPECS = {revision.name: json.loads((Path(__file__).parent / 'data' / revision.pc_spec).read_text())
         for revision in REVISIONS if revision.pc_spec is not None}
TYPE11_SPECS = {revision.name: json.loads((Path(__file__).parent / 'data' / revision.pc_type11_spec).read_text())
                for revision in REVISIONS if revision.pc_type11_spec is not None}


def get_spec(revision_name: str, captcha_type: int | None = None) -> dict:
    revision = revision_by_name(revision_name)
    if revision.pc_spec is None:
        raise ValueError('该修订不使用当前 PC 编码器：' + revision_name)
    if captcha_type == 11:
        if revision_name not in TYPE11_SPECS:
            raise ValueError('该协议修订尚未核对三代结构：' + revision_name)
        return TYPE11_SPECS[revision_name]
    return SPECS[revision_name]


def types_for_revision(revision_name: str, captcha_type: int | None = None) -> dict:
    return {signal['tag']: (signal['kind'], signal['width'])
            for signal in get_spec(revision_name, captcha_type)['signals']}


# 兼容已有离线审计入口；实际构建始终从本次 Session 选择修订。
SPEC = get_spec('pc_aabe2701')
SIGNALS = SPEC['signals']
TYPES = {signal['tag']: (signal['kind'], signal['width']) for signal in SIGNALS}


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))


def _text_bytes(value):
    # SDK string conversion writes each UTF-16 charCode's low byte.
    return value.encode('utf-16-le', errors='surrogatepass')[::2]


def _captcha_info(s, geo, spec):
    if s.captcha_type == 11:
        return _json({'captcha': {'has_slidable_puzzle': True},
                      'point': {'point_start_timestamp': s.t_captcha_start,
                                'point_end_timestamp': s.drag_drop.verify_timestamp,
                                'click_count': 0, 'captcha_move_type': 'mouse'},
                      spec['captcha_marker']: 'v'})
    return _json({'captcha': {
        'captcha_top_left_x': geo['top_left_x'], 'captcha_top_left_y': geo['top_left_y'],
        'captcha_box_width': geo['box_w'], 'captcha_box_height': geo['box_h'],
        'captcha_start_timestamp': s.t_captcha_start, 'captcha_end_timestamp': s.t_end + 1,
        'captcha_refresh_num': s.refresh_num, 'slider_start_pos': geo['slider_x'],
        'slider_start_x': geo['slider_x'], 'slider_start_y': geo['slider_y'],
        'slider_box_width': 40, 'slider_box_height': 40, 'slider_end_pos': geo['slider_x'],
        'slider_start_timestamp': s.t_captcha_start, 'slider_end_timestamp': 0,
        'captcha_move_type': 'mouse', 'captcha_id': s.cid, 'captcha_source': 0,
        'has_slidable_puzzle': True}, spec['captcha_marker']: 'v'})


def _mousedown(s, p, spec):
    if s.captcha_type == 11:
        from .type11 import first_hover_event
        return _json(first_hover_event(s, p, spec['mouse_marker']))
    x, y, timestamp = s.keyframes[0][:3]
    return _json({
        'isTrusted': True, 'detail': 1, 'which': 1,
        'screenX': p.screen_x + x, 'screenY': p.screen_y + p.outer_height - p.inner_height + y,
        'clientX': x, 'clientY': y, 'pageX': x, 'pageY': y, 'offsetX': 0, 'offsetY': 0,
        'movementX': 0, 'movementY': 0, 'button': 0, 'buttons': 1,
        'ctrlKey': False, 'shiftKey': False, 'altKey': False, 'metaKey': False, 'x': x, 'y': y,
        'type': 'mousedown', 'eventPhase': 2, 'bubbles': True, 'cancelable': True,
        'defaultPrevented': True, 'composed': True, 'timeStamp': round(timestamp - s.time_origin, 1),
        'returnValue': False, 'cancelBubble': False, 'devicePixelRatio': p.dpr,
        'innerHeight': p.inner_height, 'innerWidth': p.inner_width,
        'outerHeight': p.outer_height, 'outerWidth': p.outer_width, spec['mouse_marker']: 'v'})


def build(s, nonce=None, profile=None):
    spec = get_spec(s.protocol_revision, s.captcha_type)
    p = profile or a0_env.PROFILE
    geo = captcha_geometry(p, 'web', protocol_revision=s.protocol_revision)
    key = _session_key(s.base_ts)
    if nonce is None:
        nonce = secrets.randbits(32)
    if type(nonce) is not int or not 0 <= nonce <= 0xffffffff:
        raise ValueError('nonce 必须是 uint32')
    nonce_hash = sum(((byte >> bit) & 1) << (2 * bit)
                     for byte in nonce.to_bytes(4, 'big') for bit in range(8))
    counts = trust_counts(s.observed_mouse_events or [])
    windows = s.environment_counts or spec['window_counts']
    dates = s.collection_timestamps or [s.t_captcha_start, s.t_end]
    suffix = spec['suffixes']
    values = {
        'UA': p.ua + suffix['UA'], 'AppKey': p.app_key + suffix['AppKey'],
        'Scene': p.scene + suffix['Scene'], 'AppVersion': p.app_version,
        'Platform': p.platform + suffix['Platform'], 'IframePlatform': p.platform,
        'Browser': p.browser_name + suffix['Browser'], 'IframeBrowser': p.browser_name,
        'FirstLang': p.language + suffix['FirstLang'], 'IframeFirstLang': p.language,
        'InframeUseragent': p.ua, 'Origin': p.origin, 'Herf': s.url,
        'Screen': _json(p.screen()), 'DeviceMemory': p.device_memory, 'ColorDepth': p.color_depth,
        'LanguageLength': len(p.language), 'WebGLGpu': p.webgl_renderer + suffix['WebGLGpu'],
        'BatteryInfo': _json(p.battery), 'Connection': f'{p.network_type};{p.network_downlink};{p.network_rtt}',
        'WindowGeometrySummary': _json(p.window()), 'InputCapabilityVector': _json(p.touch()),
        'MainIframeEnvSummary': _json(p.iframe()), 'TrackingId': s.tid,
        'CaptchaType': s.captcha_type, 'CaptchaId': s.cid + suffix['CaptchaId'],
        'SlideXPixels': 0 if s.captcha_type == 11 else _slider_answer(s.keyframes), 'UserAction': _captcha_info(s, geo, spec),
        'MouseEvent': _json([list(frame) for frame in s.keyframes]), 'DeviceEventData': _mousedown(s, p, spec),
        'Ctiming': _events(s, s.t_captcha_start, s.t_end), 'Frate': _fps_samples(samples=s.fps_samples),
        'EventTrustedCount': counts['trusted'], 'EventNonTrustedCount': counts['nonTrusted'],
        'EventMissingTrustedCount': counts['missing'], 'WindowKeyLen': windows['window'] % 256,
        'IframeWindowKeyLen': windows['isolated_window'] % 256, 'Nonce': nonce, 'NonceHash': nonce_hash,
        'UaChBrands': p.brands_string(), 'UserAgentEnhance': _json(p.ua_ch()),
        'IncognitoDetail': f'storage:{p.storage_bytes};limit:{p.storage_limit}',
        'IntlInfo': f'{p.timezone};{p.language};{p.calendar};{p.numbering_system};{p.hour_cycle}',
        'NavConsist': p.plugin_string(), 'Plugin': ';'.join(p.pdf_viewers),
    }
    if s.captcha_type == 11:
        from .type11 import lifecycle_events
        values.update(PiecePosition=_json([s.drag_drop.x, s.drag_drop.y]),
                      PointerDownTiming=_json({'eventName': 'pointerdown',
                                               'startTimeMs': s.keyframes[0][2]-s.time_origin}),
                      Ctiming=_json(lifecycle_events(s)))
    records, date_index = [], 0
    for signal in spec['signals']:
        name = signal['name']
        value = values.get(name, signal['value'])
        if name == 'Dts':
            value = _date_str(dates[date_index])
            date_index += 1
        if value is None:
            raise ValueError('当前 PC 字段没有生成：' + name)
        if signal['kind'] == 'a':
            raw = (int(value) % (1 << (8 * signal['width']))).to_bytes(signal['width'], 'big')
        else:
            raw = value if isinstance(value, bytes) else _text_bytes(value)
        if signal['plain']:
            raw = bytes(byte ^ key for byte in raw)
        records.append(codec.Record(signal['tag'], signal['kind'], signal['width'], raw))
    base = {0x03e8: s.base_ts.to_bytes(8, 'big'), 0x03e9: b'\0\1',
            0x03ea: b'\0\1', 0x03eb: _xxh32(key)}
    return codec.encode(base, records, key)
