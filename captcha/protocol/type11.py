"""PC698三代拖放状态；几何来自已通过的原生DOM/CSS观测。"""
import math

from pydantic import BaseModel, ConfigDict


class DragDropState(BaseModel):
    model_config = ConfigDict(frozen=True)

    x: int
    y: int
    piece_width: int
    piece_height: int
    background_x: float
    background_y: float
    appear_timestamp: int
    verify_timestamp: int


def js_round(value: float) -> int:
    return math.floor(value + 0.5)


def lifecycle_events(session) -> list:
    base, appeared, verified = session.base_ts, session.t_captcha_start, session.drag_drop.verify_timestamp
    navigation = [[2, -1], [1, session.time_origin+399],
                  [3, session.time_origin+177], [20, session.time_origin-2]]
    return ([[4, base+17], [10, base+17], [8, base+17], [9, base+20], [5, base+40],
             [12, appeared-70], [13, appeared-63], [11, appeared-63], [14, appeared-63],
             [22, appeared+3], [23, appeared+182], [22, appeared+184]]
            + navigation + navigation + [[23, verified+60], [22, verified+60]])


def first_hover_event(session, profile, marker: str) -> dict:
    state=session.drag_drop
    offset_x,offset_y=state.piece_width/2,state.piece_height/2
    x,y=session.keyframes[0][:2]
    return {
        'isTrusted': True, 'screenX': profile.screen_x+x,
        'screenY': profile.screen_y+profile.outer_height-profile.inner_height+y,
        'clientX': x, 'clientY': y, 'ctrlKey': False, 'shiftKey': False,
        'altKey': False, 'metaKey': False, 'button': 0, 'buttons': 0,
        'pageX': x, 'pageY': y, 'x': x, 'y': y,
        'offsetX': js_round(offset_x), 'offsetY': js_round(offset_y),
        'movementX': 0, 'movementY': 0, 'layerX': math.floor(offset_x), 'layerY': math.floor(offset_y),
        'detail': 0, 'which': 0, 'type': 'mousemove', 'eventPhase': 3,
        'bubbles': True, 'cancelable': True, 'defaultPrevented': False, 'composed': True,
        'timeStamp': session.keyframes[0][2]-100-session.time_origin,
        'returnValue': True, 'cancelBubble': False,
        'NONE': 0, 'CAPTURING_PHASE': 1, 'AT_TARGET': 2, 'BUBBLING_PHASE': 3,
        'devicePixelRatio': profile.dpr, 'innerHeight': profile.inner_height,
        'innerWidth': profile.inner_width, 'outerHeight': profile.outer_height,
        'outerWidth': profile.outer_width, marker: 'v',
    }
