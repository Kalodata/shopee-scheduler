"""Shopee 原生 TCP 协议层。

分四块，彼此独立：

    tcp.frame     0xBC 分帧 + protobuf 编解码（可无损往返）
    tcp.header    MessageHeader 的构造与解析（含 extended_service / service_id）
    tcp.commands  Register(12) / Login(13) / ClientStats(扩展 cmd=3)
    tcp.session   会话：连接、收发配对、错误分类

前三个是纯 Python（只需要 struct / uuid），可以离线构帧、离线解析；
只有 tcp.session 才依赖 network.tls，因此它是按需导入的——只做报文分析时
不会把 tlslite / requests 拉进来。
"""
from . import commands, frame, header

__all__ = ['commands', 'frame', 'header', 'session', 'Session',
           'SessionError', 'ConnectionLost', 'ProtocolError',
           'pack_frame', 'unpack_frame', 'parse_message', 'encode_message', 'request_id']

_LAZY = {
    'session': ('session', 'session'),
    'Session': ('session', 'Session'),
    'SessionError': ('session', 'SessionError'),
    'ConnectionLost': ('session', 'ConnectionLost'),
    'ProtocolError': ('session', 'ProtocolError'),
}


def __getattr__(name):
    """按需加载 session（唯一依赖 TLS 的模块）。"""
    target = _LAZY.get(name)
    if target is None:
        raise AttributeError('module %r has no attribute %r' % (__name__, name))
    import importlib
    module = importlib.import_module('.' + target[0], __name__)
    return module if name == target[0] else getattr(module, target[1])


def __dir__():
    return sorted(set(globals()) | set(_LAZY))


pack_frame = frame.pack_frame
unpack_frame = frame.unpack_frame
parse_message = frame.parse_message
encode_message = frame.encode_message
request_id = frame.request_id
