"""0xBC 封包的消息头：MessageHeader 的构造与解析。

tag 取自 APK 3.70.28 的 @ProtoField 注解（com.shopee.protocol.coreserver.protocol.MessageHeader）：

    1  extended_service   bool     2  service_id        int32
    3  cmd                int32    4  compression_aware bool
    5  compressed         bool     6  message_type      int32
    7  app_type           int32    8  timeout           int32
    9  stream_frame_id    int64   10  request_id        string
   11  source             string  12  business_id       int32
   13  admin_bearer_token bytes   14  session_id        int64
   15  country_id         string  16  gateway_routing_rule string
   17  alb_connection_id  string  18  push_message_format int32
   19  shopee_baggage      string

扩展消息（ClientStats 这类）由框架层把内部 packet 号 255 翻译成
`extended_service=true / service_id=2 / cmd=3`，线上头里不会出现 255。
"""
from . import frame

TAG_EXTENDED_SERVICE = 1
TAG_SERVICE_ID = 2
TAG_CMD = 3
TAG_COMPRESSION_AWARE = 4
TAG_COMPRESSED = 5
TAG_MESSAGE_TYPE = 6
TAG_APP_TYPE = 7
TAG_TIMEOUT = 8
TAG_STREAM_FRAME_ID = 9
TAG_REQUEST_ID = 10
TAG_SOURCE = 11
TAG_BUSINESS_ID = 12
TAG_ADMIN_BEARER_TOKEN = 13
TAG_SESSION_ID = 14
TAG_COUNTRY_ID = 15
TAG_GATEWAY_ROUTING_RULE = 16
TAG_ALB_CONNECTION_ID = 17
TAG_PUSH_MESSAGE_FORMAT = 18
TAG_SHOPEE_BAGGAGE = 19

INT_FIELDS = {
    TAG_SERVICE_ID: 'service_id', TAG_CMD: 'cmd', TAG_MESSAGE_TYPE: 'message_type',
    TAG_APP_TYPE: 'app_type', TAG_TIMEOUT: 'timeout', TAG_STREAM_FRAME_ID: 'stream_frame_id',
    TAG_BUSINESS_ID: 'business_id', TAG_SESSION_ID: 'session_id',
    TAG_PUSH_MESSAGE_FORMAT: 'push_message_format',
}
BOOL_FIELDS = {
    TAG_EXTENDED_SERVICE: 'extended_service', TAG_COMPRESSION_AWARE: 'compression_aware',
    TAG_COMPRESSED: 'compressed',
}
TEXT_FIELDS = {
    TAG_REQUEST_ID: 'request_id', TAG_SOURCE: 'source', TAG_COUNTRY_ID: 'country_id',
    TAG_GATEWAY_ROUTING_RULE: 'gateway_routing_rule', TAG_ALB_CONNECTION_ID: 'alb_connection_id',
    TAG_SHOPEE_BAGGAGE: 'shopee_baggage',
}


def build(cmd, *, extended_service=False, service_id=None, message_type=1, app_type=1,
          timeout=10000, country='id', business_id=None, extra=None):
    """按 tag 升序拼消息头；升序与 App 的 wire 顺序一致。

    extra 用于补本函数没覆盖的 tag（值是 int / bytes / str），
    合并后仍按 tag 升序输出，便于和真帧逐字节比对。
    """
    values = {TAG_CMD: int(cmd), TAG_MESSAGE_TYPE: int(message_type),
              TAG_APP_TYPE: int(app_type), TAG_TIMEOUT: int(timeout)}
    if extended_service:
        values[TAG_EXTENDED_SERVICE] = 1
    if service_id is not None:
        values[TAG_SERVICE_ID] = int(service_id)
    if business_id is not None:
        values[TAG_BUSINESS_ID] = int(business_id)
    if country:
        values[TAG_COUNTRY_ID] = country
    for tag, value in (extra or {}).items():
        if value is None:
            continue
        values[tag] = value

    parts = []
    for tag in sorted(values):
        value = values[tag]
        if isinstance(value, bool):
            parts.append(frame.integer(tag, 1 if value else 0))
        elif isinstance(value, int):
            parts.append(frame.integer(tag, value))
        else:
            parts.append(frame.text(tag, value))
    return b''.join(parts)


def parse(raw):
    """解析消息头；返回固定键 + raw_fields（保留全部 tag，便于回写）。"""
    fields = frame.parse_message(raw)
    result = {'cmd': fields.get(TAG_CMD), 'message_type': fields.get(TAG_MESSAGE_TYPE),
              'app_type': fields.get(TAG_APP_TYPE), 'timeout': fields.get(TAG_TIMEOUT),
              'country_id': frame.proto_text(fields, TAG_COUNTRY_ID),
              'service_id': fields.get(TAG_SERVICE_ID),
              'extended_service': bool(fields.get(TAG_EXTENDED_SERVICE, 0)),
              'compressed': bool(fields.get(TAG_COMPRESSED, 0)),
              'raw_fields': fields}
    for tag, name in TEXT_FIELDS.items():
        if name not in result:
            result[name] = frame.proto_text(fields, tag)
    return result


def is_extended(header):
    """extended_service 置位或 service_id 非零；显式的默认值0不表示扩展消息。"""
    return bool(header.get('extended_service')) or bool(header.get('service_id'))
