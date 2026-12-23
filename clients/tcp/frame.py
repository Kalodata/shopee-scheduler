"""protobuf 最小编码/解码 + 0xBC 封包。

只做这一件事，不依赖项目里其它模块。
"""
import struct
import uuid


def varint(value):
    if not isinstance(value, int) or value < 0:
        raise ValueError('只编码非负整数')
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def text(tag, value):
    raw = value.encode() if isinstance(value, str) else bytes(value)
    return varint(tag << 3 | 2) + varint(len(raw)) + raw


def integer(tag, value):
    return varint(tag << 3) + varint(int(value))


def pack_frame(header, body):
    if not header:
        raise ValueError('消息头不能为空')
    payload = b'\xbc' + struct.pack('<I', len(header)) + header + struct.pack('<I', len(body)) + body
    return struct.pack('<I', len(payload)) + payload


def unpack_frame(raw):
    if len(raw) < 13 or struct.unpack_from('<I', raw)[0] != len(raw) - 4:
        raise ValueError('封包总长度不正确')
    if raw[4] != 0xBC:
        raise ValueError('只支持 0xBC 封包')
    header_length = struct.unpack_from('<I', raw, 5)[0]
    if header_length == 0:
        raise ValueError('消息头不能为空')
    header_at = 9
    body_length_at = header_at + header_length
    if body_length_at + 4 > len(raw):
        raise ValueError('消息头长度超出封包')
    body_at = body_length_at + 4
    if body_at + struct.unpack_from('<I', raw, body_length_at)[0] != len(raw):
        raise ValueError('正文长度不正确')
    return raw[header_at:body_length_at], raw[body_at:]


class _Message(dict):
    """保留原始字段顺序、重复字段和非最短 varint；字典仍取最后一个同号字段。"""

    def __init__(self):
        super().__init__()
        self._records = []
        self._last = {}


def _read_varint(raw, offset):
    value = 0
    for index in range(10):
        if offset >= len(raw):
            raise ValueError('protobuf varint 被截断')
        byte = raw[offset]
        offset += 1
        if index == 9 and byte > 1:
            raise ValueError('protobuf varint 超过64位或10字节')
        value |= (byte & 127) << (7 * index)
        if byte < 128:
            return value, offset
    raise ValueError('protobuf varint 超过10字节')


def parse_message(raw: bytes, nested: dict[int, bool] = None) -> dict:
    """按字段号选择递归；非 protobuf 子内容保持 bytes，返回值可无损重新编码。"""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ValueError('protobuf 输入必须是 bytes')
    return _parse_message(bytes(raw), nested or {}, 0)


def _parse_message(raw, nested, depth):
    if depth > 64:
        raise ValueError('protobuf 嵌套过深')
    fields, offset = _Message(), 0
    while offset < len(raw):
        start = offset
        key, offset = _read_varint(raw, offset)
        tag, wire = key >> 3, key & 7
        if not 1 <= tag < (1 << 29):
            raise ValueError('protobuf 字段号不正确')
        if wire == 0:
            value, offset = _read_varint(raw, offset)
        elif wire in (1, 2, 5):
            if wire == 2:
                size, offset = _read_varint(raw, offset)
            else:
                size = 8 if wire == 1 else 4
            end = offset + size
            if end > len(raw):
                raise ValueError('protobuf 字段被截断')
            value, offset = raw[offset:end], end
        else:
            raise ValueError('不支持的 wire type: %d' % wire)
        original = value
        if wire == 2 and nested.get(tag):
            try:
                value = _parse_message(value, nested, depth + 1)
            except ValueError:
                value = original
        fields[tag] = value
        fields._last[tag] = len(fields._records)
        fields._records.append((tag, wire, original, raw[start:offset]))
    return fields


def _value(value, wire):
    if wire == 0:
        if not isinstance(value, int) or not 0 <= value < (1 << 64):
            raise ValueError('protobuf varint 必须是无符号64位整数')
        return value
    if wire == 2 and isinstance(value, dict):
        return encode_message(value)
    if wire == 2 and isinstance(value, str):
        return value.encode()
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError('protobuf 字段类型不正确')
    value = bytes(value)
    if wire in (1, 5) and len(value) != (8 if wire == 1 else 4):
        raise ValueError('protobuf fixed 字段长度不正确')
    return value


def _encode_field(tag, wire, value):
    if not isinstance(tag, int) or not 1 <= tag < (1 << 29):
        raise ValueError('protobuf 字段号不正确')
    payload = varint(value) if wire == 0 else value
    if wire == 2:
        payload = varint(len(payload)) + payload
    return varint(tag << 3 | wire) + payload


def encode_message(fields: dict) -> bytes:
    """原样保留未修改字段；普通 dict 的 int 编为 varint，bytes/str/dict 编为 wire 2。"""
    parts = []
    records = fields._records if isinstance(fields, _Message) else ()
    known = set()
    for index, (tag, wire, original, encoded) in enumerate(records):
        known.add(tag)
        if tag not in fields:
            continue
        if index != fields._last[tag]:
            parts.append(encoded)
            continue
        value = _value(fields[tag], wire)
        parts.append(encoded if value == original else _encode_field(tag, wire, value))
    for tag, value in fields.items():
        if tag not in known:
            wire = 0 if isinstance(value, int) else 2
            parts.append(_encode_field(tag, wire, _value(value, wire)))
    return b''.join(parts)


def decode_fields(raw):
    return parse_message(raw)


def proto_text(fields, tag):
    value = fields.get(tag)
    return value.decode() if isinstance(value, bytes) else ''


def request_id():
    """App: abs(UUID.mostSignificantBits XOR UUID.leastSignificantBits)。"""
    bits = uuid.uuid4().int
    value = (bits >> 64) ^ (bits & ((1 << 64) - 1))
    if value >= 1 << 63:
        value -= 1 << 64
    return str(value if value == -(1 << 63) else abs(value))


def fixed32(tag, raw):
    """wire type 5：float32 / fixed32。"""
    raw = bytes(raw)
    if len(raw) != 4:
        raise ValueError('fixed32 必须是 4 字节')
    return varint(tag << 3 | 5) + raw


def float32(tag, value):
    """DeviceInfo 的 latitude / longitude 是 float。"""
    return fixed32(tag, struct.pack('<f', float(value)))
