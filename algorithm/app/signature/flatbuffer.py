"""签名44槽FlatBuffer；按原SO创建顺序构建，支持uint64槽39与未引用字符串。"""
import struct

from service.models.app.signature.SignatureDeviceModel import SignatureDevice

STRING_ORDER = [3, 2, 0, 8, 10, 13, 17, 19, 26, 30, 31, 32, 33, 34, 35, 36, 37, 38, "unused", 40, 41, 42]
TABLE_ORDER = [3, 2, 0, 1, 13, 4, 7, 8, 10, 9, 11, 5, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
               30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43]
STRINGS = set(STRING_ORDER) - {"unused"}
SCALAR_TYPES = {slot: "B" if slot in (11, 14) else "Q" if slot in (18, 21, 28, 39) else "I"
                for slot in TABLE_ORDER if slot not in STRINGS | {5, 16}}


def _build_structure(spec):
    strings = spec["created_strings"]
    refs = set(spec["string_slots"])
    scalars = {int(k): v for k, v in spec["scalars"].items()}
    tail = {int(k): v for k, v in spec["tail_bits"].items()}
    vector = bytes.fromhex(spec["vector_hex"])
    if len(vector) != 8 or refs - STRINGS or set(scalars) - set(SCALAR_TYPES):
        raise ValueError("未验证的业务签名结构")
    buf = bytearray()
    alignment = 4

    def prep(width, extra=0):
        nonlocal buf, alignment
        alignment = max(alignment, width)
        buf = bytearray((-(len(buf) + extra)) % width) + buf

    def put(fmt, value):
        nonlocal buf
        prep(struct.calcsize(fmt))
        buf = bytearray(struct.pack("<" + fmt, value)) + buf

    def offset(target):
        prep(4)
        put("I", len(buf) + 4 - target)

    def table(operations, count):
        nonlocal buf
        start, positions = len(buf), {}
        for slot, fmt, value in operations:
            offset(value) if fmt == "offset" else put(fmt, value)
            positions[slot] = len(buf)
        put("i", 0)
        end = len(buf)
        vt = [4 + 2 * count, end - start] + [end - positions[s] if s in positions else 0 for s in range(count)]
        buf = bytearray(struct.pack("<" + "H" * len(vt), *vt)) + buf
        struct.pack_into("<i", buf, len(buf) - end, len(buf) - end)
        return end

    tail_offset = table([(slot, "I", tail[slot]) for slot in range(4) if tail.get(slot, 0)], 4)
    string_offsets = {}
    for key in STRING_ORDER:
        value = strings[str(key)].encode()
        prep(4, len(value) + 1)
        buf = bytearray(value + b"\0") + buf
        put("I", len(value))
        string_offsets[key] = len(buf)
    prep(4, 8)
    buf = bytearray(vector) + buf
    put("I", 8)
    vector_offset = len(buf)
    ops = []
    for slot in spec.get('table_order', TABLE_ORDER):
        if slot in refs:
            ops.append((slot, "offset", string_offsets[slot]))
        elif slot == 5:
            if spec.get('vector_present', True):
                ops.append((slot, "offset", vector_offset))
        elif slot == 16:
            ops.append((slot, "offset", tail_offset))
        elif slot in scalars:
            ops.append((slot, SCALAR_TYPES[slot], scalars[slot]))
    root = table(ops, 44)
    prep(alignment, 4)
    offset(root)
    return bytes(buf)


def _read_structure(message):
    root = struct.unpack_from("<I", message)[0]
    vt = root - struct.unpack_from("<i", message, root)[0]
    size, obj = struct.unpack_from("<HH", message, vt)
    if size != 92:
        raise ValueError("业务签名当前应为44槽")
    offsets = struct.unpack_from("<44H", message, vt + 4)
    position = root + obj
    vector_size = struct.unpack_from("<I", message, position)[0]
    if vector_size != 8:
        raise ValueError("当前业务签名应有8字节向量")
    vector = message[position + 4:position + 12]
    position += 12
    strings, positions = {}, {}
    for key in reversed(STRING_ORDER):
        length = struct.unpack_from("<I", message, position)[0]
        end = position + 4 + length
        if message[end] != 0:
            raise ValueError("字符串缺少NUL")
        positions[key] = position
        strings[str(key)] = message[position + 4:end].decode()
        position = (end + 4) & ~3
    refs, scalars = [], {}
    tail, actual_vector = None, None
    for slot, off in enumerate(offsets):
        if not off:
            continue
        p = root + off
        if slot in STRINGS:
            if p + struct.unpack_from("<I", message, p)[0] != positions[slot]:
                raise ValueError("字符串引用与创建顺序不符")
            refs.append(slot)
        elif slot in SCALAR_TYPES:
            scalars[str(slot)] = struct.unpack_from("<" + SCALAR_TYPES[slot], message, p)[0]
        elif slot == 5:
            actual_vector = p + struct.unpack_from("<I", message, p)[0]
        elif slot == 16:
            tail = p + struct.unpack_from("<I", message, p)[0]
        else:
            raise ValueError("未验证的非空槽")
    if tail is None or actual_vector not in [None, root + obj]:
        raise ValueError("尾表或向量布局变化")
    tvt = tail - struct.unpack_from("<i", message, tail)[0]
    tail_bits = {}
    for slot in range(4):
        off = struct.unpack_from("<H", message, tvt + 4 + 2 * slot)[0]
        if off:
            tail_bits[str(slot)] = struct.unpack_from("<I", message, tail + off)[0]
    result = dict(created_strings=strings, string_slots=refs, scalars=scalars, vector_hex=vector.hex(),
                  tail_bits=tail_bits)
    if actual_vector is None:
        result['vector_present'] = False
    order = sorted((slot for slot, off in enumerate(offsets) if off), key=lambda slot: -offsets[slot])
    if order != [slot for slot in TABLE_ORDER if offsets[slot]]:
        result['table_order'] = order
    return result


STRING_SLOTS = frozenset(STRINGS)


def build(device: SignatureDevice | dict) -> bytes:
    device = device if isinstance(device, SignatureDevice) else SignatureDevice.model_validate(device)
    data = device.model_dump(by_alias=True)
    strings = {str(slot): data[str(slot)] for slot in STRINGS}
    strings['unused'] = device.unused_string
    stats = device.stats_16.model_dump(by_alias=True)
    tail = {slot: struct.unpack('<I', struct.pack('<f', value))[0] if slot in ('2', '3') else value
            for slot, value in stats.items()}
    spec = dict(created_strings=strings,
                string_slots=device.string_slots if device.string_slots is not None else sorted(STRINGS),
                scalars={str(slot): data[str(slot)] for slot in SCALAR_TYPES if data[str(slot)]},
                vector_hex=device.sdk_bitmap_5, tail_bits=tail, vector_present=device.vector_present)
    if device.table_order is not None:
        spec['table_order'] = device.table_order
    return _build_structure(spec)


def deserialize_model(message: bytes) -> SignatureDevice:
    return SignatureDevice.model_validate(_read_structure(message))


def deserialize_full(message: bytes) -> dict:
    spec = _read_structure(message)
    scalars = {int(k): v for k, v in spec['scalars'].items()}
    # str保留所有创建过的字符串，string_slots明确标记实际引用，完整字典可无损回填。
    return dict(str={int(k): v for k, v in spec['created_strings'].items() if k != 'unused'},
                scal={k: v for k, v in scalars.items() if SCALAR_TYPES[k] == 'I'},
                u8={k: v for k, v in scalars.items() if SCALAR_TYPES[k] == 'B'},
                u64={k: v for k, v in scalars.items() if SCALAR_TYPES[k] == 'Q'},
                vec8=bytes.fromhex(spec['vector_hex']), tail={int(k): v for k, v in spec['tail_bits'].items()},
                string_slots=spec['string_slots'], table_order=spec.get('table_order'),
                vector_present=spec.get('vector_present', True), unused_string=spec['created_strings']['unused'])


def deserialize(message: bytes) -> dict:
    data = deserialize_full(message)
    return {slot: data['str'][slot] for slot in data['string_slots']}


serialize_full = build
