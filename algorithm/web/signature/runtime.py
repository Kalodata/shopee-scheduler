# -*- coding: utf-8 -*-
"""SAP payload 的 JS 语义运行时：类型转换 / 字段引用 / 字节写入 / RC6 绑定。"""
import math
import struct

from algorithm.ciphers.primitives import rotate_width, utf8
from algorithm.ciphers.rc6 import rc6_crypt as rc6


class _Undefined:
    def __repr__(self):
        return 'UNDEFINED'


UNDEFINED = _Undefined()


def _i32(value):
    if value is UNDEFINED or value is None:
        return 0
    if isinstance(value, float) and not math.isfinite(value):
        return 0
    value = int(value) & 0xffffffff
    return value - 0x100000000 if value & 0x80000000 else value


def _binary(op, left, right):
    if op == '+':
        return left + right
    if op == '-':
        return left - right
    if op == '*':
        return left * right
    if op == '/':
        return left / right
    if op == '^':
        return _i32(_i32(left) ^ _i32(right))
    if op == '&':
        return _i32(_i32(left) & _i32(right))
    if op == '|':
        return _i32(_i32(left) | _i32(right))
    if op == '<<':
        return _i32(_i32(left) << (int(right) & 31))
    if op == '>>':
        return _i32(left) >> (int(right) & 31)
    if op == '>>>':
        return (_i32(left) & 0xffffffff) >> (int(right) & 31)
    raise ValueError('Unimplemented payload operator: ' + op)


def _unary(op, value):
    if op == '~':
        return _i32(~_i32(value))
    if op == '-':
        return -value
    raise ValueError('Unimplemented payload unary operator: ' + op)


def _get(obj, key):
    if key == 'length' and isinstance(obj, (list, tuple, bytes, bytearray, memoryview, str)):
        return len(obj.encode('utf-16-le', errors='surrogatepass')) // 2 if isinstance(obj, str) else len(obj)
    if key == 'buffer' and isinstance(obj, (bytearray, memoryview)):
        return obj if isinstance(obj, memoryview) else memoryview(obj)
    if key == 'subarray' and isinstance(obj, (bytes, bytearray, memoryview)):
        return lambda start=0, end=None: memoryview(obj)[start:end]
    if key == 'apply' and callable(obj):
        return lambda receiver, args: obj(*args)
    if key == 'bind' and callable(obj):
        return lambda receiver, *args: lambda *tail: obj(*(args + tail))
    if isinstance(obj, dict):
        return obj[key]
    if isinstance(key, int):
        return obj[key]
    if isinstance(obj, FieldReference):
        return FieldReference(obj.runtime, obj.path + (key,))
    return getattr(obj, key)


class FieldReference:
    def __init__(self, runtime, path=()):
        self.runtime = runtime
        self.path = path

    def __call__(self, *args):
        values = self.runtime.field_values
        value = values(self.runtime.pc) if callable(values) else values[self.runtime.pc]
        if isinstance(value, dict) and '$bytes' in value:
            if value.get('$typed', 'Uint8Array') not in ('Uint8Array', 'ArrayBuffer'):
                raise ValueError('Unported field typed array: ' + value['$typed'])
            return bytearray.fromhex(value['$bytes'])
        if isinstance(value, dict) and set(value) == {'$number'}:
            return float(value['$number'])
        if isinstance(value, dict) and set(value) == {'$undefined'}:
            return UNDEFINED
        return value


class ByteWriter:
    """Original gb byte writer, backed by a view of its input buffer."""
    def __init__(self, buffer, offset=0, length=None):
        self.data = memoryview(buffer)[offset:None if length is None else offset + length]
        self.queue = []

    def VZa(self, offset, value):
        self.data[offset] = _i32(value) & 255

    def VYk(self, offset, value, little=False):
        self.data[offset:offset + 2] = (_i32(value) & 65535).to_bytes(2, 'little' if little else 'big')

    def VE0(self, offset, value, little=False):
        self.data[offset:offset + 4] = (_i32(value) & 0xffffffff).to_bytes(4, 'little' if little else 'big')

    def VE1(self, offset, value, little=False):
        self.data[offset:offset + 4] = struct.pack('<f' if little else '>f', value)

    def VYc(self, offset, value):
        if isinstance(value, str):
            value = utf8(value)
        if isinstance(value, (list, tuple)):
            value = bytes(_i32(item) & 255 for item in value)
        self.data[offset:offset + len(value)] = value

    def VYu(self, value):
        self.queue.append(utf8(value) if isinstance(value, str) else value)

    def VYN(self, offset):
        while self.queue:
            value = self.queue.pop(0)
            offset -= len(value)
            self.VYc(offset, value)
        return offset

    def VYW(self, offset):
        while self.queue:
            value = self.queue.pop(0)
            self.VYc(offset, value)
            offset += len(value)
        return offset


def _xor_fields(value, key):
    if isinstance(value, str):
        value = bytearray(utf8(value))
    if isinstance(value, bytes):
        value = bytearray(value)
    for index in range(len(value)):
        value[index] ^= key[index % len(key)]
    return value


class PayloadRuntime:
    def __init__(self, context, field_values):
        self.pc = 0
        self.context = context
        self.field_values = field_values if callable(field_values) else {int(k): v for k, v in field_values.items()}
        self.fields = FieldReference(self)
        self.buffer_type = ByteWriter
        self.globals = {'Uint8Array': bytearray}
        self.crypto = {'VaC': _xor_fields,
                       'VaZ': lambda left, right: bytearray(bytes(left) + bytes(right)),
                       'VZe': lambda key, data: bytearray(rc6(bytes(key), bytes(data)))}


def rol8(value, count):
    return rotate_width(value, count, 8)


def ror8(value, count):
    return rotate_width(value, count, 8, right=True)


def rol16(value, count):
    return rotate_width(value, count, 16)


def ror16(value, count):
    return rotate_width(value, count, 16, right=True)


def rol32(value, count):
    return rotate_width(value, count, 32)


def ror32(value, count):
    return rotate_width(value, count, 32, right=True)
