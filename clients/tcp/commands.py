"""三条原生 TCP 命令的组包与解包。

    Register        cmd=12                 普通消息
    Login           cmd=13                 普通消息
    SetUserInfo     cmd=67                 普通消息（登录后绑定推送Token/设备信息）
    RegisterDevice  cmd=158                普通消息（未登录注册设备推送Token）
    ClientStats     cmd=3 / service_id=2   扩展消息（extended_service=true）

ClientStats 是 client_id 的唯一业务来源：请求带空 clientid 时服务端发新的，
带非空值时原样返回同一个（2026-11-19 真机实测，见 docs/clientid_动态验证_20261119.md）。

设备信息全部由调用方传入，本模块不含任何机型/系统版本之类的写死值：

    device 可以是字典，也可以是带属性的对象（如 models.account.AccountDevice）。
    取值顺序：device 上的同名字段 → 别名（device_id_b64 / fingerprint_b64 / sdk_token / lang）
    → 协议层默认（platform / client_type / 包名 / 站点）→ 调用方的 overrides。
    overrides 的键可以是字段名，也可以直接是 tag 号；值为 None 表示该字段不发。

字段号来源：ClientStatsRequest / ClientStatsResponse / DeviceInfo 的 @ProtoField 注解
（APK 3.70.28）。DeviceInfo 的 tag 1-34 与 37 全部列在 DEVICE_INFO_FIELDS 里。
"""
import base64
import time

from . import frame, header

# ---------------------------------------------------------------- 站点与版本常量
# 这些是「哪个站点、哪个版本」的默认值，不是设备特征；调用方都可以覆盖。
COUNTRY, LANG = 'ID', 'id'
APP_VERSION = 37028
APP_VERSION_NAME = '3.70.28'
RN_VERSION = 7024014
SOURCE = '2201'
HEADER_TIMEOUT = 10000
APP_PACKAGE = 'com.shopee.id'

CMD_REGISTER = 12
CMD_LOGIN = 13
CMD_SET_USER_INFO = 67
CMD_REGISTER_DEVICE = 158
SERVICE_CORE_SERVER_EXT = 2
EXT_CMD_CLIENT_STATS = 3
PLATFORM_ANDROID_APP = 4
CLIENT_TYPE = 'android'
MACHINE_CODE = 'android_gcm'

# ---------------------------------------------------------------- DeviceInfo 字段表
# 字段名 -> (tag, 类型)；类型决定编码方式
DEVICE_INFO_FIELDS = {
    'deviceid': (1, 'bytes'),
    'machine_code': (2, 'text'),
    'appversion': (3, 'int'),
    'pn_token': (4, 'bytes'),
    'user_agent': (5, 'text'),
    'is_rooted': (6, 'bool'),
    'device_fingerprint': (7, 'bytes'),
    'is_fingerprint_tempered': (8, 'bool'),
    'fingerprint_before_temper': (9, 'bytes'),
    'gcm_subscription': (10, 'text'),
    'latitude': (11, 'float'),
    'longitude': (12, 'float'),
    'location_setting': (13, 'int'),
    'platform': (14, 'int'),
    'source': (15, 'text'),
    'system_version': (16, 'text'),
    'client_ip': (17, 'text'),
    'language': (18, 'text'),
    'app_version_name': (19, 'text'),
    'device_model': (20, 'text'),
    'device_brand': (21, 'text'),
    'network_type': (22, 'text'),
    'cellular_type': (23, 'text'),
    'rn_version': (24, 'int'),
    'client_type': (25, 'text'),
    'tongdun_blackbos_data': (26, 'text'),
    'app_package_name': (27, 'text'),
    'is_using_vpn': (28, 'bool'),
    'carrier': (29, 'text'),
    'clientid': (30, 'text'),
    'create_time': (31, 'int'),
    'update_time': (32, 'int'),
    'security_device_fingerprint': (33, 'text'),
    'region': (34, 'text'),
    'pn_target': (37, 'text'),
}
TAG_TO_FIELD = {tag: name for name, (tag, _) in DEVICE_INFO_FIELDS.items()}

# device 上的别名：本项目的设备材料用这些名字，落到 DeviceInfo 的对应字段
DEVICE_ALIASES = {
    'deviceid': 'device_id_b64',            # base64 → bytes
    'device_fingerprint': 'fingerprint_b64',  # base64 → bytes
    'fingerprint_before_temper': 'fingerprint_b64',
    'security_device_fingerprint': 'sdk_token',
    'language': 'lang',
}

# 协议层默认值：只描述「用什么客户端协议」，不含机型等设备特征
PROTOCOL_DEFAULTS = {
    'platform': PLATFORM_ANDROID_APP,
    'client_type': CLIENT_TYPE,
    'app_package_name': APP_PACKAGE,
    'region': COUNTRY,
    'appversion': APP_VERSION,
    'app_version_name': APP_VERSION_NAME,
    'rn_version': RN_VERSION,
    'source': SOURCE,
    'language': LANG,
}


def _get(device, name, default=None):
    """device 既可能是 pydantic 模型，也可能是字典。"""
    if device is None:
        return default
    if isinstance(device, dict):
        return device.get(name, default)
    return getattr(device, name, default)


def _as_bytes(value):
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return base64.b64decode(value)
    raise ValueError('期望 base64 字符串或 bytes，收到 %r' % type(value).__name__)


def _as_utf8_bytes(value):
    """FCM pn_token 在原版中用 ByteString.encodeUtf8 序列化，并非 Base64 解码。"""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode('utf-8')
    raise ValueError('期望 str 或 bytes，收到 %r' % type(value).__name__)


def _encode(tag, kind, value, name=None):
    if name == 'pn_token' and kind == 'bytes':
        return frame.text(tag, _as_utf8_bytes(value))
    if kind == 'bytes':
        return frame.text(tag, _as_bytes(value))
    if kind == 'float':
        return frame.float32(tag, value)
    if kind == 'bool':
        return frame.integer(tag, 1 if value else 0)
    if kind == 'int':
        return frame.integer(tag, int(value))
    return frame.text(tag, value)


def device_info(device, **overrides):
    """按 device 的字段拼 DeviceInfo；overrides 里的键可以是字段名或 tag 号。

    值为 None 的字段一律不发（proto 里缺省即不传），不会用假值顶替。
    """
    values = {}

    # 1) 协议层默认值
    for name, value in PROTOCOL_DEFAULTS.items():
        values[name] = value

    # 2) device 上的同名字段
    for name in DEVICE_INFO_FIELDS:
        value = _get(device, name, None)
        if value is not None:
            values[name] = value

    # 3) 别名（不覆盖调用方已经给出的同名字段）
    for name, alias in DEVICE_ALIASES.items():
        if _get(device, name, None) is not None:
            continue
        value = _get(device, alias, None)
        if value is not None:
            values[name] = value

    # 4) 调用方覆盖
    for key, value in overrides.items():
        if isinstance(key, int):
            name = TAG_TO_FIELD.get(key)
            if name is None:
                raise KeyError('未知的 DeviceInfo tag：%d' % key)
        else:
            name = key
        values[name] = value

    parts = []
    for name, (tag, kind) in sorted(DEVICE_INFO_FIELDS.items(), key=lambda item: item[1][0]):
        value = values.get(name)
        if value is None:
            continue
        parts.append(_encode(tag, kind, value, name=name))
    return b''.join(parts)


def device_ext(device, *, include_security: bool = False):
    """Register / Login / SetUserInfo 共用的 DeviceExt 子消息。

    tag 来自 TH 3.86.40 classes7.dex DeviceExt:
      3 deviceid  4 device_fingerprint  5 user_agent
      9 is_rooted  10 is_fingerprint_tempered  11 fingerprint_before_temper
    """
    parts = [
        frame.text(3, _as_bytes(_get(device, 'device_id_b64', b''))),
        frame.text(4, _as_bytes(_get(device, 'fingerprint_b64', b''))),
        frame.text(5, _get(device, 'user_agent', '')),
    ]
    is_rooted = _get(device, 'is_rooted', None)
    is_tempered = _get(device, 'is_fingerprint_tempered', None)
    if include_security or is_rooted is not None or is_tempered is not None:
        rooted_flag = False if is_rooted is None else bool(is_rooted)
        tempered_flag = False if is_tempered is None else bool(is_tempered)
        parts.append(frame.integer(9, 1 if rooted_flag else 0))
        parts.append(frame.integer(10, 1 if tempered_flag else 0))
        if tempered_flag:
            before = _get(device, 'fingerprint_before_temper', None)
            if before is not None:
                parts.append(frame.text(11, _as_bytes(before)))
    return b''.join(parts)


# ---------------------------------------------------------------- Register

def register_body(device, email, password_hash, otp_token, request_id, otp_seed=None,
                  country=COUNTRY, lang=LANG, client_id=None, *, phone="", vcode="",
                  username="", captcha_token="", email_verified=None, auth_signature="",
                  source="", is_third_party=None, vcode_token="", skip_register_session="",
                  auth_id="", captcha_signature="", captcha_id="", binding_otp_token="",
                  binding_otp_seed="", support_cpf=None, platform=None):
    """拼 .shp.user.cmd.Register 帧。

    字段号来自 iOS 端嵌入的 shp_user_cmd.proto（FileDescriptorProto 解码）：
      1 requestid  2 phone  3 email  4 password  5 vcode  6 username
      9 country  10 ext(DeviceExt)  11 captcha_token  12 otp_seed  13 lang
      16 email_verified  17 platform  19 auth_signature  20 source
      21 is_third_party  22 vcode_token  23 clientid  24 skip_register_session
      25 security_device_fingerprint  26 support_cpf  29 email_otp_token
      30 auth_id  31 captcha_signature  32 binding_otp_token  33 binding_otp_seed
      34 captcha_id
    新增参数默认空/None时不写该字段，邮箱注册链路发出的字节与改造前完全一致。
    """
    client_id = _get(device, 'client_id', '') if client_id is None else client_id
    parts = [frame.text(1, request_id)]
    if phone:
        parts.append(frame.text(2, phone))
    if email:
        parts.append(frame.text(3, email))
    parts.append(frame.text(4, password_hash))
    if vcode:
        parts.append(frame.text(5, vcode))
    if username:
        parts.append(frame.text(6, username))
    parts.append(frame.text(9, country))
    parts.append(frame.text(10, device_ext(device)))
    if captcha_token:
        parts.append(frame.text(11, captcha_token))
    parts.append(frame.text(12, otp_seed or frame.request_id()))
    parts.append(frame.text(13, lang))
    if email_verified is not None:
        parts.append(frame.integer(16, 1 if email_verified else 0))
    parts.append(frame.integer(17, PLATFORM_ANDROID_APP if platform is None else int(platform)))
    if auth_signature:
        parts.append(frame.text(19, auth_signature))
    if source:
        parts.append(frame.text(20, source))
    if is_third_party is not None:
        parts.append(frame.integer(21, 1 if is_third_party else 0))
    if vcode_token:
        parts.append(frame.text(22, vcode_token))
    parts.append(frame.text(23, client_id))
    if skip_register_session:
        parts.append(frame.text(24, skip_register_session))
    parts.append(frame.text(25, _get(device, 'sdk_token', '')))
    if support_cpf is not None:
        parts.append(frame.integer(26, 1 if support_cpf else 0))
    else:
        parts.append(frame.integer(26, 0))
    if otp_token:
        parts.append(frame.text(29, otp_token))
    if auth_id:
        parts.append(frame.text(30, auth_id))
    if captcha_signature:
        parts.append(frame.text(31, captcha_signature))
    if binding_otp_token:
        parts.append(frame.text(32, binding_otp_token))
    if binding_otp_seed:
        parts.append(frame.text(33, binding_otp_seed))
    if captcha_id:
        parts.append(frame.text(34, captcha_id))
    return b''.join(parts)


def register_frame(device, email, password_hash, otp_token, request_id, otp_seed=None,
                   country=COUNTRY, lang=LANG, client_id=None, **extras):
    body = register_body(device, email, password_hash, otp_token, request_id, otp_seed,
                         country, lang, client_id, **extras)
    return frame.pack_frame(header.build(CMD_REGISTER, timeout=HEADER_TIMEOUT,
                                         country=country.lower()), body)


def parse_register(fields):
    account = frame.decode_fields(fields[12]) if 12 in fields else {}
    return {'userid': fields.get(6), 'username': frame.proto_text(account, 15)}


# ---------------------------------------------------------------- Login

def login_body(device, email, password_hash, username, request_id, timestamp=None,
               country=COUNTRY, lang=None, client_id=None, *, platform=None):
    lang = _get(device, 'lang', LANG) if lang is None else lang
    client_id = _get(device, 'client_id', '') if client_id is None else client_id
    parts = [
        frame.text(1, request_id),
        frame.text(2, ''),
        frame.text(3, email),
        frame.text(4, password_hash),
        frame.integer(5, int(time.time()) if timestamp is None else int(timestamp)),
        frame.integer(6, 0),
        frame.text(7, country),
        frame.integer(8, 1),
        frame.text(9, _as_bytes(_get(device, 'device_id_b64', b''))),
        frame.text(10, username),
        frame.integer(11, _get(device, 'app_version', APP_VERSION)),
        frame.text(14, device_ext(device)),
        frame.text(16, _get(device, 'source', SOURCE)),
        frame.text(19, _get(device, 'app_version_name', APP_VERSION_NAME)),
    ]
    if platform is not None:
        parts.append(frame.integer(20, int(platform)))
    parts.extend([
        frame.integer(21, _get(device, 'rn_version', RN_VERSION)),
        frame.text(22, client_id),
        frame.text(30, _get(device, 'sdk_token', '')),
        frame.text(36, lang),
    ])
    return b''.join(parts)


def login_frame(device, email, password_hash, username, request_id, timestamp=None,
                country=COUNTRY, lang=None, client_id=None, *, platform=None):
    body = login_body(device, email, password_hash, username, request_id, timestamp,
                      country, lang, client_id, platform=platform)
    return frame.pack_frame(header.build(CMD_LOGIN, timeout=HEADER_TIMEOUT,
                                         country=country.lower()), body)


def parse_login(fields):
    return {'token': frame.proto_text(fields, 15)}


# ---------------------------------------------------------------- ClientStats

def clientstats_body(device, client_id, request_id, **info):
    return b''.join([
        frame.text(1, request_id),
        frame.text(2, client_id),
        frame.text(3, device_info(device, **info)),
    ])


def clientstats_frame(device, client_id, request_id, country=COUNTRY, **info):
    body = clientstats_body(device, client_id, request_id, **info)
    return frame.pack_frame(header.build(EXT_CMD_CLIENT_STATS, extended_service=True,
                                         service_id=SERVICE_CORE_SERVER_EXT,
                                         timeout=HEADER_TIMEOUT,
                                         country=country.lower()), body)


def parse_clientstats(fields):
    return {'requestid': frame.proto_text(fields, 1),
            'errcode': fields.get(2),
            'debug_msg': frame.proto_text(fields, 3),
            'client_id': frame.proto_text(fields, 4)}


# ---------------------------------------------------------------- RegisterDevice (cmd=158)

def register_device_body(device, request_id, *, country=COUNTRY, app_version=None,
                         machine_code=None, pn_token=None):
    """拼 RegisterDevice (cmd=158 / 0x9e) 帧，用于未登录时把 FCM pn_token 绑到设备。

    字段号来自 TH 3.86.40 classes7.dex RegisterDevice / Device 与 classes3.dex request.login.z：
      RegisterDevice: 1 requestid, 2 device(Device)
      Device: 1 deviceid, 2 pn_token(UTF-8 bytes), 6 appversion, 7 country, 8 machine_code
    """
    app_ver = int(_get(device, 'appversion', _get(device, 'app_version', APP_VERSION))
                  if app_version is None else app_version)
    mc = _get(device, 'machine_code', MACHINE_CODE) if machine_code is None else machine_code
    token_val = _get(device, 'pn_token', '') if pn_token is None else pn_token
    dev_parts = [
        frame.text(1, _as_bytes(_get(device, 'device_id_b64', b''))),
        frame.text(2, _as_utf8_bytes(token_val)),
        frame.integer(6, app_ver),
        frame.text(7, country),
        frame.text(8, mc),
    ]
    return b''.join([
        frame.text(1, request_id),
        frame.text(2, b''.join(dev_parts)),
    ])


def register_device_frame(device, request_id, *, country=COUNTRY, app_version=None,
                          machine_code=None, pn_token=None):
    body = register_device_body(device, request_id, country=country, app_version=app_version,
                                machine_code=machine_code, pn_token=pn_token)
    return frame.pack_frame(header.build(CMD_REGISTER_DEVICE, timeout=HEADER_TIMEOUT,
                                         country=country.lower()), body)


def parse_register_device(fields):
    return {
        'requestid': frame.proto_text(fields, 1),
        'errcode': fields.get(2),
        'debug_msg': frame.proto_text(fields, 41),
    }


# ---------------------------------------------------------------- SetUserInfo (cmd=67)

def set_user_info_body(device, request_id, *, country=COUNTRY, lang=None,
                       app_version=None, machine_code=None, pn_token=None, pn_target=''):
    """拼 SetUserInfo (cmd=67 / 0x43) 帧，用于登录后把 FCM pn_token 绑定到账号。

    字段号来自 TH 3.86.40 classes7.dex SetUserInfo 与 classes4.dex noti.impl.network.request.a：
      1 requestid, 3 country, 5 machine_code, 6 deviceid, 8 language,
      13 pn_token(UTF-8 bytes), 17 appversion, 21 ext(DeviceExt), 26 pn_target
    """
    app_ver = int(_get(device, 'appversion', _get(device, 'app_version', APP_VERSION))
                  if app_version is None else app_version)
    mc = _get(device, 'machine_code', MACHINE_CODE) if machine_code is None else machine_code
    language = _get(device, 'lang', LANG) if lang is None else lang
    token_val = _get(device, 'pn_token', '') if pn_token is None else pn_token
    return b''.join([
        frame.text(1, request_id),
        frame.text(3, country),
        frame.text(5, mc),
        frame.text(6, _as_bytes(_get(device, 'device_id_b64', b''))),
        frame.text(8, language),
        frame.text(13, _as_utf8_bytes(token_val)),
        frame.integer(17, app_ver),
        frame.text(21, device_ext(device, include_security=True)),
        frame.text(26, pn_target),
    ])


def set_user_info_frame(device, request_id, *, country=COUNTRY, lang=None,
                        app_version=None, machine_code=None, pn_token=None, pn_target=''):
    body = set_user_info_body(device, request_id, country=country, lang=lang,
                              app_version=app_version, machine_code=machine_code,
                              pn_token=pn_token, pn_target=pn_target)
    return frame.pack_frame(header.build(CMD_SET_USER_INFO, timeout=HEADER_TIMEOUT,
                                         country=country.lower()), body)


def parse_set_user_info(fields):
    return {
        'requestid': frame.proto_text(fields, 1),
        'errcode': fields.get(2),
        'debug_msg': frame.proto_text(fields, 41),
    }
