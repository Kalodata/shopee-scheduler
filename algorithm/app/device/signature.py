"""设备上报签名: 最终 body 原始 bytes -> x-sap-a + x-sap-ri 两个头。

与业务签名不同: 头名固定、外层是 TLV 包、校验用 CityHash32 + 定制 SHA-256。
显式SDK状态、时钟和耗时优先；缺省样本仅兼容ID，SDK6410各地区需要独立状态。
"""
import base64
import binascii
import struct
import time

from algorithm.ciphers import (
    custom_base64_decode,
    custom_base64_encode,
    xxhash32,
    xxhash64,
)
from algorithm.app.context import SDKConfig
from algorithm.app.signature import flatbuffer
from algorithm.app.signature.fields import (
    calculate_key,
    decode_control_value,
    derive_dynamic_word,
    derive_x_sap_ri_tail,
    encode_control_value,
    generate_control_value,
    generate_short_values,
)
from algorithm.ciphers.selectors import SELECTOR_FUNCTIONS
from algorithm.app.signature.long_value import encrypt_long_value
from algorithm.app.signature.runtime import build_runtime_data
from algorithm.app.signature.v3_config import proof_nonce, read_request_config
from algorithm.app.device.report_layout import report_order
from algorithm.app.device.signature_hash import cityhash32, outer_checksum
from algorithm.app.device.state import SIGNATURE_STATE
from device.apps.registry import REGION_CATALOGS, get_region_catalog_by_package, is_valid_sdk_device_combo
from service.models.app.device.RequestConfigModel import RequestConfig
from service.models.app.signature.SignatureDeviceModel import SignatureDevice
from service.models.app.signature.SignRequestModel import SignatureRuntime

PATH = "/v3/shpsec/report"


# 兼容常量映射：全部从 device.apps.registry 单一事实来源动态派生
SDK6410_APP_VERSIONS: dict[str, str] = {
    catalog.package_name: next(
        (rel.app_version_name for rel in catalog.releases.values() if rel.sdk_version == 6410),
        "",
    )
    for catalog in REGION_CATALOGS.values()
    if any(rel.sdk_version == 6410 for rel in catalog.releases.values())
}
SDK6410_JAVA_SDK_VERSIONS = "493_1_11"
SDK6500_VERSIONS: dict[str, tuple[tuple[int, str, str], ...]] = {
    catalog.package_name: tuple(
        (rel.sdk_version, rel.app_version_name, rel.java_sdk_versions)
        for rel in catalog.releases.values()
        if rel.sdk_version >= 6500
    )
    for catalog in REGION_CATALOGS.values()
    if any(rel.sdk_version >= 6500 for rel in catalog.releases.values())
}
SDK6410_ONLY_PACKAGES = ("com.shopee.br", "com.shopee.tw", "com.shopee.th", "com.shopee.vn")


def check_sdk6410_device(plain):
    """校验 SDK6410/6500 签名明文的包名、SDK 版本号、App 版本号与 Java SDK 版本串一致性。"""
    package = plain.package_name_19
    if is_valid_sdk_device_combo(package, plain.sdk_version_1, plain.app_version_3, plain.java_sdk_versions_30):
        return
    try:
        catalog = get_region_catalog_by_package(package)
    except ValueError as exc:
        raise ValueError(f"SDK6410未适配该包名：{package}") from exc
    allowed = [(rel.sdk_version, rel.app_version_name, rel.java_sdk_versions) for rel in catalog.releases.values()]
    actual = (plain.sdk_version_1, plain.app_version_3, plain.java_sdk_versions_30)
    raise ValueError(f"{package}签名的SDK、App版本或Java SDK版本不一致：{actual}，应为{allowed[0]}")


def unwrap_report(value, ri):
    """认证report外层TLV，返回与业务相同格式的内层长值。"""
    raw = custom_base64_decode(value)
    if len(raw) < 17 or int.from_bytes(raw[:2], "little") != 17:
        raise ValueError("不是report外层签名")
    payload = raw[17:]
    if outer_checksum(payload, ri) != int.from_bytes(raw[7:11], "big"):
        raise ValueError("report外层校验失败")
    count = int.from_bytes(raw[4:6], "little")
    seconds = int.from_bytes(bytes.fromhex(ri)[:4], "little")
    mask = (7 - 19 * seconds) & 0xffff
    position, longs = 0, []
    for _ in range(count):
        tag, length = struct.unpack_from("<HH", payload, position)
        tag, length = tag ^ mask, length ^ mask
        position += 4
        data = payload[position:position + length]
        if len(data) != length:
            raise ValueError("report TLV截断")
        data = bytes(b ^ (mask & 255) for b in data)
        position += length
        if tag == 50482:
            if len(data) < 4:
                raise ValueError("report长值字段截断")
            longs.append(custom_base64_encode(data[4:]))
    if position != len(payload) or len(longs) != 1:
        raise ValueError("report TLV数量或长值不匹配")
    return longs[0]


def make_ri(seconds, monotonic_ns):
    tail = bytearray(derive_x_sap_ri_tail(monotonic_ns))
    tail[8:10] = b"\x03\x00"
    return (seconds.to_bytes(4, "little") + tail).hex()


def _make_fields(body, state, runtime, *, use_input_ri_hash=True, path=PATH, request_config=None):
    plain = SignatureDevice.model_validate(state["plain"]).model_copy(deep=True)
    cfg = read_request_config(request_config)
    sdk_cfg = (
        SDKConfig(blake3_chaining_value=bytes.fromhex(cfg.chaining_value))
        if cfg is not None else SDKConfig()
    )
    seconds = runtime["seconds"]
    ri = make_ri(seconds, runtime["ri_ns"])
    control = generate_control_value(runtime["control_us"], runtime["control_ns"])
    if cfg is not None:
        decoded_raw = decode_control_value(control)
        header = bytearray.fromhex(decoded_raw["header"])
        header[4:8] = cfg.version.to_bytes(4, "little")
        control = encode_control_value(header, bytes.fromhex(decoded_raw["arr3"])[12:20])
    decoded = decode_control_value(control)
    material = path.encode() + bytes.fromhex(decoded["random_tail"])
    key_bytes = int(calculate_key(path), 16).to_bytes(4, "big")
    names = []
    for selector in decoded["selectors"]:
        function = cityhash32 if selector == 1 else SELECTOR_FUNCTIONS[selector]
        names.append(function(material).to_bytes(4, "big"))
    short_body = body[:8192]
    body_prefix = None
    if plain.sdk_version_1 in (6410, 6500):
        body_prefix = xxhash64(short_body).to_bytes(8, "little") + len(short_body).to_bytes(4, "little") + bytes(4)
    short = generate_short_values(
        url_or_path=path, body=short_body,
        dynamic_word_monotonic_ns=runtime["word_ns"],
        realtime_seconds=seconds + 1,
        blake3_chaining_value=sdk_cfg.blake3_chaining_value,
        suffix_monotonic_ns=runtime["suffix_ns"],
        chacha_secret=sdk_cfg.chacha_static_secret,
        body_prefix_material=body_prefix,
        field_names=("first", "second"))
    if not use_input_ri_hash or plain.ri_hash_9 is None or 'ri_hash_9' not in plain.model_fields_set:
        plain.ri_hash_9 = xxhash32(ri.encode("ascii"))
    if cfg is not None:
        plain.config_timestamp_18 = cfg.timestamp
        if cfg.difficulty and any(part in path for part in cfg.url_substrings):
            started = time.monotonic_ns()
            plain.proof_nonce_28 = proof_nonce(ri, cfg.difficulty)
            plain.proof_elapsed_ms_29 = ((time.monotonic_ns() - started) // 1_000_000) & 0xFFFFFFFF
    plain.table_order = report_order(int.from_bytes(bytes.fromhex(plain.sdk_bitmap_5), "little"))
    plain.vector_present = False
    word = derive_dynamic_word(runtime["word_ns"])
    inner = custom_base64_decode(encrypt_long_value(flatbuffer.build(plain), path, word, seconds, sdk_cfg))
    fields = [
        (25485, key_bytes + custom_base64_decode(control)),
        (62894, names[0] + custom_base64_decode(short["first"])),
        (55863, names[1] + custom_base64_decode(short["second"])),
    ]
    fields += [(row["tag"], bytes.fromhex(row["hex"])) for row in state["outer_fields"]]
    fields.append((50482, names[2] + inner))
    return ri, fields


def _encode_fields(fields, ri, elapsed_ms, state, started_ms=None):
    seconds = int.from_bytes(bytes.fromhex(ri)[:4], "little")
    mask = (7 - 19 * seconds) & 0xffff
    payload = bytearray()
    for tag, value in fields:
        if not 0 <= tag <= 65535 or len(value) > 65535:
            raise ValueError("TLV exceeds uint16")
        payload += struct.pack("<HH", tag ^ mask, len(value) ^ mask)
        payload += bytes(v ^ (mask & 255) for v in value)
    checksum = outer_checksum(bytes(payload), ri)
    if elapsed_ms is None:
        elapsed_ms = time.time_ns() // 1_000_000 - started_ms
    if not 0 <= elapsed_ms <= 0xffffffff:
        raise ValueError("elapsed_ms is outside uint32")
    header = struct.pack("<HHH", 17, state["packet_type"], len(fields))
    header += bytes([state["header_flag"]]) + checksum.to_bytes(4, "big")
    header += state["header_version"].to_bytes(2, "big")
    header += elapsed_ms.to_bytes(4, "big")
    return {"x-sap-a": custom_base64_encode(header + payload), "x-sap-ri": ri}


def sign_report(body, state=None, *, details=False, runtime=None,
                path: str = PATH, request_config: RequestConfig | str | None = None):
    """最终 Base64 body 原始 bytes -> 两个签名头; 不联网。"""
    if isinstance(body, str):
        body = body.encode("ascii")
    if not isinstance(body, bytes) or not body:
        raise TypeError("body must be non-empty final HTTP bytes")
    use_input_ri_hash = state is not None
    body_sdk = None
    try:
        raw = base64.b64decode(body, validate=True)
        if len(raw) >= 27 and raw[:3] == bytes.fromhex("0d1b03"):
            body_sdk = int.from_bytes(raw[19:23], "big")
    except (ValueError, binascii.Error):
        pass
    if body_sdk in (6410, 6500) and state is None:
        raise ValueError("SDK6410 report签名必须显式提供state，不能回退ID样本")
    state = SIGNATURE_STATE if state is None else state
    plain = SignatureDevice.model_validate(state["plain"])
    if body_sdk in (6410, 6500) or plain.sdk_version_1 in (6410, 6500) or plain.package_name_19 in SDK6410_ONLY_PACKAGES:
        check_sdk6410_device(plain)
        if body_sdk is not None and body_sdk != plain.sdk_version_1:
            raise ValueError("SDK6410 report正文SDK与签名SDK不一致")
        if not state["outer_fields"]:
            raise ValueError("SDK6410 report缺少原生outer_fields，不能沿用ID固定字段列表")
        strings = {
            32455: plain.stack_trace_26, 8147: plain.short_dfp_0,
            26972: plain.brand_35, 13021: plain.certificate_md5_13, 47044: plain.package_name_19,
            31071: plain.mini_uuid_31, 51767: plain.persistent_uuid_17,
            63653: plain.android_id_10, 3604: plain.advertising_id_33,
            13857: plain.app_label_2, 17371: plain.model_36,
        }
        for row in state["outer_fields"]:
            if row["tag"] in strings and bytes.fromhex(row["hex"]) != strings[row["tag"]].encode():
                raise ValueError(f"SDK6410 report外层字段{row['tag']}与device_model不一致")
    values = runtime.model_dump(exclude_none=True) if isinstance(runtime, SignatureRuntime) else dict(runtime or {})
    started_ms = time.time_ns() // 1_000_000 if values.get('elapsed_ms') is None else None
    clock = build_runtime_data(
        value_realtime_seconds=values['seconds'] + 1 if values.get('seconds') is not None else None,
        x_sap_ri_tail_monotonic_ns=values.get('ri_ns'), control_realtime_us=values.get('control_us'),
        control_monotonic_ns=values.get('control_ns'), value_dynamic_word_monotonic_ns=values.get('word_ns'),
        suffix_monotonic_ns=values.get('suffix_ns'))
    runtime = dict(seconds=(clock.value_realtime_seconds - 1) & 0xffffffff,
        ri_ns=clock.x_sap_ri_tail_monotonic_ns, control_us=clock.control_realtime_us,
        control_ns=clock.control_monotonic_ns, word_ns=clock.value_dynamic_word_monotonic_ns,
        suffix_ns=clock.suffix_monotonic_ns)
    ri, fields = _make_fields(body, state, runtime, use_input_ri_hash=use_input_ri_hash,
                              path=path, request_config=request_config)
    headers = _encode_fields(fields, ri, values.get('elapsed_ms'), state, started_ms)
    if not details:
        return headers
    elapsed = int.from_bytes(custom_base64_decode(headers["x-sap-a"])[13:17], "big")
    runtime['elapsed_ms'] = elapsed
    return headers, dict(runtime=runtime, elapsed_ms=elapsed,
                         state_source=state.get("source"))
