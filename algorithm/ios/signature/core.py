"""iOS业务签名入口，与Android的core.sign使用相同的请求模型调用方式。"""
import json
import secrets

from algorithm.ios.signature.system_b import (
    IOS_PM,
    decode_ios_control_value,
    decrypt_ios_system_b_lv,
    extract_ios_path,
    ios_control_key_name,
    ios_selector_key_name,
    parse_ios_pt580,
    sign_ios_system_b,
)
from algorithm.ciphers import chacha20_block, derive_shared_key, hash_mixer_128bit
from algorithm.ciphers.base64 import APP_ALPHABET, custom_base64_decode
from service.models.app.signature.IosSignatureDeviceModel import IOSSignatureDevice
from service.models.app.signature.IosSignRequestModel import IOSDecryptRequest, IOSSignRequest


_BUILDER_FIELDS = {
    "text_0": "slot_0", "sdk_version_1": "sdk_version", "bundle_id_2": "bundle_id",
    "app_version_3": "app_version", "constant_4": "slot_4", "short_dfp_6": "short_dfp",
    "flags_7": "slot_7", "app_dfp_8": "app_dfp", "ri_hash_9": "slot_9", "idfa_10": "idfa",
    "os_major_15": "os_major", "idfv_17": "idfv", "tail_hash_20": "slot_20",
    "mini_uuid_23": "mini_uuid", "text_24": "slot_24", "text_25": "slot_25",
    "text_26": "slot_26", "spdf_27": "spdf", "text_28": "slot_28",
    "request_count_29": "seq_count", "os_version_short_30": "os_version_short", "model_31": "model",
}


def _device_fields(device: IOSSignatureDevice, tail_hash_selector: int) -> dict:
    fields = {target: getattr(device, source) for source, target in _BUILDER_FIELDS.items()}
    fields["os_ver_bytes"] = bytes.fromhex(device.os_version_hex_5)
    fields["stats"] = {"f1": device.stats_16.value_3, "f2": device.stats_16.value_2,
                       "seq": device.stats_16.count_0}
    fields["tail_hash_selector"] = tail_hash_selector
    return fields


def sign(req: IOSSignRequest) -> dict[str, str]:
    """无body或空body返回四项，非空body返回五项；不推进调用方的设备计数。"""
    body = req.body
    if isinstance(body, dict):
        body = json.dumps(body, separators=(",", ":"))
    if isinstance(body, str):
        body = body.encode("utf-8")

    runtime = req.runtime
    selectors = runtime.selectors
    if selectors is None:
        selectors = tuple(secrets.SystemRandom().sample(range(1, 10), 3))

    def material(hex_value: str | None) -> bytes | None:
        return None if hex_value is None else bytes.fromhex(hex_value)

    return sign_ios_system_b(
        req.url, body,
        x_sap_ri_hex=runtime.x_sap_ri,
        dynamic_word=material(runtime.dynamic_word_hex),
        selectors=selectors,
        random_tail6=material(runtime.random_tail_hex),
        control_prefix2=material(runtime.control_prefix_hex),
        control_padding8=material(runtime.control_padding_hex),
        s2_suffix4=material(runtime.s2_suffix_hex),
        chaining_value=bytes.fromhex(req.chaining_value_hex),
        pt580_plaintext=material(req.raw_buffer_hex),
        device_fields=_device_fields(req.device, runtime.tail_hash_selector),
        seconds=runtime.seconds, monotonic_ns=runtime.ri_ns, ver=runtime.version,
    )


def _read_headers(req: IOSDecryptRequest):
    headers = req.headers
    try:
        ri = headers["x-sap-ri"]
        ri_bytes = bytes.fromhex(ri)
        if len(ri) != 52 or len(ri_bytes) != 26:
            raise ValueError("iOS x-sap-ri must be 52 hex characters")
        control_name = ios_control_key_name(req.url)
        control = decode_ios_control_value(headers[control_name])
        selectors = control["selectors"]
        if control["post_flag"] != 3 or len(set(selectors)) != 3:
            raise ValueError("invalid iOS control header")
        tail6 = bytes.fromhex(control["random_tail"])
        path = extract_ios_path(req.url).encode("utf-8")
        first_name, body_name, long_name = [ios_selector_key_name(s, path, tail6) for s in selectors]
        expected_names = {control_name, "x-sap-ri", first_name, long_name}
        if body_name in headers:
            expected_names.add(body_name)
        if set(headers) != expected_names:
            raise ValueError("expected the complete iOS four/five signature headers")
        short_value = custom_base64_decode(headers[first_name], APP_ALPHABET)
    except KeyError as exc:
        raise ValueError(f"missing iOS signature header: {exc.args[0]}") from exc

    if len(short_value) != 20:
        raise ValueError("iOS first short value must be 20 bytes")
    tail = short_value[12:20]
    dynamic_word = tail[::2]
    if tail[1::2] != bytes(a ^ b for a, b in zip(dynamic_word, ri_bytes[:4])):
        raise ValueError("iOS short-value tail does not match x-sap-ri")
    source = path + ri_bytes[:4] + dynamic_word
    key32 = derive_shared_key(bytes.fromhex(req.chaining_value_hex), source)
    mix16 = hash_mixer_128bit(source)
    expected_head = bytes(a ^ b for a, b in zip(IOS_PM, chacha20_block(key32, 0, mix16[:12])))
    if short_value[:12] != expected_head:
        raise ValueError("iOS first short value does not match URL, RI or chaining value")
    return ri, control, dynamic_word, tail, body_name, long_name


def decrypt(req: IOSDecryptRequest) -> dict:
    """还原32槽模型及运行材料，可传回IOSSignRequest重现输出。只校验第一短值和长值。"""
    ri, control, dynamic_word, tail, body_name, long_name = _read_headers(req)
    plaintext, version = decrypt_ios_system_b_lv(
        req.headers[long_name], url_or_path=req.url, x_sap_ri_hex=ri,
        dynamic_word=dynamic_word, chaining_value=bytes.fromhex(req.chaining_value_hex),
    )
    slots = parse_ios_pt580(plaintext, tail)
    values = {str(slot): value for slot, value in slots.items()}
    # FlatBuffers省略默认0标量时，解密结果仍应保留已观察到的0。
    values.setdefault("9", 0)
    values.setdefault("20", 0)
    values["5"] = slots[5].hex()
    values["16"] = {"count_0": slots[16]["seq"], "value_2": slots[16]["f2"], "value_3": slots[16]["f1"]}
    device = IOSSignatureDevice.model_validate(values)

    runtime = {
        "x_sap_ri": ri, "dynamic_word_hex": dynamic_word.hex(), "selectors": control["selectors"],
        "random_tail_hex": control["random_tail"], "control_prefix_hex": control["prefix2"],
        "control_padding_hex": control["padding"], "version": version,
    }
    if body_name in req.headers:
        second = custom_base64_decode(req.headers[body_name], APP_ALPHABET)
        if len(second) != 20:
            raise ValueError("iOS second short value must be 20 bytes")
        runtime["s2_suffix_hex"] = second[-4:].hex()
    return {"status": "ok", "version": version, "device_model": device.model_dump(mode="json"),
            "runtime": runtime, "raw_buffer_hex": plaintext.hex()}


def encrypt_slots(req: IOSSignRequest) -> dict[str, str]:
    """只返回本次iOS动态头名对应的加密长值。"""
    headers = sign(req)
    control = decode_ios_control_value(headers[ios_control_key_name(req.url)])
    name = ios_selector_key_name(control["selectors"][2], extract_ios_path(req.url).encode("utf-8"),
                                 bytes.fromhex(control["random_tail"]))
    return {name: headers[name]}
