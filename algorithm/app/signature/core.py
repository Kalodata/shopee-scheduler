"""签名统一入口: SignRequest -> 签名头。"""
import json

from algorithm.ciphers import custom_base64_decode
from algorithm.app.context import RequestContext, SignContext, SDKConfig
from algorithm.app.signature.v3_config import read_request_config
from algorithm.app.signature.decrypt import detect_version, decrypt_long_value
from algorithm.app.signature.flatbuffer import deserialize_model
from algorithm.app.signature.runtime import build_runtime_data
from algorithm.app.signature.encrypt import encrypt_slots as encrypt_slots_signature
from algorithm.app.signature.encrypt import generate_signature
from algorithm.app.device.signature import check_sdk6410_device, sign_report, unwrap_report
from service.models.app.signature.SignatureDeviceModel import SignatureDevice
from service.models.app.signature.SignRequestModel import SignRequest
from service.models.app.signature.DecryptRequestModel import DecryptRequest
from urllib.parse import urlsplit


def sign(req: SignRequest) -> dict[str, str]:
    """参数优先、缺省本地补齐；不维护计数、会话或改写调用方上下文。"""
    host = urlsplit(req.url).hostname or ""
    is_report = RequestContext(req.url).path.split("?", 1)[0] == "/v3/shpsec/report"
    device = SignatureDevice.model_validate(req.state["plain"]) if is_report and req.state is not None else req.device
    if not is_report and req.raw_buffer_hex is not None:
        device = deserialize_model(bytes.fromhex(req.raw_buffer_hex))
    is_br_host = host == "shopee.com.br" or host.endswith(".shopee.com.br")
    is_tw_host = host == "shopee.tw" or host.endswith(".shopee.tw")
    is_th_host = host == "shopee.co.th" or host.endswith(".shopee.co.th")
    is_vn_host = host == "shopee.vn" or host.endswith(".shopee.vn")
    is_id_host = host == 'shopee.co.id' or host.endswith('.shopee.co.id')
    is_sdk6410 = (is_br_host or is_tw_host or is_th_host or is_vn_host or device.package_name_19 in ("com.shopee.br", "com.shopee.tw", "com.shopee.th", "com.shopee.vn")
                  or device.sdk_version_1 == 6410)
    if is_sdk6410:
        check_sdk6410_device(device)
        if (is_id_host and device.package_name_19 != 'com.shopee.id'
                or is_br_host and device.package_name_19 != "com.shopee.br"
                or is_tw_host and device.package_name_19 != "com.shopee.tw"
                or is_th_host and device.package_name_19 != "com.shopee.th"
                or is_vn_host and device.package_name_19 != "com.shopee.vn"):
            raise ValueError("签名模型包名与目标地区域名不一致")
        if device.package_name_19 == 'com.shopee.id' and not is_id_host:
            raise ValueError('ID SDK6410签名模型必须使用ID目标域名')
        if device.package_name_19 == "com.shopee.th" and not is_th_host:
            raise ValueError("TH签名模型必须使用TH目标域名")
        if device.package_name_19 == "com.shopee.vn" and not is_vn_host:
            raise ValueError("VN签名模型必须使用VN目标域名")
        if is_report and req.state is None:
            raise ValueError("SDK6410 report必须显式提供完整state；device_model不能代替外层原生状态")
        if is_report and "device" in req.model_fields_set:
            fields = ("sdk_version_1", "package_name_19", "app_version_3", "java_sdk_versions_30",
                      "android_id_10", "certificate_md5_13", "session_uuid_8", "persistent_uuid_17",
                      "mini_uuid_31", "advertising_id_33", "brand_35", "model_36")
            if any(getattr(req.device, name) != getattr(device, name) for name in fields):
                raise ValueError("SDK6410 report的device_model与state.plain身份不一致")
    if is_report:
        runtime = _runtime(req)
        return sign_report(req.body,
                           req.state,
                           runtime=dict(seconds=(runtime.value_realtime_seconds - 1) & 0xffffffff,
                                        ri_ns=runtime.x_sap_ri_tail_monotonic_ns,
                                        control_us=runtime.control_realtime_us,
                                        control_ns=runtime.control_monotonic_ns,
                                        word_ns=runtime.value_dynamic_word_monotonic_ns,
                                        suffix_ns=runtime.suffix_monotonic_ns,
                                        elapsed_ms=(
                                            req.runtime.elapsed_ms if req.runtime is not None and req.runtime.elapsed_ms is not None
                                            else req.elapsed_ms)))
    return _sign_business(req)


def _sign_business(req: SignRequest) -> dict[str, str]:
    body = req.body
    if isinstance(body, dict):
        body = json.dumps(body, separators=(",", ":"))
    if isinstance(body, str):
        body = body.encode() or None
    device_data = None if req.raw_buffer_hex is not None else req.device
    config = read_request_config(req.request_config)
    context = SignContext(
        request=RequestContext(url=req.url, body=body, device_data=device_data, raw_buffer_hex=req.raw_buffer_hex),
        runtime=_runtime(req), request_config=config)
    return generate_signature(context)


def _runtime(req: SignRequest):
    value = req.runtime.model_dump(exclude_none=True) if req.runtime is not None else {}
    return build_runtime_data(
        control_realtime_us=value.get('control_us', req.control_realtime_us),
        value_realtime_seconds=value['seconds'] + 1 if 'seconds' in value else req.value_realtime_seconds,
        control_monotonic_ns=value.get('control_ns', req.control_monotonic_ns),
        value_dynamic_word_monotonic_ns=value.get('word_ns', req.value_dynamic_word_monotonic_ns),
        suffix_monotonic_ns=value.get('suffix_ns', req.suffix_monotonic_ns),
        x_sap_ri_tail_monotonic_ns=value.get('ri_ns', req.x_sap_ri_tail_monotonic_ns),
        x_sap_ri_runtime_flag=value.get('ri_flag', req.x_sap_ri_runtime_flag),
        proof_elapsed_ms=value.get('proof_elapsed_ms', req.proof_elapsed_ms),
    )


def decrypt(req: DecryptRequest) -> dict:
    """v0/v1/v2/v3长值解密；原device/device_full保留，并返回强类型设备模型。"""
    value, wrapped_report = req.long_value, False
    try:
        info = detect_version(value, req.x_sap_ri)
    except ValueError:
        raw = custom_base64_decode(value)
        if len(raw) < 17 or raw[:2] != b"\x11\x00":
            raise
        value = unwrap_report(value, req.x_sap_ri)
        wrapped_report = True
        info = detect_version(value, req.x_sap_ri)
    version = info["version"]
    if not req.path and not wrapped_report:
        return {"status": "need_path", "version": version, "message": "所有版本解密均需要完整path/query"}

    path = req.path or "/v3/shpsec/report"
    if path.startswith(("http://", "https://")):
        parts = urlsplit(path)
        path = f"{parts.path}?{parts.query}" if parts.query else parts.path

    config = read_request_config(req.request_config)
    sdk = SDKConfig(blake3_chaining_value=bytes.fromhex(config.chaining_value)) if config else SDKConfig()
    raw_msg, fields = decrypt_long_value(value, path, sdk, x_sap_ri_hex=req.x_sap_ri)
    device_model = deserialize_model(raw_msg).model_dump(mode="json")
    if req.model_only:
        return {"status": "ok", "version": version, "device_model": device_model}
    return {
        "status": "ok",
        "version": version,
        "device_model": device_model,
        "device_full": {
            "str": {int(k): v for k, v in fields.get("str", {}).items()},
            "scal": {int(k): v for k, v in fields.get("scal", {}).items()},
            "u8": {int(k): v for k, v in fields.get("u8", {}).items()},
            "u64": {int(k): v for k, v in fields.get("u64", {}).items()},
            "vec8": fields.get("vec8", b"").hex(),
            "tail": {int(k): v for k, v in fields.get("tail", {}).items()},
            "string_slots": fields["string_slots"],
            "table_order": fields["table_order"],
            "vector_present": fields["vector_present"],
            "unused_string": fields["unused_string"],
        },
    }


def encrypt_slots(req: SignRequest) -> dict[str, str]:
    """只生成加密后的槽位长值，返回 {本次动态头名: 加密值}。"""
    body = req.body
    if isinstance(body, dict):
        body = json.dumps(body, separators=(",", ":"))
    if isinstance(body, str):
        body = body.encode() or None
    device_data = None if req.raw_buffer_hex is not None else req.device
    config = read_request_config(req.request_config)
    context = SignContext(
        request=RequestContext(url=req.url, body=body, device_data=device_data,
                               raw_buffer_hex=req.raw_buffer_hex),
        runtime=_runtime(req), request_config=config)
    return encrypt_slots_signature(context)
