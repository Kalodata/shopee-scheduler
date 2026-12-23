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
from device.apps.registry import REGION_CATALOGS
from service.models.app.signature.SignatureDeviceModel import SignatureDevice
from service.models.app.signature.SignRequestModel import SignRequest
from service.models.app.signature.DecryptRequestModel import DecryptRequest
from urllib.parse import urlsplit


def _match_region_host(host: str):
    for catalog in REGION_CATALOGS.values():
        if host == catalog.web_host or host.endswith("." + catalog.web_host):
            return catalog
    return None


def sign(req: SignRequest) -> dict[str, str]:
    """统一业务接口与设备上报请求签名入口；校验多地区域名与包名绑定关系后分流生成安全头。"""
    host = urlsplit(req.url).hostname or ""
    is_report = RequestContext(req.url).path.split("?", 1)[0] == "/v3/shpsec/report"
    device = SignatureDevice.model_validate(req.state["plain"]) if is_report and req.state is not None else req.device
    if not is_report and req.raw_buffer_hex is not None:
        device = deserialize_model(bytes.fromhex(req.raw_buffer_hex))
    matched_catalog = _match_region_host(host)
    sdk6410_packages = {catalog.package_name for catalog in REGION_CATALOGS.values() if catalog.code != "id"}
    is_sdk6410 = (
        matched_catalog is not None
        or device.package_name_19 in sdk6410_packages
        or device.sdk_version_1 in (6410, 6500)
    )
    if is_sdk6410:
        check_sdk6410_device(device)
        if matched_catalog is not None and device.package_name_19 != matched_catalog.package_name:
            raise ValueError("签名模型包名与目标地区域名不一致")
        for catalog in REGION_CATALOGS.values():
            if device.package_name_19 == catalog.package_name and matched_catalog is not catalog:
                raise ValueError(f"{catalog.country}签名模型必须使用{catalog.country}目标域名")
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
