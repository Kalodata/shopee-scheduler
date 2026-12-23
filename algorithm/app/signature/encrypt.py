"""按App规则生成业务四/五头；设备值由模型或原生明文提供。"""
from algorithm.ciphers import xxhash64
from algorithm.app.context import SDKConfig, SignContext
from algorithm.app.signature.fields import (
    calculate_key,
    decode_control_value,
    derive_dynamic_word,
    encode_control_value,
    generate_control_value,
    generate_dynamic_key_names_from_control_value,
    generate_short_values,
)
from algorithm.app.signature.flatbuffer import build
from algorithm.app.signature.generated.generate_device_data import generate_device_data
from algorithm.app.signature.long_value import encrypt_long_value
from algorithm.app.signature.sign_helper import SignHelper


def _prepare_signing(context: SignContext):
    """一次性解析本次 RI/秒数/control/动态头名；业务签名与槽位加密共用。"""
    request, runtime, sdk = context.request, context.runtime, context.sdk
    config = context.request_config
    if config:
        sdk = SDKConfig(blake3_chaining_value=bytes.fromhex(config.chaining_value),
                        chacha_static_secret=sdk.chacha_static_secret)

    # 本次 RI / 秒数统一由 helper 解析：显式传入优先，缺失时现场生成并缓存。
    helper = SignHelper(
        request.device_data,
        runtime=runtime,
        config=config,
        path=request.path,
        raw_buffer_hex=request.raw_buffer_hex,
    )
    ri = helper.get_ri()
    seconds = helper.get_seconds()

    control = generate_control_value(runtime.control_realtime_us, runtime.control_monotonic_ns)
    if config:
        decoded = decode_control_value(control)
        header = bytearray.fromhex(decoded["header"])
        header[4:8] = config.version.to_bytes(4, "little")
        control = encode_control_value(header, bytes.fromhex(decoded["arr3"])[12:20])
    names = generate_dynamic_key_names_from_control_value(request.path, control)
    return request, runtime, sdk, helper, ri, seconds, control, names


def generate_signature(context: SignContext) -> dict[str, str]:
    request, runtime, sdk, helper, ri, seconds, control, names = _prepare_signing(context)
    result = {calculate_key(request.path): control, "x-sap-ri": ri}
    body_prefix = runtime.body_prefix_material
    # BR原SO摘要只接收前8192字节；ID保留原路径。
    if body_prefix is None and request.body and helper.get_sdk_version() in (6410, 6500):
        body = request.body[:8192]
        body_prefix = xxhash64(body).to_bytes(8, "little") + len(body).to_bytes(4, "little") + bytes(4)
    result.update(generate_short_values(request.path, request.body,
                                        runtime.value_dynamic_word_monotonic_ns, runtime.value_realtime_seconds,
                                        sdk.blake3_chaining_value, runtime.suffix_monotonic_ns,
                                        sdk.chacha_static_secret,
                                        field_names=names[:2], chacha_prefix_material=runtime.chacha_prefix_material,
                                        body_prefix_material=body_prefix))

    device = generate_device_data(helper)
    plain = build(device)
    word = derive_dynamic_word(runtime.value_dynamic_word_monotonic_ns)
    result[names[2]] = encrypt_long_value(plain, request.path, word, seconds, sdk)
    return result


def encrypt_slots(context: SignContext) -> dict[str, str]:
    """只生成加密后的槽位长值，返回 {本次动态头名: 加密值}。"""
    request, runtime, sdk, helper, _ri, seconds, _control, names = _prepare_signing(context)
    device = generate_device_data(helper)
    plain = build(device)
    word = derive_dynamic_word(runtime.value_dynamic_word_monotonic_ns)
    return {names[2]: encrypt_long_value(plain, request.path, word, seconds, sdk)}
