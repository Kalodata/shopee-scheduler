"""签名长值明文（SignatureDevice）的显式构造。

每个槽通过 SignHelper.get_xxx() 实时取值，与参考项目的 generate_argus_data 一致。
调整某个槽的来源 → 改 sign_helper.py 对应 getter；
调整固定值 → 改这里的字面量，或直接在 device_model 里传值。
"""
from algorithm.app.signature.sign_helper import SignHelper
from service.models.app.signature.SignatureDeviceModel import SignatureDevice


def generate_device_data(helper: SignHelper) -> SignatureDevice:
    values = {
        # ---- 槽 0-15 ----
        "short_dfp_0": helper.get_short_dfp(),
        "sdk_version_1": helper.get_sdk_version(),
        "app_label_2": helper.get_app_label(),
        "app_version_3": helper.get_app_version(),
        "vm_constant_4": helper.get_vm_constant(),
        "sdk_bitmap_5": helper.get_sdk_bitmap(),
        "request_count_7": helper.get_request_count(),
        "session_uuid_8": helper.get_session_uuid(),
        "ri_hash_9": helper.get_ri_hash(),
        "android_id_10": helper.get_android_id(),
        "sdk_byte_state_11": helper.get_sdk_byte_state(),
        "certificate_md5_13": helper.get_certificate_md5(),
        "sdk_boolean_14": helper.get_sdk_boolean(),
        "elapsed_seconds_15": helper.get_elapsed_seconds(),

        # ---- 槽 16：RI 统计尾表 ----
        "stats_16": helper.get_stats(),

        # ---- 槽 17-27 ----
        "persistent_uuid_17": helper.get_persistent_uuid(),
        "config_timestamp_18": helper.get_config_timestamp(),
        "package_name_19": helper.get_package_name(),
        "vm_zero_20": helper.get_vm_zero(),
        "sdk_status_word_21": helper.get_sdk_status_word(),
        "state_load_result_22": helper.get_state_load_result(),
        "state_count_23": helper.get_state_count(),
        "state_value_24": helper.get_state_value(),
        "metric_32_25": helper.get_metric_32(),
        "stack_trace_26": helper.get_stack_trace(),
        "window_count_27": helper.get_window_count(),

        # ---- 槽 28-43 ----
        "proof_nonce_28": helper.get_proof_nonce(),
        "proof_elapsed_ms_29": helper.get_proof_elapsed_ms(),
        "java_sdk_versions_30": helper.get_java_sdk_versions(),
        "mini_uuid_31": helper.get_mini_uuid(),
        "sdk_text_a8_32": helper.get_sdk_text_a8(),
        "advertising_id_33": helper.get_advertising_id(),
        "sdk_text_d8_34": helper.get_sdk_text_d8(),
        "brand_35": helper.get_brand(),
        "model_36": helper.get_model(),
        "mmp_id_37": helper.get_mmp_id(),
        "referrer_38": helper.get_referrer(),
        "jni_pointer_distance_39": helper.get_jni_pointer_distance(),
        "find_class_pointer_40": helper.get_find_class_pointer(),
        "request_class_handle_41": helper.get_request_class_handle(),
        "sdk_text_240_42": helper.get_sdk_text_240(),
        "android_api_43": helper.get_android_api(),

        # ---- 结构元数据：字符串引用 / setter 顺序 / 槽5向量 ----
        "string_slots": helper.get_string_slots(),
        "table_order": helper.get_table_order(),
        "vector_present": helper.get_vector_present(),
        "unused_string": helper.get_unused_string(),
    }

    return SignatureDevice(**values)


def build_device_data(
        device: SignatureDevice | dict | None = None,
        *,
        runtime=None,
        config=None,
        ri: str = "",
        path: str = "",
        raw_buffer_hex: str | None = None,
) -> SignatureDevice:
    """构造 helper 并组装明文；参数语义见 SignHelper。"""
    helper = SignHelper(
        device,
        runtime=runtime,
        config=config,
        ri=ri,
        path=path,
        raw_buffer_hex=raw_buffer_hex,
    )
    return generate_device_data(helper)
