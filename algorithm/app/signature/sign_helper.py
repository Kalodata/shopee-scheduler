"""签名明文字段的实时取值入口。

SignHelper 持有 SignatureDevice（结构映射），每个槽一个 get_xxx()：
调用时从入参 device_model / 请求配置 / 本次 RI 解析。
需要改某个槽的来源时，覆写对应 getter 即可；构造器只负责逐槽调用。
"""
import time

from algorithm.ciphers import MASK32, xxhash32
from algorithm.app.signature.flatbuffer import deserialize_model
from algorithm.app.signature.fields import derive_x_sap_ri_tail, generate_x_sap_ri
from algorithm.app.signature.runtime import build_runtime_data
from algorithm.app.signature.v3_config import proof_nonce
from service.models.app.signature.SignatureDeviceModel import SignatureDevice, SignatureStats


class SignHelper:
    def __init__(
            self,
            device: SignatureDevice | dict | None = None,
            *,
            runtime=None,
            config=None,
            ri: str = "",
            path: str = "",
            raw_buffer_hex: str | None = None,
    ):
        self._runtime = runtime
        self._config = config
        self._ri = ri
        self._path = path
        self._raw_buffer_hex = raw_buffer_hex
        if raw_buffer_hex is not None:
            self._device = deserialize_model(bytes.fromhex(raw_buffer_hex))
        else:
            self._device = SignatureDevice.model_validate(device or {})
        self._device = self._device.model_copy(deep=True)
        self._ri_hash: int | None = None
        self._proof_elapsed_ms: int | None = None
        self._proof_nonce: int | None = None

    def _runtime_or_default(self):
        if self._runtime is None:
            self._runtime = build_runtime_data()
        return self._runtime

    def get_seconds(self) -> int:
        """RI/长值使用的 epoch 秒；显式 runtime 缺失时本地补齐。"""
        return (self._runtime_or_default().value_realtime_seconds - 1) & MASK32

    def get_ri(self) -> str:
        """显式 RI 优先；没有时按本次 runtime 生成并缓存，供槽9/PoW/签名头共用。"""
        if not self._ri:
            runtime = self._runtime_or_default()
            tail = bytearray(derive_x_sap_ri_tail(runtime.x_sap_ri_tail_monotonic_ns,
                                                  runtime.x_sap_ri_runtime_flag))
            if self._config:
                tail[8:10] = b"\x02\x00"
            self._ri = generate_x_sap_ri(self.get_seconds(), tail)
        return self._ri

    # ---- 结构元数据 ----
    def get_string_slots(self) -> list[int] | None:
        return self._device.string_slots

    def get_table_order(self) -> list[int] | None:
        return self._device.table_order

    def get_vector_present(self) -> bool:
        return self._device.vector_present

    def get_unused_string(self) -> str:
        return self._device.unused_string

    # ---- 槽 16 尾表 ----
    def get_stats_total_count(self) -> int:
        return self._device.stats_16.total_count_0

    def get_stats_response_count(self) -> int:
        return self._device.stats_16.response_count_1

    def get_stats_total_rate(self) -> float:
        return self._device.stats_16.total_rate_2

    def get_stats_window_rate(self) -> float:
        return self._device.stats_16.window_rate_3

    def get_stats(self) -> SignatureStats:
        return SignatureStats(
            total_count_0=self.get_stats_total_count(),
            response_count_1=self.get_stats_response_count(),
            total_rate_2=self.get_stats_total_rate(),
            window_rate_3=self.get_stats_window_rate(),
        )

    # ---- 槽 0-15 ----
    def get_short_dfp(self) -> str:
        return self._device.short_dfp_0

    def get_sdk_version(self) -> int:
        return self._device.sdk_version_1

    def get_app_label(self) -> str:
        return self._device.app_label_2

    def get_app_version(self) -> str:
        return self._device.app_version_3

    def get_vm_constant(self) -> int:
        return self._device.vm_constant_4

    def get_sdk_bitmap(self) -> str:
        return self._device.sdk_bitmap_5

    def get_request_count(self) -> int:
        return self._device.request_count_7

    def get_session_uuid(self) -> str:
        return self._device.session_uuid_8

    def get_ri_hash(self) -> int:
        """显式值（含0）优先；省略或 null 时按本次 RI 实时计算。"""
        value = self._device.ri_hash_9
        if value is None or 'ri_hash_9' not in self._device.model_fields_set:
            if self._ri_hash is None:
                self._ri_hash = xxhash32(self.get_ri().encode("ascii"))
            value = self._ri_hash
        return value

    def get_android_id(self) -> str:
        return self._device.android_id_10

    def get_sdk_byte_state(self) -> int:
        return self._device.sdk_byte_state_11

    def get_certificate_md5(self) -> str:
        return self._device.certificate_md5_13

    def get_sdk_boolean(self) -> bool:
        return self._device.sdk_boolean_14

    def get_elapsed_seconds(self) -> int:
        return self._device.elapsed_seconds_15

    # ---- 槽 17-27 ----
    def get_persistent_uuid(self) -> str:
        return self._device.persistent_uuid_17

    def get_config_timestamp(self) -> int:
        """有效 updateRequestCfg 的时间戳，不是当前请求时间。"""
        return self._config.timestamp if self._config else 0

    def get_package_name(self) -> str:
        return self._device.package_name_19

    def get_vm_zero(self) -> int:
        return self._device.vm_zero_20

    def get_sdk_status_word(self) -> int:
        return self._device.sdk_status_word_21

    def get_state_load_result(self) -> int:
        return self._device.state_load_result_22

    def get_state_count(self) -> int:
        return self._device.state_count_23

    def get_state_value(self) -> int:
        return self._device.state_value_24

    def get_metric_32(self) -> int:
        return self._device.metric_32_25

    def get_stack_trace(self) -> str:
        return self._device.stack_trace_26

    def get_window_count(self) -> int:
        return self._device.window_count_27

    # ---- 槽 28-43 ----
    def _resolve_proof(self) -> None:
        self._proof_nonce = 0
        self._proof_elapsed_ms = 0
        if not (self._config and self._config.difficulty
                and any(part in self._path for part in self._config.url_substrings)):
            return
        elapsed = self._runtime.proof_elapsed_ms if self._runtime is not None else None
        if elapsed is None and (self._raw_buffer_hex is not None
                                or 'proof_elapsed_ms_29' in self._device.model_fields_set):
            elapsed = self._device.proof_elapsed_ms_29
        started = time.monotonic_ns() if elapsed is None else None
        self._proof_nonce = proof_nonce(self.get_ri(), self._config.difficulty)
        self._proof_elapsed_ms = (
                                     elapsed if elapsed is not None
                                     else (time.monotonic_ns() - started) // 1_000_000
                                 ) & MASK32

    def get_proof_nonce(self) -> int:
        if self._proof_nonce is None:
            self._resolve_proof()
        return self._proof_nonce

    def get_proof_elapsed_ms(self) -> int:
        if self._proof_elapsed_ms is None:
            self._resolve_proof()
        return self._proof_elapsed_ms

    def get_java_sdk_versions(self) -> str:
        return self._device.java_sdk_versions_30

    def get_mini_uuid(self) -> str:
        return self._device.mini_uuid_31

    def get_sdk_text_a8(self) -> str:
        return self._device.sdk_text_a8_32

    def get_advertising_id(self) -> str:
        return self._device.advertising_id_33

    def get_sdk_text_d8(self) -> str:
        return self._device.sdk_text_d8_34

    def get_brand(self) -> str:
        return self._device.brand_35

    def get_model(self) -> str:
        return self._device.model_36

    def get_mmp_id(self) -> str:
        return self._device.mmp_id_37

    def get_referrer(self) -> str:
        return self._device.referrer_38

    def get_jni_pointer_distance(self) -> int:
        return self._device.jni_pointer_distance_39

    def get_find_class_pointer(self) -> str:
        return self._device.find_class_pointer_40

    def get_request_class_handle(self) -> str:
        return self._device.request_class_handle_41

    def get_sdk_text_240(self) -> str:
        return self._device.sdk_text_240_42

    def get_android_api(self) -> int:
        return self._device.android_api_43
