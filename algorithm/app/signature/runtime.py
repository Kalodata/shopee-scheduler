"""运行参数补齐：显式值优先，仅为缺少项读取时钟，不维护计数。"""
import time

from algorithm.app.context import RuntimeContext


def build_runtime_data(control_realtime_us=None, value_realtime_seconds=None,
                       control_monotonic_ns=None, value_dynamic_word_monotonic_ns=None,
                       suffix_monotonic_ns=None, x_sap_ri_tail_monotonic_ns=None,
                       x_sap_ri_runtime_flag=1, rng=None, proof_elapsed_ms=None) -> RuntimeContext:
    # 原生取样顺序：RI → control → 动态字 → body后缀；0也是有效显式值。
    if value_realtime_seconds is None:
        value_realtime_seconds = time.time_ns() // 10**9 + 1
    if x_sap_ri_tail_monotonic_ns is None:
        x_sap_ri_tail_monotonic_ns = time.monotonic_ns()
    if control_realtime_us is None:
        control_realtime_us = time.time_ns() // 1000
    if control_monotonic_ns is None:
        control_monotonic_ns = time.monotonic_ns()
    if value_dynamic_word_monotonic_ns is None:
        value_dynamic_word_monotonic_ns = time.monotonic_ns()
    if suffix_monotonic_ns is None:
        suffix_monotonic_ns = time.monotonic_ns()
    return RuntimeContext(
        control_realtime_us=control_realtime_us, value_realtime_seconds=value_realtime_seconds,
        control_monotonic_ns=control_monotonic_ns, value_dynamic_word_monotonic_ns=value_dynamic_word_monotonic_ns,
        suffix_monotonic_ns=suffix_monotonic_ns, x_sap_ri_tail_monotonic_ns=x_sap_ri_tail_monotonic_ns,
        x_sap_ri_runtime_flag=x_sap_ri_runtime_flag, proof_elapsed_ms=proof_elapsed_ms)
