"""report 组装：把初始化快照整理成本次采集时刻的正文。

initialize 阶段只构造一台设备的静态事实；29（组装时刻）和146（sz-time 缓存）
必须在这一刻决定，不能沿用初始化时的值。采集阶段的时间戳整体平移，保持
8/29/145/148/149/311 落在同一条时间线上。
"""
import time

from algorithm.app.device.generated.generate_report_data import generate_report_data
from algorithm.app.device.report_helper import ReportHelper
from device.environment.realistic import evolve_environment
from service.models.app.device.AppContextModel import AppContext
from service.models.app.device.report.report_model import DeviceReport

# 采集阶段时间戳；boot/data/install 属于更早的生命周期，不随本次采集平移。
COLLECT_STAMPS = (
    "collect_ms", "native_start_ms", "native_end_ms", "native_check_end_ms",
    "java_clock_ms", "native_clock_ms", "java_payload_ms", "mini_request_ms",
)


def assemble_report(ac: AppContext, now_ms: int | None = None) -> DeviceReport:
    """生成今回正文：29=now，146=读取后清空的sz-time缓存。"""
    environment = ac.environment
    session = environment.session
    now = int(time.time() * 1000) if now_ms is None else int(now_ms)
    delta = now - session.collect_ms
    if delta < 0:
        raise ValueError("report组装时间早于本次采集起始，时间线不一致")
    for name in COLLECT_STAMPS:
        setattr(session, name, getattr(session, name) + delta)
    if delta > 0:
        evolve_environment(ac, delta)
    report = generate_report_data(ReportHelper(environment, ac.region))
    # 4242语义：缓存被本次采集读取后清空，后续report不重复提交。
    session.sz_time_hex = None
    return report
