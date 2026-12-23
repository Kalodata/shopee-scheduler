"""设备初始化与风控令牌全链路调度入口。

提供单设备从零激活的五步初始化链（homepage -> config -> report -> ClientStats -> mini_report）
以及切换代理/风控重置后的 riskToken 增量刷新与快照持久化读写能力。
"""

import random
import sys
import time
import uuid
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from loguru import logger

from algorithm.app.device.config_response import decode_response
from clients.proxy import ipipgo_transport
from clients.retry import retry_call
from clients.tcp.commands import parse_clientstats
from device.endpoints.homepage import homepage
from device.endpoints.config import build_config_request, send_config_request
from device.endpoints.mini_report import apply_mini_report_ack, mini_report, read_mini_report_ack
from device.endpoints.report import apply_risk_token, read_risk_token, report
from device.endpoints.request_config import apply_state_load_profile
from device.endpoints.clientstats import clientstats
from device.endpoints.register_device import register_device
from device.environment.realistic import evolve_environment
from device.generated.assemble_report import COLLECT_STAMPS
from device.generated.generate_app_context import generate_app_context
from device.pdp import apply_response_cookies
from device.region_context import prepare_device_context
from service.models.app.device.AppContextModel import AppContext, TransportSettings


def _apply_pn_token(ac: AppContext, pn_token: str | None) -> None:
    if pn_token is not None and pn_token != ac.server.pn_token:
        ac.server.pn_token = pn_token
        ac.server.pn_registered_device = False
        ac.server.pn_registered_user = False


def initialize_device(ac: AppContext, *, pn_token: str | None = None) -> None:
    prepare_device_context(ac)
    _apply_pn_token(ac, pn_token)
    homepage_response = retry_call("homepage", lambda: homepage(ac))
    homepage_response.raise_for_status()
    received_cookies = apply_response_cookies(ac, homepage_response)
    logger.success("[homepage] 已回填会话Cookie，共{}项", len(received_cookies))

    config_request = build_config_request(ac)
    config_response = retry_call("config", lambda: send_config_request(ac, config_request))
    config_response.raise_for_status()
    _, cloud_envelope, cloud_configuration = decode_response(
        config_response.json()["data"], config_request.params)
    ac.server.cloud_envelope = cloud_envelope
    ac.server.cloud_configuration = cloud_configuration
    logger.success("[config] 云配置认证解密完成，已保存envelope及配置，共{}个顶层配置项",
                   len(cloud_configuration))

    report_response = retry_call("report", lambda: report(ac))
    report_response.raise_for_status()
    apply_risk_token(ac, read_risk_token(report_response))

    clientstats_request_id = str(uuid.uuid4())
    clientstats_response = retry_call(
        "clientstats", lambda: clientstats(ac, clientstats_request_id))
    if clientstats_response["errcode"]:
        raise RuntimeError(f"ClientStats失败：{clientstats_response['errcode']} "
                           f"{clientstats_response['message']}")
    clientstats_data = parse_clientstats(clientstats_response["fields"])
    if (clientstats_data["requestid"] != clientstats_request_id
            or clientstats_data["errcode"] or not clientstats_data["client_id"]):
        raise ValueError(f"ClientStats响应无效：{clientstats_data}")
    ac.cookie.SPC_CLIENTID = clientstats_data["client_id"]
    logger.success("[ClientStats] 已取得client_id并回填Cookie.SPC_CLIENTID，长度={}",
                   len(ac.cookie.SPC_CLIENTID))

    if ac.server.pn_token and not ac.server.pn_registered_device:
        try:
            reg_dev_resp = retry_call(
                "register_device", lambda: register_device(ac, str(uuid.uuid4())))
            if reg_dev_resp["errcode"] == 0:
                ac.server.pn_registered_device = True
                logger.success("[RegisterDevice] 已完成设备级 FCM pn_token 绑定")
            else:
                logger.warning("[RegisterDevice] 设备推送绑定返回非0：errcode={} msg={}",
                               reg_dev_resp["errcode"], reg_dev_resp.get("message"))
        except Exception as error:
            logger.warning("[RegisterDevice] 设备推送绑定未完成：{}", error)

    mini_response = retry_call("mini_report", lambda: mini_report(ac))
    mini_response.raise_for_status()
    read_mini_report_ack(mini_response)
    apply_mini_report_ack(ac)


def refresh_device_risk_token(
    ac: AppContext,
    *,
    transport: TransportSettings | None = None,
    reset_process: bool = True,
    call_homepage: bool = True,
    call_config: bool = True,
    call_clientstats: bool = True,
    call_mini_report: bool = True,
) -> str:
    """模拟换新 IP/VPN 后重启 App：在新代理出口下重建会话、刷新 riskToken 并重绑 ClientStats。"""
    if transport is not None:
        ac.transport = transport.model_copy(deep=True)
    prepare_device_context(ac)

    old_token = ac.server.risk_token or ac.algorithm.short_dfp_0 or ""
    if reset_process:
        now_ms = int(time.time() * 1000)
        session = ac.environment.session
        delta = max(0, now_ms - int(session.collect_ms))
        if delta > 0:
            evolve_environment(ac, delta)
            for field_name in COLLECT_STAMPS:
                setattr(session, field_name, int(getattr(session, field_name)) + delta)
            # 长间隔切 IP 重启时同步演进系统深度休眠耗时，防止 uptime 异常飙升至 100% 满载亮屏
            if delta >= 10_000:
                sleep_add = int(delta * random.uniform(0.35, 0.72))
                max_suspend = max(int(session.suspend_ms), int(session.java_clock_ms) - int(session.boot_ms) - 60_000)
                session.suspend_ms = min(max_suspend, int(session.suspend_ms) + sleep_add)
        session.session_uuid = str(uuid.uuid4())
        session.report_uuid = str(uuid.uuid4())
        ac.collect.process_start_second = None
        ac.collect.first_sign_second = None
        ac.collect.signature_count = 0
        ac.collect.request_stats.clear()
        ac.algorithm.request_count_7 = 0
        ac.algorithm.elapsed_seconds_15 = 0
        ac.report_signature.plain.request_count_7 = 0
        ac.report_signature.plain.elapsed_seconds_15 = 0
        next_count = max(1, int(ac.algorithm.state_count_23 or 1) + 1)
        next_val = max(388, int(ac.algorithm.state_value_24 or 0) + 16)
        next_metric = max(2, int(ac.algorithm.metric_32_25 or 0) + 1)
        apply_state_load_profile(
            ac,
            state_load_result=6,
            state_count=next_count,
            state_value=next_val,
            metric_32=next_metric,
        )

    if call_homepage:
        homepage_response = retry_call("homepage", lambda: homepage(ac))
        homepage_response.raise_for_status()
        received = apply_response_cookies(ac, homepage_response)
        logger.info("[refresh_risk] homepage 回填 Cookie {} 项", len(received))

    if call_config:
        config_request = build_config_request(ac)
        config_response = retry_call("config", lambda: send_config_request(ac, config_request))
        config_response.raise_for_status()
        _, cloud_envelope, cloud_configuration = decode_response(
            config_response.json()["data"], config_request.params
        )
        ac.server.cloud_envelope = cloud_envelope
        ac.server.cloud_configuration = cloud_configuration

    report_response = retry_call("report", lambda: report(ac))
    report_response.raise_for_status()
    new_token = read_risk_token(report_response)
    apply_risk_token(ac, new_token)

    if call_clientstats:
        clientstats_request_id = str(uuid.uuid4())
        clientstats_response = retry_call(
            "clientstats", lambda: clientstats(ac, clientstats_request_id)
        )
        if clientstats_response["errcode"]:
            raise RuntimeError(
                f"ClientStats失败：{clientstats_response['errcode']} {clientstats_response['message']}"
            )
        clientstats_data = parse_clientstats(clientstats_response["fields"])
        if clientstats_data["requestid"] != clientstats_request_id or clientstats_data["errcode"]:
            raise ValueError(f"ClientStats响应无效：{clientstats_data}")
        if clientstats_data.get("client_id"):
            ac.cookie.SPC_CLIENTID = clientstats_data["client_id"]

    if call_mini_report:
        mini_response = retry_call("mini_report", lambda: mini_report(ac, scene="2"))
        mini_response.raise_for_status()
        read_mini_report_ack(mini_response)
        apply_mini_report_ack(ac, scene="2")

    logger.success(
        "[refresh_risk] 新 IP riskToken 更新完成：changed={} old={}.. new={}..",
        old_token != new_token,
        old_token[:16],
        new_token[:16],
    )
    return new_token


def save_context(ac: AppContext, path: str | Path) -> Path:
    target = Path(path)
    target.write_text(ac.model_dump_json(indent=2), encoding="utf-8")
    logger.info("[context] 保存注册上下文：{}，riskToken={}，client_id={}",
                target, bool(ac.server.risk_token), bool(ac.cookie.SPC_CLIENTID))
    return target


def load_context(path: str | Path) -> AppContext:
    ac = AppContext.model_validate_json(Path(path).read_text(encoding="utf-8"))
    return prepare_device_context(ac)


def create_device_context(*, region_code="vn", seed=None,
                          transport: TransportSettings | None = None,
                          pn_token: str = "",
                          anti_cluster: bool | None = None,
                          device_profile: str | None = None) -> AppContext:
    """生成设备并完成初始化（默认从设备池随机抽样或按 device_profile 指定），不写本地文件。"""
    logger.info("[init] 初始化设备环境、report明文、44槽签名状态及Cookie/Header，seed={}，device_profile={}",
                seed, device_profile or "random")
    ac = generate_app_context(
        region_code=region_code,
        seed=seed,
        anti_cluster=anti_cluster,
        device_profile=device_profile,
    )
    logger.info("[init] 初始化完成：region={}，model={}，app={}，SDK={}",
                ac.region.code, ac.environment.hardware.model, ac.region.app_version_name, ac.region.sdk_version)
    ac.transport = (transport.model_copy(deep=True)
                    if transport is not None else ipipgo_transport(region_code))
    initialize_device(ac, pn_token=pn_token or None)
    logger.success("[done] 设备注册链路完成：homepage → config → report → ClientStats → mini_report")
    return ac


def default_context_path(region_code: str) -> Path:
    """ID沿用历史文件名ac.json，其他地区为ac_<地区>.json；account/main.py按同一规则读取。"""
    return Path(__file__).with_name("ac.json" if region_code == "id" else f"ac_{region_code}.json")


def main(*, region_code="vn", seed=None, transport: TransportSettings | None = None, output_path=None):
    ac = create_device_context(region_code=region_code, seed=seed, transport=transport)
    output_path = Path(output_path) if output_path is not None else default_context_path(ac.region.code)
    save_context(ac, output_path)
    return ac


if __name__ == "__main__":
    REGION = "tw"  # 可选 id / br / tw / th / vn；成功后保存到 default_context_path(REGION)
    SEED = None
    TRANSPORT = ipipgo_transport(REGION)
    OUTPUT_PATH = None  # None 表示按地区默认命名，也可以填自定义路径
    main(region_code=REGION, seed=SEED, transport=TRANSPORT, output_path=OUTPUT_PATH)
