from clients.tcp.session import Session
from device.region_context import check_device_region
from service.models.app.account.RegistrationContextModel import RegistrationContext


def check_context(context: RegistrationContext):
    ac = context.app
    # 地区、App/SDK版本、域名、签名身份、Cookie版本都在这里统一检查。
    check_device_region(ac)
    if not context.email.strip() or "@" not in context.email or not context.password:
        raise ValueError("请填写有效邮箱和密码")
    if not context.options.manual_code and not context.options.mail_endpoint:
        raise ValueError("自动接码需要mail_endpoint")
    if ac.cookie.userid not in ("", "0") or ac.cookie.shopee_token not in ("", "null"):
        raise ValueError("ac已包含登录账号，请使用未登录的设备环境")
    if not ac.cookie.SPC_CLIENTID or not ac.cookie.SPC_DID or not ac.server.risk_token:
        raise ValueError("请先完成设备report和ClientStats")
    if ac.region.sdk_version in (6410, 6500):
        # 两份签名明文里的设备身份必须和report明文、硬件、config明文是同一台设备。
        for plain in (ac.algorithm, ac.report_signature.plain):
            if (plain.android_id_10 != ac.fingerprint.field_1 or
                    plain.model_36 != ac.fingerprint.field_10 or
                    plain.model_36 != ac.environment.hardware.model or
                    plain.model_36 != ac.config_plaintext.device_model or
                    plain.certificate_md5_13 != ac.fingerprint.field_61 or
                    plain.advertising_id_33 != ac.fingerprint.field_45):
                raise ValueError(f"{ac.region.code.upper()} report、签名device_model与设备输入不一致")
    if ac.cookie.SPC_F != ac.algorithm.android_id_10 + "_unknown":
        raise ValueError("ac设备身份不一致")
    if ac.algorithm.short_dfp_0 != ac.server.risk_token:
        raise ValueError("ac签名riskToken不一致")


def tcp_session(context: RegistrationContext):
    if context._tcp_session is None:
        site = context.app.region
        network = context.options.transport
        context._tcp_session = Session(host=site.tcp_host, port=site.tcp_port,
                                       timeout=network.tcp_timeout, proxy=network.tcp_proxy,
                                       interface=network.tcp_interface, dns_mode=network.tcp_dns_mode,
                                       send_sni=network.tcp_send_sni, dns_proxy=network.http_proxy)
    return context._tcp_session


def device_info(context: RegistrationContext) -> dict:
    from device.endpoints.clientstats import build_clientstats_device_info

    ac = context.app
    info = build_clientstats_device_info(ac)
    # 兼容 login_body / set_user_info_body / register_device_body 使用的字段名与站点语言标识
    info.update({
        "client_id": ac.cookie.SPC_CLIENTID,
        "lang": ac.region.lang,
        "app_version": ac.region.app_version,
    })
    return info
