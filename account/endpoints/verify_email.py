import json
import uuid

from loguru import logger

from account.errors import RegistrationError
from account.response import response_data
from algorithm.app.signature.core import sign
from clients.tls.client import request
from device.endpoints.request_config import resolve_context_tls_kwargs
from device.environment.layout import build_signature_runtime
from device.signature_stats import record_signature_response, update_signature_stats
from service.models.app.account.RegistrationContextModel import RegistrationContext
from service.models.app.signature.SignRequestModel import SignRequest


def verify_email(context: RegistrationContext):
    ac = context.app
    url = f"https://{ac.region.mall_host}/api/v4/otp/verify_email_otp"
    body = {'email': context.email, 'otp': context.otp.code, 'operation': 38, 'encrypted_email': '', 'seed': '', 'support_session': True, 'client_identifier': {'security_device_fingerprint': ac.server.risk_token}}
    raw = json.dumps(body, separators=(",", ":")) if body is not None else ""
    runtime = build_signature_runtime(ac.environment.session)
    update_signature_stats(ac, "verify_email", runtime.seconds)
    req_id = f"{uuid.uuid4()}.{max(1, int(ac.collect.signature_count))}"
    ac.headers.client_request_id = req_id
    headers = {key: value for key, value in ac.headers.model_dump(by_alias=True).items() if value}
    headers.update({
        "host": ac.region.mall_host, "referer": f"https://{ac.region.mall_host}/",
        "accept-encoding": "gzip",
        "user-agent": f"Android app Shopee appver={ac.region.app_version} app_type=1 platform=native_android os_ver={ac.environment.rom.android_api}",
        "content-type": "application/json", "client-request-id": req_id,
        "shopee_http_dns_mode": "1", "cache-control": "no-cache, no-store",
    })
    headers.update({"x-api-source": "rn", "accept": "application/json"})
    headers.update(sign(SignRequest(url=url, body=raw, device=ac.algorithm,
                                    runtime=runtime,
                                    request_config=ac.server.request_config)))
    logger.info("[verify_email] POST {}，签名计数={}", url, ac.algorithm.request_count_7)
    response = request("POST", url, headers=headers,
                       cookies={key: value for key, value in ac.cookie.model_dump().items() if value},
                       data=raw or None, proxy=context.options.transport.http_proxy or None,
                       timeout=context.options.transport.http_timeout[1],
                       **resolve_context_tls_kwargs(ac, fallback_transport=context.options.transport))
    record_signature_response(ac, "verify_email")
    data = response_data(context, response, "verify_email")
    token = data.get('email_otp_token')
    if not isinstance(token, str) or not token:
        raise RegistrationError('verify_email', '响应缺少email_otp_token')
    context.otp.email_otp_token = token
    logger.success("[verify_email] 协议响应成功，HTTP {}", response.status_code)
    return data
