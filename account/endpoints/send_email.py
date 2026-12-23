import json
import uuid

from loguru import logger

from algorithm.app.signature.core import sign
from clients.tls.client import request
from device.endpoints.request_config import resolve_context_tls_kwargs
from device.environment.layout import build_signature_runtime
from device.signature_stats import record_signature_response, update_signature_stats
from service.models.app.account.RegistrationContextModel import RegistrationContext
from service.models.app.signature.SignRequestModel import SignRequest


def send_email(context: RegistrationContext):
    ac = context.app
    url = f"https://{ac.region.mall_host}/api/v4/otp/send_email_otp"
    body = {'email': context.email, 'operation': 38, 'encrypted_email': '', 'seed': '', 'first_otp': True, 'support_session': True, 'client_identifier': {'security_device_fingerprint': ac.server.risk_token}}
    if context.otp.captcha_signature:
        body['captcha_signature'] = context.otp.captcha_signature
    raw = json.dumps(body, separators=(",", ":")) if body is not None else ""
    runtime = build_signature_runtime(ac.environment.session)
    update_signature_stats(ac, "send_email", runtime.seconds)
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
    logger.info("[send_email] POST {}，签名计数={}", url, ac.algorithm.request_count_7)
    response = request("POST", url, headers=headers,
                       cookies={key: value for key, value in ac.cookie.model_dump().items() if value},
                       data=raw or None, proxy=context.options.transport.http_proxy or None,
                       timeout=context.options.transport.http_timeout[1],
                       **resolve_context_tls_kwargs(ac, fallback_transport=context.options.transport))
    record_signature_response(ac, "send_email")
    return response
