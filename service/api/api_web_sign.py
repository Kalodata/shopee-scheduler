"""Web（网页）签名接口。

/v1/sign 走纯算；/v9/sign 走 V8 + sap.js。
"""
import json
import traceback

from fastapi import APIRouter

from algorithm.web.signature.pure_signer import sign as web_sign_request
from service.models.web.WebSignRequest import WebSignRequest
from service.models.web.WebV8SignRequest import WebV8SignRequest

router = APIRouter()


@router.post("/v1/sign", name="Shopee Web Sign", description="虾皮网页请求头（纯算）")
def web_sign(request: WebSignRequest):
    try:
        body = request.body
        if isinstance(body, dict):
            body = json.dumps(body, separators=(",", ":"))
        return {"data": web_sign_request(
            request.url,
            method=request.method,
            params=request.params,
            body=body,
            sz_token=request.sz_token,
            af_token=request.af_token,
        )}
    except Exception as e:
        traceback.print_exc()
        return {"status": 400, "message": str(e)}


@router.post("/v9/sign", name="Shopee Web Auto Sign", description="虾皮网页请求头自动更新")
def web_sign_v8(request: WebV8SignRequest):
    try:
        # V8 运行时按需加载，避免服务启动时就载入原生扩展。
        from algorithm.web.signature.v8_auto.sap import sign as sap_sign
        body = request.body
        if isinstance(body, dict):
            body = json.dumps(body, separators=(",", ":"))
        return {"data": sap_sign(request.url, method=request.method, body=body)}
    except Exception as e:
        traceback.print_exc()
        return {"status": 400, "message": str(e)}
