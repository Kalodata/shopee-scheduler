"""验证码接口：复用 captcha.flow 的线性流程，只返回最终凭证 x。"""
import time
import traceback

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from captcha.flow import solve
from captcha.platforms import build_page_url
from captcha.recognize.api import identify_payload, recognize_payload
from captcha.steps.page import read_page
from service.models.verify.CaptchaFingerprint import CaptchaFingerprint
from service.models.verify.CaptchaRecognizeRequest import CaptchaRecognizeRequest
from service.models.verify.captcha import PureSapProfile


class CaptchaOptions(BaseModel):
    proxy: str = Field("", description="代理地址；为空则直连")
    cookies: dict[str, str] | None = Field(default=None, description="请求携带的 Cookie")
    random_fingerprint: bool | None = Field(
        default=None, description="未传 fingerprint 时是否随机生成指纹；为空读取 captcha/config.py 默认值")
    fingerprint: CaptchaFingerprint | None = Field(
        default=None, description="纯协议 a0 指纹模型；传入后优先使用，不随机生成。HTTP 头和轨迹共用")
    sap_profile: PureSapProfile | None = Field(
        default=None, description="对应设备的纯算 SAP profile；不传沿用算法内置基线，独立于 a0 指纹")


class CaptchaSolveRequest(CaptchaOptions):
    page_url: str | None = Field(
        default=None, description="完整的验证码页面 URL；与 anti_bot_tracking_id + region 二选一")
    anti_bot_tracking_id: str | None = Field(
        default=None, description="验证码页面 URL 中的 anti_bot_tracking_id；与 page_url 二选一")
    region: str | None = Field(
        default=None, description="站点：sg / my / id / th / vn / ph / cn；配合 anti_bot_tracking_id 使用")


class AppCaptchaSolveRequest(CaptchaOptions):
    page_url: str = Field(description="完整 App 验证码页面 URL，app_key 以 .APP 或 .H5 结尾")


class PcCaptchaSolveRequest(CaptchaOptions):
    page_url: str = Field(
        default="https://shopee.co.id/verify/captcha/popup?app_key=User.PC&scene=signup_event",
        description="PC 弹窗验证码 URL；未带 anti_bot_tracking_id 时先以 platform=pc 调用 get_config")


router = APIRouter()
app_router = APIRouter()


@router.post("/v1/recognize", name="Shopee Captcha Recognize",
             description="只做识别：type + bg_img + args → handle_distance")
def recognize(request: CaptchaRecognizeRequest):
    try:
        distance = recognize_payload(**request.to_kwargs())
    except Exception as error:
        traceback.print_exc()
        return {"status": 400, "message": type(error).__name__ + ": " + str(error)}
    if distance is None:
        return {"status": 404, "message": "未识别出可用的手柄位移"}
    return {"status": 200, "handle_distance": distance}


@router.post("/v1/identify", name="Shopee Captcha Identify",
             description="只做识别：type + args + bg_img + puzzle_img → 拼图目标终点 x/y")
def identify(request: CaptchaRecognizeRequest):
    try:
        point = identify_payload(**request.to_kwargs())
    except Exception as error:
        traceback.print_exc()
        raise HTTPException(400, type(error).__name__ + ": " + str(error)) from error
    if point is None:
        raise HTTPException(404, "未识别出可用的目标坐标")
    return point


@router.post("/v1/business", name="Shopee Captcha",
             description="获取并识别验证码，返回 data.x（Web 为 AC_CERT_D，App/H5 为 captcha_signature）")
def solve_business(request: CaptchaSolveRequest):
    started = time.time()
    page_url = request.page_url
    if not page_url:
        if not request.anti_bot_tracking_id or not request.region:
            return {"status": 401,
                    "message": "page_url，或 anti_bot_tracking_id + region 必须提供"}
        try:
            page_url = build_page_url(request.anti_bot_tracking_id, request.region)
        except ValueError as error:
            return {"status": 402, "message": str(error)}
    return _run(request, page_url, started)


@router.post("/v1/verify", name="Shopee Captcha Verify",
             description="走完整验证码流程并通过验证，返回最终凭证 x")
def verify_captcha(request: CaptchaSolveRequest):
    return solve_business(request)


@app_router.post("/app/v1/register", name="Shopee App Captcha",
                 description="获取并识别 App 滑块验证码，返回 data.x（captcha_signature）")
def solve_app(request: AppCaptchaSolveRequest):
    started = time.time()
    try:
        page = read_page(request.page_url)
        if page.mode != "h5":
            return {"status": 403, "message": "App 接口需要 app_key 以 .APP 或 .H5 结尾的验证码页面 URL"}
    except ValueError as error:
        return {"status": 403, "message": str(error)}

    return _run(request, request.page_url, started)


@router.post("/web/v1/register", name="Shopee Web Register Captcha",
             description="PC 弹窗纯协议：get_config → generate → 识别/轨迹 → verify，返回 data.x")
def solve_pc(request: PcCaptchaSolveRequest):
    started = time.time()
    try:
        page = read_page(request.page_url)
        if page.mode != "web" or not page.is_popup:
            raise ValueError("PC 注册接口需要 app_key 以 .PC 结尾的 /verify/captcha/popup URL")
    except ValueError as error:
        return {"status": 403, "message": str(error)}
    return _run(request, request.page_url, started, signature_only=True)


def _run(request, page_url, started, signature_only=False):
    """业务、PC 注册和 App 入口复用同一套线性流程。"""
    try:
        result = solve(
            page_url,
            request.proxy,
            request.cookies,
            random_fingerprint=request.random_fingerprint,
            fingerprint=request.fingerprint.to_profile() if request.fingerprint is not None else None,
            sap_profile=request.sap_profile.model_dump() if request.sap_profile is not None else None,
            sign_engine="pure",
            exchange_certificate_after_verify=False if signature_only else None,
        )
    except ValueError as error:
        return {"status": 403, "message": str(error)}
    except Exception as error:
        traceback.print_exc()
        return {"status": 501, "message": type(error).__name__ + ": " + str(error)}
    elapsed_ms = int((time.time() - started) * 1000)
    if not result["ok"]:
        return {"status": 403, "message": result.get("error") or "验证失败", "elapsed_ms": elapsed_ms}
    return {"data": {"x": result["x"]}, "elapsed_ms": elapsed_ms}
