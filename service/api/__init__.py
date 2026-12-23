from fastapi import APIRouter

from service.api import api_app_sign, api_captcha, api_web_sign

api_router = APIRouter()
api_router.include_router(api_app_sign.router, tags=["App Signature"], prefix="/app")
api_router.include_router(api_web_sign.router, tags=["Web Signature"], prefix="/web")
api_router.include_router(api_captcha.router, tags=["Captcha"], prefix="/captcha")
api_router.include_router(api_captcha.app_router, tags=["Captcha"], prefix="/captcha")
# api_router.include_router(api_device_sign.router, tags=["Device"], prefix="/device")
# api_router.include_router(api_account.router, tags=["App Register"])
