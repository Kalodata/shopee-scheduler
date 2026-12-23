"""curl_cffi 会话创建：浏览器指纹、UA、代理、Cookie 集中在这里。"""
import os

from curl_cffi import requests

from captcha import config


def new_session(proxy: str = "", cookies: dict | None = None, *,
                user_agent: str | None = None, accept_language: str | None = None):
    # 可用 SHOPEE_IMPERSONATE 切换 TLS 指纹版本（curl_cffi 支持到 chrome152）
    session = requests.Session(
        impersonate=os.getenv("SHOPEE_IMPERSONATE", "chrome"),
        verify=config.TLS_VERIFY,
        timeout=config.TIMEOUT,
    )
    if accept_language:
        session.headers["Accept-Language"] = accept_language
    if user_agent:
        session.headers["User-Agent"] = user_agent
    session.trust_env = False
    if proxy:
        session.proxies = {"http": proxy, "https": proxy}
    if cookies:
        session.cookies.update(cookies)
    return session
