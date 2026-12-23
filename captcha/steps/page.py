"""从 URL 读取业务参数；*.PC 为 Web，*.APP / *.H5 为移动 H5。"""
from typing import Literal
from urllib.parse import parse_qs, urlparse

from pydantic import BaseModel, ConfigDict


class CaptchaPage(BaseModel):
    """一次验证码会话的固定页面参数；由 read_page 从 URL 解析。"""

    model_config = ConfigDict(frozen=True)

    url: str
    origin: str
    app_key: str
    scene: str
    mode: Literal["web", "h5"]
    tracking_id: str
    is_popup: bool


def read_page(page_url: str) -> CaptchaPage:
    # IDE 三引号/复制粘贴常带首尾换行；页面 href 与业务请求须使用同一个 URL。
    page_url = page_url.strip()
    parsed = urlparse(page_url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("PAGE_URL 需要完整的 https 页面地址")
    query = parse_qs(parsed.query)
    app_key = query.get("app_key", [""])[0]
    scene = query.get("scene", [""])[0]
    if not app_key or not scene:
        raise ValueError("PAGE_URL 必须包含 app_key 和 scene")
    suffix = app_key.rsplit(".", 1)[-1].upper()
    if suffix == "PC":
        mode = "web"
    elif suffix in ("APP", "H5"):
        mode = "h5"
    else:
        raise ValueError("无法识别 app_key 的客户端类型：" + app_key)
    tracking_id = query.get("anti_bot_tracking_id", [""])[0]
    is_popup = parsed.path.rstrip("/") == "/verify/captcha/popup"
    if mode == "web" and not tracking_id and not is_popup:
        raise ValueError("Web PAGE_URL 缺少 anti_bot_tracking_id")
    return CaptchaPage(
        url=page_url,
        origin=parsed.scheme + "://" + parsed.netloc,
        app_key=app_key,
        scene=scene,
        mode=mode,
        tracking_id=tracking_id,
        is_popup=is_popup,
    )
