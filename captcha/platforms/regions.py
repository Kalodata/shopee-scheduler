"""国家/地区站点表与页面 URL 拼装。"""
from urllib.parse import quote, urlencode

from captcha import config


def region_origin(region: str) -> str:
    origin = config.REGION_ORIGINS.get((region or "").lower())
    if not origin:
        raise ValueError("不支持的 region：" + str(region) + "，可选 " + "/".join(config.REGION_ORIGINS))
    return origin


def build_page_url(anti_bot_tracking_id: str, region: str) -> str:
    """用 anti_bot_tracking_id + 国家/地区拼出完整验证码页面地址。"""
    if not anti_bot_tracking_id:
        raise ValueError("anti_bot_tracking_id 不能为空")
    origin = region_origin(region)
    next_url = (origin + config.NEXT_PATH + "??client_id=&next=" + quote(origin + "/", safe="")
                + "&redirect_type=" + config.REDIRECT_TYPE + "&should_replace_history=true")
    query = [
        ("anti_bot_tracking_id", anti_bot_tracking_id),
        ("app_key", config.APP_KEY),
        ("client_id", config.CLIENT_ID),
        ("next", next_url),
        ("redirect_type", config.REDIRECT_TYPE),
        ("scene", config.SCENE),
        ("should_replace_history", "true"),
    ]
    return origin + config.PAGE_PATH + "?" + urlencode(query)
