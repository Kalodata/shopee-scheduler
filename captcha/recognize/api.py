"""识别接口的纯函数入口（未注册路由，供 service/api 调用）。

传入背景图、题型及本次 generate 的 args，返回滑块需要拖拽的距离。
    recognize_payload(bg_img, captcha_type=10, args=[...]) -> int | None

只取拼图目标终点时用 identify_payload，返回 {"x": ..., "y": ...}：
    identify_payload(bg_img, captcha_type=10, args=[...]) -> dict | None

type 5 可另传 generate 的 puzzle_img，按需传：
    recognize_payload(bg_img, 5, puzzle_img=..., args=[...])

type 10 五参数用图库 x 反算，六参数保留历史 n。缺少 args 无法选择算法。
三代用identify_payload(bg_img,11,puzzle_img=...,y_coordinate=...)返回二维目标，不需要args。
"""


def recognize_payload(bg_img: str, captcha_type: int, *,
                      puzzle_img: str | None = None,
                      args: list | None = None) -> int | None:
    """不经过网络，直接识别一张验证码图片；返回拖拽距离或 None。"""
    from captcha.recognize import recognize

    if not isinstance(bg_img, str) or not bg_img:
        raise TypeError("bg_img 必须是 base64 字符串")
    if not isinstance(captcha_type, int):
        raise TypeError("captcha_type 必须是整数")
    body = {"bg_img": bg_img}
    if puzzle_img is not None:
        body["puzzle_img"] = puzzle_img
    if args is not None:
        body["args"] = args
    return recognize({"captcha_type": captcha_type, "captcha_body": body}, captcha_type)


def identify_payload(bg_img: str, captcha_type: int, *,
                     puzzle_img: str | None = None,
                     args: list | None = None,
                     y_coordinate: int | None = None) -> dict | None:
    """不经过网络识别一张验证码图片；只返回拼图目标终点坐标。"""
    from captcha.recognize import identify

    if not isinstance(bg_img, str) or not bg_img:
        raise TypeError("bg_img 必须是 base64 字符串")
    if not isinstance(captcha_type, int):
        raise TypeError("captcha_type 必须是整数")
    body = {"bg_img": bg_img}
    if puzzle_img is not None:
        body["puzzle_img"] = puzzle_img
    if args is not None:
        body["args"] = args
    if y_coordinate is not None:
        body["y_coordinate"] = y_coordinate
    return identify({"captcha_type": captcha_type, "captcha_body": body}, captcha_type)
