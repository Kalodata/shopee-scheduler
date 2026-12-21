# -*- coding: utf-8 -*-
"""生成 anti_bot_tracking_id。直接右键运行。

服务端把普通业务请求判定为反爬挑战时，会在 90309999 响应里下发 tracking_id。
请求头带 af-ac-enc-dat（8 字节随机数 hex）即可触发。
"""
import json
import secrets

import time
from curl_cffi import requests as creq

from utils import get_web_url

URL = "https://shopee.co.id/api/v4/recommend/recommend?bundle=top_products_homepage&limit=20"
PROXY = "http://127.0.0.1:7890"


def get_capture():
    headers = {
        "accept": "application/json",
        "referer": "https://shopee.co.id/",
        "x-api-source": "pc",
        "x-requested-with": "XMLHttpRequest",
        "af-ac-enc-dat": secrets.token_hex(8),
        "x-sz-sdk-version": "1.12.45",
    }
    proxies = {"http": PROXY, "https": PROXY} if PROXY else None

    resp = creq.Session(impersonate="chrome").get(
        URL, headers=headers, proxies=proxies, verify=False, timeout=20)
    data = resp.json()

    tid = (data.get("6") or {}).get("0") or \
          (data.get("captcha_extra_info") or {}).get("tracking_id")
    url = get_web_url(tid)

    from verify.main import run

    result = run(url, proxy=PROXY)
    if result:
        signature_raw = json.loads(result["verify_signature"]["raw"])
        cert_d = signature_raw.get("x", "")
        out = {"anti_bot_tracking_id": tid, "ac_cert_d": cert_d}
        with open("out_capture.txt", "a", encoding="utf-8") as f:
            f.write(json.dumps(out) + "\n")
        print("成功一个", "*" * 50)


if __name__ == '__main__':
    for i in range(100):
        get_capture()
        time.sleep(1)
