# -*- coding: utf-8 -*-
"""verify_v2 通过后的收尾：用 captcha_signature 换取验证码凭证（Cookie AC_CERT_D）。

真机实测（2026-10-30，CDP 抓包，verify_v2 成功后约 1.2s）：
  POST {origin}/api/v4/anti_fraud/anti_crawler/verify_signature
  body = {"app_key", "captcha_signature"(与 verify_v2 响应完全一致),
          "mfr_captcha_token": "", "scene", "tracking_id"(URL 里的原值，不带 el)}
  → 200 {"x": "<900~1200 字符 token>"}
页面把 x 写成 Cookie AC_CERT_D（domain .id.xiapibuy.com），之后 next 页才放行。

真机请求还带 X-CSRFToken / af-ac-enc-dat / af-ac-enc-sz-token，实测不带也能 200，
这里只保留必需的 accept/content-type + X-API-SOURCE + X-Requested-With + x-sap-ri。
"""
import json
from urllib.parse import urlparse

import requests as _req

COOKIE_NAME = "AC_CERT_D"
PATH = "/api/v4/anti_fraud/anti_crawler/verify_signature"

SAP_URL = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/sign/sap"
SAP_HEADERS = {"accept": "*/*", "Authorization": "Bearer c9dd75e90df94919a91a5a6bf712c8c1", "Content-Type": "application/json"}


def _gen_sap(sign_url, method="GET", body="string"):
    resp = _req.post(SAP_URL, headers=SAP_HEADERS, json={"url": sign_url, "method": method, "body": body}, timeout=10)
    d = resp.json()["data"]
    return {"x-sap-ri": d["x-sap-ri"], "x-sap-sec": d["x-sap-sec"]}


def verify_signature(session, origin: str, app_key: str, scene: str,
                     tracking_id: str, captcha_signature: str,
                     proxies=None, session_kw=None) -> dict:
    """提交换取凭证；成功时把 AC_CERT_D 写入 session，返回执行信息。"""
    url = origin + PATH
    body = json.dumps({"app_key": app_key,
                       "captcha_signature": captcha_signature,
                       "mfr_captcha_token": "",
                       "scene": scene,
                       "tracking_id": tracking_id}, separators=(",", ":"))
    headers = {"accept": "application/json",
               "content-type": "application/json",
               "X-API-SOURCE": "pc",
               "X-Requested-With": "XMLHttpRequest"}
    headers.update(_gen_sap(url, method="POST", body=body))

    info = {"url": url}
    try:
        proxies = None
        r = session.post(url, headers=headers, data=body,
                         proxies=proxies, **(session_kw or {}))
        info.update({"http": r.status_code, "raw": r.text})
        if r.status_code == 200:
            token = r.json().get("x")
            if token:
                session.cookies.set(COOKIE_NAME, token,
                                    domain="." + urlparse(origin).hostname)
                info["cert_len"] = len(token)
    except Exception as e:  # noqa: BLE001
        info["error"] = f"{type(e).__name__}: {e}"
    return info
