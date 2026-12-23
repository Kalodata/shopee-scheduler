"""对照实验：用同一个账号请求一个『已初始化签名』的接口，证明 418 与 report 无关。"""
import json, sys
from pathlib import Path
ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from clients import tls
from algorithm.web.signature.core import sign

app = json.load(open(f"{ROOT}/account/registered/hxrtxont6v.json", encoding="utf-8"))["app"]
cookies = {k:v for k,v in app["cookie"].items() if v}
ua = app["headers"]["user_agent"]
proxies = {"http": app["transport"]["http_proxy"], "https": app["transport"]["http_proxy"]}
timeout = tuple(app["transport"]["http_timeout"])

CASES = [
    ("已初始化签名的 webchat 接口", "https://shopee.co.id/webchat/api/v1.2/mini/items/list", {"item_id":"1"}),
    ("未初始化的 pdp/get",        "https://mall.shopee.co.id/api/v4/pdp/get", {"item_id":"1"}),
]

for name, url, params in CASES:
    print(f"\n=== {name} ===")
    headers = {"user-agent": ua, "accept-encoding":"gzip",
               "referer": "https://shopee.co.id/",
               "host": url.split("//")[1].split("/")[0]}
    try:
        sig = sign(url, method="GET", params=params)
        headers.update(sig)
        print("  签名: 成功", {k: v[:16]+"…" for k,v in sig.items()})
    except Exception as e:
        print("  签名: 失败 ->", e)
    try:
        r = tls.request("GET", url, params=params, headers=headers, cookies=cookies,
                        timeout=timeout, proxy=(proxies or {}).get("https") or None)
        try: body = r.json()
        except Exception: body = {"_raw": r.text[:120]}
        err = body.get("error")
        print(f"  HTTP {r.status_code}  error={err}  keys={list(body)[:8]}")
        if err is None and body.get("data") is not None:
            print("  -> 业务数据已返回，链路通")
    except Exception as e:
        print("  请求异常:", type(e).__name__, str(e)[:100])
