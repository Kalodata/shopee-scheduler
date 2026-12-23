"""pdp/get 探针 v2：不经过 AppContext 校验，直接读已注册存档的 cookie/headers。

用法：
    python /tmp/pdp_probe.py --dry-run
    python /tmp/pdp_probe.py --item 123456
    python /tmp/pdp_probe.py --account lful2c9xvu --item 123456
"""
import argparse
import json
import sys

from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from clients import tls  # noqa: E402

PATH = "/api/v4/pdp/get"
PARAMS = {}


def load(name: str) -> dict:
    return json.load(open(f"{ROOT}/account/registered/{name}.json", encoding="utf-8"))["app"]


def build(app: dict, item_id: str, shop_id: str = ""):
    site = app["region"]
    url = f"https://{site['mall_host']}{PATH}"
    params = dict(PARAMS)
    if PATH.endswith("/pdp/get"):
        params = {"item_id": item_id}
    if shop_id and PATH.endswith("/pdp/get"):
        params["shopid"] = shop_id

    # app API（/api/v4/...）走 Shpssdk 头，签名已在存档的 headers 里；不再调用 web signer
    headers = {
        "user-agent": app["headers"]["user_agent"],
        "x-csrftoken": app["headers"]["x_csrftoken"],
        "af-ac-enc-sz-token": app["headers"].get("af_ac_enc_sz_token", ""),
        "client-timezone": app["headers"].get("client_timezone", ""),
        "client-request-id": app["headers"].get("client_request_id", ""),
    }
    headers = {k: v for k, v in headers.items() if v}
    headers.update({"host": site["mall_host"], "referer": f"https://{site['mall_host']}/",
                    "accept-encoding": "gzip"})

    cookies = {k: v for k, v in app["cookie"].items() if v}
    transport = app.get("transport", {})
    proxies = {"http": transport.get("http_proxy", ""), "https": transport.get("http_proxy", "")}
    timeout = tuple(transport.get("http_timeout") or (15, 30))
    return url, params, headers, cookies, proxies, timeout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--account", default="hxrtxont6v")
    ap.add_argument("--item", default="")
    ap.add_argument("--shop", default="")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--path", default="/api/v4/pdp/get")
    ap.add_argument("--raw", action="store_true")
    a = ap.parse_args()

    global PATH, PARAMS
    PATH = a.path
    PARAMS = {
        "by": "relevancy", "keyword": "iphone", "limit": "10", "newest": "0",
        "order": "desc", "page_type": "search", "scenario": "PAGE_GLOBAL_SEARCH", "version": "2",
    }
    app = load(a.account)
    print(f"[account] {a.account}  userid={app['cookie']['userid']}  "
          f"token={app['cookie']['shopee_token'][:14]}…  csrf={app['cookie']['csrftoken'][:10]}…")
    print(f"[region ] {app['region']['code']}  mall={app['region']['mall_host']}  ver={app['region']['app_version_name']}")

    url, params, headers, cookies, proxies, timeout = build(app, a.item or "1", a.shop)
    print(f"\n[request] GET {url}")
    print(f"[params ] {params}")
    print(f"[headers] {sorted(headers)}")
    print(f"  x-sap-ri      = {headers.get('x-sap-ri','')[:24]}…")
    print(f"  x-sap-sec     = {headers.get('x-sap-sec','')[:24]}…")
    print(f"  af-ac-enc-dat = {headers.get('af-ac-enc-dat','')[:24]}…")
    print(f"[cookies] {len(cookies)} 项：{', '.join(list(cookies)[:8])}…")
    print(f"[proxy  ] {proxies.get('https')}")

    if a.dry_run:
        print("\n[dry-run] 未发送")
        return

    r = tls.request("GET", url, params=params, headers=headers, cookies=cookies,
                    timeout=timeout, proxy=(proxies or {}).get("https") or None)
    print(f"\n[response] HTTP {r.status_code}  len={len(r.content)}  ct={r.headers.get('content-type')}")
    try:
        body = r.json()
    except Exception:
        print("[body]", r.text[:400]); return
    print("[body keys ]", list(body)[:12])
    print("[error     ]", body.get("error"), "| msg:", str(body.get("error_msg") or body.get("msg"))[:140])
    print("[has data  ]", body.get("data") is not None)
    if a.raw:
        print(json.dumps(body, ensure_ascii=False)[:2500])


if __name__ == "__main__":
    main()
