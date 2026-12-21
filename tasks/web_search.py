import json
import sys
import time
from pathlib import Path
from urllib.parse import unquote

from curl_cffi import requests as cffi_requests

_HUB_ROOT = Path(r"E:\git\data-api-hub-shopee")
if _HUB_ROOT.exists() and str(_HUB_ROOT) not in sys.path:
    sys.path.insert(0, str(_HUB_ROOT))

from src.shopee.buyer_sign.nonptcha_2_64_102 import NonptchaSyncSession

_NONPTCHA_SESS = NonptchaSyncSession(simulate_pointer=True)


def gen_ri_sec(sign_url, method="GET", body=None):
    headers = {
        "accept": "*/*",
        "Authorization": "Bearer c9dd75e90df94919a91a5a6bf712c8c1",
        "Content-Type": "application/json",
    }
    url = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/sign/sap"
    data = {
        "url": sign_url,
        "method": method,
        "body": body,
    }
    response = cffi_requests.post(url, headers=headers, json=data, timeout=15)
    response.raise_for_status()
    payload = response.json()
    if payload.get("code") != 200:
        raise RuntimeError(f"SAP签名接口失败 code={payload.get('code')}: {payload.get('message')}")
    res_data = payload["data"]
    ri, sec = res_data.get("x-sap-ri"), res_data.get("x-sap-sec")
    return ri, sec




def get_search_data():
    url = "https://shopee.co.id/api/v4/search/search_items?by=relevancy&extra_params=%7B%22global_search_session_id%22%3A%22gs-eca1550a-7e52-4455-8f9b-e8ce9b9c620a%22%2C%22search_session_id%22%3A%22ss-00b56f38-167e-4921-95d0-2e2fddb99a58%22%7D&keyword=uma&limit=60&newest=0&order=desc&page_type=search&scenario=PAGE_GLOBAL_SEARCH&source=SRP&version=2&view_session_id=e403f202-8304-44ef-92c5-b0775170813d"

    ri, sec = gen_ri_sec(url)
    np_hdrs = _NONPTCHA_SESS.build_headers(url, now_ms=int(time.time() * 1000))
    print(ri, sec)

    sz_token = unquote(
        "u9xiCYnwjTvobJ8Bwy2INg==|V1MiFf4Qxe5+DZepWwEVrG8aNtOfIzoi44evRqIjmpQeKr/DZ5AGU5n5s4Ioa4J7PzjUkl/SaJw=|eFgdLhrk3wKGNaEb|08|3"
    )
    headers = {
        "accept": "application/json",
        "accept-language": "zh-CN,zh;q=0.9,en;q=0.8",
        "af-ac-enc-dat": np_hdrs["af-ac-enc-dat"],
        "af-ac-enc-sz-token": sz_token,
        "cache-control": "no-cache",
        "content-type": "application/json",
        "pragma": "no-cache",
        "priority": "u=1, i",
        "referer": "https://shopee.co.id/search?keyword=uma",
        "sec-ch-ua": '"Chromium";v="136", "Google Chrome";v="136", "Not.A/Brand";v="99"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
        "x-api-source": "pc",
        "x-csrftoken": "qlbDS2m8G3lc0gRHh3fDsFBhcUhCUYlX",
        "x-requested-with": "XMLHttpRequest",
        "x-sap-ri": ri,
        "x-sap-sec": sec,
        "x-shopbff-version": "2026042900",
        "x-shopee-language": "en",
        "x-sz-sdk-version": "1.12.47",
    }
    if "d-nonptcha-sync" in np_hdrs:
        headers["d-nonptcha-sync"] = np_hdrs["d-nonptcha-sync"]
    cookies = {
    "_QPWSDCXHZQA": "51496204-22a4-478a-a4f3-31668c2c2313",
    "REC7iLP4Q": "8ea5c29a-7c31-4029-b266-ae2e48a40636",
    "ssr-tz": "Asia/Shanghai",
    "_ga": "GA1.1.1359868482.1782444860",
    "_fbp": "fb.2.1782444860181.150622533105395069",
    "_ga_9PRZT3F0WM": "GS2.1.s1782444859$o1$g0$t1782444888$j31$l0$h0",
    "REC_T_ID": "4e7d53e6-712d-11f1-b82f-12cc918fcdd0",
    "SPC_F": "H5R9uckBhsZ8QR0v4LmnzE4hA1uHKcWA",
    "SPC_CLIENTID": "SDVSOXVja0Joc1o4yburnkdfbwcrjznz",
    "SC_DFP": "ByfBdoHSPaIzpHBMpaAIdPhCqCpjzFcf",
    "language": "en",
    "SPC_EC": "-",
    "fblo_957549474255294": "y",
    "_ga_8TJ45E514C": "GS2.1.s1786699362$o4$g0$t1786699362$j60$l0$h0",
    "_gcl_au": "1.1.1648442750.1790578160",
    "CTOKEN": "ZnMMEtHeEfG3yDbuO1vj4Q%3D%3D",
    "_sapid": "09b27dbdcca955d40cefb1bf30ae3fc2b1df3b2db609175d257e995f",
    "csrftoken": "qlbDS2m8G3lc0gRHh3fDsFBhcUhCUYlX",
    "SPC_CDS_CHAT": "f4d93b29-4abd-4782-ac56-b7fdfb3965b9",
    "SPC_ST": "myK3AYT5ZGB/71UWBxsIgg3CNgZDbcbjYCSxopXAy0OvNqcv0ipMmgJ7xx/GINDZsxwcg/+OknVH5jqEtY7F9ty+opUojtHDGdtvxgi5AnZhLi+RjZy16LMVtEVmUtJLAcWtK3LzHrTjWkMmgRHwpLXQJTUbRJG5ysG5cn1LcK2YP9Tc8ygdnkMV6HBRiVNw/XIw2BYe4sMsXtziVJPqUQ==.AOmroBDEsSn5ctiAW82jYFTdo7VGRaTFAhEzD8WOQD/V",
    "SPC_U": "4833307872",
    "SPC_R_T_IV": "NDNYU3NndE1Kb0ZvUmxzOQ==",
    "SPC_T_ID": "PbNGy83ZBTsAsoQidrS45FYYtckdRryXSeLALtj8KbYoKCH6CSwYWmJdL80kfOC8oMD+867XgxLJUcivzKbXOB+OUWG1+NPA8ZCAnWOo0p0PoPZ1ucdXb0yzhsSeGp9o3buplAR6OlWJ6SjU2Ebk86SjN6ymu4gcRiHApj6vae8=",
    "SPC_T_IV": "NDNYU3NndE1Kb0ZvUmxzOQ==",
    "SPC_R_T_ID": "PbNGy83ZBTsAsoQidrS45FYYtckdRryXSeLALtj8KbYoKCH6CSwYWmJdL80kfOC8oMD+867XgxLJUcivzKbXOB+OUWG1+NPA8ZCAnWOo0p0PoPZ1ucdXb0yzhsSeGp9o3buplAR6OlWJ6SjU2Ebk86SjN6ymu4gcRiHApj6vae8=",
    "SPC_SI": "fwCqagAAAABoNk5Pa1BUVe0IJQMAAAAAdGpPVkxpeW8=",
    "SPC_SEC_SI": "v1-Q09kZXRDQlJBaXhnaEZ0cs8+n0+Sy1o4CQyuA1A2H0l3kD0z/63mwsfFtoO3VeqDWbqD1MhoADMVXXtKR9ga0q3cqqfpQKVtQoe8fvUaC0s=",
    "AC_CERT_D": "gqRjZGVrxHeFomtpuDE0MjUxOmNhcHRjaGFfY29va2llX2tleaJrdtEAAqRhbGdv0gAAAGSjZGVrwKJjdMRAAAAADGwl7dJF/SbJKL341oEJflWzNSQXdheVEX19MTNYOhLoa8WxYWzVFxowNBFlHR88Zx5e9diMU0FYCSU8L6pjaXBoZXJ0ZXh0xQNOAAAADML5Hs2RV/7pXBH8xFW69kJDfvo3uhl8mEWdmdyEzjVv1+55AGKiPoz3dUAqXl41qQNfQ6h7IYwiVwiN5K9gvNx1dKc3hsx6j0u5iSBTinSQ66DZH+Mhm1f3iNP4XKfxtt2JQQxtAf5AQPcpbtuptmaXVSEATpIhWvy2GtUh9+Iwb/z+xDI+81vYwgKZbdGgsH/fesl5FPdFFsoVpSJDP0UPQSo3Obtppn0zY47J+eEXPSj70539/b8nvS9Ens9OcVpYU43FwOJu3Xhi0hfoR8ejnVidb2cIzDefEzXkZk2TJWDt5J0uhBLJA610Vs+gw9g50B5rHgnPatYHZFC8VURPKEjNnXteKFL5qTwh6fVKxeR7JF4rhpqmj82tVPCWc24ooK/o7Yvlpzt5w/KoqrJWdbu4/DNC7KPvgaCjLrHvRArOfHIk3XTegnZVIczY5Puz6W69+9sB2nZ4CkE3DZH3E3nK+xnSd5e44R607whxRa16piI7fDcJYhMbiBqSJ3UvhEYyHPO/8nJRLhLxfWtufroJ6KGm5W3H0/XSoNZcBeqp6dBhaf7rBW4L1NcODuGA0udJ9N97wfu4XnvlzhzUXKoWVhT2GD/XB47sDaVNaPUNHswtAjKonhk1LKz39jSpfrq9kxCiTpI0IiweQNXDeXd83xnkkG0gZMHcXtHW3b0JD+OSram+maCjJ5LEygOEJYCcLLGD9xrHiQ7rnJUuuNUNmusSxxauXUZPVZM+0wVn1hZ43hAvydj/oFjpPx7wrdQlWN5D3IitgUg2iO1kopLKCanBm8E0hlt0mNm4Nyf8GIt6jh2aPRB1PwAZScmYfj9npvJgEhwHZycCcvl+yAayNgm0l9b34LgyllpyewVTsS5vblE25bAlbEmFWgH350/9WpjmuH+Ka8q9kT1DVsPkshd1GThwYOwWrB/65VoYAN+LpcN6yne83oh6uTWAH3mNHtA8VhQovQPzEcCtmHQXqZu/ABeFaz0l4+Ih6vHBG5Ra+/mcOGQG+nG3jDFLSRqgoE8zJChouLaSzjPFVhCa+4ry/R90+CaAnUpR6vrCDMMZyDV0UtwlfHFGzvgQcJcX79Gk4KjfnaFi/0NpBFjJYhq0S1yB",
    "sense_sa_r": "s",
    "shopee_webUnique_ccd": "36esDOUPUQ3LrV5Ywq4d2A%3D%3D%7CRc0F7I9t0garoWgBT3rDwQ72wefuUTa2X10psGp8HigH3mZRAQ3VZ3XwKOd32NFmee9ZakRpyhnDnLyG2wg%3D%7C015bArYluOyZ3w1h%7C08%7C3",
    "ds": "6b16a21b0a2b5a7a3792dd3aaeae446c",
    "_ga_SW6D8G0HXK": "GS2.1.s1793675372$o145$g1$t1793675390$j42$l1$h1161590515"
}
    response = cffi_requests.get(url, headers=headers, cookies=cookies, impersonate="chrome136", verify=False, timeout=20)
    data = response.json()
    print(data)
    print(len(data.get("items") or []))


if __name__ == '__main__':
    for i in range(10):
        get_search_data()

