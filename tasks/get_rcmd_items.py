#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
测试脚本：调用 Shopee rcmd_items 接口

接口: POST /api/v1/shopee/web/seller/rcmd_items
说明: 由 FastAPI 服务提供，内部会调用 sign_post.py 的 POST 版签名生成器，
      再请求 Shopee 买家端 /api/v4/shop/rcmd_items，并把 cookies 原样透传。

依赖: pip install requests
"""
import json

import requests

# ============ 基础配置 ============
BASE_URL = "http://127.0.0.1:8000"
ENDPOINT = "/api/v1/shopee/web/seller/rcmd_items"

# 鉴权 token（接口有 WhiteListBearer 校验，必须是白名单里的 token）
# 白名单静态值: abcd12345. / data&shopee_123 / data&shopee_1234 / kalo_shopee_9527 / shopee&10086
AUTH_TOKEN = "data&shopee_123"

# ============ 请求参数(query) ============
SHOP_ID = 62579622      # 店铺 ID
OFFSET = 50                # 分页偏移量
LIMIT = 50                # 每页数量
COUNTRY = "ID"            # 国家代码: ID / TH / VN
SORT_TYPE = 1             # 排序类型
UPLOAD_S3 = False          # 是否上传 S3（本地联调时可先设 False，避免写库）

# ============ cookies（body，需要你自己填） ============
# 下面三个是签名/请求头必需的关键字段，务必填：
#   _sapid                -> 签名用 _sapid
#   shopee_webUnique_ccd  -> sz-token，签名 + af-ac-enc-sz-token 头
#   csrftoken             -> x-csrftoken 头
# 其余 SPC_* 等 cookie 会原样透传给 Shopee 买家端，按真实登录 cookie 补全即可。
COOKIES = {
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
    "SPC_ST": "myK3AYT5ZGB/71UWBxsIgg3CNgZDbcbjYCSxopXAy0OvNqcv0ipMmgJ7xx/GINDZsxwcg/+OknVH5jqEtY7F9ty+opUojtHDGdtvxgi5AnZhLi+RjZy16LMVtEVmUtJLAcWtK3LzHrTjWkMmgRHwpLXQJTUbRJG5ysG5cn1LcK2YP9Tc8ygdnkMV6HBRiVNw/XIw2BYe4sMsXtziVJPqUQ==.AOmroBDEsSn5ctiAW82jYFTdo7VGRaTFAhEzD8WOQD/V",
    "SPC_U": "4833307872",
    "SPC_R_T_IV": "NDNYU3NndE1Kb0ZvUmxzOQ==",
    "SPC_T_ID": "PbNGy83ZBTsAsoQidrS45FYYtckdRryXSeLALtj8KbYoKCH6CSwYWmJdL80kfOC8oMD+867XgxLJUcivzKbXOB+OUWG1+NPA8ZCAnWOo0p0PoPZ1ucdXb0yzhsSeGp9o3buplAR6OlWJ6SjU2Ebk86SjN6ymu4gcRiHApj6vae8=",
    "SPC_T_IV": "NDNYU3NndE1Kb0ZvUmxzOQ==",
    "SPC_R_T_ID": "PbNGy83ZBTsAsoQidrS45FYYtckdRryXSeLALtj8KbYoKCH6CSwYWmJdL80kfOC8oMD+867XgxLJUcivzKbXOB+OUWG1+NPA8ZCAnWOo0p0PoPZ1ucdXb0yzhsSeGp9o3buplAR6OlWJ6SjU2Ebk86SjN6ymu4gcRiHApj6vae8=",
    "SPC_SC_SESSION": "gnCJmBO+nHOxV+ktHhd24XY+hus1jNC5S2j0qvGdgFHu6giVHur2DdWUExn3v1zQYM8ah6yISgYcFavKctjIsZo8Qy7fxTS/vMmjpacWVytdIuymyH4lwTAEruMR+Z2G1qxuSyfwi2S7tkYKvFOhrfLS0227/FSMg+46O0HRUUOpM2XOV6JDY6TphJuZ+wxjo4ICIFT8lzkZXzHuGcfJh3xKJVOdZi5EoqEI7139IVLPl8x5fBcCRsrAgoJ4nnMwQ_1_4833307872",
    "SPC_SC_MAIN_SHOP_SA_UD": "0",
    "SPC_STK": "Sz3/55mmetvJ+VdmrVHJymdUdqo3iUSijc+tqjB5ScAKdBCSKIPfjRKFYwwZkI+MM6WS2Dn//4Jm8JjGMCPHm0+IgHnrt89c9PIbi9e4PafmX/CN3PUFfkgJ5uZ8t4hiO9a/Bs/4rjyH31t+MIFq6ahcBxlMP2sHIqjgKYAvOWhu0EpZMwfi7ysCMkVsoNbF+5Zw+TT+TIFGgRvhE/pAUjV/99pHnD/xvo92/ObOC+goIYKktt/ckFHNM7N570nhVNbY0sBBesBH6jVbtccKYo59lqYN00jHb774xOTtWsP5OjXIyKRG++U7nzEK86JanWqL2kZWvq8LwWHi4+CNGvQFf0O7tKhluiYC6w27sZwxI9mubWN8AOM8id+vkifO/rAPVqT07q3WpwNEXxPBxiHYaKK94brYohpJAwXZ7B2ulKHPLRGl5WFGqgww+k5d6COpRzPop0lVafRY3eIiAW+YpcCgEHDdhygJ+aLz29E=",
    "_sapid": "09b27dbdcca955d40cefb1bf30ae3fc2b1df3b2db609175d257e995f",
    "csrftoken": "RZVVbtWbsSSy0Nx73Z2BrA5vyjZJJLKS",
    "SPC_SEC_SI": "v1-Ungyang5YW1SMEpLY2FzcAfyJktwUZSqu1HPb1K7V6IKzvOgdyRM0KfEALuPYFsr/seQBs9OPmUrvLv+zXqAr3IKtID6stCls+ah95zgEaM=",
    "SPC_SI": "aavEagAAAABETlI2NGdSdt0IogEAAAAAOVJ6YzFiUlg=",
    "SPC_CDS_CHAT": "99a0814b-7cfc-48f0-aad0-8c349b09898b",
    "AC_CERT_D": "gqRjZGVrxHeFomtpuDE0MjUxOmNhcHRjaGFfY29va2llX2tleaJrdtEAAqRhbGdv0gAAAGSjZGVrwKJjdMRAAAAADGwl7dJF/SbJKL341oEJflWzNSQXdheVEX19MTNYOhLoa8WxYWzVFxowNBFlHR88Zx5e9diMU0FYCSU8L6pjaXBoZXJ0ZXh0xQNCAAAADNgNs+1uSxhtSdgcG5/7zsaOeVJ2J68OrGj/F50brJhH+kPFiqOGs+H+zCtXE/EQFgdYF1H4dSJiGPdK0tqnwYnm7tCSkZwN0rlvOa0xYTrHEKCEsTuSAF70WhOvAmOHx2vBq51+cP1l266upy5rppyBHlGkSH02Fnjk7b3op+D2DymSov1GsBeRbNs4kszdlPlzI20IhtuZxsDBkGyZGwcUVgVXyJodXc4uhnw7LovLTP1gegBw37NkboSEN8ihib3/uioCB43er3Ukv+9JaniPI4hQTTPztDDmMCslJ+EHP9oX7aRaeZRqyQBoLEe547KUy7dYTuBGoZolsOwq4YhHtsBvLw3wk9rD3Wk0LSBF7er2Eo8nDkR6sD39goh9oqL8bnga2raZP/94DM1XFwHyymvqedUno52SfEJDWAsF43ZskF/pUeaWNj1QreGPep5/KQVl/8eETzHvEqyoPM7nu7A5fbmjjroGU7X4MTcT6dPQgO6l5nfJYJmL0aURGvaxrWh4BhfOYNpqqQsogB+n9p4jaCVtSBVo/8kzZ9Xh7d3aYaQXXgCKf7b0O0HyZ8xXUBacucYtRk5yFnORCGQjL4qeE2QcJgZu2kqQsKRiUPyK6YWpoBgTYJsw7KA1EMM8lL5d9WjlpHESUV42BYpSjdCH0QSXyp31v1jdYid3XiE0bgOfllyVYwZazE+CgGwxoo78EO64V8omVp2mqWq1VmNK2dH6QqZRDAACDavfUajo0htakriwnH/bJ5eCTsDD0xzuX5b3JVl6BytuPNILMm+oqYI3n6QPEZEXamth1NO7NiMsQf+bg8Zm3VFa7PMppFvb5b+ITuSFEqjJ+Nb+b5cS06VneqlfI3HQ4tU1dhwA2MEB9M24UwD4s52GWPDfMgGw+YFZunhbvwzWKkx0wfADB9OMWG2MyrTSAnQrtIO3jKKaHifUx9TcFpGxna3moTcsNpwCEx1tqtH2moovohJauLExetBmd8EFtsdNr84qqhNrwJlyN7+XzAoSczvgikd0uErzAkSML0l8ghvnJCxO8ZqIs+/taCAoHvRays+OswNC3wBEDQf6kQdVgXNBHOlNR/yZUpEvJAbm",
    "sense_sa_r": "s",
    "shopee_webUnique_ccd": "ibxiS%2FskU%2BalDCGC05QyMA%3D%3D%7CqvwwmVDfENDHZ7yoMdkTHkTyAGUqtukcme68wsnmuOHkeO2Djq%2B%2BY1WCi8I6mvAtGuUPYuJprA33NQ%3D%3D%7C3LdCTMZ3dWqX4KTh%7C08%7C3",
    "ds": "0332e070180795f7882a59a3aeb3f2b4",
    "_ga_SW6D8G0HXK": "GS2.1.s1794206350$o161$g1$t1794206393$j17$l1$h66479537"
}


def main():
    url = f"{BASE_URL}{ENDPOINT}"

    params = {
        "shop_id": SHOP_ID,
        "offset": OFFSET,
        "limit": LIMIT,
        "country": COUNTRY,
        "sort_type": SORT_TYPE,
        "upload_s3": UPLOAD_S3,
    }

    headers = {
        "Authorization": f"Bearer {AUTH_TOKEN}",
        "Content-Type": "application/json",
    }

    # 接口的 cookies 是单个 Body 参数，直接接收整个请求体（不要再包一层 "cookies" 键）
    body = COOKIES

    resp = requests.post(
        url,
        params=params,
        headers=headers,
        json=body,
        timeout=60,
    )

    print("HTTP", resp.status_code)
    try:
        print(json.dumps(resp.json(), ensure_ascii=False, indent=2))
    except Exception:
        print(resp.text)


if __name__ == "__main__":
    main()


