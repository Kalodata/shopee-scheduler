#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
查询 shopee:test 里某个账号的完整 cookies

用法：
  python get_account_cookie.py 13666642887
  python get_account_cookie.py            # 不带参数则交互式输入手机号
"""
import json
import sys

import redis

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

# ====== Redis 配置（与 account_pool_app.py 一致） ======
ACCOUNT_KEY = "shopee:test"
rds = redis.Redis(
    host="r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com",
    port=6379,
    db=0,
    password="r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^",
    decode_responses=True,
)


def main():
    if len(sys.argv) >= 2:
        phone = sys.argv[1].strip()
    else:
        phone = input("请输入手机号: ").strip()

    if not phone:
        print("手机号不能为空")
        return

    raw = rds.hget(ACCOUNT_KEY, phone)
    if raw is None:
        print(f"账号 {phone} 不存在于 {ACCOUNT_KEY}")
        return

    obj = json.loads(raw)

    print("=" * 60)
    print(f"手机号   : {phone}")
    print(f"domain   : {obj.get('domain')}")
    print(f"verifyed : {obj.get('verifyed')}")
    print("=" * 60)
    print("完整 cookies：")
    print(json.dumps(obj.get("cookies", {}), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
