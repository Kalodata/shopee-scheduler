"""
从 shopee:available_cookies 中迁移 domain=seller.shopee.co.id 的账号到 shopee:new_test2，
迁移后从源 hash 删除。
"""
import json
import redis

rds = redis.Redis(
    host="r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com",
    port=6379, db=0,
    password="r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^",
    decode_responses=True,
)

SRC_KEY = "shopee:available_cookies"
DST_KEY = "shopee:new_test2"

data = rds.hgetall(SRC_KEY)
print(f"源 {SRC_KEY} 共 {len(data)} 个账号")

moved = 0
for field, raw in data.items():
    try:
        obj = json.loads(raw)
    except Exception:
        continue

    phone = obj.get("phone", field)
    pipe = rds.pipeline(transaction=True)
    pipe.hset(DST_KEY, phone, raw)
    pipe.hdel(SRC_KEY, field)
    pipe.execute()
    moved += 1
    print(f"  迁移: {field} -> {DST_KEY}:{phone}")

print(f"\n完成，共迁移 {moved} 个账号")
print(f"目标 {DST_KEY} 现有 {rds.hlen(DST_KEY)} 个账号")
