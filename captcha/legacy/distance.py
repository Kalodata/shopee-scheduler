# -*- coding: utf-8 -*-
"""距离识别 —— 对 bg 图算 phash，查 Redis 命中已知图，返回滑块需滑动距离(up.x - down.x)。

依赖：redis==5.2.1, imagehash, pillow
用法：
  from distance import get_distance
  dist = get_distance(bg_img_base64)   # 命中返回 px 距离；未命中返回 None
"""
import base64
import io
import json

import redis
import imagehash
from PIL import Image

REMOTE_HOST = "r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com"
REMOTE_PORT = 6379
REMOTE_DB = 0
REMOTE_PASSWORD = "r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^"

REDIS_KEY = "xiapibuy:captcha_track_old"          # 2代(type5/10)
REDIS_KEY_TYPE11 = "xiapibuy:captcha_track"        # type11

_redis = None


def _get_redis():
    global _redis
    if _redis is None:
        _redis = redis.Redis(host=REMOTE_HOST, port=REMOTE_PORT, db=REMOTE_DB,
                             password=REMOTE_PASSWORD, decode_responses=True,
                             socket_connect_timeout=8, protocol=2)
    return _redis


def calc_phash(base64_img):
    if "," in base64_img:
        base64_img = base64_img.split(",", 1)[1]
    img = Image.open(io.BytesIO(base64.b64decode(base64_img))).convert("RGB")
    return str(imagehash.phash(img))


def _find_similar(new_hash, key, threshold):
    r = _get_redis()
    new_obj = imagehash.hex_to_hash(new_hash)
    best, best_d = None, threshold + 1
    for old_hash in r.hkeys(key):
        try:
            d = imagehash.hex_to_hash(old_hash) - new_obj
            if d <= threshold and d < best_d:
                best, best_d = old_hash, d
        except Exception:
            continue
    return best, best_d


def _distance_of(track_data):
    pts = track_data.get("track", [])
    down = next((p for p in pts if p["type"] == "down"), None)
    up = next((p for p in reversed(pts) if p["type"] == "up"), None)
    if not down or not up:
        return None
    return up["x"] - down["x"]


def get_distance(bg_img_base64, captcha_type=None):
    """返回滑块需滑动距离(px)。按 captcha_type 查对应库，不跨库回退。"""
    h = calc_phash(bg_img_base64)
    r = _get_redis()
    captcha_type = 10 if captcha_type is None else int(captcha_type)
    if captcha_type == 11:
        search_keys = ((REDIS_KEY_TYPE11, 20),)
    else:
        search_keys = ((REDIS_KEY, 5),)
    for key, th in search_keys:
        found, dist_h = _find_similar(h, key, th)
        if found:
            td = json.loads(r.hget(key, found))
            dist = _distance_of(td)
            print(f"[distance] 命中 {key} hash={found}(dist={dist_h}) → 滑动距离 {dist}px")
            return dist
    print(f"[distance] 未命中（phash={h}，type={captcha_type}），库里没有这张图")
    return None


if __name__ == "__main__":
    pass