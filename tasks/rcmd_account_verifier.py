"""
rcmd_account_verifier.py — rcmd_items 账号验证码预处理（DrissionPage 自动化）

用浏览器导航到店铺页触发 rcmd_items，如果出验证码则在浏览器内拖动滑块过验证码。
验证通过后从浏览器 cookies 提取 AC_CERT_D 写回 Redis。
支持 type=5(模型)、type=10(phash)、type=11(飞书通知)。

Redis 状态（写入 ACCOUNT_KEY hash）:
  rcmd_verified       : true / false
  rcmd_verified_at    : ISO 时间戳
  rcmd_captcha_error  : 最近失败原因
  cookie.AC_CERT_D    : 验证码凭证

生命周期: 30 分钟，过期重新过验证码。

用法:
  python rcmd_account_verifier.py           # 单次扫描
  python rcmd_account_verifier.py --loop    # 守护模式
"""
import base64
import hashlib
import io
import json
import math
import os
import random
import shutil
import sys
import time
import traceback
from datetime import datetime, timezone, timedelta
from pathlib import Path

import imagehash
import redis
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from PIL import Image
from loguru import logger

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from DrissionPage import ChromiumOptions, ChromiumPage

logger.remove()
logger.add(
    lambda msg: print(msg, end=""),
    format="<green>{time:HH:mm:ss.SSS}</green> | <level>{level:<8}</level> | {message}",
    colorize=True,
)
LOG_DIR = Path(__file__).resolve().parent / "logs"
LOG_DIR.mkdir(exist_ok=True)
logger.add(str(LOG_DIR / "rcmd_verifier_{time:YYYY-MM-DD}.log"), level="DEBUG",
           rotation="50 MB", encoding="utf-8", enqueue=True, diagnose=False)

# ============ 配置 ============

ACCOUNT_KEY = "shopee:cookies_task:ID2_WEB"
COUNTRY = "ID"
DOMAIN = "shopee.co.id"
VERIFY_TTL = 30 * 60
SCAN_INTERVAL = 5 * 60
PROBE_SHOP_ID = 62772976
PORT = 9334

REDIS_KEY = "xiapibuy:captcha_track_old"
REDIS_KEY_TYPE11 = "xiapibuy:captcha_track"

FEISHU_WEBHOOK = "https://open.feishu.cn/open-apis/bot/v2/hook/6dc9f41a-6d36-4c35-b87f-0b14db07a875"

rds = redis.Redis(
    host="r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com",
    port=6379, db=0,
    password="r-bp16m1jqrpnx9i4rl9:r)7iqj0XuM)3&FaXv3t^",
    decode_responses=True, socket_timeout=10, socket_connect_timeout=10,
)

# ============ 模型懒加载 ============

_predictor = None


def get_predictor():
    global _predictor
    if _predictor is None:
        from Module_Frist import ShopeePredictor
        model_path = str(Path(__file__).resolve().parent.parent / "captcha" / "models" / "type5" / "model.pt")
        _predictor = ShopeePredictor(model_path)
        logger.info(f"模型已加载: {model_path}")
    return _predictor


# ============ 验证码解密 ============

def decrypt_captcha(encrypted_base64):
    password = b"dRgUkXp2r5u8x/A?D(G+KbPeShVmYq3t"
    raw = base64.b64decode(encrypted_base64)
    if raw[:8] != b'Salted__':
        raise ValueError("缺少 Salted__ 头")
    salt = raw[8:16]
    d = d_i = b''
    while len(d) < 48:
        d_i = hashlib.md5(d_i + password + salt).digest()
        d += d_i
    key, iv = d[:32], d[32:48]
    plain = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(raw[16:]), 16)
    data = json.loads(plain)["data"]
    return {
        "captcha_type": int(data["captcha_type"]),
        "args": data["captcha_body"].get("args", []),
        "bg_img": data["captcha_body"].get("bg_img", ""),
        "puzzle_img": data["captcha_body"].get("puzzle_img", ""),
    }


# ============ phash 匹配 ============

def calc_phash(base64_img):
    try:
        if "," in base64_img:
            base64_img = base64_img.split(",")[1]
        img = Image.open(io.BytesIO(base64.b64decode(base64_img))).convert('RGB')
        return str(imagehash.phash(img))
    except Exception:
        return None


def find_similar_hash(new_hash, redis_key=REDIS_KEY, threshold=5):
    new_obj = imagehash.hex_to_hash(new_hash)
    for old_hash in rds.hkeys(redis_key):
        try:
            if imagehash.hex_to_hash(old_hash) - new_obj <= threshold:
                return old_hash
        except Exception:
            continue
    return None


def calc_distance(track):
    down = up = None
    for p in track.get('track', []):
        if p['type'] == 'down': down = p
        elif p['type'] == 'up': up = p
    return (up['x'] - down['x']) if down and up else 0


# ============ 滑块拖动 ============

def drag_slider(page, distance):
    slider = page.ele('.xMRbvB', timeout=5)
    if not slider:
        raise ValueError("未找到滑块元素")
    n = random.randint(3, 5)
    power = random.uniform(2.0, 3.5)
    overshoot = random.uniform(1.0, 2.5) if random.random() < 0.35 else 0
    target = distance + overshoot
    page.actions.move_to(slider).hold()
    cur_x = cur_y = 0.0
    for i in range(n):
        t = (i + 1) / n
        x = (1 - (1 - t) ** power) * target + random.uniform(-0.8, 0.8)
        y = random.uniform(-1.5, 1.5) * t + random.uniform(-0.6, 0.6)
        page.actions.move(x - cur_x, y - cur_y)
        cur_x, cur_y = x, y
    remain = distance - cur_x
    if abs(remain) > 0.2:
        page.actions.move(remain, random.gauss(0, 0.1))
    if overshoot > 0:
        page.actions.move(distance - cur_x - remain, random.uniform(-0.4, 0.4))
    page.actions.release()


# ============ 浏览器管理 ============

def delete_user_data(port):
    folder = Path(os.environ.get("LOCALAPPDATA", "")) / "Temp" / "DrissionPage" / f"userData_{port}"
    for attempt in range(5):
        try:
            if folder.exists():
                shutil.rmtree(folder)
            break
        except PermissionError:
            time.sleep(1.5)
        except Exception:
            break


def setup_browser(account):
    co = ChromiumOptions().set_address(f"127.0.0.1:{PORT}")
    page = ChromiumPage(addr_or_opts=co)
    cookie_list = [
        {"name": "language", "value": "en", "domain": f".{DOMAIN}", "path": "/"},
        {"name": "shopee_language", "value": "en", "domain": f".{DOMAIN}", "path": "/"},
    ]
    for name, value in account["cookie"].items():
        cookie_list.append({"name": name, "value": str(value), "domain": f".{DOMAIN}", "path": "/"})
    page.set.cookies(cookie_list)
    return page


# ============ Redis 更新 ============

def _now_str():
    return datetime.now(timezone(timedelta(hours=8))).isoformat()


def update_account(email, account, **fields):
    account.update(fields)
    rds.hset(ACCOUNT_KEY, email, json.dumps(account, ensure_ascii=False))


def is_verified_valid(account):
    if account.get("rcmd_verified") != True:
        return False
    at = account.get("rcmd_verified_at")
    if not at:
        return False
    try:
        ts = datetime.fromisoformat(at)
        return (datetime.now(timezone(timedelta(hours=8))) - ts).total_seconds() < VERIFY_TTL
    except Exception:
        return False


def feishu_alert(msg):
    try:
        import httpx
        httpx.post(FEISHU_WEBHOOK, json={
            "msg_type": "text",
            "content": {"text": f'<at user_id="ou_ae4ab09893560016dd58ee3ffbedf5b5">Rolins</at>\n{msg}'}
        }, timeout=10)
    except Exception:
        pass


# ============ 单账号验证流程 ============

def verify_account(email, account):
    """导航到店铺页 → 检查是否出验证码 → 过验证码 → 更新 Redis。返回 True/False。"""
    cookies = account["cookie"]
    page = setup_browser(account)

    page.listen.start(["rcmd_items", "anti_fraud/captcha/generate"])

    shop_url = f"https://{DOMAIN}/shop/{PROBE_SHOP_ID}?page=0&sortBy=pop&tab=product"
    logger.info(f"[{email}] 导航到 {shop_url}")
    page.get(shop_url)
    page.wait.doc_loaded(timeout=30)

    # 检查账号封禁
    if "verify/traffic/error" in page.url:
        logger.error(f"[{email}] 账号被封禁")
        page.listen.stop()
        try:
            page.quit()
        except Exception:
            pass
        update_account(email, account, rcmd_verified=False, rcmd_captcha_error="account_banned")
        return False

    # 等待 rcmd_items 或 captcha/generate
    captcha_tracking_id = None
    has_rcmd = False

    deadline = time.time() + 15
    while time.time() < deadline:
        packet = page.listen.wait(timeout=3)
        if not packet:
            continue
        if "captcha/generate" in packet.url:
            # 页面直接弹验证码
            captcha_tracking_id = "__page_captcha__"
            break
        if "rcmd_items" in packet.url:
            body = packet.response.body
            if isinstance(body, str):
                try:
                    body = json.loads(body)
                except Exception:
                    body = {}
            if isinstance(body, dict) and body.get("6"):
                captcha_tracking_id = body["6"].get("0", "")
            else:
                has_rcmd = True
            break

    page.listen.stop()

    # 无验证码 → 直接通过
    if has_rcmd and not captcha_tracking_id:
        logger.success(f"[{email}] 无验证码，直接通过")
        # 从浏览器读取最新 cookies
        browser_cookies = {c['name']: c['value'] for c in page.cookies(all_domains=True)
                          if c.get('domain', '').lstrip('.') == DOMAIN}
        cookies.update(browser_cookies)
        update_account(email, account, cookie=cookies, rcmd_verified=True, rcmd_verified_at=_now_str(), rcmd_captcha_error=None)
        try:
            page.quit()
        except Exception:
            pass
        return True

    # 有验证码 → 导航到验证码页面处理
    if captcha_tracking_id and captcha_tracking_id != "__page_captcha__":
        cap_url = (
            f"https://{DOMAIN}/verify/captcha?"
            f"anti_bot_tracking_id={captcha_tracking_id}"
            f"&app_key=Cart.PC&client_id=1"
            f"&next=https%3A%2F%2F{DOMAIN}%2Fverify%2Ftraffic"
            f"&redirect_type=2&scene=crawler_item&should_replace_history=true"
        )
        page.get(cap_url)

    # 监听 generate + verify_signature
    page.listen.start(["generate", "verify_signature"])
    solved = False
    start_time = time.time()

    while time.time() - start_time < 120:
        if "verify/traffic/error" in page.url:
            logger.error(f"[{email}] verify/traffic/error 账号封禁")
            break

        packet = page.listen.wait(timeout=5)
        if not packet:
            continue

        try:
            if "generate" in packet.url:
                body = packet.response.body
                if isinstance(body, str):
                    body = json.loads(body)
                encrypted_data = body.get("encrypted_data")
                cap = decrypt_captcha(encrypted_data)
                ctype = cap["captcha_type"]

                if ctype == 5:
                    pred = get_predictor().predict(cap["bg_img"], cap["puzzle_img"], cap["args"])
                    if pred is None:
                        logger.warning(f"[{email}] type5 模型识别失败")
                        continue
                    dist = int(round(pred)) if isinstance(pred, (int, float)) else int(round(pred.get("handle_distance", pred)))
                    logger.info(f"[{email}] type5 距离={dist}")
                    drag_slider(page, dist)

                elif ctype == 10:
                    img_hash = calc_phash(cap["bg_img"])
                    if not img_hash:
                        continue
                    matched = find_similar_hash(img_hash, REDIS_KEY, threshold=5)
                    if matched:
                        track = json.loads(rds.hget(REDIS_KEY, matched))
                        dist = calc_distance(track)
                        logger.info(f"[{email}] type10 命中 hash={matched} 距离={dist}")
                    else:
                        dist = 80
                        logger.warning(f"[{email}] type10 未命中，默认 80")
                    drag_slider(page, dist)

                elif ctype == 11:
                    feishu_alert(f"rcmd_verifier: 账号 {email} 遇到三代验证码(type11)")
                    logger.warning(f"[{email}] type11 不支持，跳过")
                    break

                else:
                    logger.warning(f"[{email}] 不支持的类型 type={ctype}")
                    break

            elif "verify_signature" in packet.url:
                logger.success(f"[{email}] 验证码通过 (verify_signature)")
                solved = True
                break

        except Exception:
            logger.warning(f"[{email}] 验证码处理异常: {traceback.format_exc()}")

    page.listen.stop()

    if solved:
        # 从浏览器读取最新 cookies（包含 AC_CERT_D）
        time.sleep(1)
        browser_cookies = {c['name']: c['value'] for c in page.cookies(all_domains=True)
                          if c.get('domain', '').lstrip('.') == DOMAIN}
        cookies.update(browser_cookies)
        ac_cert_d = cookies.get("AC_CERT_D", "")
        logger.success(f"[{email}] AC_CERT_D 长度={len(ac_cert_d)}")
        update_account(email, account, cookie=cookies, rcmd_verified=True, rcmd_verified_at=_now_str(), rcmd_captcha_error=None)
    else:
        update_account(email, account, rcmd_verified=False, rcmd_captcha_error="solve_failed")

    try:
        page.quit()
    except Exception:
        pass

    return solved


# ============ 扫描 ============

def scan_and_verify():
    total = 0
    already_valid = 0
    solved = 0
    no_captcha = 0
    failed = 0

    for email, raw in rds.hscan_iter(ACCOUNT_KEY, count=100):
        try:
            account = json.loads(raw)
        except Exception:
            continue
        if account.get("web_status") != "done":
            continue
        if not account.get("cookie"):
            continue

        total += 1

        if is_verified_valid(account):
            already_valid += 1
            continue

        logger.info(f"处理账号: {email}")
        result = verify_account(email, account)
        if result:
            solved += 1
        else:
            failed += 1

    logger.info(
        f"扫描完成: 总={total}  已有效={already_valid}  "
        f"本次通过={solved}  失败={failed}"
    )


# ============ 主入口 ============

def main():
    loop = "--loop" in sys.argv
    if loop:
        logger.info(f"守护模式，间隔 {SCAN_INTERVAL}s，有效期 {VERIFY_TTL // 60}min，浏览器端口 {PORT}")
        while True:
            try:
                scan_and_verify()
            except Exception:
                logger.error(traceback.format_exc())
            logger.info(f"等待 {SCAN_INTERVAL}s...")
            time.sleep(SCAN_INTERVAL)
    else:
        scan_and_verify()


if __name__ == "__main__":
    main()
