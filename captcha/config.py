"""验证码流程的集中配置：路径、资源、时间参数、站点表默认值。"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "protocol/data"

# ---- 识别资源：目录按代数区分，文件名固定；更新模型直接覆盖同名文件 ----
MODEL_DIR = BASE_DIR / "models"
TYPE5_YOLO_MODEL = MODEL_DIR / "type5" / "model.pt"
TYPE10_QUESTION_BANK = MODEL_DIR / "type10" / "question_bank_new.pkl"
TYPE10_RESNET_MODEL = MODEL_DIR / "type10" / "model.pth"
TYPE10_QUESTION_BANK_THRESHOLD = 0.5
TYPE11_MODEL = MODEL_DIR / "type11" / "type11.pt"
TYPE11_DEVICE = "cpu"
TYPE11_CPU_THREADS = 4

# ---- 时间与网络 ----
TIMEOUT = 25
BASE_LEAD_MS = 7000          # 验证码出现 → mousedown
PRESS_LEAD_MS = 1000         # generate 返回 → mousedown 的最小间隔
TLS_VERIFY = False           # 与原流程一致；部署时按需打开

# ---- 风控请求头：generate / verify 都必须带，缺了 verify 会被风控拒绝（error_code 31600029）----
# 与已验证项目 /Users/a1234/Downloads/captcha 的 _SZ_SDK_VERSION / _DEFAULT_SZ_FINGERPRINT 一致。
SZ_SDK_VERSION = os.getenv("SHOPEE_SZ_SDK_VERSION", "1.12.46")
SZ_FINGERPRINT = os.getenv(
    "SHOPEE_SZ_FINGERPRINT",
    "0PIReKSfLBhpUK081qovWw==|"
    "aulbUPuJ+H7Iim57q5rDc+fxuV+qjzbGyxJbE7xjjxmi74HNUhw7aUggBBMSqPgVBKtDqrnqnvF3EfU=|"
    "5v/267N/QNuZNnEh|08|3",
)

# ---- 默认行为 ----
RANDOM_FINGERPRINT = True
EXCHANGE_CERTIFICATE = True
SIGN_ENGINE = "pure"         # "pure" | "v8"

# ---- 历史轨迹库：type10 六参数 Redis 匹配路径 ----
REDIS_TRACK_HOST = os.getenv("SHOPEE_CAPTCHA_REDIS_HOST",
                             "r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com")
REDIS_TRACK_PORT = int(os.getenv("SHOPEE_CAPTCHA_REDIS_PORT", "6379"))
REDIS_TRACK_DB = int(os.getenv("SHOPEE_CAPTCHA_REDIS_DB", "0"))
REDIS_TRACK_PASSWORD = os.getenv("SHOPEE_CAPTCHA_REDIS_PASSWORD",
                                 "")
REDIS_TRACK_TIMEOUT = 5
REDIS_TRACK_KEY = "xiapibuy:captcha_track_old"
REDIS_TRACK_KEY_TYPE11 = "xiapibuy:captcha_track"

# ---- 页面 URL 拼装 ----
PAGE_PATH = "/verify/captcha"
NEXT_PATH = "/verify/traffic"
APP_KEY = "Search.PC"
SCENE = "crawler_item"
CLIENT_ID = "1"
REDIRECT_TYPE = "2"

# 已验证的 App popup UA；调用方传 device_profile 时优先保留调用方的 UA。
H5_USER_AGENT = ("Mozilla/5.0 (Linux; Android 14; Pixel 9 Pro) "
                 "AppleWebKit/537.36 (KHTML, like Gecko) "
                 "Chrome/156.0.0.0 Mobile Safari/537.36")

REGION_ORIGINS = {
    "sg": "https://shopee.sg",
    "my": "https://shopee.com.my",
    "id": "https://shopee.co.id",
    "br": "https://shopee.com.br",
    "th": "https://shopee.co.th",
    "vn": "https://shopee.vn",
    "ph": "https://shopee.ph",
    "tw": "https://shopee.tw",
    "cn": "https://shopee.cn",
}
