"""配置和加密。实际密码放在 .env，代码里不写密码。"""
import os
from cryptography.fernet import Fernet
from dotenv import load_dotenv

load_dotenv()


def required(name):
    value = os.getenv(name, "")
    if not value or value.startswith("CHANGE_ME"):
        raise RuntimeError(f"请先在 .env 中配置 {name}")
    return value


API_KEY = required("API_KEY")
if len(API_KEY) < 24:
    raise RuntimeError("API_KEY 至少需要 24 个字符")
CIPHER = Fernet(required("FERNET_KEY").encode())
DB = dict(host=os.getenv("DB_HOST", "127.0.0.1"),
          port=int(os.getenv("DB_PORT", "5432")),
          user=os.getenv("DB_USER", "taskapp"), password=required("DB_PASSWORD"),
          dbname=os.getenv("DB_NAME", "tasks"))


def encrypt(value):
    return CIPHER.encrypt(value.encode()).decode()


def decrypt(value):
    return CIPHER.decrypt(value.encode()).decode()
