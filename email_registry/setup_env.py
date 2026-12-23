"""第一次运行，生成配置文件。只依赖 Python 标准库。"""
import base64
import getpass
import json
from pathlib import Path
import secrets

target = Path(__file__).with_name(".env")
if target.exists():
    raise SystemExit(".env 已存在，保留现有加密密钥，请直接编辑该文件。")
host = input("数据库地址，Docker 部署直接回车 [tasks-postgres]：").strip() or "tasks-postgres"
password = getpass.getpass("请输入 taskapp 的数据库密码：")
if not password:
    raise SystemExit("密码不能为空")
values = {"DB_HOST": host, "DB_PORT": "5432", "DB_NAME": "tasks", "DB_USER": "taskapp",
          "DB_PASSWORD": password, "API_KEY": secrets.token_urlsafe(32),
          "FERNET_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()}
with target.open("x", encoding="utf-8") as file:
    for name, value in values.items():
        file.write(f"{name}={json.dumps(value, ensure_ascii=False)}\n")
target.chmod(0o600)
print("已生成 .env。API_KEY 在文件中，FERNET_KEY 请随数据库一起备份。")
