"""业务程序的最小调用示例，不在本服务中处理验证码。"""
import os
import requests
from dotenv import load_dotenv

load_dotenv()
base = os.getenv("API_URL", "http://192.168.51.50:8000")
headers = {"X-API-Key": os.environ["API_KEY"]}


def call(method, path, body=None):
    response = requests.request(method, base + path, headers=headers, json=body, timeout=60)
    response.raise_for_status()
    return response.json()


if __name__ == "__main__":
    platform = "shopee"
    email = call("POST", f"/emails/claim?platform={platform}")
    print("已领取", email["id"], email["email"], "状态", email["status"])
    # email 中包含 password、client_id、refresh_token，交给你的业务程序读取邮件。
    # 这里不打印密码和令牌，也不把验证码存入数据库。
    action = input("项目已使用成功输入 1，仅归还输入 0，标记不可用输入 2，其他保持正在用：").strip()
    if action in ("0", "1", "2"):
        body = {"status": 2 if action == "2" else 0}
        if action == "1":
            body.update(platform=platform, used=1)
        result = call("PATCH", f"/emails/{email['id']}", body)
        print("当前状态", result["status"], result["status_name"])
