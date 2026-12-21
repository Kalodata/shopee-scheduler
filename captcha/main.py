"""验证码入口：在 IDE 里直接右击 Run 'main' 即可。

流程在 captcha.flow.solve；运行参数在文件底部 `# ===== 运行参数 =====` 区块改。
5/10运动算法按本次generate.args的5/6参数选择，不按PC/App猜测；签名器单独配置。
三代11独立使用二维目标和拖放协议，不读取args，不加载V8。
"""
import json
import sys
from pathlib import Path

# 兼容 IDE 直接运行（脚本目录是 captcha/）：先补项目根目录，再做包导入。
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from captcha import config
from captcha.flow import solve


def run(page_url, proxy="", cookies=None, *, sign_engine=None,
        random_fingerprint=None, exchange_certificate_after_verify=None,
        detail=False, max_retry=3, allowed_types=None):
    """执行完整流程；单张图失败会重新 generate 换图重试。参数语义见 captcha.flow.solve。"""
    result = {"ok": False, "stage": "generate", "error": "未执行"}
    for attempt in range(1, max_retry + 1):
        try:
            result = solve(
                page_url,
                proxy,
                cookies,
                sign_engine=sign_engine,
                random_fingerprint=random_fingerprint,
                exchange_certificate_after_verify=exchange_certificate_after_verify,
                detail=detail,
                allowed_types=allowed_types,
            )
        except RuntimeError as error:
            message = str(error)
            result = {"ok": False, "x": None, "stage": "generate", "error": message}
            print(f"[{attempt}/{max_retry}] {message}")
            if "31500000" in message:
                print("验证码 URL 已过期或已被使用，请换一条新的 anti_bot_tracking_id")
                return {"ok": False, "stage": "generate", "error": message}
            continue
        print(f"[{attempt}/{max_retry}]", json.dumps(result, ensure_ascii=False, default=str))
        if result.get("ok"):
            return result
        if result.get("stage") == "verify":
            # verify 已提交过；服务端会标记该 tid，之后同一 tid 的正确距离也过不了（实测）。
            # 只有未提交 verify（recognize/type 失败）才能换图重试。
            print("[!] verify 已提交但未通过（如 31600029）：该 tracking_id 已失效，"
                  "请换一条新的 URL，不要在同一 tid 上重试")
            return result
    return result


# ===== 运行参数：直接改这里 =====
# 完整验证码页面URL；每次运行换成新会话，验收用过的URL不会回写到这里。
PAGE_URL = """
https://shopee.com.br/verify/captcha?anti_bot_tracking_id=gqRjZGVrxHSFomtptTE0MjUxOnRyYWNraW5nX2lkX2tleaJrdtEAAqRhbGdv0gAAAGSjZGVrwKJjdMRAAAAADEQIaecnC5IODcQkMoykmHc93aEsTI2bd-GELMnkLa_aUc2NgQ99A6DA0u5JHWQI_HIkXsgK8xgDWTmPPapjaXBoZXJ0ZXh0xQL6AAAADNI9ayQQDnwJaTG0bDzUTtaSHr-Vgtx4U2lAsFFu_5-CtdeHBPXt8p0L6CqT3tbB6LSI3eaTgaeAJzL0O-Y4g5lFNl3cWy12eKslTp0thU50yJVdEfIW8B8Oue6H0FUl8xsXyhpdtzpZzhYpM64--eZqFMlr9fyL8UnDOGnu_M1PCe8p4rC3JIqQLGs82u01z1x19-skqzt-ctGqwHjkJUepLAZG9-7CWG2DB_w2Olsp7JCObdNjHfXVxSGo9WqIJ9X_4SQ1GVtNUMIbfur3f2dTJIeWmpKJa7zPodf3i8KdTURa8aKORu5Xe2R4QeQyKqker6EK1jTLzB1XktPpVC8mPQQkEpjRrL1pB_LuzMdUWhKhn1PomVek-xHjgEaewvlWOOeRWgagMTdyXXPUeYUQk0x2h7fgKSVJ0BPRxs3dJl5yyN9rvhel0i2f4Rs3w97UajRiogTuUOm8249b0yy6H17B2Y4G2Q4u0ZzDEaGlKshrmuasm4d-kkiiN5_iaoXptFcu1WBO9-aPaXwzeBV_1nEL3axUEneBV2zdAdsyjJnUxlywKQ5XyYAxQyONpfEVKCtW5-MOoFbB7vnoMMvUzmxmAuY_vxs3BdIQPF59mZMtY-Zjoov0bjvtHWKMoTKbPwq0bpJi3due9TDqrVAtQdTXVyuda2kVApe8fPSfrlCHL8MrqTOGVxjAQ5222vv2rlnEdpDmL6yK_fPGyUJuGGN-P_6jGnuQpPjT8wkAIuNGVcOopWbGBt5CGFwseItsHDE5uXt4q3iXTyI-5xnNpe6IF9F0AvLpeI02OxUdr-qerDtvOJY4gZTm9ihlq0lYFd6-jzi3RT-vkUOWL-ceeq_NCqGYVPpXSH2dT4PqqyLyAn0OOsx73kS5_N7-Pkcs3CRHkot2Catko9otP5GrLDwPc1O5sVsfGf3a9shS514KKLXnK7mHf09jz3fImvQKuTH5rIcTZYm557vhOmBGCe3Kb6QNjurCse2uOKsxuBasg2AF&app_key=Cart.PC&client_id=1&next=https%3A%2F%2Fshopee.com.br%2Fverify%2Ftraffic%3F%3Fclient_id%3D%26next%3Dhttps%253A%252F%252Fshopee.com.br%252F%26redirect_type%3D2%26should_replace_history%3Dtrue&redirect_type=2&scene=crawler_item&should_replace_history=true
"""

REGION = "br"                     # sg/my/id/th/vn/ph/cn
PROXY = ""                        # 直连（本机没挂梯子时用这个）；需要代理再填 "http://127.0.0.1:7890"
# crawler_item 场景的 anti_bot_tracking_id 绑定取到它的浏览器会话：
# 通常要把同一会话的 cookies 一起粘进来（与已验证项目 main.py 的 cookies 一致）。
COOKIES = {}
SIGN_ENGINE = config.SIGN_ENGINE  # "pure" | "v8"
RANDOM_FINGERPRINT = config.RANDOM_FINGERPRINT
EXCHANGE_CERTIFICATE_AFTER_VERIFY = None   # None=按默认；False=验证后不换证
DETAIL = False                             # True=打印完整中间结果，排查时打开
ALLOWED_TYPES = None                        # None=5/10/11；(11,)=只测三代，不提交其他题型
# ================================

if __name__ == "__main__":
    run(
        PAGE_URL,
        PROXY,
        COOKIES,
        sign_engine=SIGN_ENGINE,
        random_fingerprint=RANDOM_FINGERPRINT,
        exchange_certificate_after_verify=EXCHANGE_CERTIFICATE_AFTER_VERIFY,
        detail=DETAIL,
        allowed_types=ALLOWED_TYPES,
    )
