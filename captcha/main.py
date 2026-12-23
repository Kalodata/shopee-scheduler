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
from clients.proxy import extract_ipipgo_proxy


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
https://shopee.co.th/verify/captcha?anti_bot_tracking_id=gqRjZGVrxHSFomtptTE0MjUxOnRyYWNraW5nX2lkX2tleaJrdtEAAqRhbGdv0gAAAGSjZGVrwKJjdMRAAAAADEQIaecnC5IODcQkMoykmHc93aEsTI2bd-GELMnkLa_aUc2NgQ99A6DA0u5JHWQI_HIkXsgK8xgDWTmPPapjaXBoZXJ0ZXh0xQLcAAAADPtSlRbgidVImLlnDCKFlKUNMX7nSSnVOlxT5v-oNmdNOYQFQV2g9Pypqk5eW6sLpDlAOsvERiK2_U4pwxel_dssRBVwZ_ih3aMyrOLPMXs49WT4TjU7xsf6vNiTSJmRJHL8uWAIFd3ShOX5YIdSeAuqMKOx2FbHgzwa3yjb4yFLoz0RTzKC81thlEcfcXkypGXtYKRISgWV9_ss-wZ_H02_FQuZQ-6CihQPh2gDgS2z_HGhwQDHPTNuC24YqPW97z6JOPzYVuVENiFAMba97sYoBGPtaecj25CrBcw7dAOWYRMfdzuwkt1tL34wjEDo6HKvu6hrxbM6yF3CE80kFaDFTkkMzf1E0KjmjOlkXzKVslf2rW9Fpjx1uY0Sz_Axan47WQRfwXE0C3Qy4L62TqmZ0_AMvl6GTjQ_c3PWg5dHl2iQcnzGrzXI3obCkyYgBvU50AAa2LfQ1kEnjWRETHcmY0zgQqTa7w5-OBOebMBL00O7Q6CR9JG443WYA3iogXhc0ZgNgks-bQkORIug0aH9NnQjrfJbKsR5J9bb7QjGEE4dsNAtnGtipW-mmSPO0ZSW_z9TEBCTvHcxgWQHwdHJimZFSWnQwARtfyVuJtqBxtJzJk8jvPvDif4y45yyP0IJKnWCqIPCmFq4GID2T11KOHwdooWXr1Ixd3rSsFXxORPqdPUrJB1qnJWYmBwvBr4kn_LDax5yYjL53lDOKX5FgnCa3H1lEvPbym_fepVTQGrOg7jLglkIo_aaGRJq4jkZFrJa0cH5Ef0HdShxXNizu2ev1rYQs-L0kFH_UNT_cdbYqPn2MFLKs0CH0GZHnQXqMmAb4nQtHndfR0ZYj9M8ut6F6TTSP6CbOM4epvBUJHkKa7FEnAUULVE463SpLv3zrcZbEO-Q5e3CQrlgq2w8XmpTBRu360p3FU378p0gYmMvEQjFeLI0mPcl_giUOIvP0T2oQWvG&app_key=Recommendation.PC&client_id=1&next=https%3A%2F%2Fshopee.co.th%2Fverify%2Ftraffic%3F%3Fclient_id%3D%26next%3Dhttps%253A%252F%252Fshopee.co.th%252F%26redirect_type%3D2%26should_replace_history%3Dtrue&redirect_type=2&scene=crawler_item&should_replace_history=true
"""

REGION = "th"                     # sg/my/id/th/vn/ph/cn
PROXY = "http://127.0.0.1:7890"                        # 留空时由 __main__ 按 REGION 自动提取 IPIPGO SOCKS5 代理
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
        PROXY or extract_ipipgo_proxy(REGION),
        COOKIES,
        sign_engine=SIGN_ENGINE,
        random_fingerprint=RANDOM_FINGERPRINT,
        exchange_certificate_after_verify=EXCHANGE_CERTIFICATE_AFTER_VERIFY,
        detail=DETAIL,
        allowed_types=ALLOWED_TYPES,
    )
