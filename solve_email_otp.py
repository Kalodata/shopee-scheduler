# -*- coding: utf-8 -*-
"""邮件验证场景验证码：Fraud.PC / email_otp_fraud_ivs_login

get_config → generate → 识别/轨迹 → verify_v2，返回 captcha_signature。
复用 solve_popup 的核心函数，只改业务参数。
"""
from solve_popup import solve_popup_captcha

POPUP_URL = "https://shopee.co.id/verify/captcha/popup?app_key=Fraud.PC&scene=email_otp_fraud_ivs_login"
PROXY = "http://127.0.0.1:7897"

# 从浏览器抓取的当前会话 cookies
COOKIES = {
    "REC7iLP4Q": "b7039345-f483-4ed6-ab70-62ae3d83a48b",
    "SPC_F": "lAsyaFUhbhb36nWPQFDE6zQ1UsWjQwRA",
    "language": "en",
    "_QPWSDCXHZQA": "6ff0ea87-c382-411b-dcd1-2675e2d66c33",
    "SPC_CLIENTID": "bEFzeWFGVWhiaGIzlzabjfhogpqphptr",
    "REC_T_ID": "bb6eb56a-dcdc-11f1-9364-4a963df3b8cc",
    "_sapid": "b9e6b2f6b829409cbcbb7ef43fa40cf2dc47fd382aab8756bd412d14",
    "csrftoken": "YMEZbm8Es1rBVFg4B6BEsGXavqFj6F23",
    "SPC_SI": "47KGagAAAABFeG55ZTdUcKQFOAwAAAAAdmZoV0Fkaks=",
    "SPC_SEC_SI": "v1-cnFNdmlwSzRITUdEVkZMb3Fbg8f/NgkTZgVxXIta0yhioPLuN1XtDTAqJJ+aL0wfb2P/zuD5wiFQxvXHT2ZhU/aC80rKGwbMccYo3ygAs14=",
    "SPC_U": "-",
    "SPC_EC": "-",
    "SPC_R_T_ID": "lEpAtxwrXPwzY/4fk6Rvn5K0p/YCB781QMv8MXALzQeNmc5VDFNhuyPk3bu2bS9kmfh+MH/TifReh75iDxlzMd/VgzuaBDzzGXFuyjyndPIjIXhEGX++qRBxTQnRoHwcLSUcGV8HuFunwmeapGlocFstp6t1P6DTvEZP/XzzYWw=",
    "SPC_R_T_IV": "Ym1GSWxkRzBGQ0ZVdUhsdw==",
    "SPC_T_ID": "lEpAtxwrXPwzY/4fk6Rvn5K0p/YCB781QMv8MXALzQeNmc5VDFNhuyPk3bu2bS9kmfh+MH/TifReh75iDxlzMd/VgzuaBDzzGXFuyjyndPIjIXhEGX++qRBxTQnRoHwcLSUcGV8HuFunwmeapGlocFstp6t1P6DTvEZP/XzzYWw=",
    "SPC_T_IV": "Ym1GSWxkRzBGQ0ZVdUhsdw==",
    "sense_sa_r": "s",
    "shopee_webUnique_ccd": "UdstxB64O5XcA9K9y2rXUw==|VhLm+pmdOr1/XKjJGCeQcauMLvnueNaNHrsPo5Pz6+KN10J4D27L2468FEvKtBjBCWCnn1vEILb/qKoElwRU|/uj3HReMgG3QUFB3|08|3",
    "ds": "a37fa9721ab25de1065036a52058b6c5",
}

if __name__ == "__main__":
    result = solve_popup_captcha(POPUP_URL, proxy=PROXY, cookies=COOKIES, max_retry=5)
    if result:
        print(f"\ncaptcha_signature ({len(result)} chars): {result[:60]}...")
    else:
        print("\n验证失败")
