import base64
import hashlib
import pathlib
import json
import os
import secrets
from urllib.parse import urlparse, parse_qs

import requests as _req

# 外层加密口令（bundle 固定，trace 实锤）：generate 请求/响应都用它。
PASSPHRASE = "dRgUkXp2r5u8x/A?D(G+KbPeShVmYq3t"

_CONFIG_TYPE_PATH = pathlib.Path(__file__).resolve().parent / "core" / "data" / "config_type_current.bin"
CONFIG_TYPE = _CONFIG_TYPE_PATH.read_bytes().decode("ascii")

SAP_URL = "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/sign/sap"
SAP_HEADERS = {"accept": "*/*", "Authorization": "Bearer c9dd75e90df94919a91a5a6bf712c8c1", "Content-Type": "application/json"}

# 设备指纹（对齐真实浏览器请求）—— generate / verify_v2 均需携带，缺失会被风控拒绝。
_SZ_SDK_VERSION = "1.12.46"
_DEFAULT_SZ_FINGERPRINT = (
    "0PIReKSfLBhpUK081qovWw==|"
    "aulbUPuJ+H7Iim57q5rDc+fxuV+qjzbGyxJbE7xjjxmi74HNUhw7aUggBBMSqPgVBKtDqrnqnvF3EfU=|"
    "5v/267N/QNuZNnEh|08|3"
)


def _origin_of(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def _gen_sap(sign_url, method="GET", body="string"):
    resp = _req.post(SAP_URL, headers=SAP_HEADERS, json={"url": sign_url, "method": method, "body": body}, timeout=10)
    d = resp.json()["data"]
    return {"x-sap-ri": d["x-sap-ri"], "x-sap-sec": d["x-sap-sec"]}


def _evp(passphrase: bytes, salt: bytes, klen=32, ilen=16):
    d, out = b"", b""
    while len(out) < klen + ilen:
        d = hashlib.md5(d + passphrase + salt).digest()
        out += d
    return out[:klen], out[klen:klen + ilen]


def cryptojs_encrypt(plaintext: str, passphrase: bytes = b"dRgUkXp2r5u8x/A?D(G+KbPeShVmYq3t") -> str:
    from Crypto.Cipher import AES
    salt = os.urandom(8)
    key, iv = _evp(passphrase, salt)
    pt = plaintext.encode()
    pad = 16 - len(pt) % 16
    pt += bytes([pad]) * pad
    ct = AES.new(key, AES.MODE_CBC, iv).encrypt(pt)
    return base64.b64encode(b"Salted__" + salt + ct).decode()


def decrypt_cryptojs(b64: str, passphrase: str = PASSPHRASE) -> str:
    from Crypto.Cipher import AES
    raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
    if raw[:8] != b"Salted__":
        return raw.decode("utf-8", "replace")
    salt, ct = raw[8:16], raw[16:]
    d, prev = b"", b""
    p = passphrase.encode() if isinstance(passphrase, str) else passphrase
    while len(d) < 48:
        prev = hashlib.md5(prev + p + salt).digest()
        d += prev
    pt = AES.new(d[:32], AES.MODE_CBC, d[32:48]).decrypt(ct)
    pad = pt[-1]
    return (pt[:-pad] if 1 <= pad <= 16 and pt.endswith(bytes([pad]) * pad) else pt).decode("utf-8", "replace")


def build_generate_body(url: str) -> tuple[str, dict]:
    q = parse_qs(urlparse(url).query)

    def one(k):
        v = q.get(k)
        if not v:
            raise ValueError(f"URL query 缺少 {k}（generate 需要它）")
        return v[0]

    plain = {
        "app_key": one("app_key"),
        "scene": one("scene"),
        "image_version": 0,
        "captcha_extra_info": {"tracking_id": one("anti_bot_tracking_id")},
        "config_type": CONFIG_TYPE,
    }
    enc = cryptojs_encrypt(json.dumps(plain, separators=(",", ":")))
    return json.dumps({"encrypted_data": enc}, separators=(",", ":")), plain


def fetch_generate(page_url: str, session=None, proxy: str = "", sz_fingerprint: str = None) -> tuple[dict, str]:
    """POST generate，返回 (data_dict, raw_response_text)。

    data_dict = 解密后的 data（captcha_id, captcha_type, captcha_body, ...）。
    raw_response_text = 原始响应文本（后续 verify 需要用）。
    session 传入以与 verify_v2 共享 cookie。
    sz_fingerprint: 设备指纹，缺省用内置默认值。
    """
    origin = _origin_of(page_url)
    target_url = f"{origin}/api/v4/anti_fraud/captcha/generate"
    body, plain = build_generate_body(page_url)
    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "x-sz-sdk-version": _SZ_SDK_VERSION,
        "af-ac-enc-dat": secrets.token_hex(8),
        "af-ac-enc-sz-token": sz_fingerprint or _DEFAULT_SZ_FINGERPRINT,
    }
    headers.update(_gen_sap(target_url, method="POST", body=body))

    proxies = {"https": proxy, "http": proxy} if proxy else None
    kw = _session_kw()
    if session is None:
        import requests
        session = requests
    resp = session.post(target_url, headers=headers, data=body, proxies=proxies, **kw)

    raw_text = resp.text
    out = json.loads(raw_text)
    if out.get("error"):
        raise RuntimeError(f"generate error={out['error']}: {out}")
    data = json.loads(decrypt_cryptojs(out["encrypted_data"], PASSPHRASE))
    if data.get("error") not in (0, None):
        raise RuntimeError(f"generate 内层 error={data.get('error')}: {data}")
    return data["data"], raw_text


def _session_kw() -> dict:
    try:
        from curl_cffi.requests import Session  # noqa: F401
        return dict(verify=False, impersonate="chrome")
    except ImportError:
        return dict(verify=False)
