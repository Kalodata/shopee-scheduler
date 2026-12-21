#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
item_list_collector_algo_ID_direct.py — Shopee items/list 纯直连本地签名采集器（BR 站）

特点：
  1. 全程不用代理（采集直连、过码直连、S3上传直连），不读取/不绑定任何 IP 或 userid_bind
  2. 不调用线上 /items_list 签名接口：本地重构请求头并调用 SellerSapSession (2.35.1) + curl_cffi(chrome136)
  3. 有数据时直接调用线上 upload_shopee_product_details 接口上传 S3，格式与线上 /items_list 严格一致
  4. 独立账号池与独立任务队列键，避免与线上代理池冲突：
     - 账号池: shopee:cookies:BR_DIRECT_ITEM_LIST
     - 队列键: shopee:shop_queue_br_direct / shopee:shop_processing_br_direct / shopee:shop_timeout_br_direct
"""

import atexit
import json
import os
import random
import secrets
import signal
import sys
import threading
import time
import traceback
from pathlib import Path
from urllib.parse import unquote, urlencode

for _env_k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
    os.environ.pop(_env_k, None)

import httpx
import requests
from curl_cffi import requests as cf_requests
from loguru import logger
from requests.adapters import HTTPAdapter
from retry import retry

_VERIFY_ROOT = Path(__file__).resolve().parents[3]
if str(_VERIFY_ROOT) not in sys.path:
    sys.path.insert(0, str(_VERIFY_ROOT))

from account_pool_app import AccountPool, BANNED_KEY, rds
from captcha.miss_monitor import captcha_miss_scope

_CUR_DIR = str(Path(__file__).resolve().parent)
if _CUR_DIR not in sys.path:
    sys.path.insert(0, _CUR_DIR)
from _log_helper import (
    AcctRateTracker,
    brief_resp,
    decode_field1_reason,
    format_rate_tag,
    init_file_logger,
)

init_file_logger("IL_ID_online_cap", Path(__file__).resolve().parent)
_RATE_TRACKER = AcctRateTracker()

# ====== 内联 Shopee Seller SAP 2.35.1 签名器（零外部依赖）======
import base64 as _b64
import types as _types
import zlib as _zlib

_SPEC_ZLIB_B64 = "eNqtXNlSG0sS/ZUbepJjOpiuvZp5MrYAy3gH2/KEhxAgFiMk3JJYfMP/PidLYNSgLrKa+2ALpaqzcjm51CL93ZocnO5eDMrJyXjUWm3JFWVWRCtr3ZB2z/pHJ/utVZkrk+e5uPtg2j/C+AMx8Puuf4gnDmfj1urfrfWd94vD13c+VIet75y3VhVeL/LWqvhNz123Vr0oZPhz93w8mWLWq1vantW7/eH5cX9vMAWnyfH4vDP4tPnu/Wn5qqvN661c/ls5u/bmX28/7B98HE1/zi52xOcvvvj6cn37+YuN3uXVt/7e4dHJj+HZ9S9IsD8eTaZKtlb/a1Qmlc50kQkjM+HwNs8zr/EWH4hM4tX6TCiLD/BaYKDOM+MyU+BDl0l6zGOwzDFCZRgoDB6XeJUYDIaeiBZ/SAea+J61yn29ezI6me5Opv3pAGJokXmZOTxH44TOLM2Ht/Qv85hGYBqNIS5zhoRTLvOYUeCfAsHiVbtM01uZKQgKYaXGANIMz+cYA5FgTwGtIFmBDyGX85nHUEwpYQshZWYFXsBSeTyFp3MoZ0BTpDo0sPhMQkqtMxoC1UCA0YQgwUTmyGpkMhdMJQooYDJNk+cZVPDg5WA8iWEiMzbDMySWdVlBbMGF7E8KC5sp0htviYzhBTSHmKDSmFwFjxBrCAmCD84y5CgiYhKZaT/3BDnGZFASnhPeBo8J0pkGeFKMlCSbqsxBOJDd3GmYWwpyCF7JIFAQ40xGWmCszQpSGczmIJGSmOIzHZwvMV5AaciZEx4ISyL4DE7IM0tTYQShC5IpwgD+tDojFxIklAowlGGKgFWyLPQgR9B0pDtYe6APL3C/CPgjYMvgGPqQLAz8EEAgWm4zcBB466ERLAGDkNkIU2DrbmKBwE3T4nOVaRcQL7QIoSEcmdllhAuoRSALk1JEkeTkR7wCy+QHvOBRChggARagQMqhOoiQAB42ENKFEJIZtISBLAmIzwuyAf7B0DIEKqnkM/yfkzSwJkEOlijI/gAwjRcZKU/xqefxCeRJQ1AmSIJzTrIiiELgBz2BPxKRBCsQpBdnu+VsND05G+xejUskpMnpJKS3C7GyvfkDKc5YBIp30PaG+IWIBnhVuhA3xM5la1XnRQ7TamAWRLmyvfEVGdBYlRfazx8nIjIeFDSucAZ6g6jwOFKvwhQWCiIaQdQg/gxE6+B3KA2iWdkeH9Hj2hhVSOtuiKXASOV9obSz/paoQPQmN17nRt8QNy/wuJcF/OMQNSA6TASeCqHolCJkz4nlG2iEkDLQwAY1CxD3SU2vEVHQk4iHK9u9F0EjpJHcOHtLRHWAfRSs5GTQaBu6lyDmELwo8j/EznM8bnNkq1yb8PgaHicrWeXJUvKWWL4FEXlT5QicUFpO8fgaiAruLQqv7C3xIyYC/HPltQ7CfwbxEMSiMOQlRMCceP06uNgWmNvqG+K4S8TCaqsJVSD+wuyvyB0gK2utQ0Ebz6aDcnd70xBeRv0zpPgbIxtUn9Hs7NNwPJ2QIFlrMv/zv3+Hv1qrmP5sMD0eH+CZ7c4Zxg+uzsvAYLNdiuyv9Ysh5Bi0nz3DZweDw8/9YXhqbzje+0RuGM2Gw9/ZLT9R4Xe6yA/w6l62eWzk42IRhDe4Yql6sSiSpu1nf/3vr/UjtzvzLH76cfkoGAVXPlPhZxf5AcPjrTv5hGUxtLUKByWJW9B8g+kQV+FXLAqIgBhv3gmIRofD0NczJI07TLmKxx2BHDL+xMZvXo8U5IjxRipShHhcQor0GVtCRmwg84y/shmqWlfM/RnAErIR0ylCM9BHDMdchobn5j22zpz4QJ0Zl1wJXW0Ez6M2cCQZe1yOnuMWyoLcWBEF19HX3DSd10cxYXCUnBYkI1woP7zieloywgVFdfyOzVAxoEM18z3XiJqn8iVbwtpoKbWp4QDh/cp+fzhslyv4vD8bTm/n/dJ+lpEPn7UWpqiPnxA2H1LTpHQ8N12xjeDjnciM652C14pssVuRvL7WE2zOk2u9qo2Z0rg0f1OCen3n7+/oLk9GI3SX62t/FiMdUekz55TFPpPwF+8za9IjNeG+3aTRrGSe0GKnZ55oKuusJTPk5AlAunPA1FjX44Y0ftnuvP2cCh3DqQik/pApZCQv0Eqyn5oXXD0/UvptKj9fHyp1kXJ8GyArf2LmeDFmSC+5JEcWcUB9TAaUqF2slUVT4ZGsO3qJ8EJwkBE2B9qN+tbl8YBFa+e4/U/2rWFT45/sW2nVtNmsb13OEDW286L9D/atqCKdk2Z9a20j3Pn29LY1ZLtJOuxZbSvxfvP0tnWBY9gS4nIU0X6os57cD8n6bI92o7OT3CXc61trSjAF4EWzxrXGjGFfL86R2oybtr7SWswpldbi0S2s+yWi9yZ5xZ6eZf/k1sFibqXtw8my5jnemb5KFZjTaNBGarNGo8at1PZ9DS1Hg0ajNrN28if3GXf8UJ3Gfb6InExInf4rpoi+PoLJG2VyBBf1uCGGn5OBnjM0JkQecXO/4LW8vefNeoaanEUc15s1DRUjvgSfnUoX7Zu0Dfbe5mjvItnTor4vp7LUO0ovopZZRHs/nr7jRSWvV6RrHVmyH4DjtIlvCgYk0Y73Bs16h/pse8rPPDK+mO19qige9/j333/W7JNpOeif3ZwihlOcSnWdU8DqpBzsT+fXMfb6+6eX/fIA5PH5vMienoxIrGDvpc1rj7ZSSJllI8MBoL3nuMXBQZtFcF/fXxgNIe60nA3qn4L/rn8seeqwP5wMYpKNf7RrxBL3z2B6o3t4fnSCaiHav2ekigYLIUhTzTedl01wXg7Ow/nw3vV0MMGgo8F0Oriz3ed7syyqYXKjNOYopVkZDkZH0+OaSea8H1eLotzH1CKIjUapjqlOMIyAqxpwkxgMacC4OiBmSyTCkYvY8s6GmF4LZZbjNG5J8vW1e9SA1wwDxnTxsKKJ6CKs0Etx8agydRimeHz1B8Px2A1H380hQunFsCBCxqbu8ma1EY6PK/lwTqnmw8NxWZMOFy1YCGtYyoarBxxlK3FrpK/Lg6J+J3WjV+uBxaeU9YXhemrj+mElagDHjVEMjjKXOUNwq70hZUuXms2qSdHnOUt9dHIbH5arHxPTGV/UDKtNet08Yh+6IMJgGBp3wSlvskgTENHdlTEHFlIYjoRIsl0VaQ0qMPWmLsneq9XEVT/cC388zAAnViBUz0q7prZYV60MBThGQcbv2hq3xcKKvBKrWNJarRkG/BNOkEDkQjWKKu29YUGAwO45IFVFYS3L/5TG9xi9WsyYaNi6RcyYChhnSGOMWZKhHq2rFVMWxqmk+CRQHsbi0wOLHOegZ+pu85zjhUiSkZz0IyKj90o3iMU1VslD4WChsyJu95TfPaL6dmOduNZSew58hPVPxY9H3CfD5yAivFJS+GSO89NJrgEpCf6KxV9e1GbTammzXjy9RzCFckkaEwCGsaWYKASriNNh04wTgsIUIi1NUI7rP/BKlakrnGclXWL2tp1YcQXgnSc2tmSQD7zGNtfScbvy7lndpsN8tRDuEFZWC3MKe/ekmtILIxOzW7jFzes0hPIylT1dau7zzGp4ss/vSaeudVxufQPLXPEsY2UhHLd3ft+sCSvPomVNWlbaMkVI/EI9IfMb4ZVNSglYIpcf+WVOrwz7o6NZ/2gQ7zsLzjrpTleIQl/m8txcHRNxbeVgfNY/ia03lbOSU0vQDAv1ZKdIp5nrTcL1p/T1JvpFbRKTKm2ODZnJpZDGM5vH8iWnctF3IxTbIu94GxDVqNMuMaeQ8D+Z6zrJW+lQbB03SCnFynC83x/GQkwrtBOpIYaHlGjWDknpUutL+MoOq74YLXJWa0Q7f5K1OsmVLhLlDd9QYkeESl77zO42IsNd/UprMaewW4tqkND5wfXjJyjxHbrZ7CS6BNBCF00WJr7uvtL1l4TjkRe1QLofcb2NBhFHG8Uq1rxLIZ+qfDh8+tZmn4n9YpyJLTcu2rDrnYdt/gNhduqEebAeGbDEvtehXbJ8Vt2tj20yLpYv4v86kT91eFv8VofOUGxsTyX36ukLzbmv15aso9jLzusDZiBRiXteNdrdUmfvwVJnr2k+omXAUfKJLlXL9BNdar+nvKAi9QfNj51g6fIT09J0+vuWeRpGdXKWbC166muytZB2yz3W+Xc11ro/65SJRRAF3Ea0ifHePLm9ns/zjhFBdd4KX7C9vbrxuBEJqO8arhQvo4ey1ueNzPFgIfuVk9mr0P7Cz4w0Qxk7Ka80ndp53UgRstdVmiLkmtfMGKUstbXodXYVGatHiisZ6EON5IcPs94mq0teDEmSvdN+xr3zUrp0M27ErlYQYLoVnvNCEr5VVykkc8oTbxxROv3JOvGnkZ4JgPDTCY2u3dBVEcsOAFPkqmnDWOZpnqNrGF+j10vo8sVWk+Lce88pN5HVYO8XD+ehN13n7CxXZQw/RpFcEilWe0ugHL5++eBq+mXD7V+tpEvfn+19icOz7F8ug6ddWf9x2H72n/rFnHGCsynplbKNbglVjylkLlggo+A9TN0+lt449m2O3lUye2ed415C6L3mHkLXeI7C7FXMc0JKzk5f5a6atKLO23HPWSFFzll204XVLda+jFNKNTj+eR2r0xV3GeN5aAi/Z9NO22gVumbU4cOVxgvuXqK2qf1q+CGgRoWLkl0ntnMvrePcGHFe5s2ulVb3lJR3yYfyH2MttKg/ALx/CaXnOIjV0uQueZuhG91Jq9+tj+xNloq5NykLablBu8kygVMm7aoHlpm9KMy81qy7HvMfwkqNUity1uXJEKcXjIVjlbtyvHIWfsgqtd4oqT0rQwbTXKaev2uLNTeLPZWib7Xsv//+/fv/Q8mutg=="
SPEC = json.loads(_zlib.decompress(_b64.b64decode(_SPEC_ZLIB_B64)).decode('utf-8'))

_RH_CRYPTO_SRC = '"""Pure-Python cryptographic primitives, hashes, FlatBuffer (FvP) builder/parser,\nand stream serializer/parser for Shopee Web Enhance SAP 2.35.1 (magic=20350001).\n\nDerived 100% from decompiled bundle hit_000175.js (mod_3038..mod_7791) and\nverified bit-for-bit across all 9 captured seller.shopee.co.id requests.\n"""\n\n\nimport os\nimport struct\nfrom typing import Any, Dict, List, Optional, Sequence, Tuple\n\nVERSION_MAGIC = 20350001\nVERSION_TAG = "d1e8c7af"\nFUO_FUP = 3\nFUO_FV0 = 1\nMAX_URL_LEN = 8192\nMAX_POST_BODY_LEN = 8192\n\nCUSTOM_B64_ALPHABET = "shopEeSHOPkrIJ45KL02/376BM+NQcdRntquvU1VW89XDFTACGYwxZabfgijlmyz"\n_CUSTOM_B64_INV = {ch: idx for idx, ch in enumerate(CUSTOM_B64_ALPHABET)}\n\nCONST32 = bytes([\n    53, 234, 49, 152, 173, 200, 84, 15,\n    231, 215, 68, 136, 208, 199, 140, 57,\n    59, 217, 252, 185, 220, 203, 36, 154,\n    126, 129, 13, 28, 36, 63, 227, 121,\n])\n\nRC4_INIT_STATE = [\n    41, 82, 74, 163, 214, 66, 204, 104, 1, 87, 212, 142, 77, 75, 15, 37,\n    80, 210, 235, 160, 247, 40, 232, 3, 198, 124, 219, 157, 20, 166, 192, 11,\n    229, 94, 236, 78, 88, 114, 253, 122, 61, 125, 138, 209, 105, 251, 139, 147,\n    165, 123, 244, 38, 26, 65, 100, 115, 151, 71, 218, 137, 140, 191, 85, 46,\n    190, 42, 81, 179, 22, 211, 56, 51, 92, 167, 93, 245, 184, 112, 116, 32,\n    144, 145, 111, 95, 33, 132, 84, 103, 199, 6, 195, 24, 18, 68, 158, 196,\n    19, 222, 48, 129, 16, 155, 53, 59, 186, 220, 153, 148, 187, 161, 130, 213,\n    72, 248, 73, 227, 45, 216, 205, 29, 101, 230, 5, 79, 23, 76, 91, 21,\n    156, 208, 223, 149, 243, 28, 201, 181, 9, 60, 13, 136, 135, 169, 90, 62,\n    241, 108, 159, 34, 168, 164, 98, 174, 133, 215, 221, 154, 49, 7, 143, 55,\n    128, 225, 240, 183, 30, 12, 31, 126, 234, 200, 110, 182, 162, 70, 239, 206,\n    43, 170, 89, 120, 86, 58, 180, 25, 172, 173, 252, 121, 10, 83, 47, 217,\n    141, 231, 178, 197, 39, 113, 57, 226, 233, 238, 175, 188, 14, 69, 224, 67,\n    117, 246, 36, 99, 102, 27, 189, 44, 50, 17, 203, 2, 54, 35, 63, 177,\n    194, 134, 176, 249, 150, 118, 0, 107, 146, 171, 228, 96, 202, 64, 131, 4,\n    207, 254, 185, 242, 255, 250, 193, 106, 237, 8, 152, 52, 127, 97, 119, 109,\n]\n\n\ndef custom_b64_encode(data: bytes) -> str:\n    """Custom Base64 encoder matching mod_7724.ExU (16383-byte chunk compatible)."""\n    out: List[str] = []\n    n = len(data)\n    rem = n % 3\n    limit = n - rem\n    a = CUSTOM_B64_ALPHABET\n    for i in range(0, limit, 3):\n        v = ((data[i] << 16) & 0xFF0000) + ((data[i + 1] << 8) & 0xFF00) + (data[i + 2] & 0xFF)\n        out.append(a[(v >> 18) & 63] + a[(v >> 12) & 63] + a[(v >> 6) & 63] + a[v & 63])\n    if rem == 1:\n        v = data[-1]\n        out.append(a[v >> 2] + a[(v << 4) & 63] + "==")\n    elif rem == 2:\n        v = (data[-2] << 8) + data[-1]\n        out.append(a[v >> 10] + a[(v >> 4) & 63] + a[(v << 2) & 63] + "=")\n    return "".join(out)\n\n\ndef custom_b64_decode(text: str) -> bytes:\n    """Inverse of mod_7724.ExU."""\n    out = bytearray()\n    acc = 0\n    t = 0\n    for ch in text:\n        if ch == "=":\n            break\n        idx = _CUSTOM_B64_INV.get(ch, -1)\n        if idx >= 0:\n            acc = (64 * acc + idx) if (t % 4) else idx\n            old_t = t\n            t += 1\n            if old_t % 4:\n                out.append((acc >> ((-2 * t) & 6)) & 0xFF)\n    return bytes(out)\n\n\ndef _rotl32(v: int, r: int) -> int:\n    r &= 31\n    return ((v << r) | (v >> (32 - r))) & 0xFFFFFFFF if r else v & 0xFFFFFFFF\n\n\ndef _rotr32(v: int, r: int) -> int:\n    r &= 31\n    return ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF if r else v & 0xFFFFFFFF\n\n\ndef _rotl64(v: int, r: int) -> int:\n    r &= 63\n    return ((v << r) | (v >> (64 - r))) & 0xFFFFFFFFFFFFFFFF if r else v & 0xFFFFFFFFFFFFFFFF\n\n\ndef xxh32(data: bytes, seed: int = 0) -> int:\n    """Pure-Python XXH32 matching mod_4862.XXH."""\n    P1, P2, P3, P4, P5 = 2654435761, 2246822519, 3266489917, 668265263, 374761393\n    M = 0xFFFFFFFF\n    n = len(data)\n    p = 0\n    if n >= 16:\n        v1 = (seed + P1 + P2) & M\n        v2 = (seed + P2) & M\n        v3 = seed & M\n        v4 = (seed - P1) & M\n        while p <= n - 16:\n            v1 = (_rotl32((v1 + struct.unpack_from("<I", data, p)[0] * P2) & M, 13) * P1) & M\n            v2 = (_rotl32((v2 + struct.unpack_from("<I", data, p + 4)[0] * P2) & M, 13) * P1) & M\n            v3 = (_rotl32((v3 + struct.unpack_from("<I", data, p + 8)[0] * P2) & M, 13) * P1) & M\n            v4 = (_rotl32((v4 + struct.unpack_from("<I", data, p + 12)[0] * P2) & M, 13) * P1) & M\n            p += 16\n        h = (_rotl32(v1, 1) + _rotl32(v2, 7) + _rotl32(v3, 12) + _rotl32(v4, 18)) & M\n    else:\n        h = (seed + P5) & M\n    h = (h + n) & M\n    while p <= n - 4:\n        k = struct.unpack_from("<I", data, p)[0]\n        h = (_rotl32((h + k * P3) & M, 17) * P4) & M\n        p += 4\n    while p < n:\n        h = (_rotl32((h + data[p] * P5) & M, 11) * P1) & M\n        p += 1\n    h ^= h >> 15\n    h = (h * P2) & M\n    h ^= h >> 13\n    h = (h * P3) & M\n    h ^= h >> 16\n    return h\n\n\ndef xxh64(data: bytes, seed: int = 0) -> int:\n    """Pure-Python XXH64 matching mod_4920.Ex2 (seed=0 for Fvf.Ty3 POST body)."""\n    P1 = 11400714785074694791\n    P2 = 14029467366897019727\n    P3 = 1609587929392839161\n    P4 = 9650029242287828579\n    P5 = 2870177450012600261\n    M = 0xFFFFFFFFFFFFFFFF\n    n = len(data)\n    p = 0\n    if n >= 32:\n        v1 = (seed + P1 + P2) & M\n        v2 = (seed + P2) & M\n        v3 = seed & M\n        v4 = (seed - P1) & M\n        while p <= n - 32:\n            v1 = (_rotl64((v1 + struct.unpack_from("<Q", data, p)[0] * P2) & M, 31) * P1) & M\n            v2 = (_rotl64((v2 + struct.unpack_from("<Q", data, p + 8)[0] * P2) & M, 31) * P1) & M\n            v3 = (_rotl64((v3 + struct.unpack_from("<Q", data, p + 16)[0] * P2) & M, 31) * P1) & M\n            v4 = (_rotl64((v4 + struct.unpack_from("<Q", data, p + 24)[0] * P2) & M, 31) * P1) & M\n            p += 32\n        h = (_rotl64(v1, 1) + _rotl64(v2, 7) + _rotl64(v3, 12) + _rotl64(v4, 18)) & M\n        for vv in (v1, v2, v3, v4):\n            k = (_rotl64((vv * P2) & M, 31) * P1) & M\n            h = (((h ^ k) * P1) + P4) & M\n    else:\n        h = (seed + P5) & M\n    h = (h + n) & M\n    while p <= n - 8:\n        k = struct.unpack_from("<Q", data, p)[0]\n        k = (_rotl64((k * P2) & M, 31) * P1) & M\n        h = (((_rotl64(h ^ k, 27) * P1) + P4)) & M\n        p += 8\n    if p + 4 <= n:\n        k = struct.unpack_from("<I", data, p)[0]\n        h = (((_rotl64(h ^ ((k * P1) & M), 23) * P2) + P3)) & M\n        p += 4\n    while p < n:\n        h = (_rotl64(h ^ ((data[p] * P5) & M), 11) * P1) & M\n        p += 1\n    h ^= h >> 33\n    h = (h * P2) & M\n    h ^= h >> 29\n    h = (h * P3) & M\n    h ^= h >> 32\n    return h\n\n\ndef adler32(data: bytes) -> int:\n    """Pure-Python Adler32 matching mod_5069."""\n    s1 = 1\n    s2 = 0\n    for b in data:\n        s1 = (s1 + b) % 65521\n        s2 = (s2 + s1) % 65521\n    return ((s2 << 16) | s1) & 0xFFFFFFFF\n\n\ndef chacha20_crypt(key32: bytes, nonce12: bytes, data: bytes, counter: int = 0) -> bytes:\n    """Pure-Python ChaCha20 matching mod_5158."""\n    assert len(key32) == 32 and len(nonce12) == 12\n    consts = [1634760805, 857760878, 2036477234, 1797285236]\n    kw = list(struct.unpack("<8I", key32))\n    nw = list(struct.unpack("<3I", nonce12))\n    out = bytearray(len(data))\n    for blk in range((len(data) + 63) // 64):\n        state = consts + kw + [(counter + blk) & 0xFFFFFFFF] + nw\n        w = list(state)\n        for _ in range(10):\n            for a, b, c, d in (\n                (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),\n                (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),\n            ):\n                w[a] = (w[a] + w[b]) & 0xFFFFFFFF\n                w[d] = _rotl32(w[d] ^ w[a], 16)\n                w[c] = (w[c] + w[d]) & 0xFFFFFFFF\n                w[b] = _rotl32(w[b] ^ w[c], 12)\n                w[a] = (w[a] + w[b]) & 0xFFFFFFFF\n                w[d] = _rotl32(w[d] ^ w[a], 8)\n                w[c] = (w[c] + w[d]) & 0xFFFFFFFF\n                w[b] = _rotl32(w[b] ^ w[c], 7)\n        ks = struct.pack("<16I", *((w[i] + state[i]) & 0xFFFFFFFF for i in range(16)))\n        off = blk * 64\n        for j in range(min(64, len(data) - off)):\n            out[off + j] = data[off + j] ^ ks[j]\n    return bytes(out)\n\n\ndef salsa20_crypt(key32: bytes, nonce8: bytes, data: bytes) -> bytes:\n    """Pure-Python Salsa20 matching mod_5198."""\n    assert len(key32) == 32 and len(nonce8) == 8\n    consts = [1634760805, 857760878, 2036477234, 1797285236]\n    kw = list(struct.unpack("<8I", key32))\n    nw = list(struct.unpack("<2I", nonce8))\n    out = bytearray(len(data))\n    for blk in range((len(data) + 63) // 64):\n        c0 = blk & 0xFFFFFFFF\n        c1 = (blk >> 32) & 0xFFFFFFFF\n        state = [\n            consts[0], kw[0], kw[1], kw[2], kw[3], consts[1], nw[0], nw[1],\n            c0, c1, consts[2], kw[4], kw[5], kw[6], kw[7], consts[3],\n        ]\n        w = list(state)\n        for _ in range(10):\n            w[4] ^= _rotl32((w[0] + w[12]) & 0xFFFFFFFF, 7)\n            w[8] ^= _rotl32((w[4] + w[0]) & 0xFFFFFFFF, 9)\n            w[12] ^= _rotl32((w[8] + w[4]) & 0xFFFFFFFF, 13)\n            w[0] ^= _rotl32((w[12] + w[8]) & 0xFFFFFFFF, 18)\n            w[9] ^= _rotl32((w[5] + w[1]) & 0xFFFFFFFF, 7)\n            w[13] ^= _rotl32((w[9] + w[5]) & 0xFFFFFFFF, 9)\n            w[1] ^= _rotl32((w[13] + w[9]) & 0xFFFFFFFF, 13)\n            w[5] ^= _rotl32((w[1] + w[13]) & 0xFFFFFFFF, 18)\n            w[14] ^= _rotl32((w[10] + w[6]) & 0xFFFFFFFF, 7)\n            w[2] ^= _rotl32((w[14] + w[10]) & 0xFFFFFFFF, 9)\n            w[6] ^= _rotl32((w[2] + w[14]) & 0xFFFFFFFF, 13)\n            w[10] ^= _rotl32((w[6] + w[2]) & 0xFFFFFFFF, 18)\n            w[3] ^= _rotl32((w[15] + w[11]) & 0xFFFFFFFF, 7)\n            w[7] ^= _rotl32((w[3] + w[15]) & 0xFFFFFFFF, 9)\n            w[11] ^= _rotl32((w[7] + w[3]) & 0xFFFFFFFF, 13)\n            w[15] ^= _rotl32((w[11] + w[7]) & 0xFFFFFFFF, 18)\n\n            w[1] ^= _rotl32((w[0] + w[3]) & 0xFFFFFFFF, 7)\n            w[2] ^= _rotl32((w[1] + w[0]) & 0xFFFFFFFF, 9)\n            w[3] ^= _rotl32((w[2] + w[1]) & 0xFFFFFFFF, 13)\n            w[0] ^= _rotl32((w[3] + w[2]) & 0xFFFFFFFF, 18)\n            w[6] ^= _rotl32((w[5] + w[4]) & 0xFFFFFFFF, 7)\n            w[7] ^= _rotl32((w[6] + w[5]) & 0xFFFFFFFF, 9)\n            w[4] ^= _rotl32((w[7] + w[6]) & 0xFFFFFFFF, 13)\n            w[5] ^= _rotl32((w[4] + w[7]) & 0xFFFFFFFF, 18)\n            w[11] ^= _rotl32((w[10] + w[9]) & 0xFFFFFFFF, 7)\n            w[8] ^= _rotl32((w[11] + w[10]) & 0xFFFFFFFF, 9)\n            w[9] ^= _rotl32((w[8] + w[11]) & 0xFFFFFFFF, 13)\n            w[10] ^= _rotl32((w[9] + w[8]) & 0xFFFFFFFF, 18)\n            w[12] ^= _rotl32((w[15] + w[14]) & 0xFFFFFFFF, 7)\n            w[13] ^= _rotl32((w[12] + w[15]) & 0xFFFFFFFF, 9)\n            w[14] ^= _rotl32((w[13] + w[12]) & 0xFFFFFFFF, 13)\n            w[15] ^= _rotl32((w[14] + w[13]) & 0xFFFFFFFF, 18)\n        ks = struct.pack("<16I", *((w[i] + state[i]) & 0xFFFFFFFF for i in range(16)))\n        off = blk * 64\n        for j in range(min(64, len(data) - off)):\n            out[off + j] = data[off + j] ^ ks[j]\n    return bytes(out)\n\n\ndef _rc6_key_schedule(key: bytes, rounds: int = 20) -> List[int]:\n    if len(key) % 4:\n        key += b"\\x00" * (4 - len(key) % 4)\n    L = list(struct.unpack(f"<{len(key) // 4}I", key))\n    r = 2 * rounds + 4\n    S = [0] * r\n    S[0] = 3084996963  # 0xB7E15163\n    for i in range(1, r):\n        S[i] = (S[i - 1] + 2654435769) & 0xFFFFFFFF\n    c = len(L)\n    v = c if r < c else 3 * r\n    A = B = i = j = 0\n    for _ in range(v):\n        S[i] = _rotl32((S[i] + A + B) & 0xFFFFFFFF, 3)\n        A = S[i]\n        L[j] = _rotl32((L[j] + A + B) & 0xFFFFFFFF, A + B)\n        B = L[j]\n        i = (i + 1) % r\n        j = (j + 1) % c\n    return S\n\n\ndef rc6_encrypt(key: bytes, data: bytes, rounds: int = 20) -> bytes:\n    """Pure-Python RC6 ECB zero-padded matching mod_5226."""\n    if len(data) % 16:\n        data += b"\\x00" * (16 - len(data) % 16)\n    S = _rc6_key_schedule(key, rounds)\n    out = bytearray(len(data))\n    for off in range(0, len(data), 16):\n        A, B, C, D = struct.unpack_from("<4I", data, off)\n        B = (B + S[0]) & 0xFFFFFFFF\n        D = (D + S[1]) & 0xFFFFFFFF\n        for i in range(1, rounds + 1):\n            t = _rotl32((B * ((2 * B + 1) & 0xFFFFFFFF)) & 0xFFFFFFFF, 5)\n            u = _rotl32((D * ((2 * D + 1) & 0xFFFFFFFF)) & 0xFFFFFFFF, 5)\n            A = (_rotl32(A ^ t, u) + S[2 * i]) & 0xFFFFFFFF\n            C = (_rotl32(C ^ u, t) + S[2 * i + 1]) & 0xFFFFFFFF\n            A, B, C, D = B, C, D, A\n        A = (A + S[2 * rounds + 2]) & 0xFFFFFFFF\n        C = (C + S[2 * rounds + 3]) & 0xFFFFFFFF\n        struct.pack_into("<4I", out, off, A, B, C, D)\n    return bytes(out)\n\n\ndef rc6_decrypt(key: bytes, data: bytes, rounds: int = 20) -> bytes:\n    assert len(data) % 16 == 0\n    S = _rc6_key_schedule(key, rounds)\n    out = bytearray(len(data))\n    for off in range(0, len(data), 16):\n        A, B, C, D = struct.unpack_from("<4I", data, off)\n        C = (C - S[2 * rounds + 3]) & 0xFFFFFFFF\n        A = (A - S[2 * rounds + 2]) & 0xFFFFFFFF\n        for i in range(rounds, 0, -1):\n            A, B, C, D = D, A, B, C\n            t = _rotl32((B * ((2 * B + 1) & 0xFFFFFFFF)) & 0xFFFFFFFF, 5)\n            u = _rotl32((D * ((2 * D + 1) & 0xFFFFFFFF)) & 0xFFFFFFFF, 5)\n            C = _rotr32((C - S[2 * i + 1]) & 0xFFFFFFFF, t) ^ u\n            A = _rotr32((A - S[2 * i]) & 0xFFFFFFFF, u) ^ t\n        D = (D - S[1]) & 0xFFFFFFFF\n        B = (B - S[0]) & 0xFFFFFFFF\n        struct.pack_into("<4I", out, off, A, B, C, D)\n    return bytes(out)\n\n\ndef mod_rc4_crypt(key: bytes, data: bytes) -> bytes:\n    """Modified RC4 stream cipher matching mod_5309."""\n    st = list(RC4_INIT_STATE)\n    i = 0\n    j = 0\n    klen = len(key)\n    out = bytearray(len(data))\n    for idx in range(len(data)):\n        i = (i + 1) % 256\n        j = (j + (st[i] ^ key[i % klen])) % 256\n        st[i], st[j] = st[j], st[i]\n        kidx = ((st[i] ^ key[j % klen]) + (st[j] ^ key[i % klen])) % 256\n        ks = st[kidx] ^ key[kidx % klen]\n        out[idx] = data[idx] ^ ks\n    return bytes(out)\n\n\ndef encode_varints(vals: Sequence[int]) -> bytes:\n    """LEB128 varint encoder matching VM helper jM."""\n    out = bytearray()\n    for n in vals:\n        n = int(n)\n        if n <= 0:\n            out.append(0)\n        else:\n            while n >= 128:\n                out.append((n & 0x7F) | 0x80)\n                n >>= 7\n            out.append(n)\n    return bytes(out)\n\n\ndef decode_varints(buf: bytes) -> List[int]:\n    vals: List[int] = []\n    i = 0\n    while i < len(buf):\n        val = 0\n        shift = 0\n        while True:\n            b = buf[i]\n            i += 1\n            val += (b & 0x7F) << shift\n            if not (b & 0x80):\n                break\n            shift += 7\n        vals.append(val)\n    return vals\n\n\ndef xor_key(data: bytes, key: bytes) -> bytes:\n    kl = len(key)\n    return bytes(b ^ key[i % kl] for i, b in enumerate(data))\n\n\ndef fg7_scalar(fg7: bytes, size: int) -> int:\n    """Exact port of Util.Fg7(buf, size) in mod_4312."""\n    if size == 1:\n        return fg7[0]\n    if size == 2:\n        return struct.unpack_from("<H", fg7, 0)[0]\n    if size == 4:\n        return struct.unpack_from("<I", fg7, 0)[0]\n    return 0\n\n\ndef build_fg7(ts: int, rand4: Optional[bytes] = None) -> bytes:\n    """Exact port of Fvz.TH4 Fg7 construction."""\n    r21 = bytearray(os.urandom(4) if rand4 is None else rand4)\n    assert len(r21) == 4\n    for i in range(4):\n        if r21[i] == 0:\n            r21[i] = 1 + i + (VERSION_MAGIC % 240)\n    ts_le = struct.pack("<I", ts & 0xFFFFFFFF)\n    fg7 = bytearray(8)\n    for i in range(4):\n        fg7[2 * i] = ts_le[i] ^ r21[i]\n        fg7[2 * i + 1] = r21[i]\n    return bytes(fg7)\n\n\ndef derive_cipher_keys(seed8: bytes, fg7: bytes) -> Dict[str, bytes]:\n    """Derive symmetric cipher keys & nonces from seed8 + CONST32 + fg7."""\n    assert len(seed8) == 8 and len(fg7) == 8\n    return {\n        "chacha_key": seed8 + CONST32[:16] + fg7,\n        "chacha_nonce": CONST32[16:28],\n        "salsa_key": fg7 + CONST32[16:32] + seed8,\n        "salsa_nonce": CONST32[:8],\n        "rc6_key": CONST32[16:32] + fg7 + seed8,\n        "rc4_key": CONST32[:16] + seed8 + fg7,\n    }\n\n\ndef build_x_sap_ri(ts: int, rand22: Optional[bytes] = None) -> bytes:\n    """Exact port of SignEntry.TLG (`x-sap-ri` 26 bytes)."""\n    ri = bytearray(26)\n    struct.pack_into("<I", ri, 0, ts & 0xFFFFFFFF)\n    r22 = os.urandom(22) if rand22 is None else rand22\n    assert len(r22) == 22\n    ri[4:26] = r22\n    ri[11] = (ri[11] & 15) | (FUO_FUP << 4)\n    ri[12] = 7\n    ri[13] = FUO_FV0\n    return bytes(ri)\n\n\nclass FvPBuilder:\n    """Exact 1:1 pure-Python port of mod_4539.FvP + mod_4635.TG4 FlatBuffer builder."""\n\n    def __init__(self, initial_size: int = 2800):\n        self.buf = bytearray(initial_size)\n        self.space = initial_size\n        self.min_align = 1\n        self.vtable: Optional[List[int]] = None\n        self.vtable_in_use = 0\n        self.nested = False\n        self.object_start = 0\n        self.vtables: List[int] = []\n        self.vector_num_elems = 0\n        self.force_defaults = False\n\n    def offset(self) -> int:\n        return len(self.buf) - self.space\n\n    def _grow(self) -> None:\n        old_len = len(self.buf)\n        if old_len & 0xC0000000:\n            raise ValueError("FvP buffer too large (TGZ)")\n        new_len = old_len << 1\n        nb = bytearray(new_len)\n        nb[new_len - old_len :] = self.buf\n        self.buf = nb\n        self.space += new_len - old_len\n\n    def prep(self, size: int, additional_bytes: int) -> None:\n        """Exact port of FvP.TG8(size, additional_bytes)."""\n        if size > self.min_align:\n            self.min_align = size\n        align_size = (-(len(self.buf) - self.space + additional_bytes)) & (size - 1)\n        while self.space < align_size + size + additional_bytes:\n            self._grow()\n        if align_size:\n            self.space -= align_size\n            self.buf[self.space : self.space + align_size] = b"\\x00" * align_size\n\n    def _put_u8(self, v: int) -> None:\n        self.space -= 1\n        self.buf[self.space] = v & 0xFF\n\n    def _put_u16_le(self, v: int) -> None:\n        self.space -= 2\n        struct.pack_into("<H", self.buf, self.space, v & 0xFFFF)\n\n    def _put_u32_le(self, v: int) -> None:\n        self.space -= 4\n        struct.pack_into("<I", self.buf, self.space, v & 0xFFFFFFFF)\n\n    def _put_f32_le(self, v: float) -> None:\n        self.space -= 4\n        struct.pack_into("<f", self.buf, self.space, float(v))\n\n    def add_byte(self, v: int) -> None:\n        self.prep(1, 0)\n        self._put_u8(v)\n\n    def add_short(self, v: int) -> None:\n        self.prep(2, 0)\n        self._put_u16_le(v)\n\n    def add_int(self, v: int) -> None:\n        self.prep(4, 0)\n        self._put_u32_le(v)\n\n    def add_float32(self, v: float) -> None:\n        self.prep(4, 0)\n        self._put_f32_le(v)\n\n    def add_offset(self, off: int) -> None:\n        """Exact port of FvP.TGl(off)."""\n        self.prep(4, 0)\n        val = self.offset() - off + 4\n        self._put_u32_le(val)\n\n    def not_nested(self) -> None:\n        if self.nested:\n            raise RuntimeError("FvP already nested (TGq)")\n\n    def start_vector(self, elem_size: int, num_elems: int, alignment: int) -> None:\n        """Exact port of FvP.FvG(M, V, o)."""\n        self.not_nested()\n        self.vector_num_elems = num_elems\n        self.prep(4, elem_size * num_elems)\n        self.prep(alignment, elem_size * num_elems)\n\n    def end_vector(self) -> int:\n        """Exact port of FvP.Fvo()."""\n        self._put_u32_le(self.vector_num_elems)\n        return self.offset()\n\n    def create_byte_vector(self, data: bytes) -> int:\n        """Exact port of mod_3852.FvH(fb, V)."""\n        if isinstance(data, str):\n            data = data.encode("utf-8")\n        n = len(data)\n        self.start_vector(1, n, 1)\n        self.space -= n\n        if n:\n            self.buf[self.space : self.space + n] = data\n        return self.end_vector()\n\n    def start_table(self, num_fields: int) -> None:\n        """Exact port of FvP.TE5(num_fields)."""\n        self.not_nested()\n        self.vtable = [0] * num_fields\n        self.vtable_in_use = num_fields\n        self.nested = True\n        self.object_start = self.offset()\n\n    def slot(self, field_idx: int) -> None:\n        if self.vtable is not None:\n            self.vtable[field_idx] = self.offset()\n\n    def add_field_u8(self, slot_idx: int, val: int, default: int = 0) -> None:\n        if self.force_defaults or (val & 0xFFFFFFFF) != (default & 0xFFFFFFFF):\n            self.add_byte(val)\n            self.slot(slot_idx)\n\n    def add_field_u16(self, slot_idx: int, val: int, default: int = 0) -> None:\n        if self.force_defaults or (val & 0xFFFFFFFF) != (default & 0xFFFFFFFF):\n            self.add_short(val)\n            self.slot(slot_idx)\n\n    def add_field_u32(self, slot_idx: int, val: int, default: int = 0) -> None:\n        if self.force_defaults or (val & 0xFFFFFFFF) != (default & 0xFFFFFFFF):\n            self.add_int(val)\n            self.slot(slot_idx)\n\n    def add_field_f32(self, slot_idx: int, val: float, default: float = 0.0) -> None:\n        if self.force_defaults or float(val) != float(default):\n            self.add_float32(val)\n            self.slot(slot_idx)\n\n    def add_field_offset(self, slot_idx: int, val: int, default: int = 0) -> None:\n        if self.force_defaults or val != default:\n            self.add_offset(val)\n            self.slot(slot_idx)\n\n    def end_table(self) -> int:\n        """Exact port of FvP.TEj()."""\n        if self.vtable is None or not self.nested:\n            raise RuntimeError("end_table without start_table (TGh)")\n        self.add_int(0)\n        vt_link = self.offset()\n        i = self.vtable_in_use - 1\n        while i >= 0 and self.vtable[i] == 0:\n            i -= 1\n        end_idx = i + 1\n        for k in range(i, -1, -1):\n            self.add_short((vt_link - self.vtable[k]) if self.vtable[k] != 0 else 0)\n        self.add_short(vt_link - self.object_start)\n        vt_bytes = (end_idx + 2) * 2\n        self.add_short(vt_bytes)\n\n        existing_vt = 0\n        cand_pos = self.space\n        for prev_off in self.vtables:\n            prev_pos = len(self.buf) - prev_off\n            if struct.unpack_from("<h", self.buf, prev_pos)[0] == struct.unpack_from("<h", self.buf, cand_pos)[0]:\n                match = True\n                for e in range(2, vt_bytes, 2):\n                    if struct.unpack_from("<h", self.buf, cand_pos + e)[0] != struct.unpack_from("<h", self.buf, prev_pos + e)[0]:\n                        match = False\n                        break\n                if match:\n                    existing_vt = prev_off\n                    break\n\n        if existing_vt:\n            self.space = len(self.buf) - vt_link\n            struct.pack_into("<i", self.buf, self.space, existing_vt - vt_link)\n        else:\n            self.vtables.append(self.offset())\n            struct.pack_into("<i", self.buf, len(self.buf) - vt_link, self.offset() - vt_link)\n\n        self.nested = False\n        return vt_link\n\n    def finish(self, root_table: int, file_identifier: Optional[str] = None, size_prefix: bool = False) -> None:\n        extra_sp = 4 if size_prefix else 0\n        if file_identifier:\n            self.prep(self.min_align, 8 + extra_sp)\n            if len(file_identifier) != 4:\n                raise ValueError("TGC4")\n            for k in range(3, -1, -1):\n                self._put_u8(ord(file_identifier[k]))\n        self.prep(self.min_align, 4 + extra_sp)\n        self.add_offset(root_table)\n        if size_prefix:\n            self.add_int(len(self.buf) - self.space)\n\n    def sized_byte_array(self) -> bytes:\n        return bytes(self.buf[self.space :])\n\n\ndef parse_fb_table(buf: bytes, schema_slots: List[Dict[str, Any]]) -> Dict[str, Any]:\n    """Parse an FvP FlatBuffer table according to schema slot definitions."""\n    root_off = struct.unpack_from("<I", buf, 0)[0]\n    vt_rel = struct.unpack_from("<i", buf, root_off)[0]\n    vt_off = root_off - vt_rel\n    vt_size = struct.unpack_from("<H", buf, vt_off)[0]\n    obj_size = struct.unpack_from("<H", buf, vt_off + 2)[0]\n    num_slots_present = (vt_size - 4) // 2\n    slot_meta = {s["slot"]: s for s in schema_slots}\n    parsed: Dict[int, Dict[str, Any]] = {}\n    for slot_idx in range(len(schema_slots)):\n        meta = slot_meta.get(slot_idx, {"method": "?", "expr": "?"})\n        field_rel = struct.unpack_from("<H", buf, vt_off + 4 + 2 * slot_idx)[0] if slot_idx < num_slots_present else 0\n        if field_rel == 0:\n            parsed[slot_idx] = {"present": False, "val": 0, "expr": meta["expr"], "method": meta["method"]}\n            continue\n        fpos = root_off + field_rel\n        m = meta["method"]\n        if m == "TEk":\n            val: Any = buf[fpos]\n        elif m == "TE6":\n            val = struct.unpack_from("<H", buf, fpos)[0]\n        elif m == "TE9":\n            val = struct.unpack_from("<I", buf, fpos)[0]\n        elif m == "TGz":\n            val = struct.unpack_from("<f", buf, fpos)[0]\n        elif m == "TEm":\n            vec_off = fpos + struct.unpack_from("<I", buf, fpos)[0]\n            vec_len = struct.unpack_from("<I", buf, vec_off)[0]\n            val = buf[vec_off + 4 : vec_off + 4 + vec_len]\n        else:\n            val = None\n        parsed[slot_idx] = {"present": True, "val": val, "expr": meta["expr"], "method": m, "field_rel": field_rel}\n    return {"root_off": root_off, "vt_off": vt_off, "vt_size": vt_size, "obj_size": obj_size, "slots": parsed}\n\n\nclass StreamWriter:\n    """Exact port of mod_5410 stream buffer writer supporting both backward and forward cursor conventions.\n\n    - backward=True: initializes cursor at capacity (2800), writes ops by decrementing cursor first:\n        write_u8(v), write_u16(v, le), write_u32(v, le), write_f32(v, le), write_bytes(b)\n      Returns buf[pos:].\n    - backward=False: initializes cursor at 0, writes ops forward by advancing cursor:\n      Returns buf[:pos].\n    """\n\n    def __init__(self, backward: bool = True, capacity: int = 2800):\n        self.buf = bytearray(capacity)\n        self.backward = backward\n        self.pos = capacity if backward else 0\n\n    def write_u8(self, v: int) -> None:\n        if self.backward:\n            self.pos -= 1\n            self.buf[self.pos] = v & 0xFF\n        else:\n            self.buf[self.pos] = v & 0xFF\n            self.pos += 1\n\n    def write_u16(self, v: int, le: bool = True) -> None:\n        fmt = "<H" if le else ">H"\n        if self.backward:\n            self.pos -= 2\n            struct.pack_into(fmt, self.buf, self.pos, v & 0xFFFF)\n        else:\n            struct.pack_into(fmt, self.buf, self.pos, v & 0xFFFF)\n            self.pos += 2\n\n    def write_u32(self, v: int, le: bool = True) -> None:\n        fmt = "<I" if le else ">I"\n        if self.backward:\n            self.pos -= 4\n            struct.pack_into(fmt, self.buf, self.pos, v & 0xFFFFFFFF)\n        else:\n            struct.pack_into(fmt, self.buf, self.pos, v & 0xFFFFFFFF)\n            self.pos += 4\n\n    def write_f32(self, v: float, le: bool = True) -> None:\n        fmt = "<f" if le else ">f"\n        if self.backward:\n            self.pos -= 4\n            struct.pack_into(fmt, self.buf, self.pos, float(v))\n        else:\n            struct.pack_into(fmt, self.buf, self.pos, float(v))\n            self.pos += 4\n\n    def write_bytes(self, data: bytes) -> None:\n        n = len(data)\n        if self.backward:\n            self.pos -= n\n            if n:\n                self.buf[self.pos : self.pos + n] = data\n        else:\n            if n:\n                self.buf[self.pos : self.pos + n] = data\n            self.pos += n\n\n    def get_bytes(self) -> bytes:\n        return bytes(self.buf[self.pos :] if self.backward else self.buf[: self.pos])'
rh = _types.ModuleType('_rh_crypto_2_35_1')
exec(compile(_RH_CRYPTO_SRC, '<embedded_rh_crypto_2_35_1>', 'exec'), rh.__dict__)



import email.utils
import hashlib
import json
import os
import random
import re
import struct
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field, replace
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union



VM_MASKS: Dict[str, int] = SPEC["vm_runtime_xor_masks"]

# Fixed telemetry op-offset delta pattern observed across live SDK calls (23 deltas relative to baseline)
_TELEMETRY_DELTA_TEMPLATE: List[int] = [
    0, 2928, 2917, 1424, 1517, 2930, 2923, 2886, 2828, 2894, 2931, 1120,
    2882, 2925, 1564, 2831, 2809, 2898, 2711, 2823, 1562, 2929, 2926,
]
# Typical normalized elapsed ratios within a ~200-350ms signing window
_TELEMETRY_DT_RATIOS: List[float] = [
    0.720, 0.999, 0.995, 0.900, 0.906, 1.000, 0.997, 0.990, 0.973, 0.990, 1.000, 0.868,
    0.989, 0.998, 0.916, 0.974, 0.968, 0.992, 0.940, 0.971, 0.915, 1.000, 0.999,
]

def _extract_method_with_mod(expr: str) -> str:
    m = re.search(r"(Fv[A-Za-z0-9]+)\.([A-Za-z0-9_]+)", expr)
    if m:
        return f"{m.group(1)}.{m.group(2)}"
    return ""


# Precompute grouped stream schemas directly from SPEC so noise constants & masks stay authoritative
def _group_stream_ops(ops: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: List[Dict[str, Any]] = []
    pending_prep: List[Dict[str, Any]] = []
    i = 0
    while i < len(ops):
        op = ops[i]
        if op["kind"] in ("prep_xor_bytes", "prep_raw_bytes"):
            pending_prep.append(op)
            i += 1
        elif op["kind"] == "u16" and i + 1 < len(ops) and ops[i + 1]["kind"] == "bytes":
            prep = pending_prep.pop(0)
            m_mask = re.search(r"(?<!\w)(\d+)\b", op["expr"])
            len_mask = int(m_mask.group(1)) if m_mask else 0
            grouped.append({
                "kind": "blob_var",
                "xored": (prep["kind"] == "prep_xor_bytes"),
                "getter": _extract_method_with_mod(prep["getter"]) or prep["getter"],
                "len_le": op["le"],
                "len_mask": len_mask,
                "len_expr": op["expr"],
            })
            i += 2
        else:
            grouped.append(op)
            i += 1
    if pending_prep:
        raise ValueError(f"Unmatched prep ops in spec: {pending_prep}")
    return grouped


_GROUPED_STREAMS: Dict[str, Tuple[bool, List[Dict[str, Any]]]] = {
    name: (meta["direction"] == "backward", _group_stream_ops(meta["ops"]))
    for name, meta in SPEC["inner_streams"].items()
}


def _u8(x: int) -> int:
    return x & 0xFF


def _u16(x: int) -> int:
    return x & 0xFFFF


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _normalize_referer(referer: str) -> str:
    """Fvl.TJ9: extracts host + path (without scheme/query), max 300 chars."""
    if not referer:
        return ""
    parsed = urllib.parse.urlsplit(referer)
    if parsed.netloc:
        out = parsed.netloc + (parsed.path or "/")
    else:
        out = referer
    return out[:300]


def generate_sapid(
    ts_sec: Optional[int] = None,
    sap_uuid: Optional[str] = None,
) -> Tuple[str, str]:
    """
    Reconstruct Fv8.TrP `_sapid` cookie format (28 bytes = 56 hex chars):
      bytes[0:4]   = u32le(xxh32(bytes[4:28], 0))
      bytes[4:8]   = u32le(ts_sec)              ^ bytes[0:4]
      bytes[8:12]  = u32le(xxh32(b"", 0))       ^ bytes[0:4]   (0x02cc5d05)
      bytes[12:28] = uuid.UUID(sap_uuid).bytes  ^ repeating bytes[0:4]
    Returns (sapid_hex, uuid_str).
    """
    if ts_sec is None:
        ts_sec = int(time.time())
    u_obj = uuid.UUID(sap_uuid) if sap_uuid else uuid.uuid4()
    empty_hash = rh.xxh32(b"", 0)
    payload = struct.pack("<II", _u32(ts_sec), empty_hash) + u_obj.bytes
    chk = struct.pack("<I", rh.xxh32(payload, 0))
    enc = bytes(payload[i] ^ chk[i % 4] for i in range(24))
    return (chk + enc).hex(), str(u_obj)


def parse_sapid(sapid_hex: str) -> Optional[Dict[str, Any]]:
    """Decode and validate a 56-hex-char `_sapid` cookie."""
    if not sapid_hex or len(sapid_hex) != 56:
        return None
    try:
        raw = bytes.fromhex(sapid_hex)
    except ValueError:
        return None
    chk = raw[:4]
    payload = bytes(raw[4 + i] ^ chk[i % 4] for i in range(24))
    expected_chk = struct.pack("<I", rh.xxh32(payload, 0))
    if chk != expected_chk:
        return None
    ts_sec, h_empty = struct.unpack_from("<II", payload, 0)
    u_str = str(uuid.UUID(bytes=payload[8:24]))
    return {
        "valid": True,
        "ts_sec": ts_sec,
        "empty_xxh32": h_empty,
        "uuid": u_str,
    }


@dataclass
class BrowserProfile:
    """Pure, immutable browser fingerprint descriptor (zero shared mutable counters)."""

    name: str = "chrome_win11"
    domain: str = "seller.shopee.co.id"
    language: str = "en-US"
    locale: str = ""
    platform: str = "Win32"
    screen_width: int = 1920
    screen_height: int = 1080
    inner_width: int = 1903
    inner_height: int = 953
    outer_width: int = 1920
    outer_height: int = 1032
    screen_top: int = 0
    color_depth: int = 24
    hardware_concurrency: int = 16
    max_touch_points: int = 0
    tz_offset_min: int = -480
    js_heap_size_limit: int = 4294705152
    tyn_flags: int = 61  # window.chrome(1) | voices(4) | mp4(8) | uaData.brands>2(16) | uaData(32)
    tyk_flags: int = 2   # Chrome desktop returns model==="" (THP bit 1 = 2 -> 57795^2=57793)
    webgl_vendor: str = "Google Inc. (Intel)"
    webgl_renderer: str = (
        "ANGLE (Intel, Intel(R) Arc(TM) A750 Graphics Direct3D11 vs_5_0 ps_5_0), or similar"
    )
    event_counts_size: int = 36
    event_counts_exists: int = 80
    user_agent_hash_toy: int = 2001549485
    chrome_extension_scripts: str = "[]"
    webrtc_ip: str = ""
    websocket_hosts: str = "[]"
    env_var: str = ""
    jsdom_absent: int = 113
    ready_state_thc: int = 2
    tyh_err: int = 0
    tod_err: int = 0
    toz_err: int = 0
    thz_err: int = 0
    tyw_err: int = 0
    # Clean DOM counts typical for seller.shopee.co.id after page load
    dom_shopee_search_count: int = 0  # Fv9.TY9: document.querySelectorAll("[class^='shopee-search']").length
    dom_style_count: int = 324
    dom_img_count: int = 39
    dom_script_count: int = 38
    dom_div_count: int = 2442
    dom_button_count: int = 25
    dom_link_count: int = 35
    dom_svg_icon_count: int = 0
    window_keys_count: int = 294
    perf_entries_base: int = 393
    stack_lines_count: int = 55
    webpack_tgi: int = 234
    tgo_magic: int = 136229658 ^ rh.VERSION_MAGIC

    @classmethod
    def chrome_win11(cls, domain: str = "seller.shopee.co.id") -> "BrowserProfile":
        return cls(name="chrome_win11", domain=domain)

    @classmethod
    def firefox_capture_baseline(cls, domain: str = "seller.shopee.co.id") -> "BrowserProfile":
        return cls(
            name="firefox_capture_baseline",
            domain=domain,
            screen_width=1536,
            screen_height=960,
            inner_width=1353,
            inner_height=809,
            outer_width=1366,
            outer_height=0,
            screen_top=2,
            hardware_concurrency=22,
            max_touch_points=5,
            js_heap_size_limit=0,
            tyn_flags=8,
            tyk_flags=0,
            dom_style_count=324,
            dom_img_count=39,
            dom_script_count=38,
            dom_div_count=2442,
            dom_button_count=25,
            dom_link_count=35,
            dom_svg_icon_count=0,
            window_keys_count=294,
            perf_entries_base=393,
            stack_lines_count=55,
            event_counts_size=36,
            event_counts_exists=80,
            jsdom_absent=113,
        )


_SELLER_WIN_PROFILES = [
    (1920, 1080, 1903, 953, 1920, 1032, 16, "Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Arc(TM) A750 Graphics Direct3D11 vs_5_0 ps_5_0), or similar"),
    (1920, 1080, 1904, 945, 1920, 1040, 8, "Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0), or similar"),
    (2560, 1440, 2544, 1305, 2560, 1400, 12, "Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6700 XT Direct3D11 vs_5_0 ps_5_0), or similar"),
    (1536, 864, 1519, 738, 1536, 824, 8, "Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 770 Direct3D11 vs_5_0 ps_5_0), or similar"),
    (1680, 1050, 1664, 920, 1680, 1010, 16, "Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0), or similar"),
]


def profile_for_account(
    account_id: str,
    headers: Optional[Dict[str, str]] = None,
    domain: str = "seller.shopee.co.id",
) -> BrowserProfile:
    """Deterministically build an isolated Seller Chrome Win11 BrowserProfile per account."""
    hdrs = _collect_headers_dict(headers)
    lang_hdr = hdrs.get("accept-language", "en-US")
    primary_lang = lang_hdr.split(",")[0].strip() if lang_hdr else "en-US"
    if primary_lang == "en":
        primary_lang = "en-US"

    seed = int.from_bytes(hashlib.sha256(str(account_id).encode("utf-8")).digest()[:8], "big")
    rng = random.Random(seed)
    sw, sh, iw, ih, ow, oh, cores, vendor, renderer = _SELLER_WIN_PROFILES[seed % len(_SELLER_WIN_PROFILES)]
    return BrowserProfile(
        name=f"chrome_win11_{seed % len(_SELLER_WIN_PROFILES)}",
        domain=domain,
        language=primary_lang or "en-US",
        screen_width=sw,
        screen_height=sh,
        inner_width=iw,
        inner_height=ih,
        outer_width=ow,
        outer_height=oh,
        hardware_concurrency=cores,
        webgl_vendor=vendor,
        webgl_renderer=renderer,
        dom_style_count=rng.randint(290, 360),
        dom_img_count=rng.randint(32, 52),
        dom_script_count=rng.randint(34, 46),
        dom_div_count=rng.randint(2200, 2750),
        dom_button_count=rng.randint(20, 34),
        dom_link_count=rng.randint(28, 44),
        window_keys_count=rng.randint(286, 312),
        perf_entries_base=rng.randint(360, 440),
        stack_lines_count=rng.randint(52, 60),
    )


@dataclass
class RouteStats:
    """Per-pathname sliding window / entry counters matching Fvl.TnY (ToT[pathname]) & TH6_cls.THg."""

    tri: int = 0
    tyb: int = 0
    tyx_ms: int = 0
    thz_ms: int = 0
    tob: int = 0
    perf_entries_last: int = 0
    tyq_resp_cnt: int = 0
    thg_mut_last: int = 0  # TH6_cls(3589).THg[tlp]: last MutationObserver THT snapshot
    thv_delta: int = 0     # instantaneous THT - THg[tlp] written into Fv5.THv (slot9[2])


@dataclass
class SellerSapState:
    """Mutable per-session runtime state (one instance per SellerSapSession)."""

    page_url: str = "https://seller.shopee.co.id/"
    referer: str = "https://seller.shopee.co.id/"
    transport: str = "fetch"
    load_ts_sec: int = 0
    session_start_ms: int = 0
    session_uuid: str = ""
    sapid_hex: str = ""
    sapid_uuid: str = ""
    sz_token: str = ""

    # Pre-incremented counters on every generateSignEntry call
    seq: int = 0  # FvW, Tyv, TGW, TYD, Tn4, THx, Fvw

    # Hooked transport counters (mod_7791)
    fj0_fetch_cnt: int = 0
    fjn_xhr_cnt: int = 0
    fvk_fetch_by_href: Dict[str, int] = field(default_factory=dict)
    fvx_xhr_by_href: Dict[str, int] = field(default_factory=dict)
    tjc_seen_hrefs: Dict[str, int] = field(default_factory=dict)

    # Navigation & pathname stats
    toT: Dict[str, RouteStats] = field(default_factory=dict)
    last_pathname: str = "/"
    prev_pathname: str = ""
    has_pathname_diff: bool = False  # Fvs.Trz
    last_active_pathname: str = ""

    # Response & clock calibration state
    got_fetch_date_hdr: bool = False  # Fv3.TJu()
    server_date_offset_ms: int = 0
    resp_complete_cnt: int = 0  # Fvm.To5
    visibility_state: int = 1   # visible=1, hidden=2

    # DOM / user interaction telemetry
    mutation_total: int = 680   # Fvq.THT
    perf_entries_now: int = 393
    click_ts_sec: int = 0       # FvR.Tyf
    click_tag: str = ""         # FvZ.Tn8 / Fvz.Tn7
    click_screen_x: int = 0     # FvN.Tyk
    click_screen_y: int = 0     # Fvq.TJp
    click_page_x: int = 0       # Fvc.TyT
    click_page_y: int = 0       # Fvi.TEb
    mousedown_cnt: int = 0      # Fvi.Ty9
    mouseup_cnt: int = 0        # FvZ.Tom
    click_cnt: int = 0          # Fvm.Tyt
    keyup_cnt: int = 0          # Fvq.TYi

    # Monotonic ToK varint baseline
    telemetry_start_ms: int = 0
    perf_now_offset_ms: float = 12000.0


def _collect_cookies_dict(
    cookies: Union[Dict[str, str], str, None],
) -> Dict[str, str]:
    if cookies is None:
        return {}
    if isinstance(cookies, dict):
        return {str(k): str(v) for k, v in cookies.items()}
    out: Dict[str, str] = {}
    for part in str(cookies).split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _collect_headers_dict(headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    if not headers:
        return {}
    return {str(k).lower(): str(v) for k, v in headers.items()}


class SellerSapSession:
    """
    Pure-Python session signer for Shopee Seller SDK 2.35.1 (magic 20350001).
    Maintains isolated per-session browser telemetry, counters, and route state.
    """

    def __init__(
        self,
        profile: Optional[BrowserProfile] = None,
        state: Optional[SellerSapState] = None,
        rng: Optional[random.Random] = None,
    ) -> None:
        self.profile: BrowserProfile = replace(profile) if profile is not None else BrowserProfile.chrome_win11()
        now_ms = int(time.time() * 1000)
        if state is None:
            sapid_hex, sap_uuid = generate_sapid(ts_sec=now_ms // 1000)
            state = SellerSapState(
                page_url=f"https://{self.profile.domain}/",
                referer=f"https://{self.profile.domain}/",
                load_ts_sec=(now_ms // 1000) - 12,
                session_start_ms=now_ms - 12000,
                session_uuid=str(uuid.uuid4()),
                sapid_hex=sapid_hex,
                sapid_uuid=sap_uuid,
                telemetry_start_ms=now_ms - 650,
            )
        self.state: SellerSapState = state
        self._rng: random.Random = rng or random.Random()

    @classmethod
    def from_cookies_and_headers(
        cls,
        cookies: Union[Dict[str, str], str, None] = None,
        headers: Optional[Dict[str, str]] = None,
        page_url: str = "https://seller.shopee.co.id/",
        referer: Optional[str] = None,
        profile: Optional[BrowserProfile] = None,
        transport: str = "fetch",
        now_ms: Optional[int] = None,
        seed_rng: Optional[int] = None,
        account_id: Optional[str] = None,
    ) -> "SellerSapSession":
        ck = _collect_cookies_dict(cookies)
        hdr = _collect_headers_dict(headers)
        t_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)

        parsed_page = urllib.parse.urlsplit(page_url)
        domain = parsed_page.netloc or "seller.shopee.co.id"
        if profile is not None:
            prof = profile
        elif account_id is not None:
            prof = profile_for_account(account_id, headers=hdr, domain=domain)
        else:
            prof = BrowserProfile.chrome_win11(domain=domain)

        # 1. Resolve _sapid -> validate & extract 16-byte Fv8.uuid, or generate fresh compliant _sapid
        sapid_hex = ck.get("_sapid", "")
        parsed_sap = parse_sapid(sapid_hex)
        if parsed_sap:
            sap_uuid = parsed_sap["uuid"]
        else:
            sapid_hex, sap_uuid = generate_sapid(ts_sec=(t_ms // 1000) - 10)

        # 2. Resolve af-ac-enc-sz-token / shopee_webUnique_ccd
        sz_tok = hdr.get("af-ac-enc-sz-token", "") or ck.get("shopee_webUnique_ccd", "")
        if "%" in sz_tok and "|" not in sz_tok:
            sz_tok = urllib.parse.unquote(sz_tok)

        # 3. Resolve referer
        ref = referer if referer is not None else hdr.get("referer", page_url)

        pathname = parsed_page.path or "/"
        state = SellerSapState(
            page_url=page_url,
            referer=ref,
            transport=transport,
            load_ts_sec=(t_ms // 1000) - 15,
            session_start_ms=t_ms - 15000,
            session_uuid=str(uuid.uuid4()),
            sapid_hex=sapid_hex,
            sapid_uuid=sap_uuid,
            sz_token=sz_tok,
            seq=0,
            fj0_fetch_cnt=1,
            fjn_xhr_cnt=0,
            fvk_fetch_by_href={page_url: 1},
            fvx_xhr_by_href={},
            tjc_seen_hrefs={page_url: 1},
            last_pathname=pathname,
            prev_pathname="",
            has_pathname_diff=True,
            got_fetch_date_hdr=False,
            server_date_offset_ms=0,
            resp_complete_cnt=1,
            mutation_total=640 + (prof.perf_entries_base % 140),
            perf_entries_now=prof.perf_entries_base,
            telemetry_start_ms=t_ms - 500,
        )
        rng = random.Random(seed_rng) if seed_rng is not None else random.Random()
        return cls(profile=prof, state=state, rng=rng)

    def simulate_click(
        self,
        tag: str = "DIV",
        screen_x: int = 1107,
        screen_y: int = 370,
        page_x: int = 1099,
        page_y: int = 284,
        when_sec: Optional[int] = None,
    ) -> None:
        """Record a realistic pointer/DOM click interaction before calling API endpoints."""
        st = self.state
        st.click_tag = tag
        st.click_screen_x = screen_x
        st.click_screen_y = screen_y
        st.click_page_x = page_x
        st.click_page_y = page_y
        st.click_ts_sec = when_sec if when_sec is not None else int(time.time())
        st.mousedown_cnt += 1
        st.mouseup_cnt += 1
        st.click_cnt += 1

    def update_page(self, page_url: str, referer: Optional[str] = None) -> None:
        st = self.state
        old_path = urllib.parse.urlsplit(st.page_url).path or "/"
        new_path = urllib.parse.urlsplit(page_url).path or "/"
        if new_path != old_path:
            st.prev_pathname = old_path
            st.last_pathname = new_path
            st.has_pathname_diff = True
        st.page_url = page_url
        if referer is not None:
            st.referer = referer
        st.tjc_seen_hrefs[page_url] = 1

    def record_response(
        self,
        url: str = "",
        server_date_ms: Optional[int] = None,
        local_now_ms: Optional[int] = None,
        resp_headers: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Update response counters and Date-header clock offset (matching mod_7791 hooks)."""
        st = self.state
        st.resp_complete_cnt += 1
        req_path = urllib.parse.urlsplit(url).path if url else st.last_active_pathname
        rs = st.toT.get(req_path or "/")
        if rs is not None:
            rs.tyq_resp_cnt += 1
        if server_date_ms is None and resp_headers:
            hdrs = {str(k).lower(): v for k, v in resp_headers.items()}
            date_str = hdrs.get("date")
            if date_str:
                try:
                    server_date_ms = int(email.utils.parsedate_to_datetime(str(date_str)).timestamp() * 1000)
                except Exception:
                    server_date_ms = None
        if server_date_ms is not None:
            now_ref = int(time.time() * 1000) if local_now_ms is None else int(local_now_ms)
            st.got_fetch_date_hdr = True
            st.server_date_offset_ms = int(server_date_ms) - now_ref

    def _build_telemetry_47(self, now_ms: int) -> Tuple[List[int], int]:
        st = self.state
        if st.telemetry_start_ms <= 0 or now_ms <= st.telemetry_start_ms:
            st.telemetry_start_ms = now_ms - self._rng.randint(250, 750)
        start_ms = st.telemetry_start_ms
        elapsed = max(120, now_ms - start_ms)
        # Ensure dt_max >= elapsed so the window naturally bridges into now_ms + sign_dur
        dt_max = elapsed + self._rng.randint(80, 260)
        op_base = self._rng.randint(450, 4800)

        out: List[int] = [start_ms]
        max_dt_seen = 0
        for delta_op, ratio in zip(_TELEMETRY_DELTA_TEMPLATE, _TELEMETRY_DT_RATIOS):
            op_val = op_base + delta_op
            dt_val = max(1, int(round(dt_max * ratio)) + self._rng.randint(-4, 4))
            if dt_val > max_dt_seen:
                max_dt_seen = dt_val
            out.append(op_val)
            out.append(dt_val)
        return out, max_dt_seen

    def _update_route_and_counters(self, req_url: str, now_ms: int, transport: str) -> RouteStats:
        st = self.state
        st.seq += 1

        req_parsed = urllib.parse.urlsplit(req_url)
        req_path = req_parsed.path or "/"
        page_parsed = urllib.parse.urlsplit(st.page_url)
        page_path = page_parsed.path or "/"

        if page_path != st.last_pathname:
            st.prev_pathname = st.last_pathname
            st.last_pathname = page_path
            st.has_pathname_diff = True
        st.tjc_seen_hrefs[st.page_url] = 1

        if transport == "fetch":
            st.fj0_fetch_cnt += 1
            st.fvk_fetch_by_href[st.page_url] = st.fvk_fetch_by_href.get(st.page_url, 0) + 1
        else:
            st.fjn_xhr_cnt += 1
            st.fvx_xhr_by_href[st.page_url] = st.fvx_xhr_by_href.get(st.page_url, 0) + 1

        rs = st.toT.get(req_path)
        if rs is None:
            if len(st.toT) > 0:
                st.mutation_total += self._rng.randint(2, 14)
            rs = RouteStats(
                tri=1,
                tyb=1,
                tyx_ms=now_ms,
                thz_ms=now_ms,
                tob=1,
                perf_entries_last=0,
                tyq_resp_cnt=0,
                thg_mut_last=0,
                thv_delta=0,
            )
            st.toT[req_path] = rs
        else:
            rs.tri += 1
            if now_ms - rs.tyx_ms > 120000:
                rs.tyb = 1
                rs.tyx_ms = now_ms
            else:
                rs.tyb += 1
            if st.last_active_pathname == req_path:
                rs.tob += 1
            else:
                rs.tob = 1
            # Simulate natural DOM childList mutations occurring after prior page renders
            st.mutation_total += self._rng.randint(2, 14)

        # Exact TH6_cls(3589).THv(FvN.TLP) state machine (closure_3998 [3998..4069))
        rs.thv_delta = st.mutation_total - rs.thg_mut_last
        rs.thg_mut_last = st.mutation_total

        st.last_active_pathname = req_path
        return rs

    def generate_headers(
        self,
        url: str,
        method: str = "GET",
        body: Union[bytes, str, Dict[str, Any], None] = None,
        include_sz_token: bool = True,
        has_sz_sdk_version: bool = True,
        sign_dur_ms: Optional[int] = None,
        now_ms: Optional[int] = None,
        transport: Optional[str] = None,
        record_response: bool = True,
    ) -> Dict[str, str]:
        """Generate clean `x-sap-ri`, `x-sap-sec` (and optional `af-ac-enc-sz-token`)."""
        st = self.state
        prof = self.profile
        t_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
        trans = transport or st.transport

        rs = self._update_route_and_counters(url, t_ms, trans)
        st.perf_entries_now = max(st.perf_entries_now, prof.perf_entries_base)
        perf_delta = st.perf_entries_now - rs.perf_entries_last
        rs.perf_entries_last = st.perf_entries_now

        # Path+query (without scheme/host), normalized via FUr.FUy = 8192
        sp = urllib.parse.urlsplit(url)
        path_query = (sp.path or "/") + (("?" + sp.query) if sp.query else "")
        path_query_bytes = path_query.encode("utf-8")[:rh.MAX_URL_LEN]

        # Body serialization (matching Fvm.TH1 for POST/PUT/PATCH)
        if body is None:
            body_bytes = b""
        elif isinstance(body, bytes):
            body_bytes = body
        elif isinstance(body, str):
            body_bytes = body.encode("utf-8")
        else:
            body_bytes = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

        ts_sec = t_ms // 1000
        rand22 = os.urandom(22)
        ri_bytes = rh.build_x_sap_ri(ts_sec, rand22)
        ri_hex = ri_bytes.hex()

        rand4 = os.urandom(4)
        fg7 = rh.build_fg7(ts_sec, rand4)
        seed8 = os.urandom(8)

        dur_ms = sign_dur_ms if sign_dur_ms is not None else self._rng.randint(185, 240)
        toi_clock_ms = t_ms + dur_ms + (st.server_date_offset_ms if st.got_fetch_date_hdr else 0)
        perf_now_10 = int(round((t_ms - st.session_start_ms + st.perf_now_offset_ms) * 10))
        tj5_entropy = self._rng.randint(0, 999_999_999)
        tew_sec = max(0, (t_ms - st.session_start_ms) // 1000)

        # Fvf.TrH / Fv7.TrC use 60.0 * count / max(60, floor((now_ms - start_ms) / 1000)) in f32
        elapsed_tyb_s = max(60, (t_ms - rs.tyx_ms) // 1000)
        elapsed_tri_s = max(60, (t_ms - rs.thz_ms) // 1000)
        trh_f32 = struct.unpack("<f", struct.pack("<f", 60.0 * rs.tyb / elapsed_tyb_s))[0]
        trc_f32 = struct.unpack("<f", struct.pack("<f", 60.0 * rs.tri / elapsed_tri_s))[0]

        t31_varints, dt_max = self._build_telemetry_47(t_ms)
        st.telemetry_start_ms = t31_varints[0] + dt_max

        # Clock offset Trc
        if st.got_fetch_date_hdr:
            trc_u32 = _u32(st.server_date_offset_ms ^ VM_MASKS["Fv9.Trc"])
        else:
            trc_u32 = _u32(-210814248)

        # Page domain & query hash inputs: tyw = path_query_bytes + seed8[4:8]
        tyw_in = path_query_bytes + seed8[4:8]
        tou_hex = format(rh.xxh32(tyw_in, 0), "x")
        tyi_hex = format(rh.adler32(tyw_in), "x")
        ty3_bytes = (
            struct.pack("<Q", rh.xxh64(body_bytes[:rh.MAX_POST_BODY_LEN], 0))
            if body_bytes
            else b""
        )
        trl_val = _u32(1009412787 ^ rh.xxh32(ri_hex.encode("ascii"), 0))

        # Assemble logical values dict (already XOR-encoded with VM masks, BEFORE Fg7 XOR)
        fields_ctx = {
            "fg7": fg7,
            "seed8": seed8,
            "telemetry_47": t31_varints,
            "outer_scalars": {
                1: 0,  # Fv3.TJw()
                3: 47,  # Fv1.THt()
                5: 63654,  # Fvf.ToL()
                6: 224,  # Fv1.THG()
                7: 2038355270,  # FvB.ToH()
                8: _u32(2007857895 ^ rh.adler32(fg7)),  # Fvf.ToE()
                10: 142,  # FvT.ToG()
                13: _u32(VM_MASKS["FvV.ToJ"] ^ st.fjn_xhr_cnt),
                14: _u8(131 ^ st.visibility_state),
                16: 102,  # Fv9.Tor()
                # closure_33746 [33746..33866): returns -3750 (u16=61786) when maxTouchPoints==0, else tp^3749
                17: _u16(prof.max_touch_points ^ 3749) if prof.max_touch_points else _u16(-3750),
                18: 285601602,  # Fv2.TGE()
                19: prof.user_agent_hash_toy,
                20: _u32(-1940920213),  # Fvk.Ton()
                23: 103,  # Fvl.ToP()
                26: 132,  # Fv9.ToQ()
                28: 1 if st.got_fetch_date_hdr else 0,  # Fv3.TJu()
                30: 205,  # Fvl.Top()
            },
            "slot4_TE1": {
                0: 94,  # FvT.TE8()
                1: _u32(st.seq ^ VM_MASKS["FvV.TEf"]),
                2: _u32(st.click_cnt ^ VM_MASKS["Fvk.TEB"]),
                3: prof.event_counts_exists,  # Fvz.TEd()
                4: _u16(prof.color_depth ^ 14438),
                5: _u32(prof.tyw_err ^ 1984876522),
                6: 173,  # Fv4.TEa()
                7: prof.jsdom_absent,  # FvV.TEN()
                8: prof.webrtc_ip.encode("utf-8"),  # r5 (Fg8)
                9: _u32(len(st.tjc_seen_hrefs) ^ VM_MASKS["Fvk.TER"]),
                10: prof.websocket_hosts.encode("utf-8"),  # r9 (Fg8)
                11: _u32((prof.tod_err - prof.toz_err) ^ VM_MASKS["Fv4.TEq"]),
                12: 84,  # Fv5.TEh()
                13: _u32(st.click_screen_y ^ VM_MASKS["Fv3.TEc"]),
                14: _u8(156 ^ (1 if has_sz_sdk_version else 0)),
                15: 186,  # Fvf.TEC()
                16: 68,   # Fvl.TEi()
                17: 78,   # Fv9.TEZ()
                18: _u32(dur_ms ^ 536301537),
                19: _u32(prof.tod_err ^ 228779368),
                20: _u32(st.click_page_x ^ VM_MASKS["FvT.TEA"]),
                21: 68,   # Fv9.TEF()
                22: _u16(prof.dom_script_count ^ 47904),
                23: _u16(prof.inner_height ^ 51255),
                24: _u32(prof.thz_err ^ VM_MASKS["Fv7.TEg"]),
            },
            "slot21_ToI": {
                0: 143,  # FvV.TYM()
                1: struct.pack("<Q", toi_clock_ms),  # r9 (Fg8)
                2: 136,  # Fv3.TJI()
                3: 162,  # Fv7.Trd()
                4: _u32(st.click_page_y ^ 1058631004),
                5: 41,   # Fv1.TE0() (Sentry absent=41)
                6: 30,   # Fv4.Toa()
                7: prof.webpack_tgi,
                8: _u16(prof.outer_width ^ 43046),
                9: 108,  # Fv7.TrV()
                10: 14,  # Fv3.TJg()
                11: 4,   # Fvz.TYA()
                12: _u16(prof.screen_top ^ 9991),
                13: 0,   # FvD.TYU()
                14: _u16(prof.dom_svg_icon_count ^ 16351),
                15: _u32(st.click_screen_x ^ 1092678642),
                16: _u32((st.seq + 41) ^ 2085766542),
                17: _u16(prof.dom_shopee_search_count ^ 49684),  # Fv9.TY9()
                18: 218,  # Fvd.TYt()
                19: 145,  # Fvk.TYe()
                20: 112,  # Fv7.Trk()
                21: _u32(prof.tyh_err ^ 1207074107),
            },
            "streams": {
                # slot0_Toe getters
                "Fvf.Ty0": 43,
                "Fv5.Tr5": 176,
                "FvV.TyK": VM_MASKS["FvV.TyK"],
                "Fvk.TyI": _u32(2063132295),
                "Fv8.TY5": st.sapid_hex.encode("utf-8"),
                "Fvl.Tny": _u32(st.fvx_xhr_by_href.get(st.page_url, 0) ^ 278502377),
                "Fvf.Ty7": 1 if st.has_pathname_diff else 0,
                "Fvz.Tn7": st.click_tag.encode("utf-8"),
                "Fv7.Tro": 0,
                "Fv7.Trs": 124,
                "Fv9.TYl": 137,
                "Fvl.Tnn": _u32(613456365),
                "Fv9.TY8": 188,
                "FvT.TyV": prof.platform.encode("utf-8"),
                "Fvf.TYr": _u32(780817255 ^ len(st.toT)),
                "Fv4.Toc": 28,
                "Fvf.TYn": _u16(prof.tyn_flags ^ 4822),
                "Fv5.Toj": 35,
                "Fvk.Tyj": _u32(253511588),
                "FvT.TyR": _u32(rs.tyq_resp_cnt ^ 1785393928),
                "Fv5.Tr6": 51,
                "Fvf.TYu": 239,
                # slot2_TGG getters
                "FvT.TGr": _u32(st.click_ts_sec ^ VM_MASKS["FvT.TGr"]) if st.click_ts_sec else VM_MASKS["FvT.TGr"],
                "FvT.TGY": _u16(prof.dom_link_count ^ 46594),
                "FvV.TGy": 537254589,
                "Fv8.TGn": b"",
                "FvB.TGQ": 1879746306,
                "Fv9.TJ0": 96,
                "Fv3.TJ1": 185,
                "Fvk.TJ2": 63,
                "Fvz.TJ3": 82,
                "Fvz.TJ4": _u16(prof.window_keys_count ^ 37729),
                "FvV.TJ5": _u32(tj5_entropy ^ 2101137524),
                "Fvl.TJ6": 191,
                "Fvk.TJ7": prof.webgl_renderer.encode("utf-8"),
                "Fv9.TJ8": 233,
                "Fv2.TGb": 45277,
                "Fv4.TJ9": _normalize_referer(st.referer).encode("utf-8"),
                "FvV.TJf": 32,
                "Fv7.TJT": 36,
                "Fv2.TGj": 21,
                "FvV.TJB": _u32(min(len(body_bytes), rh.MAX_POST_BODY_LEN) ^ 478473745),
                "Fv2.TJk": 204,
                "FvT.TJV": str(t_ms).encode("utf-8"),
                "FvV.TJd": 62,
                "FvV.TJD": 248,
                "Fvl.TJz": b"",
                "FvT.TJl": 79,
                "Fv1.THu": 2,
                "Fv4.TJa": 99,
                "Fv4.TJN": 57751,
                "Fv1.THQ": _u16(prof.dom_div_count ^ 37638),
                "FvT.TJm": _u32(st.mousedown_cnt ^ 149695089),
                # slot9_ToS getters
                "Fv2.TGu": 124,
                "Fv5.THv": _u32(rs.thv_delta ^ VM_MASKS["Fv5.THv"]),
                "Fv5.Tr2": 132,
                "Fv9.Trc": trc_u32,
                "Fv9.locale": prof.locale.encode("utf-8"),
                "Fvf.Trh": 190,
                "Fv7.Trq": _u32(st.seq ^ 1956564832),
                "Fv2.TGO": prof.tgo_magic,
                "Fv7.TrD": 147,
                "Fv7.Trl": _u16(prof.tz_offset_min ^ 59114),
                "Fv2.TGS": _u32(-806288406),
                "FvB.domain": prof.domain.encode("utf-8"),
                "Fv4.language": prof.language.encode("utf-8"),
                "Fvf.TrR": 202,
                "Fvk.Trm": st.prev_pathname.encode("utf-8"),
                "Fv3.TJP": 51,
                "Fv2.TGx": _u32(st.perf_entries_now ^ VM_MASKS["Fv2.TGx"]),
                "FvB.TrN": _u32((st.seq + 4) ^ VM_MASKS["FvB.TrN"]),
                "FvB.Tra": 216,
                "Fv2.TGX": _u32(st.fj0_fetch_cnt ^ VM_MASKS["Fv2.TGX"]),
                # slot12_ToX getters
                "Fv7.TrA": 752675348,
                "FvT.Tyd": 179,
                "FvT.TyB": 52010,
                "Fv8.TY6": st.session_uuid.encode("utf-8"),
                "Fv3.TJL": 81,
                "Fv2.TGK": 51409,
                "Fvf.Ty2": 250,
                "Fv2.TGw": _u32((st.seq + 12) ^ 1729366750),
                "Fv1.THe": 228,
                "Fv5.ToU": 177,
                "FvB.TyU": 243,
                "FvT.Tyz": 540409223,
                "Fv5.ToZ": 199,
                "Fvf.Ty3": ty3_bytes,
                "Fvf.TYG": 4,
                "Fvf.TYC": _u32(st.keyup_cnt ^ VM_MASKS["Fvf.TYC"]),
                "Fvl.TyW": 82,
                "Fv8.uuid": st.sapid_uuid.encode("utf-8"),
                "Fvf.TYy": 1965855400,
                # slot15_Tob getters
                "FvT.TrJ": 136,
                "Fvf.TrG": 250,
                "Fv5.Tr7": 15,
                "FvB.TrE": 48746,
                "Fvf.TrH": trh_f32,
                "Fv3.TJQ": 184,
                "Fv3.To3": 51,
                "FvB.TrL": trl_val,
                "Fvf.TrK": 69,
                "Fvk.Trx": 141,
                "Fv3.TJr": st.page_url[:30].encode("utf-8"),
                "FvT.TrW": 212,
                "Fv3.TJX": 107,
                "Fvk.Trw": prof.chrome_extension_scripts.encode("utf-8"),
                "Fvf.TrO": 193,
                "Fvz.TrI": _u32(st.fvk_fetch_by_href.get(st.page_url, 0) ^ VM_MASKS["Fvz.TrI"]),
                "Fv3.TJO": _u16(prof.dom_style_count ^ 52377),
                "Fv3.TJG": b"{}",
                "Fv2.TJq": _u16(prof.dom_img_count ^ 7186),
                "Fvl.Trb": 143,
                "Fv9.TrX": _u32(st.mutation_total ^ 2077842360),
                "Fv9.Tru": _u32(st.seq ^ 978678801),
                "Fv4.ToN": _u32(st.mouseup_cnt ^ 79846517),
                "FvT.TrS": 129,
                "Fv7.Tre": _u32(st.resp_complete_cnt ^ 1200392033),
                "Fvk.Trt": 210,
                "Fvf.Trj": 57436,
                "FvB.Trg": 95,
                # slot22_ToO getters
                "Fv3.TJY": 219,
                "Fv5.Tr1": _u32(prof.stack_lines_count ^ VM_MASKS["Fv5.Tr1"]),
                "Fv5.ToF": _u16(prof.inner_width ^ 39498),
                "Fv9.TYz": _u32(perf_now_10 ^ 1329478394),
                "Fvf.TYP": _u32(prof.event_counts_size ^ VM_MASKS["Fvf.TYP"]),
                "FvV.TyL": 1227971313,
                "Fvk.TyX": 91,
                "Fv5.Tr0": 75,
                "Fvz.Tn6": prof.webgl_vendor.encode("utf-8"),
                "Fv1.TEw": _u32(tew_sec ^ VM_MASKS["Fv1.TEw"]),
                "Fv4.To8": 174,
                "Fv4.Toq": 58,
                # slot24_Tow getters
                "Fvf.TYZ": _u16(prof.hardware_concurrency ^ 30869),
                "Fv1.THw": _u16(prof.dom_button_count ^ 33551),
                "Fv7.TrM": _u32(rs.tri ^ VM_MASKS["Fv7.TrM"]),
                "Fv7.Trv": _u16(prof.screen_width ^ 36855),
                "Fv1.THj": _u32(prof.ready_state_thc ^ VM_MASKS["Fv1.THj"]),
                "Fvl.TYE": 205,
                "FvV.TYH": 14,
                "Fv5.Tr3": _u32(perf_delta ^ VM_MASKS["Fv5.Tr3"]),
                "Fv3.TJJ": 114,
                "Fv9.TY7": 141,
                "Fv2.TJR": 18,
                "Fv3.TJE": prof.env_var.encode("utf-8"),
                "Fv1.THW": _u32((st.seq + 9) ^ VM_MASKS["Fv1.THW"]),
                "Fv7.TrC": trc_f32,
                "Fv5.Tog": _u32(prof.js_heap_size_limit ^ VM_MASKS["Fv5.Tog"]),
                "Fv1.THK": 58049,
                "FvV.TYL": 73,
                "Fvf.TYI": tyi_hex.encode("utf-8"),
                "Fvz.TYK": _u16(prof.tyk_flags ^ 57795),
                "FvB.TYx": _u32(st.load_ts_sec ^ VM_MASKS["FvB.TYx"]),
                "Fv4.Tof": _u32(rs.tob ^ 709125238),
                "Fv6.Fjf": st.sz_token.encode("utf-8"),
                "FvB.TYW": _u16(prof.screen_height ^ 46543),
            },
            "tou_str": tou_hex,
            "tow_str": "[]",
        }

        sec_str = self._assemble_sec(ri_bytes, fields_ctx)
        if record_response:
            st.resp_complete_cnt += 1
            rs.tyq_resp_cnt += 1

        out_headers: Dict[str, str] = {
            "x-sap-ri": ri_hex,
            "x-sap-sec": sec_str,
        }
        if include_sz_token and st.sz_token:
            out_headers["af-ac-enc-sz-token"] = st.sz_token
        return out_headers

    def _build_stream(self, stream_key: str, fields_ctx: Dict[str, Any], fg7: bytes) -> bytes:
        backward, ops = _GROUPED_STREAMS[stream_key]
        fg7_u8 = fg7[0]
        fg7_u16 = struct.unpack_from("<H", fg7, 0)[0]
        fg7_u32 = struct.unpack_from("<I", fg7, 0)[0]
        streams_vals = fields_ctx["streams"]

        sw = rh.StreamWriter(backward=backward)

        for step in ops:
            kind = step["kind"]
            expr = step.get("expr", "")
            if kind == "blob_var":
                gname = step["getter"]
                raw_b = streams_vals[gname]
                if not isinstance(raw_b, (bytes, bytearray)):
                    raise TypeError(f"Stream {stream_key} getter {gname} expected bytes, got {type(raw_b)}")
                raw_b = bytes(raw_b)
                if step["xored"]:
                    raw_b = rh.xor_key(raw_b, fg7)
                blen_xored = (len(raw_b) ^ step["len_mask"]) & 0xFFFF
                sw.write_u16(blen_xored, le=step["len_le"])
                sw.write_bytes(raw_b)
            elif kind == "u8":
                g = _extract_method_with_mod(expr)
                val = int(streams_vals[g])
                if "Fg7_u8" in expr:
                    val ^= fg7_u8
                sw.write_u8(val)
            elif kind == "u16":
                if not re.search(r"Fv|T[A-Za-z0-9_]", expr):
                    # Pure noise padding constant from SPEC (e.g. 9165, 55282)
                    val = int(expr)
                else:
                    g = _extract_method_with_mod(expr)
                    val = int(streams_vals[g])
                    if "Fg7_u16" in expr:
                        val ^= fg7_u16
                sw.write_u16(val, le=step["le"])
            elif kind == "u32":
                g = _extract_method_with_mod(expr)
                val = int(streams_vals[g])
                if "Fg7_u32" in expr:
                    val ^= fg7_u32
                sw.write_u32(val, le=step["le"])
            elif kind == "f32":
                g = _extract_method_with_mod(expr)
                val = float(streams_vals[g])
                sw.write_f32(val, le=step["le"])
            else:
                raise ValueError(f"Unsupported stream op kind: {kind}")

        return sw.get_bytes()

    @staticmethod
    def _build_fb(
        slots_spec: Sequence[Dict[str, Any]],
        slot_vals: Dict[int, Any],
        fg7: bytes,
        num_slots: int,
    ) -> bytes:
        fg7_u8 = fg7[0]
        fg7_u16 = struct.unpack_from("<H", fg7, 0)[0]
        fg7_u32 = struct.unpack_from("<I", fg7, 0)[0]

        fb = rh.FvPBuilder(2800)
        vec_offs: Dict[int, int] = {}
        for meta in slots_spec:
            sidx = meta["slot"]
            if meta["method"] == "TEm":
                raw_v = bytes(slot_vals[sidx])
                # Notice: in TE1[8/10] and ToI[1], TEm wraps Fg8(val, fg7) before FvH
                if meta["expr"] in ("r5", "r9") or "Fg8" in meta["expr"]:
                    raw_v = rh.xor_key(raw_v, fg7)
                vec_offs[sidx] = fb.create_byte_vector(raw_v)

        fb.start_table(num_slots)
        for meta in slots_spec:
            sidx = meta["slot"]
            m = meta["method"]
            expr = meta["expr"]
            if m == "TEm":
                fb.add_field_offset(sidx, vec_offs[sidx], 0)
            elif m == "TEk":
                val = int(slot_vals[sidx])
                if "Fg7_u8" in expr:
                    val ^= fg7_u8
                fb.add_field_u8(sidx, val & 0xFF, 0)
            elif m == "TE6":
                val = int(slot_vals[sidx])
                if "Fg7_u16" in expr:
                    val ^= fg7_u16
                fb.add_field_u16(sidx, val & 0xFFFF, 0)
            elif m == "TE9":
                val = int(slot_vals[sidx])
                if "Fg7_u32" in expr:
                    val ^= fg7_u32
                fb.add_field_u32(sidx, val & 0xFFFFFFFF, 0)
            elif m == "TGz":
                fb.add_field_f32(sidx, float(slot_vals[sidx]), 0.0)
        fb.finish(fb.end_table())
        return fb.sized_byte_array()

    def _assemble_sec(self, ri_bytes: bytes, ctx: Dict[str, Any]) -> str:
        fg7: bytes = ctx["fg7"]
        seed8: bytes = ctx["seed8"]
        keys = rh.derive_cipher_keys(seed8, fg7)

        # 1. Build 7 inner streams
        pt_0 = self._build_stream("Fvl.Toe", ctx, fg7)
        pt_2 = self._build_stream("Fv2.TGG", ctx, fg7)
        pt_9 = self._build_stream("Fv7.ToS", ctx, fg7)
        pt_12 = self._build_stream("Fvk.ToX", ctx, fg7)
        pt_15 = self._build_stream("Fv7.Tob", ctx, fg7)
        pt_22 = self._build_stream("Fvz.ToO", ctx, fg7)
        pt_24 = self._build_stream("Fvf.Tow", ctx, fg7)

        # 2. Build inner FlatBuffers (TE1=25 slots, ToI=22 slots)
        pt_4 = self._build_fb(SPEC["inner_FB"]["Fv1.TE1"]["slots"], ctx["slot4_TE1"], fg7, 25)
        pt_21 = self._build_fb(SPEC["inner_FB"]["Fvf.ToI"]["slots"], ctx["slot21_ToI"], fg7, 22)

        # 3. Encrypt / wrap all 14 outer byte-vector slots
        outer_vecs: Dict[int, bytes] = {
            0: rh.chacha20_crypt(keys["chacha_key"], keys["chacha_nonce"], pt_0, 0),
            2: rh.salsa20_crypt(keys["salsa_key"], keys["salsa_nonce"], pt_2),
            4: rh.rc6_encrypt(keys["rc6_key"], pt_4),
            9: rh.chacha20_crypt(keys["chacha_key"], keys["chacha_nonce"], pt_9, 0),
            11: ctx["tou_str"].encode("latin1"),
            12: rh.salsa20_crypt(keys["salsa_key"], keys["salsa_nonce"], pt_12),
            15: rh.mod_rc4_crypt(keys["rc4_key"], pt_15),
            21: rh.chacha20_crypt(keys["chacha_key"], keys["chacha_nonce"], pt_21, 0),
            22: rh.salsa20_crypt(keys["salsa_key"], keys["salsa_nonce"], pt_22),
            24: rh.chacha20_crypt(keys["chacha_key"], keys["chacha_nonce"], pt_24, 0),
            25: rh.xor_key(ctx["tow_str"].encode("utf-8"), fg7),
            27: seed8,
            29: fg7,
            31: rh.xor_key(rh.encode_varints(ctx["telemetry_47"]), fg7),
        }

        # 4. Build outer Fv5.TH5 FlatBuffer (32 slots)
        fb = rh.FvPBuilder(2800)
        vec_offs = {s: fb.create_byte_vector(outer_vecs[s]) for s in sorted(outer_vecs.keys())}
        fg7_u8 = fg7[0]
        fg7_u16 = struct.unpack_from("<H", fg7, 0)[0]
        fg7_u32 = struct.unpack_from("<I", fg7, 0)[0]
        out_sc = ctx["outer_scalars"]

        fb.start_table(32)
        for meta in SPEC["outer_TH5"]["slots"]:
            sidx = meta["slot"]
            m = meta["method"]
            expr = meta["expr"]
            if m == "TEm":
                fb.add_field_offset(sidx, vec_offs[sidx], 0)
            else:
                val = int(out_sc[sidx])
                if m == "TEk":
                    if "Fg7_u8" in expr:
                        val ^= fg7_u8
                    fb.add_field_u8(sidx, val & 0xFF, 0)
                elif m == "TE6":
                    if "Fg7_u16" in expr:
                        val ^= fg7_u16
                    fb.add_field_u16(sidx, val & 0xFFFF, 0)
                elif m == "TE9":
                    if "Fg7_u32" in expr:
                        val ^= fg7_u32
                    fb.add_field_u32(sidx, val & 0xFFFFFFFF, 0)
        fb.finish(fb.end_table())
        zty = fb.sized_byte_array()

        # 5. Envelope: [xxh32(magic+len+zty)][magic=20350001][u16le len][zty] -> ^ ri[4] -> custom b64
        env = bytearray(10 + len(zty))
        struct.pack_into("<IH", env, 4, rh.VERSION_MAGIC, len(zty))
        env[10:] = zty
        struct.pack_into("<I", env, 0, rh.xxh32(bytes(env[4:]), 0))
        xored = bytes(b ^ ri_bytes[4] for b in env)
        return rh.custom_b64_encode(xored)

    @classmethod
    def replay_from_capture(
        cls,
        dec_record: Dict[str, Any],
        cap_record: Dict[str, Any],
        post_text: Optional[str] = None,
    ) -> Dict[str, str]:
        """
        Reconstruct exact wire `x-sap-ri` and `x-sap-sec` for a capture using
        all native algebraic formulas (`Tou`, `TYI`, `TrL`, `ToE`, `Ty3`, `_sapid` UUID)
        plus the capture's randomness (`ri_bytes`, `seed8`, `fg7`, `telemetry_47`)
        and instantaneous runtime telemetry snapshot.
        """
        ri_hex = cap_record["req_headers"]["x-sap-ri"]
        ri_bytes = bytes.fromhex(ri_hex)
        seed8 = bytes.fromhex(dec_record["seed8"]["hex"])
        fg7 = bytes.fromhex(dec_record["fg7"]["hex"])
        b = dec_record["blobs"]

        # Verify / recompute algebraic fields directly from URL + body + ri + fg7 + seed8
        parsed = urllib.parse.urlsplit(dec_record["url"])
        path_query = (parsed.path or "/") + (("?" + parsed.query) if parsed.query else "")
        tyw_in = path_query.encode("utf-8")[:rh.MAX_URL_LEN] + seed8[4:8]
        calc_tou = format(rh.xxh32(tyw_in, 0), "x")
        calc_tyi = format(rh.adler32(tyw_in), "x")
        calc_trl = _u32(1009412787 ^ rh.xxh32(ri_hex.encode("ascii"), 0))
        calc_toe = _u32(2007857895 ^ rh.adler32(fg7))

        body_str = post_text if post_text is not None else cap_record.get("postText", "")
        calc_ty3 = (
            struct.pack("<Q", rh.xxh64(body_str.encode("utf-8")[:rh.MAX_POST_BODY_LEN], 0))
            if body_str
            else b""
        )

        # Pull cookie/header-derived & runtime telemetry values from capture snapshot.
        # Note: if an Fg7-XORed scalar slot was omitted (raw == 0), its unmasked value == fg7_scalar
        def _slot_val(fb_key: str, meta: Dict[str, Any]) -> Any:
            slot_num = meta["slot"]
            sl = b[fb_key]["slots"][str(slot_num)]
            if sl["present"]:
                d = sl["dec"]
                return bytes.fromhex(d["hex"]) if isinstance(d, dict) else d
            expr = meta["expr"]
            if "Fg7_u8" in expr:
                return rh.fg7_scalar(fg7, 1)
            if "Fg7_u16" in expr:
                return rh.fg7_scalar(fg7, 2)
            if "Fg7_u32" in expr:
                return rh.fg7_scalar(fg7, 4)
            return 0

        s4_meta = SPEC["inner_FB"]["Fv1.TE1"]["slots"]
        slot4_vals: Dict[int, Any] = {}
        for meta in s4_meta:
            si = meta["slot"]
            if meta["method"] == "TEm":
                sl = b["slot4_TE1"]["slots"][str(si)]
                slot4_vals[si] = bytes.fromhex(sl["dec"]["hex"]) if sl["present"] else b""
            else:
                slot4_vals[si] = _slot_val("slot4_TE1", meta)

        s21_meta = SPEC["inner_FB"]["Fvf.ToI"]["slots"]
        slot21_vals: Dict[int, Any] = {}
        for meta in s21_meta:
            si = meta["slot"]
            if meta["method"] == "TEm":
                sl = b["slot21_ToI"]["slots"][str(si)]
                slot21_vals[si] = bytes.fromhex(sl["dec"]["hex"]) if sl["present"] else b""
            else:
                slot21_vals[si] = _slot_val("slot21_ToI", meta)

        outer_scalars: Dict[int, int] = {}
        for meta in SPEC["outer_TH5"]["slots"]:
            if meta["method"] == "TEm":
                continue
            si = meta["slot"]
            if si == 8:
                outer_scalars[si] = calc_toe
            else:
                sc = dec_record["outer_scalars"][str(si)]
                if sc["present"]:
                    outer_scalars[si] = sc["val"]
                else:
                    expr = meta["expr"]
                    if "Fg7_u8" in expr:
                        outer_scalars[si] = rh.fg7_scalar(fg7, 1)
                    elif "Fg7_u16" in expr:
                        outer_scalars[si] = rh.fg7_scalar(fg7, 2)
                    elif "Fg7_u32" in expr:
                        outer_scalars[si] = rh.fg7_scalar(fg7, 4)
                    else:
                        outer_scalars[si] = 0

        streams_vals: Dict[str, Any] = {}
        stream_map = [
            ("Fvl.Toe", "slot0_Toe"),
            ("Fv2.TGG", "slot2_TGG"),
            ("Fv7.ToS", "slot9_ToS"),
            ("Fvk.ToX", "slot12_ToX"),
            ("Fv7.Tob", "slot15_Tob"),
            ("Fvz.ToO", "slot22_ToO"),
            ("Fvf.Tow", "slot24_Tow"),
        ]
        for skey, bkey in stream_map:
            backward, ops = _GROUPED_STREAMS[skey]
            parsed_fields = b[bkey]
            ordered_fields = list(reversed(parsed_fields)) if backward else parsed_fields
            assert len(ordered_fields) == len(ops), f"{bkey}: {len(ordered_fields)} != {len(ops)}"
            for step, fld in zip(ops, ordered_fields):
                kind = step["kind"]
                expr = step.get("expr", "")
                if kind == "blob_var":
                    gname = step["getter"]
                    if gname == "Fvf.TYI":
                        streams_vals[gname] = calc_tyi.encode("utf-8")
                    elif gname == "Fvf.Ty3":
                        streams_vals[gname] = calc_ty3
                    else:
                        streams_vals[gname] = bytes.fromhex(fld["val"]["hex"])
                elif kind in ("u8", "u16", "u32", "f32"):
                    if not re.search(r"Fv|T[A-Za-z0-9_]", expr):
                        continue
                    gname = _extract_method_with_mod(expr)
                    if gname == "FvB.TrL":
                        streams_vals[gname] = calc_trl
                    else:
                        streams_vals[gname] = fld["val"]

        ctx = {
            "fg7": fg7,
            "seed8": seed8,
            "telemetry_47": b["slot31_ToK_varints"],
            "outer_scalars": outer_scalars,
            "slot4_TE1": slot4_vals,
            "slot21_ToI": slot21_vals,
            "streams": streams_vals,
            "tou_str": calc_tou,
            "tow_str": b["slot25_ToW"],
        }
        signer = cls()
        sec_str = signer._assemble_sec(ri_bytes, ctx)
        return {
            "x-sap-ri": ri_hex,
            "x-sap-sec": sec_str,
        }


def sign_seller_request(
    url: str,
    cookies: Union[Dict[str, str], str, None] = None,
    headers: Optional[Dict[str, str]] = None,
    method: str = "GET",
    body: Union[bytes, str, Dict[str, Any], None] = None,
    page_url: str = "https://seller.shopee.co.id/",
    profile: Optional[BrowserProfile] = None,
) -> Dict[str, str]:
    """One-shot convenience wrapper (creates an isolated session per call)."""
    sess = SellerSapSession.from_cookies_and_headers(
        cookies=cookies,
        headers=headers,
        page_url=page_url,
        profile=profile,
    )
    return sess.generate_headers(url=url, method=method, body=body)
# ====== 内联签名器结束 ======

# ====== 站点与独立账号池 ======
CC = "BR"
SIGN_DOMAIN = "seller.shopee.com.br"
CAPTCHA_DOMAIN = "shopee.com.br"
ACCOUNT_LIMIT = 400

ACCOUNT_POOL_KEY = os.environ.get("BR_DIRECT_ACCOUNT_KEY", "shopee:cookies:BR_DIRECT_ITEM_LIST")
pool = AccountPool("il_br_direct", account_key=ACCOUNT_POOL_KEY, limit=ACCOUNT_LIMIT)
pool.lock_key = "shopee:lock:BR_DIRECT"
pool.count_prefix = "shopee:count:BR_DIRECT:"
pool.sleep_prefix = "shopee:sleep:BR_DIRECT:"
pool.captcha_ts_prefix = "shopee:captcha_ts:BR_DIRECT:"

# ====== 任务队列键（默认直采 shopee:shop_queue，processing/timeout 独立隔离）======
QUEUE_KEY = os.environ.get("BR_DIRECT_QUEUE", "shopee:shop_queue_br")
PROC_KEY = os.environ.get("BR_DIRECT_PROC", "shopee:shop_processing_br_direct")
TMOUT_KEY = os.environ.get("BR_DIRECT_TMOUT", "shopee:shop_timeout_br_direct")

# ====== 线上 S3 上传接口与环境配置 ======
UPLOAD_S3_URL = (
    "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com"
    "/api/v1/shopee/web/affiliate/upload_shopee_product_details"
)
UPLOAD_API_TOKEN = "Bearer data&shopee_123"
ENV_KEY = "shopee_product:env"

_DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
)
_SELLER_SEC_CH_UA = '"Chromium";v="136", "Google Chrome";v="136", "Not.A/Brand";v="99"'
_BUYER_DOMAIN_MAP = {
    "ID": "shopee.co.id",
    "TH": "shopee.co.th",
    "VN": "shopee.vn",
    "BR": "shopee.com.br",
}
_REGION_ACCEPT_LANG = {
    "ID": "id-ID,en-US;q=0.9,en;q=0.8",
    "TH": "th-TH,en-US;q=0.9,en;q=0.8",
    "VN": "vi-VN,en-US;q=0.9,en;q=0.8",
    "BR": "pt-BR,en-US;q=0.9,en;q=0.8",
}
_SELLER_IMPERSONATE = "chrome136"
def _resolve_direct_proxy() -> str:
    env_p = os.environ.get("DIRECT_PROXY")
    if env_p is not None:
        return env_p.strip()
    import socket as _sock
    try:
        with _sock.create_connection(("127.0.0.1", 17894), timeout=0.3):
            return "http://127.0.0.1:17894"
    except OSError:
        return ""


_DIRECT_PROXY = _resolve_direct_proxy()
_DIRECT_PROXIES = {"http": _DIRECT_PROXY, "https": _DIRECT_PROXY} if _DIRECT_PROXY else None

_UPSTREAM_TIMEOUT = (6, 29)
_UPSTREAM_SESSION_TTL = 1800
_UPSTREAM_SESSION_MAX = 256
_PCMALL_JWT_TTL = 3600

TASK_TIMEOUT = 1800
CAPTCHA_RETRY = 5
SIGN_FAIL_MAX = 2
REQ_FAIL_MAX = 2
EMPTY_FAIL_MAX = 3
CLEAR_LOCKS_ON_START = os.environ.get("CLEAR_LOCKS", "0") == "1"

CAPTCHA_API_URL = os.environ.get(
    "CAPTCHA_API_URL",
    "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/captcha/solve",
)
CAPTCHA_API_TOKEN = os.environ.get("CAPTCHA_API_TOKEN", "Bearer shopee&10086")
CAPTCHA_IP_MODE = os.environ.get("CAPTCHA_IP_MODE", "random")


def _solve_captcha_online(tracking_id: str, cookies: dict, max_retry: int = 5) -> str | int | None:
    """调用线上 /api/v1/shopee/captcha/solve（ip_mode=random）过码并同步返回 cookies 中的 AC_CERT_D。"""
    payload = {
        "country": CC,
        "cookies": cookies,
        "ip_mode": CAPTCHA_IP_MODE,
        "anti_bot_tracking_id": tracking_id,
        "app_key": "Cart.PC",
        "scene": "crawler_item",
        "max_retry": max_retry,
    }
    try:
        resp = _get_http_session().post(
            CAPTCHA_API_URL,
            headers={
                "accept": "application/json",
                "Authorization": CAPTCHA_API_TOKEN,
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=90,
        )
        resp.raise_for_status()
        body = resp.json()
    except Exception as exc:
        logger.warning(f"[{CC}] 线上过码接口请求异常: {exc}")
        return None

    data = body.get("data") or {}
    if body.get("code") == 200 and isinstance(data, dict):
        ac = data.get("AC_CERT_D")
        updated_cks = data.get("cookies")
        if isinstance(updated_cks, dict) and updated_cks:
            cookies.update({k: v for k, v in updated_cks.items() if k and v is not None})
        if isinstance(ac, str) and ac:
            cookies["AC_CERT_D"] = ac
            return ac
    if isinstance(data, dict) and isinstance(data.get("captcha_type"), int):
        return int(data["captcha_type"])
    logger.warning(f"[{CC}] 线上过码未通过: code={body.get('code')} msg={body.get('message')}")
    return None

# ====== 飞书 ======
FEISHU = "https://open.feishu.cn/open-apis/bot/v2/hook/6dc9f41a-6d36-4c35-b87f-0b14db07a875"


def _feishu(msg):
    try:
        httpx.post(
            FEISHU,
            json={
                "msg_type": "text",
                "content": {
                    "text": f'<at user_id="ou_ae4ab09893560016dd58ee3ffbedf5b5">Rolins</at>\n{msg}'
                },
            },
            timeout=10,
        )
    except Exception:
        pass


def _build_captcha_url(ac_cert_d, domain=CAPTCHA_DOMAIN):
    return (
        f"https://{domain}/verify/captcha?"
        f"anti_bot_tracking_id={ac_cert_d}"
        f"&app_key=Cart.PC&client_id=1"
        f"&next=https%3A%2F%2F{domain}%2Fverify%2Ftraffic%3F%3Fclient_id%3D"
        f"%26next%3Dhttps%253A%252F%252F{domain}%252Fm%252Fbelanja-instant"
        f"%26redirect_type%3D2%26should_replace_history%3Dtrue"
        f"&redirect_type=2&scene=crawler_item&should_replace_history=true"
    )


# ====== 环境配置与本地请求会话 ======

_env_lock = threading.Lock()
_env_cache: dict = {}
_env_cache_ts = 0.0

_thread_local = threading.local()
_acct_locks_guard = threading.Lock()
_acct_locks: dict[str, threading.Lock] = {}
_session_guard = threading.Lock()
_upstream_sessions: dict[str, tuple[cf_requests.Session, float]] = {}
_pcmall_tokens: dict[str, tuple[str, float]] = {}

_held_guard = threading.Lock()
_held_phones: set[str] = set()


def _track_lock(phone: str) -> None:
    if phone:
        with _held_guard:
            _held_phones.add(phone)


def _untrack_lock(phone: str) -> None:
    if phone:
        with _held_guard:
            _held_phones.discard(phone)


def _release_held_locks() -> None:
    with _held_guard:
        phones = list(_held_phones)
        _held_phones.clear()
    if phones:
        try:
            rds.srem(pool.lock_key, *phones)
            logger.info(f"[{pool.pool_name}] 已释放本进程持有的 {len(phones)} 个账号锁")
        except Exception:
            pass


def _get_http_session() -> requests.Session:
    """每线程复用直连 HTTP 连接池（关闭系统代理），用于调用线上上传 S3 接口。"""
    sess = getattr(_thread_local, "http_session", None)
    if sess is None:
        sess = requests.Session()
        sess.trust_env = False
        adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16)
        sess.mount("http://", adapter)
        sess.mount("https://", adapter)
        _thread_local.http_session = sess
    return sess


def _get_env_config(force: bool = False) -> dict:
    """读取 Redis 环境配置（ua/token/shopee_webUnique_ccd/sz_sdk_version），优先 ID 覆盖键回退全局键。"""
    global _env_cache, _env_cache_ts
    now = time.monotonic()
    with _env_lock:
        if not force and _env_cache and (now - _env_cache_ts) < 60:
            return dict(_env_cache)
        for key in (f"{ENV_KEY}:{CC}", ENV_KEY):
            try:
                data = rds.hgetall(key)
            except Exception:
                data = {}
            for val in data.values():
                try:
                    cfg = json.loads(val)
                    if isinstance(cfg, dict):
                        _env_cache = cfg
                        _env_cache_ts = now
                        return dict(cfg)
                except Exception:
                    continue
        return dict(_env_cache)


def _get_acct_lock(account_key: str) -> threading.Lock:
    with _acct_locks_guard:
        lk = _acct_locks.get(account_key)
        if lk is None:
            if len(_acct_locks) >= 2048:
                _acct_locks.clear()
            lk = threading.Lock()
            _acct_locks[account_key] = lk
        return lk


def _close_cf_session(sess: cf_requests.Session | None) -> None:
    if sess is None:
        return
    try:
        sess.close()
    except Exception:
        pass


def _acquire_upstream_session(account_id: str) -> tuple[cf_requests.Session, str | None]:
    if not account_id:
        return cf_requests.Session(proxies=_DIRECT_PROXIES, timeout=_UPSTREAM_TIMEOUT, trust_env=False), None
    now = time.time()
    stale: list[cf_requests.Session] = []
    with _session_guard:
        for k in list(_upstream_sessions):
            s, exp = _upstream_sessions[k]
            if exp <= now:
                _upstream_sessions.pop(k, None)
                stale.append(s)
        cached = _upstream_sessions.get(account_id)
        if cached and now < cached[1]:
            sess = cached[0]
            _upstream_sessions[account_id] = (sess, now + _UPSTREAM_SESSION_TTL)
        else:
            while len(_upstream_sessions) >= _UPSTREAM_SESSION_MAX:
                oldest = next(iter(_upstream_sessions))
                old_s, _ = _upstream_sessions.pop(oldest)
                stale.append(old_s)
            sess = cf_requests.Session(proxies=_DIRECT_PROXIES, timeout=_UPSTREAM_TIMEOUT, trust_env=False)
            _upstream_sessions[account_id] = (sess, now + _UPSTREAM_SESSION_TTL)
    for s in stale:
        _close_cf_session(s)
    return sess, account_id


def _evict_upstream_session(account_id: str | None) -> None:
    if not account_id:
        return
    with _session_guard:
        popped = _upstream_sessions.pop(account_id, None)
        _pcmall_tokens.pop(account_id, None)
    if popped:
        _close_cf_session(popped[0])


def _coherent_ua(env_ua: str | None) -> str:
    s = str(env_ua or "").strip()
    if s and "Chrome/136." in s and "Mobile" not in s and "Android" not in s:
        return s
    return _DEFAULT_UA


def _get_pcmall_token(
    acct: str,
    client: cf_requests.Session,
    cookies: dict,
    csrf_token: str,
    spc_cds_chat: str,
    ua: str,
) -> str:
    if not acct or not cookies.get("SPC_ST"):
        return ""
    now = time.time()
    with _session_guard:
        cached = _pcmall_tokens.get(acct)
        if cached and now < cached[1] and cached[0]:
            return cached[0]
    buyer_dom = _BUYER_DOMAIN_MAP.get(CC, "shopee.co.id")
    login_params = {
        "source": "pcmall",
        "_uid": f"0-{acct}",
        "_v": "9.1.17",
        "csrf_token": csrf_token,
        "SPC_CDS_CHAT": spc_cds_chat,
        "x-shop-region": CC,
        "_api_source": "pcmall",
    }
    lurl = f"https://{SIGN_DOMAIN}/webchat/api/coreapi/v1.2/mini/login?{urlencode(login_params)}"
    lhdrs = {
        "accept": "*/*",
        "accept-language": _REGION_ACCEPT_LANG.get(CC, "en-US,en;q=0.9"),
        "origin": f"https://{buyer_dom}",
        "referer": f"https://{buyer_dom}/",
        "sec-ch-ua": _SELLER_SEC_CH_UA,
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-site",
        "user-agent": ua,
        "x-shop-region": CC,
    }
    try:
        r = client.post(lurl, headers=lhdrs, data=b"", cookies=cookies, impersonate=_SELLER_IMPERSONATE)
        if r.status_code == 200:
            tok = str((r.json() or {}).get("token") or "").strip()
            if tok:
                with _session_guard:
                    if len(_pcmall_tokens) >= _UPSTREAM_SESSION_MAX:
                        _pcmall_tokens.pop(next(iter(_pcmall_tokens)), None)
                    _pcmall_tokens[acct] = (tok, now + _PCMALL_JWT_TTL)
                return tok
    except Exception:
        pass
    return ""


def _extract_account_id(cookies: dict | None) -> str:
    if not cookies:
        return ""
    for key in ("userid", "SPC_U"):
        val = str(cookies.get(key) or "").strip()
        if val and val not in ("0", "-"):
            return val
    return ""


def _build_seller_headers(page_referer: str, cookies: dict, env_config: dict, auth_token: str = "") -> dict[str, str]:
    """构建与 Chrome 136 TLS 指纹及 pcmall webchat 抓包完全一致的请求头。"""
    sz_token = unquote(cookies.get("shopee_webUnique_ccd", env_config.get("shopee_webUnique_ccd", "")))
    ua = _coherent_ua(env_config.get("ua"))
    token = auth_token or env_config.get("token", "")
    buyer_dom = _BUYER_DOMAIN_MAP.get(CC, "")
    is_buyer_origin = bool(buyer_dom and buyer_dom in page_referer and SIGN_DOMAIN not in page_referer)
    headers = {
        "accept": "application/json, text/plain, */*",
        "accept-language": _REGION_ACCEPT_LANG.get(CC, "en-US,en;q=0.9"),
        "af-ac-enc-dat": secrets.token_hex(8),
        "af-ac-enc-sz-token": sz_token,
        "re_policy": "[object Object]",
        "sec-ch-ua": _SELLER_SEC_CH_UA,
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-site" if is_buyer_origin else "same-origin",
        "x-sz-sdk-version": env_config.get("sz_sdk_version", "1.12.47"),
        "x-shop-region": CC,
        "referer": page_referer,
        "user-agent": ua,
    }
    if is_buyer_origin:
        headers["origin"] = f"https://{buyer_dom}"
    elif env_config.get("origin"):
        headers["origin"] = env_config["origin"]
    if token:
        headers["authorization"] = f"Bearer {token}"
    return headers


def _sign_seller_headers(
    *,
    url: str,
    page_url: str,
    page_referer: str,
    cookies: dict,
    headers: dict[str, str],
) -> None:
    """使用干净初始 SellerSapSession (2.35.1, seq=1) 签发 x-sap-ri / x-sap-sec。"""
    acct = _extract_account_id(cookies)
    orig_sapid = str(cookies.get("_sapid") or "").strip()
    profile_acct = f"seller:{CC}:{acct}" if acct else f"seller:anon:{orig_sapid[:16]}"
    session = SellerSapSession.from_cookies_and_headers(
        cookies=cookies,
        headers=headers,
        page_url=page_url,
        referer=page_referer,
        account_id=profile_acct,
    )
    sapid_val = session.state.sapid_hex
    if sapid_val and not orig_sapid:
        cookies["_sapid"] = sapid_val
    session.simulate_click("DIV")

    sap_headers = session.generate_headers(
        url=url,
        method="GET",
        body="",
        transport="fetch",
        record_response=False,
    )
    headers["x-sap-ri"] = sap_headers["x-sap-ri"]
    headers["x-sap-sec"] = sap_headers["x-sap-sec"]


def _is_risk_90309999(res: dict) -> bool:
    """仅当响应非正常商品页且错误位为 90309999 时判定为风控，防止商品内容撞数字误杀健康号。"""
    if res.get("items"):
        return False
    return any(res.get(k) in (90309999, "90309999") for k in ("3", "error", "error_code"))


# ====== 本地签名直连请求 + 线上 S3 上传 ======

def _build_s3_payload(shop_id: str, shopee_resp: dict, total: int) -> dict:
    """与 seller.py /items_list 上传 S3 数据格式严格统一。"""
    return {
        "req": {
            "countryCode": CC,
            "instanceId": f"{shop_id}.{int(time.time() * 1000)}",
        },
        "resp": {
            "code": 200,
            "data": {
                "items": shopee_resp,
                "total": total,
                "shop_id": str(shop_id),
                "is_complete": False,
            },
            "message": "success",
        },
    }


@retry(tries=3, delay=1)
def _upload_s3_online(shop_id: str, shopee_resp: dict, total: int) -> bool:
    """调用线上 upload_shopee_product_details 接口上传 S3（source='items_list'）。"""
    payload = _build_s3_payload(shop_id, shopee_resp, total)
    resp = _get_http_session().post(
        UPLOAD_S3_URL,
        headers={
            "accept": "application/json",
            "Authorization": UPLOAD_API_TOKEN,
            "Content-Type": "application/json",
        },
        params={"country": CC, "source": "items_list"},
        json=payload,
        timeout=20,
    )
    resp.raise_for_status()
    body = resp.json()
    if body.get("code") != 200:
        raise RuntimeError(f"线上S3上传接口业务失败: code={body.get('code')} msg={body.get('message')}")
    return bool((body.get("data") or {}).get("s3_uploaded", True))


@retry(tries=2, delay=1)
def _request(shop_id, offset, cookies, upload_s3=True):
    """
    本地签名 + 纯直连请求 Shopee items/list，成功返回商品后调用线上接口上传 S3。
    返回 (shopee_response, s3_uploaded, items_count, total, proxy_tag)
    """
    spc_u = cookies.get("SPC_U") or cookies.get("userid") or "0"
    csrf_token = cookies.get("csrftoken", "")
    spc_cds_chat = cookies.get("SPC_CDS_CHAT", "0d6c05e6-4389-4e54-bcff-2a84f3288b4e")

    base_url = f"https://{SIGN_DOMAIN}/webchat/api/v1.2/mini/items/list"
    params = {
        "shop_id": str(shop_id),
        "per_page": "60",
        "offset": str(offset),
        "choice_req_meta": '{"is_combined_choice":null,"choice_shop_cursors":[]}',
        "_uid": f"0-{spc_u}",
        "_v": "9.1.17",
        "csrf_token": csrf_token,
        "SPC_CDS_CHAT": spc_cds_chat,
        "x-shop-region": CC,
        "_api_source": "pcmall",
    }
    url = f"{base_url}?{urlencode(params)}"
    page_url = f"https://{SIGN_DOMAIN}/"

    acct = _extract_account_id(cookies)
    acct_lock = _get_acct_lock(acct or f"anon:{id(cookies)}")
    with acct_lock:
        env_config = _get_env_config()
        buyer_dom = _BUYER_DOMAIN_MAP.get(CC, "")
        page_referer = (f"https://{buyer_dom}/" if buyer_dom else (env_config.get("referer") or f"https://{SIGN_DOMAIN}/webchat/chat"))
        ua = _coherent_ua(env_config.get("ua"))
        client, sess_key = _acquire_upstream_session(acct)
        try:
            pcmall_tok = _get_pcmall_token(acct, client, cookies, csrf_token, spc_cds_chat, ua)
            headers = _build_seller_headers(page_referer, cookies, env_config, auth_token=pcmall_tok)
            _sign_seller_headers(
                url=url,
                page_url=page_url,
                page_referer=page_referer,
                cookies=cookies,
                headers=headers,
            )
            resp = client.get(url, headers=headers, cookies=cookies, impersonate=_SELLER_IMPERSONATE)
            resp_cookies = {k: v for k, v in resp.cookies.get_dict().items() if k and v is not None}
            if resp_cookies and isinstance(cookies, dict):
                cookies.update(resp_cookies)
            if resp.status_code >= 400:
                if resp.status_code == 401:
                    _get_env_config(force=True)
                _evict_upstream_session(sess_key)
                raise RuntimeError(f"Shopee上游返回 HTTP {resp.status_code}: {resp.text[:300]}")
            shopee_resp = resp.json()
        except RuntimeError:
            raise
        except Exception:
            _evict_upstream_session(sess_key)
            raise
        finally:
            if sess_key is None:
                _close_cf_session(client)

    if not isinstance(shopee_resp, dict):
        return shopee_resp, False, 0, 0, " direct"

    items = shopee_resp.get("items") or []
    items_count = len(items)
    total = shopee_resp.get("total", 0)
    is_error = (
        shopee_resp.get("6")
        or shopee_resp.get("error")
        or shopee_resp.get("error_code")
        or _is_risk_90309999(shopee_resp)
    )

    s3_uploaded = False
    if items and upload_s3 and not is_error:
        s3_uploaded = _upload_s3_online(str(shop_id), shopee_resp, total)

    return shopee_resp, s3_uploaded, items_count, total, " direct"


# ====== 队列操作 ======

def _fetch():
    item = rds.rpoplpush(QUEUE_KEY, PROC_KEY)
    if item:
        rds.hset(TMOUT_KEY, item, str(int(time.time())))
    return item


def _ack(sid):
    rds.lrem(PROC_KEY, 1, sid)
    rds.hdel(TMOUT_KEY, sid)


def _nack(sid):
    rds.lrem(PROC_KEY, 1, sid)
    rds.hdel(TMOUT_KEY, sid)
    rds.rpush(QUEUE_KEY, sid)


def _recover():
    now = int(time.time())
    all_t = rds.hgetall(TMOUT_KEY)
    n = 0
    for sid, ts in all_t.items():
        if now - int(ts) > TASK_TIMEOUT:
            _nack(sid)
            n += 1
    tset = set(all_t.keys())
    for sid in rds.lrange(PROC_KEY, 0, -1):
        if sid not in tset:
            rds.lrem(PROC_KEY, 1, sid)
            rds.rpush(QUEUE_KEY, sid)
            n += 1
    if n:
        logger.warning(f"[回收-{CC}] {n} 个超时任务放回队列")


_RETURN_LUA = """
local items = redis.call('LRANGE', KEYS[2], 0, -1)
if #items == 0 then return 0 end
for i = 1, #items do
    redis.call('RPUSH', KEYS[1], items[i])
    redis.call('HDEL', KEYS[3], items[i])
end
redis.call('DEL', KEYS[2])
return #items
"""
_return_script = None


def _return_all():
    global _return_script
    if _return_script is None:
        _return_script = rds.register_script(_RETURN_LUA)
    n = _return_script(keys=[QUEUE_KEY, PROC_KEY, TMOUT_KEY])
    if n:
        logger.warning(f"[回收-{CC}] {n} 个任务放回队列")


# ====== 采集单个店铺 ======

# ====== 直连最大化吞吐与防封控调度（全局限流 / 阶梯休眠 / 软轮换 / 异步过码） ======
from concurrent.futures import ThreadPoolExecutor as _CapPool

IP_MAX_QPS = float(os.environ.get("IP_MAX_QPS", "2.0"))
SOFT_ROTATE_PAGES = int(os.environ.get("SOFT_ROTATE_PAGES", "15"))
ASYNC_CAPTCHA = os.environ.get("ASYNC_CAPTCHA", "1") == "1"

_ip_rate_lock = threading.Lock()
_ip_next_ts = 0.0
_cap_executor = _CapPool(max_workers=2, thread_name_prefix="async_cap")


def _wait_ip_rate_limit():
    global _ip_next_ts
    if IP_MAX_QPS <= 0:
        return
    min_gap = 1.0 / IP_MAX_QPS
    with _ip_rate_lock:
        now = time.monotonic()
        wait_s = _ip_next_ts - now
        if wait_s > 0:
            _ip_next_ts = _ip_next_ts + min_gap * random.uniform(0.85, 1.25)
        else:
            _ip_next_ts = now + min_gap * random.uniform(0.85, 1.25)
    if wait_s > 0:
        time.sleep(wait_s)


def _reset_sign_streak(cc: str, phone: str):
    if phone:
        try:
            rds.delete(f"shopee:sign_streak:{cc}_DIRECT:{phone}")
        except Exception:
            pass


SIGN_FAIL_SLEEP_SECONDS = int(os.environ.get("SIGN_FAIL_SLEEP_SECONDS", str(7 * 24 * 3600)))


def _tiered_sign_sleep(cc: str, phone: str, acc_obj: dict):
    """签名/风控被拒休眠：默认休眠 7 天，避免失效号反复醒来空耗线程。"""
    if not phone:
        return
    try:
        rds.hset(pool.account_key, phone, json.dumps(acc_obj, ensure_ascii=False))
    except Exception:
        pass
    sleep_s = SIGN_FAIL_SLEEP_SECONDS
    try:
        rds.set(f"{pool.sleep_prefix}{phone}", "1", ex=sleep_s)
        rds.srem(pool.lock_key, phone)
    except Exception:
        pool.put_cookie(phone, "sign_fail", acc_obj)
    _untrack_lock(phone)
    logger.warning(f"[{cc}] 账号 {phone} 签名/风控被拒，休眠 {sleep_s // 3600} 小时（{sleep_s // 86400} 天）")


def _bg_solve_captcha(cc: str, phone: str, acc_obj: dict, tracking_id: str, cookies_snapshot: dict):
    try:
        res = _solve_captcha_online(tracking_id, cookies_snapshot, max_retry=5)
        if isinstance(res, str):
            acc_obj.setdefault("cookies", {}).update(cookies_snapshot)
            acc_obj["cookies"]["AC_CERT_D"] = res
            rds.hset(pool.account_key, phone, json.dumps(acc_obj, ensure_ascii=False))
            logger.success(f"[{cc}] 后台异步过码通过 账号 {phone}，AC_CERT_D 已回写 Redis")
        else:
            rds.set(f"{pool.sleep_prefix}{phone}", "1", ex=600)
            logger.warning(f"[{cc}] 后台异步过码未通过 账号 {phone}，短冷却 10 分钟")
    except Exception as exc:
        logger.warning(f"[{cc}] 后台异步过码异常 账号 {phone}: {exc}")
    finally:
        try:
            rds.srem(pool.lock_key, phone)
        except Exception:
            pass
        _untrack_lock(phone)


def _collect(shop_id, acc, stop):
    phone = acc.get("phone", "")
    cookies = acc["cookies"]
    proxy_tag = " direct"
    rate_tag = ""
    init_cnt = pool.get_count(phone)

    logger.info(
        f"采集店铺 {shop_id}({CC})，账号 {phone} cnt={init_cnt}/{pool.LIMIT} "
        f"has_AC={bool(cookies.get('AC_CERT_D'))}（直连无代理）"
    )

    sign_fails = 0
    req_fails = 0
    empty_fails = 0
    err_swaps = 0
    offset = 0
    collected = 0
    total = None
    pages = 0
    acct_pages = 0
    holding_account = True

    def _swap_account(reason_status: str, acc_obj=None) -> bool:
        nonlocal acc, phone, cookies, sign_fails, req_fails, empty_fails, acct_pages, holding_account
        old_phone = phone
        if old_phone and holding_account:
            if reason_status == "sign_fail":
                _tiered_sign_sleep(CC, old_phone, acc)
            else:
                if reason_status not in ("banned", "captcha"):
                    rds.hset(pool.account_key, old_phone, json.dumps(acc, ensure_ascii=False))
                pool.put_cookie(old_phone, reason_status, acc_obj)
                _untrack_lock(old_phone)
            _evict_upstream_session(_extract_account_id(cookies))
            holding_account = False
        new = pool.try_get_cookie(CC)
        if not new:
            return False
        acc, phone, cookies = new, new["phone"], new["cookies"]
        _track_lock(phone)
        holding_account = True
        sign_fails = 0
        req_fails = 0
        empty_fails = 0
        acct_pages = 0
        return True

    try:
        while pages < 50 and not stop.is_set():
            cur_cnt = pool.get_count(phone)
            if cur_cnt >= pool.LIMIT:
                if total and collected >= total * 0.5:
                    logger.info(
                        f"店铺 {shop_id}({CC}) 账号 {phone} 达到上限 cnt={cur_cnt}/{pool.LIMIT}，"
                        f"但已采集{collected}/{total}(>50%)，继续完成"
                    )
                else:
                    logger.warning(f"店铺 {shop_id}({CC}) 账号 {phone} 达到上限 cnt={cur_cnt}/{pool.LIMIT}，换号")
                    if not _swap_account("limit"):
                        logger.warning(f"无可用 {CC} 直连账号，任务放回队列")
                        return "retry"
                    logger.info(f"换号继续店铺 {shop_id}({CC}) -> 新账号 {phone} cnt={pool.get_count(phone)}/{pool.LIMIT}")
                    continue

            gap_s = None
            used_cnt = cur_cnt
            t_req = time.monotonic()
            try:
                gap_s = _RATE_TRACKER.tick(CC, phone)
                used_cnt = pool.incr_count(phone)
                t_req = time.monotonic()
                res, s3_ok, items_count, api_total, proxy_tag = _request(
                    shop_id, offset, cookies, upload_s3=True
                )
                cost_ms = int((time.monotonic() - t_req) * 1000)
                rate_tag = format_rate_tag(used_cnt, pool.LIMIT, gap_s, cost_ms)
                req_fails = 0
            except Exception as e:
                cost_ms = int((time.monotonic() - t_req) * 1000)
                rate_tag = format_rate_tag(used_cnt, pool.LIMIT, gap_s, cost_ms)
                req_fails += 1
                err_text = str(e)
                logger.error(f"账号 {phone} 请求异常 [{req_fails}/{REQ_FAIL_MAX}] {rate_tag}: {err_text}")
                if "timed out" in err_text.lower():
                    logger.warning(f"店铺 {shop_id}({CC}) 请求超时，释放账号 {phone} 并将店铺放回队列")
                    return "retry"
                if req_fails >= REQ_FAIL_MAX:
                    if err_swaps < 1:
                        err_swaps += 1
                        logger.warning(f"账号 {phone} 连续请求异常 {req_fails} 次 cnt={used_cnt}/{pool.LIMIT}，释放并换号")
                        if not _swap_account("ok"):
                            logger.warning(f"无可用 {CC} 直连账号，任务放回队列")
                            return "retry"
                        logger.info(f"换号继续店铺 {shop_id}({CC}) -> 新账号 {phone} cnt={pool.get_count(phone)}/{pool.LIMIT}")
                    else:
                        logger.warning(f"店铺 {shop_id}({CC}) 换号后仍连续请求异常 {req_fails} 次，任务放回队列")
                        return "retry"
                else:
                    time.sleep(1.5)
                continue

            if not res or not isinstance(res, dict):
                empty_fails += 1
                logger.warning(
                    f"账号 {phone} 返回空/非dict [{empty_fails}/{EMPTY_FAIL_MAX}] "
                    f"{rate_tag}{proxy_tag} raw={str(res)[:200]}"
                )
                if empty_fails >= EMPTY_FAIL_MAX:
                    if err_swaps < 1:
                        err_swaps += 1
                        logger.warning(f"账号 {phone} 连续返回空/非dict {empty_fails} 次，释放并换号")
                        if not _swap_account("ok"):
                            logger.warning(f"无可用 {CC} 直连账号，任务放回队列")
                            return "retry"
                    else:
                        return "retry"
                else:
                    time.sleep(2)
                continue
            empty_fails = 0

            # 1) 验证码（纯直连）
            if res.get("6"):
                tracking_id = (res.get("6") or {}).get("0", "")
                solved = False

                for cap_i in range(CAPTCHA_RETRY):
                    if not tracking_id:
                        break
                    cap_url = _build_captcha_url(tracking_id, CAPTCHA_DOMAIN)
                    logger.info(
                        f"账号 {phone} 触发验证码（直连 {rate_tag}{proxy_tag} {brief_resp(res)}），"
                        f"尝试过验证 [{cap_i+1}/{CAPTCHA_RETRY}]"
                    )
                    with captcha_miss_scope(
                        CC,
                        phone=phone,
                        target=f"shop={shop_id}",
                        proxy=f"online:{CAPTCHA_IP_MODE}",
                        source=Path(__file__).name,
                        notify_fn=_feishu,
                    ):
                        cap_result = _solve_captcha_online(tracking_id, cookies, max_retry=5)

                    if isinstance(cap_result, str):
                        acc["cookies"].update(cookies)
                        acc["cookies"]["AC_CERT_D"] = cap_result
                        cookies = acc["cookies"]
                        rds.hset(pool.account_key, phone, json.dumps(acc, ensure_ascii=False))
                        logger.success(
                            f"账号 {phone} 线上验证码通过(ip_mode={CAPTCHA_IP_MODE})，AC_CERT_D已同步更新到Redis"
                        )
                        solved = True
                        break

                    if isinstance(cap_result, int):
                        logger.warning(
                            f"账号 {phone} 验证码类型 type={cap_result}，非type5/10/11，"
                            f"重新请求刷新 [{cap_i+1}/{CAPTCHA_RETRY}]"
                        )
                        try:
                            pool.incr_count(phone)
                            res_p, _, _, _, _ = _request(shop_id, offset, cookies, upload_s3=False)
                        except Exception:
                            logger.warning(f"账号 {phone} 刷新请求异常，重试")
                            continue
                        if isinstance(res_p, dict) and res_p.get("6"):
                            new_tid = (res_p.get("6") or {}).get("0", "")
                            if new_tid:
                                tracking_id = new_tid
                                continue
                        if isinstance(res_p, dict) and res_p and not res_p.get("6"):
                            solved = True
                            break
                        continue

                    logger.warning(
                        f"账号 {phone} 验证码解题失败，重新请求刷新验证码 [{cap_i+1}/{CAPTCHA_RETRY}]"
                    )
                    try:
                        pool.incr_count(phone)
                        res2, _, _, _, _ = _request(shop_id, offset, cookies, upload_s3=False)
                    except Exception:
                        continue
                    if isinstance(res2, dict) and res2.get("6"):
                        tracking_id = (res2.get("6") or {}).get("0", "") or tracking_id
                    elif isinstance(res2, dict) and res2:
                        solved = True
                        break
                    continue

                if solved:
                    continue

                logger.warning(f"账号 {phone} 验证码 {CAPTCHA_RETRY} 次都未通过 cnt={pool.get_count(phone)}/{pool.LIMIT}，换号")
                if not _swap_account("captcha", acc):
                    return "retry"
                continue

            # 2) 封号检测
            is_banned, decoded1 = decode_field1_reason(res)
            if is_banned:
                logger.error(f"账号 {phone} 被封! {rate_tag}{proxy_tag} decoded={decoded1} {brief_resp(res)}")
                if not _swap_account("banned", acc):
                    return "retry"
                continue

            # 3) 合规/签名被拒（严格检查非正常页错误字段）
            if _is_risk_90309999(res):
                sign_fails += 1
                extra1 = f" decoded1={decoded1}" if decoded1 else ""
                logger.warning(
                    f"账号 {phone} 签名/风控被拒 [{sign_fails}/{SIGN_FAIL_MAX}] "
                    f"{rate_tag}{proxy_tag} {brief_resp(res)}{extra1}"
                )
                if sign_fails >= SIGN_FAIL_MAX:
                    logger.warning(
                        f"账号 {phone} 签名/风控异常 {sign_fails} 次 cnt={pool.get_count(phone)}/{pool.LIMIT}，休眠并换号"
                    )
                    if not _swap_account("sign_fail"):
                        return "retry"
                continue

            # 4) 授权参数过期
            if res.get("error_code") == "user_is_unauthorizedUser is unauthorized.":
                logger.error(f"账号 {phone} 授权参数过期 {rate_tag}{proxy_tag} {brief_resp(res)}")
                _get_env_config(force=True)
                _feishu("BR直连采集：账号授权参数过期，任务终止！")
                stop.set()
                return "fatal"

            # 5) 其他错误
            if res.get("error"):
                ec, em = res["error"], res.get("error_msg", "")
                extra1 = f" decoded1={decoded1}" if decoded1 else ""
                logger.warning(f"账号 {phone} 接口返回错误 error={ec} msg={em} {rate_tag}{proxy_tag} {brief_resp(res)}{extra1}")
                if ec == 10005 or "401" in str(em):
                    return "retry"
                time.sleep(2)
                continue

            # 6) 正常数据
            collected += items_count
            total = api_total
            next_off = res.get("next_offset", 0)
            pages += 1
            acct_pages += 1
            sign_fails = 0
            _reset_sign_streak(CC, phone)

            if items_count > 0 and s3_ok:
                logger.success(
                    f"店铺 {shop_id}({CC}) 账号 {phone} 第{pages}页 offset={offset} 获取{items_count}条 "
                    f"累计{collected}/{total} S3已上传 {rate_tag}{proxy_tag}"
                )
            elif items_count > 0 and not s3_ok:
                logger.warning(
                    f"店铺 {shop_id}({CC}) 账号 {phone} 第{pages}页 offset={offset} 获取{items_count}条 "
                    f"S3上传失败 {rate_tag}{proxy_tag}"
                )
                return "retry"
            else:
                logger.info(
                    f"店铺 {shop_id}({CC}) 账号 {phone} 第{pages}页 offset={offset} 无商品数据 {rate_tag}{proxy_tag}"
                )

            if total is not None and next_off >= total:
                logger.info(f"店铺 {shop_id}({CC}) 账号 {phone} 采集完成，共 {collected} 条")
                return "done"

            offset = next_off
            time.sleep(random.uniform(0.3, 0.8))

    finally:
        if holding_account and phone:
            rds.hset(pool.account_key, phone, json.dumps(acc, ensure_ascii=False))
            pool.put_cookie(phone, "ok")
            _untrack_lock(phone)
            logger.debug(
                f"[释放账号] {shop_id}({CC}) {phone} cnt={pool.get_count(phone)}/{pool.LIMIT} "
                f"pages={pages} collected={collected}"
            )

    if total and collected >= total * 0.8:
        return "done"
    if collected > 0 and not total:
        return "done"
    if pages >= 50:
        return "done"
    return "retry"


# ====== 主循环 ======

class DirectCollector:
    def __init__(self, concurrent=1):
        self.concurrent = concurrent
        self._stop = threading.Event()
        self._done = 0
        self._lock = threading.Lock()
        signal.signal(signal.SIGINT, self._shutdown)
        signal.signal(signal.SIGTERM, self._shutdown)

    def _shutdown(self, *_):
        self._stop.set()
        _return_all()
        _release_held_locks()
        logger.info("安全退出")

    def run(self):
        if CLEAR_LOCKS_ON_START:
            pool.clear_locks()
        atexit.register(_release_held_locks)
        acct_cnt = rds.hlen(ACCOUNT_POOL_KEY)
        logger.info(
            f"BR 直连无代理采集启动，并发={self.concurrent}，"
            f"账号池={ACCOUNT_POOL_KEY} ({acct_cnt} 个)，队列={QUEUE_KEY}"
        )

        while not self._stop.is_set():
            try:
                _recover()
                q_type = rds.type(QUEUE_KEY)
                if q_type not in ("none", "list"):
                    logger.error(
                        f"队列键 {QUEUE_KEY} 类型为 {q_type}（应为 list；账号请写入 {ACCOUNT_POOL_KEY} hash），"
                        f"暂停本轮等待修正..."
                    )
                    time.sleep(10)
                    continue
                if rds.llen(QUEUE_KEY) > 0:
                    threads = [
                        threading.Thread(target=self._worker, args=(i + 1,), daemon=True)
                        for i in range(self.concurrent)
                    ]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join()
                    logger.info(f"本轮完成，累计成功: {self._done}, 队列剩余: {rds.llen(QUEUE_KEY)}")
                    continue

                rem = rds.llen(PROC_KEY)
                if rem:
                    logger.info(f"主队列空，处理中={rem}，等 10 秒")
                    time.sleep(10)
                else:
                    logger.info("队列为空，等 60 秒")
                    time.sleep(60)
            except Exception:
                logger.error(traceback.format_exc())
                _return_all()
                _feishu("BR直连采集循环异常！")
                time.sleep(60)

        _return_all()

    def _worker(self, wid):
        logger.debug(f"[线程{wid}] 启动")
        while not self._stop.is_set():
            shop_id = _fetch()
            if not shop_id:
                break
            acc = pool.get_cookie(CC)
            if not acc:
                _nack(shop_id)
                time.sleep(5)
                continue
            phone = acc.get("phone", "")
            _track_lock(phone)
            logger.info(f"[线程{wid}] {CC} {phone} -> {shop_id}")
            try:
                r = _collect(shop_id, acc, self._stop)
                if r == "fatal":
                    _nack(shop_id)
                    break
                if r == "done":
                    _ack(shop_id)
                    with self._lock:
                        self._done += 1
                    logger.info(f"[线程{wid}] {CC} {shop_id} 完成 (累计:{self._done})")
                else:
                    _nack(shop_id)
            except Exception:
                logger.error(f"[线程{wid}] {shop_id} 异常:\n{traceback.format_exc()}")
                _nack(shop_id)
        logger.debug(f"[线程{wid}] 退出")


if __name__ == "__main__":
    CONCURRENT = int(os.environ.get("BR_DIRECT_CONCURRENT", "1"))
    DirectCollector(concurrent=CONCURRENT).run()
