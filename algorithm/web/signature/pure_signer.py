"""纯算 SAP 签名器：任意路径签名。

PureSigner 绑定一个 origin，首次遇到新路径时补一份“首次访问”的运行时状态；
模块级 sign() 负责 params 合并、af-ac-enc-dat 和可选 token 透传。
"""
import copy
import threading
from urllib.parse import urlsplit

from algorithm.web.signature.core import sign as _sign
from algorithm.web.signature.envelope import _url_with_params, generate_enc_dat
from algorithm.web.signature.profile import PROFILE

__all__ = ["PureSigner", "sign"]

_signers = {}
_signers_lock = threading.Lock()


class PureSigner:
    """单 origin 的纯算 SAP 签名器；同一实例内串行调用。"""

    def __init__(self, origin, profile=None):
        self.origin = origin.rstrip("/")
        self._lock = threading.Lock()
        if profile is None:
            profile = PROFILE
        elif hasattr(profile, "data"):
            profile = profile.data
        self._profile = copy.deepcopy(profile)
        self._set_origin()

    def _set_origin(self):
        """把基线里抓包页面的 origin/host 换成当前站点。"""
        parsed = urlsplit(self.origin)
        host = parsed.hostname or ""
        state = self._profile["runtime_state"]
        if isinstance(state[0], dict):
            state[0] = {self.origin + "/": 1}
        # 73212 = location.href, 81491 = location.hostname。
        self._profile["plain_inputs"]["73212"] = self.origin + "/"
        self._profile["plain_inputs"]["81491"] = host

    def _register_route(self, path):
        """给未抓包的路径补一份首次访问状态。"""
        state = self._profile["runtime_state"]
        metrics = state[24].get(path)
        if metrics is None:
            metrics = state[24][path] = {
                "Vi9": 0, "VYD": 0, "VLf": 0, "VLp": 0,
                "VYZ": 0, "Viq": 0, "VLm": {},
            }
        state[45].setdefault(path, 1)
        # SDK 每次请求都会累加该路径的调用计数。
        for key in ("Vi9", "VLf", "VYZ"):
            metrics[key] = int(metrics.get(key, 0)) + 1

    def sign(self, url, method="GET", body=None):
        """返回 ``x-sap-ri`` / ``x-sap-sec`` 两个请求头。"""
        parsed = urlsplit(url)
        origin = parsed.scheme + "://" + parsed.netloc
        if origin.rstrip("/") != self.origin:
            raise ValueError("PureSigner 只签初始化时的 origin：" + self.origin)
        path = parsed.path or "/"
        with self._lock:
            self._register_route(path)
            headers = _sign(url, method=method, body=body, profile=self._profile)
        return {"x-sap-ri": headers["x-sap-ri"], "x-sap-sec": headers["x-sap-sec"]}


def _get_signer(origin):
    with _signers_lock:
        signer = _signers.get(origin)
        if signer is None:
            signer = _signers[origin] = PureSigner(origin)
        return signer


def sign(url, method="GET", params=None, body=None, sz_token=None, af_token=None):
    """返回 x-sap-ri / x-sap-sec / af-ac-enc-dat，并透传已有 token。"""
    method = method.upper()
    if method == "GET" and body is not None:
        raise ValueError("For GET put parameters in the URL and omit body")
    if sz_token is not None and (not isinstance(sz_token, str) or not sz_token or len(sz_token) >= 300):
        raise ValueError("Supply an existing server-issued SZ token shorter than 300 characters")
    if af_token is not None and (not isinstance(af_token, str) or not af_token):
        raise ValueError("Supply an existing server-issued AF token")
    url = _url_with_params(url, params)
    parsed = urlsplit(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    headers = _get_signer(origin).sign(url, method=method, body=body)
    headers["af-ac-enc-dat"] = generate_enc_dat()
    if sz_token is not None:
        headers["sz-token"] = sz_token
    if af_token is not None:
        headers["af-ac-enc-sz-token"] = af_token
    return headers
