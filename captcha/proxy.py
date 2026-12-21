# -*- coding: utf-8 -*-
"""验证码过码出口代理（Comonxp sticky session）。

每个实例固定一个 session；需要新出口时新建实例/调 new_proxy_url()。

注意：本机 Clash 的 fake-IP 会把 pr-na.comonxp.com 解析成 198.18.x，
导致代理连接不到真实主机。可用 PROXY_HOST_IP 指定真实 IP 直连
（示例：PROXY_HOST_IP=43.159.28.190），多 IP 用逗号分隔随机选。
"""
import os
import random
import secrets
import string
from typing import Dict, Literal, Optional

PROXY_SESSION_LENGTH = 16
PROXY_SESSION_TIME_MINUTES = 15

_FAKE_IP_PREFIX = "198.18."          # Clash fake-IP 网段
_resolved_cache: Dict[str, list] = {}


def _resolve_real_host(host: str) -> list:
    """host 被 Clash 解析进 198.18.x 时，走 Clash 的 DoH 取真实 A 记录并缓存。"""
    if host in _resolved_cache:
        return _resolved_cache[host]
    import socket
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET)
        ips = [i[4][0] for i in infos]
    except Exception:
        ips = []
    if ips and not all(ip.startswith(_FAKE_IP_PREFIX) for ip in ips):
        _resolved_cache[host] = ips
        return ips
    # Clash fake-IP 或解析失败 → DoH
    try:
        from curl_cffi import requests as _c
        with _c.Session(timeout=8) as s:
            r = s.get("https://dns.google/resolve", params={"name": host, "type": "A"},
                      proxies={"http": "http://127.0.0.1:7897", "https": "http://127.0.0.1:7897"})
        ips = [a["data"] for a in r.json().get("Answer", []) if a.get("type") == 1]
    except Exception:
        ips = []
    _resolved_cache[host] = ips
    return ips


def generate_random_string(length: int = PROXY_SESSION_LENGTH) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


class ComonxpProxy:
    def __init__(self, session: Optional[str] = None) -> None:
        # 一个实例固定一个 Comonxp sticky session；需要新 session 时新建实例。
        self.session = session or generate_random_string()
        self._host = os.environ.get("PROXY_HOST", "pr-na.comonxp.com:2333")
        # 绕过 Clash fake-IP：优先环境变量，其次 DoH 自动解析真实 IP
        real_ips = [x.strip() for x in os.environ.get("PROXY_HOST_IP", "").split(",") if x.strip()]
        if not real_ips:
            host, _, port = self._host.rpartition(":")
            real_ips = _resolve_real_host(host)
            if real_ips:
                port = port or "2333"
                self._host = f"{random.choice(real_ips)}:{port}"
        elif real_ips:
            port = self._host.rsplit(":", 1)[-1]
            self._host = f"{random.choice(real_ips)}:{port}"
        self._user = os.environ.get("PROXY_USER", "th_zone_test-zone-adam")
        self._password = os.environ.get("PROXY_PASS", "Acc2a_rU8")

    def get_proxy(self, client_type: Literal["curl_cffi", "httpx"] = "curl_cffi") -> Dict[str, str]:
        """返回当前实例固定 session 的代理配置。"""
        user = (
            f"{self._user}-sessid-{self.session}"
            f"-sesstime-{PROXY_SESSION_TIME_MINUTES}"
        )
        url = f"http://{user}:{self._password}@{self._host}"
        if client_type == "httpx":
            return {"http://": url, "https://": url}
        return {"http": url, "https": url}

    @property
    def proxies(self) -> Dict[str, str]:
        return self.get_proxy("curl_cffi")


def new_proxy_url() -> str:
    """新 sticky session 的代理 URL 字符串；供 solve_captcha(proxy=...) 使用。"""
    return ComonxpProxy().proxies["http"]


