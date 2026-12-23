"""IPIPGO-only 出口代理配置与提取（读取 .env / 环境变量，禁止其他供应商或本地写死代理）。"""

from __future__ import annotations

import ipaddress
import os
import random
from pathlib import Path
from urllib.parse import urlencode

import requests

from service.models.app.device.AppContextModel import TransportSettings

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_LOCAL_ENV_PATH = _PROJECT_ROOT / ".env"
_TK_ENV_PATH = Path("/Users/wangyunzhi/PycharmProjects/tk_device_register_unidbg/.env")

_ALLOWED_ENV_KEYS = frozenset({
    "TK_PROXY_PROVIDER",
    "TK_PROXY_PROTOCOL",
    "TK_PROXY_API_KEY",
    "TK_PROXY_SESSION_MINUTES",
    "TK_PROXY_REGION",
    "VPSNB_PROXY_HOST",
    "VPSNB_PROXY_PORT",
    "VPSNB_PROXY_USER_ID",
    "VPSNB_PROXY_ORDER_ID",
    "VPSNB_PROXY_PASSWORD",
    "VPSNB_PROXY_SESSION_MINUTES",
    "OXYLABS_DC_USER",
    "OXYLABS_DC_PASSWORD",
    "SHIFTER_USER",
    "SHIFTER_PASSWORD",
    "SHIFTER_HOST",
    "SHIFTER_PORT",
    "SHIFTER_PROTOCOL",
    "SHIFTER_TYPE",
    "SHIFTER_TTL",
    "SHIFTER_STRICT",
    "SHIFTER_UDP",
})


def _parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key not in _ALLOWED_ENV_KEYS:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        values[key] = value
    return values


def proxy_setting(name: str, default: str = "") -> str:
    """按 环境变量 -> 本项目 .env -> tk_device_register_unidbg/.env 读取 IPIPGO 配置。"""
    if name in os.environ and os.environ[name].strip():
        return os.environ[name].strip()
    for env_path in (_LOCAL_ENV_PATH, _TK_ENV_PATH):
        parsed = _parse_env_file(env_path)
        if name in parsed and parsed[name].strip():
            return parsed[name].strip()
    return str(default)


def validate_region(region: str) -> str:
    """校验出口国家码：必须为两位 ASCII 字母（如 ID / BR / TW / TH / VN）。"""
    if not isinstance(region, str):
        raise ValueError("必须提供有效的两位国家代码")
    code = region.strip().upper()
    if len(code) != 2 or not code.isascii() or not code.isalpha():
        raise ValueError(f"代理国家代码必须为两位字母，收到：{region!r}")
    return code


def ensure_ipipgo_only() -> None:
    """强制校验只允许使用 ipipgo，不允许切换其他供应商。"""
    provider = proxy_setting("TK_PROXY_PROVIDER", "ipipgo").strip().lower()
    if provider != "ipipgo":
        raise ValueError(f"当前仅允许使用 ipipgo 代理，禁止使用其他供应商：{provider!r}")


def extraction_url(region: str) -> str:
    """构造 IPIPGO 单次提取 URL；返回 URL 含密钥，严禁写入公共日志。"""
    ensure_ipipgo_only()
    country = validate_region(region)
    key = proxy_setting("TK_PROXY_API_KEY")
    if not key:
        raise ValueError("未配置 IPIPGO 提取密钥 TK_PROXY_API_KEY")
    minutes = proxy_setting("TK_PROXY_SESSION_MINUTES", "10")
    if not minutes.isascii() or not minutes.isdecimal() or not 3 <= int(minutes) <= 60:
        raise ValueError(f"TK_PROXY_SESSION_MINUTES 必须为 3~60 的整数，收到：{minutes!r}")
    protocol = proxy_setting("TK_PROXY_PROTOCOL", "socks5").lower()
    if protocol not in ("http", "socks5"):
        raise ValueError(f"TK_PROXY_PROTOCOL 仅支持 http 或 socks5，收到：{protocol!r}")
    return "http://api.ipipgo.com/ip?" + urlencode({
        "cty": country,
        "c": 1,
        "pt": 2 if protocol == "socks5" else 1,
        "ft": "json",
        "pat": "\\n",
        "rep": 1,
        "key": key,
        "ts": int(minutes),
    })


def extract_ipipgo_proxy(region: str) -> str:
    """从 IPIPGO 提取单个代理地址（如 socks5h://ip:port）；提取请求本身走直连不借用环境代理。"""
    target_region = proxy_setting("TK_PROXY_REGION") or region
    url = extraction_url(target_region)
    try:
        with requests.Session() as session:
            session.trust_env = False
            response = session.get(url, timeout=(10, 20), allow_redirects=False)
    except requests.RequestException as error:
        raise ValueError(f"IPIPGO 提取连接失败：{type(error).__name__}") from error
    if response.status_code != 200:
        raise ValueError(f"IPIPGO 提取失败：HTTP {response.status_code}")
    try:
        payload = response.json()
    except ValueError as error:
        raise ValueError("IPIPGO 返回的内容不是有效 JSON") from error
    if not isinstance(payload, dict):
        raise ValueError("IPIPGO 返回格式无效")
    code = str(payload.get("code", ""))
    if code not in ("0", "200") or payload.get("success") is False:
        reason = {
            "205": "出口 IP 未加入白名单",
            "206": "暂无可用 IP",
            "207": "可用端口不足",
            "208": "出口不在允许的服务范围",
            "211": "流量不足，请补充套餐流量",
        }.get(code, f"code={code}")
        raise ValueError(f"IPIPGO 提取失败：{reason}")
    data = payload.get("data")
    if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict):
        raise ValueError("IPIPGO 未返回单个代理")
    try:
        address = ipaddress.ip_address(data[0]["ip"])
        raw_port = data[0]["port"]
        port_text = str(raw_port)
        valid_port = not isinstance(raw_port, bool) and port_text.isascii() and port_text.isdecimal()
        port = int(port_text) if valid_port else 0
    except (KeyError, ValueError, TypeError) as error:
        raise ValueError("IPIPGO 返回的代理 IP 或端口无效") from error
    if not 1 <= port <= 65535:
        raise ValueError("IPIPGO 返回的代理 IP 或端口无效")
    host = f"[{address}]" if address.version == 6 else str(address)
    protocol = proxy_setting("TK_PROXY_PROTOCOL", "socks5").lower()
    scheme = "socks5h" if protocol == "socks5" else "http"
    return f"{scheme}://{host}:{port}"


def ipipgo_transport(
    region: str,
    *,
    tcp_interface: str = "",
    tcp_send_sni: bool = True,
) -> TransportSettings:
    """提取 IPIPGO 代理并构造 HTTP + TCP 共用同一出口的 TransportSettings。"""
    proxy_url = extract_ipipgo_proxy(region)
    return TransportSettings(
        http_proxy=proxy_url,
        tcp_proxy=proxy_url,
        tcp_interface=tcp_interface,
        tcp_dns_mode="system",
        tcp_send_sni=tcp_send_sni,
    )


def shifter_transport(
    region: str = "br",
    *,
    protocol: str = "",
    session_id: str | None = None,
    session_minutes: int | None = None,
) -> TransportSettings:
    """按 .env 中的 SHIFTER_* 凭据构造动态国家/会话 Shifter 代理 TransportSettings。"""
    country = validate_region(region)
    customer = (proxy_setting("SHIFTER_CUSTOMER") or "").strip()
    user = (proxy_setting("SHIFTER_USER") or "").strip()
    if not customer and user:
        customer = user.split("-country-")[0]
    password = proxy_setting("SHIFTER_PASSWORD")
    host = proxy_setting("SHIFTER_HOST", "p.shifter.io")
    port = proxy_setting("SHIFTER_PORT", "443")
    proto = (protocol or proxy_setting("SHIFTER_PROTOCOL", "socks5")).strip().lower()
    if proto == "socks5":
        proto = "socks5h"
    if not (customer and password and host and port):
        raise ValueError("未配置完整 SHIFTER_CUSTOMER(或 SHIFTER_USER) / SHIFTER_PASSWORD / SHIFTER_HOST / SHIFTER_PORT")
    sess = session_id if session_id is not None else f"s{''.join(str(random.randint(0, 9)) for _ in range(8))}"
    ttl = session_minutes if session_minutes is not None else int(proxy_setting("SHIFTER_TTL", "60"))
    dyn_user = f"{customer}-country-{country}-sid-{sess}-ttl-{ttl}"
    proxy_url = f"{proto}://{dyn_user}:{password}@{host}:{port}"
    return TransportSettings(
        http_proxy=proxy_url,
        tcp_proxy=proxy_url,
        tcp_dns_mode="system",
        tcp_send_sni=True,
    )


def vpsnb_proxy_url(
    region: str,
    *,
    session_id: str | None = None,
    session_minutes: int | None = None,
    scheme: str = "socks5h",
) -> str:
    """构造 overseas-proxy.vpsnb.net 代理 URL（默认走 socks5h 以同时兼容 HTTPS 与 TCP 长连）。"""
    country = validate_region(region)
    host = proxy_setting("VPSNB_PROXY_HOST", "overseas-proxy.vpsnb.net")
    port = int(proxy_setting("VPSNB_PROXY_PORT", "10000"))
    user_id = proxy_setting("VPSNB_PROXY_USER_ID")
    order_id = proxy_setting("VPSNB_PROXY_ORDER_ID")
    password = proxy_setting("VPSNB_PROXY_PASSWORD")
    if not (user_id and order_id and password):
        raise ValueError("缺少 VPSNB 代理配置（VPSNB_PROXY_USER_ID / ORDER_ID / PASSWORD）")
    sess = session_id if session_id is not None else "".join(str(random.randint(0, 9)) for _ in range(6))
    sess_min = session_minutes if session_minutes is not None else int(proxy_setting("VPSNB_PROXY_SESSION_MINUTES", "1"))
    username = f"userID-{user_id}-orderid-{order_id}-region-{country}-sessionID-{sess}-sessiontime-{sess_min}"
    return f"{scheme}://{username}:{password}@{host}:{port}"


def vpsnb_transport(
    region: str,
    *,
    session_id: str | None = None,
    session_minutes: int | None = None,
    scheme: str = "socks5h",
    tcp_interface: str = "",
    tcp_send_sni: bool = True,
) -> TransportSettings:
    """构造基于 vpsnb 的 TransportSettings（每次可随机 6 位 sessionID 或指定粘性会话）。"""
    proxy_url = vpsnb_proxy_url(
        region,
        session_id=session_id,
        session_minutes=session_minutes,
        scheme=scheme,
    )
    return TransportSettings(
        http_proxy=proxy_url,
        tcp_proxy=proxy_url,
        tcp_interface=tcp_interface,
        tcp_dns_mode="system",
        tcp_send_sni=tcp_send_sni,
    )


def shifter_transport(
    region: str = "br",
    *,
    protocol: str = "",
    session_id: str | None = None,
    session_minutes: int | None = None,
) -> TransportSettings:
    """按 .env 中的 SHIFTER_* 凭据构造动态国家/会话 Shifter 代理 TransportSettings。"""
    country = validate_region(region)
    customer = (proxy_setting("SHIFTER_CUSTOMER") or "").strip()
    user = (proxy_setting("SHIFTER_USER") or "").strip()
    if not customer and user:
        customer = user.split("-country-")[0]
    password = proxy_setting("SHIFTER_PASSWORD")
    host = proxy_setting("SHIFTER_HOST", "p.shifter.io")
    port = proxy_setting("SHIFTER_PORT", "443")
    proto = (protocol or proxy_setting("SHIFTER_PROTOCOL", "socks5")).strip().lower()
    if proto == "socks5":
        proto = "socks5h"
    if not (customer and password and host and port):
        raise ValueError("未配置完整 SHIFTER_CUSTOMER(或 SHIFTER_USER) / SHIFTER_PASSWORD / SHIFTER_HOST / SHIFTER_PORT")
    sess = session_id if session_id is not None else f"s{''.join(str(random.randint(0, 9)) for _ in range(8))}"
    ttl = session_minutes if session_minutes is not None else int(proxy_setting("SHIFTER_TTL", "60"))
    dyn_user = f"{customer}-country-{country}-sid-{sess}-ttl-{ttl}"
    proxy_url = f"{proto}://{dyn_user}:{password}@{host}:{port}"
    return TransportSettings(
        http_proxy=proxy_url,
        tcp_proxy=proxy_url,
        tcp_dns_mode="system",
        tcp_send_sni=True,
    )


def oxylabs_dc_proxy_url(
    region: str,
    *,
    username: str = "",
    password: str = "",
    host: str = "dc.oxylabs.io",
    port: int = 8000,
    session_id: str | None = None,
) -> str:
    """构造 Oxylabs Datacenter HTTP 代理 URL（支持 -session-<id> 粘滞出口；仅限 80/443 HTTPS）。"""
    from urllib.parse import quote

    country = validate_region(region)
    user = (username or proxy_setting("OXYLABS_DC_USER")).strip()
    pw = password or proxy_setting("OXYLABS_DC_PASSWORD")
    if not (user and pw):
        raise ValueError("缺少 Oxylabs DC 代理凭据（OXYLABS_DC_USER / OXYLABS_DC_PASSWORD）")
    user_part = f"user-{user}-country-{country}"
    if session_id:
        user_part += f"-session-{session_id}"
    return f"http://{user_part}:{quote(pw, safe='')}@{host}:{port}"


def oxylabs_hybrid_transport(
    region: str,
    *,
    username: str = "",
    password: str = "",
    session_id: str | None = None,
    vpsnb_session_minutes: int = 1440,
    tcp_interface: str = "",
    tcp_send_sni: bool = True,
) -> TransportSettings:
    """混合传输：HTTPS(443) 走 Oxylabs DC 粘滞出口，Shopee 20443 长连走同区 vpsnb。"""
    sess = session_id or "".join(str(random.randint(0, 9)) for _ in range(8))
    http_url = oxylabs_dc_proxy_url(region, username=username, password=password, session_id=sess)
    tcp_url = vpsnb_proxy_url(region, session_minutes=vpsnb_session_minutes)
    return TransportSettings(
        http_proxy=http_url,
        tcp_proxy=tcp_url,
        tcp_interface=tcp_interface,
        tcp_dns_mode="system",
        tcp_send_sni=tcp_send_sni,
    )


def shifter_transport(
    region: str = "br",
    *,
    protocol: str = "",
    session_id: str | None = None,
    session_minutes: int | None = None,
) -> TransportSettings:
    """按 .env 中的 SHIFTER_* 凭据构造动态国家/会话 Shifter 代理 TransportSettings。"""
    country = validate_region(region)
    customer = (proxy_setting("SHIFTER_CUSTOMER") or "").strip()
    user = (proxy_setting("SHIFTER_USER") or "").strip()
    if not customer and user:
        customer = user.split("-country-")[0]
    password = proxy_setting("SHIFTER_PASSWORD")
    host = proxy_setting("SHIFTER_HOST", "p.shifter.io")
    port = proxy_setting("SHIFTER_PORT", "443")
    proto = (protocol or proxy_setting("SHIFTER_PROTOCOL", "socks5")).strip().lower()
    if proto == "socks5":
        proto = "socks5h"
    if not (customer and password and host and port):
        raise ValueError("未配置完整 SHIFTER_CUSTOMER(或 SHIFTER_USER) / SHIFTER_PASSWORD / SHIFTER_HOST / SHIFTER_PORT")
    sess = session_id if session_id is not None else f"s{''.join(str(random.randint(0, 9)) for _ in range(8))}"
    ttl = session_minutes if session_minutes is not None else int(proxy_setting("SHIFTER_TTL", "60"))
    dyn_user = f"{customer}-country-{country}-sid-{sess}-ttl-{ttl}"
    proxy_url = f"{proto}://{dyn_user}:{password}@{host}:{port}"
    return TransportSettings(
        http_proxy=proxy_url,
        tcp_proxy=proxy_url,
        tcp_dns_mode="system",
        tcp_send_sni=True,
    )
