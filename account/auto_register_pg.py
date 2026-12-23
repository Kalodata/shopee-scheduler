"""账号自动注册并直接结构化入库 PostgreSQL（public.account）。

对比 ``account/auto_register.py``：
1. 默认不写入本地 JSON 存档和 Redis（向 ``register_account`` 传 ``output_dir=None``）；
2. 在注册完成或结果待确认时，提前从 ``RegistrationContext`` / ``AppContext`` 提取、校验并同步
   全部标量检索列与 11 个 JSONB 对象，直接持久化到 PostgreSQL ``public.account`` 表；
3. 提供抢占取号（``FOR UPDATE SKIP LOCKED``）、状态/Cookie/JSONB 局部更新、历史 JSON 文件迁移入库，
   以及从数据库行无损组装回可运行 ``AppContext`` 的工具函数。
"""
from __future__ import annotations

import ipaddress
import json
import os
import secrets
import sys
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import psycopg
from loguru import logger
from pydantic import BaseModel, Field
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from account.auto_register import LOCAL_PROXY, _prepare_options, local_transport
from account.main import register_account
from clients.tls.client import ensure_nofile_limit, request as tls_request, scoped_sessions
from device.endpoints.request_config import release_context_lock, resolve_context_tls_kwargs
from device.generated.generate_app_context import default_report_stack, generate_app_context
from device.main import initialize_device
from device.region_context import expected_region, prepare_device_context
from algorithm.app.device.generated.generate_report_data import generate_report_data
from algorithm.app.device.report_helper import ReportHelper
from clients.tls.rust_client import choose_device_profile
from service.models.app.account.RegistrationBatchModel import RegistrationBatchResult, RegistrationJob
from service.models.app.account.RegistrationContextModel import RegistrationContext
from service.models.app.account.RegistrationOptionsModel import RegistrationOptions
from service.models.app.device.AppContextModel import (
    AppCollect,
    AppContext,
    AppCookie,
    AppHeaders,
    ServerState,
    TransportSettings,
)
from service.models.app.device.RegionProfileModel import RegionProfile
from service.models.app.device.report.config_model import ConfigPlaintext
from service.models.app.signature.SignatureDeviceModel import SignatureDevice

TABLE_NAME = "account"

STATUS_AVAILABLE = 0
STATUS_IN_USE = 1
STATUS_UNAVAILABLE = 2
STATUS_CAPTCHA_REQUIRED = 3
VALID_STATUSES = frozenset({
    STATUS_AVAILABLE,
    STATUS_IN_USE,
    STATUS_UNAVAILABLE,
    STATUS_CAPTCHA_REQUIRED,
})

JSONB_COLUMNS = (
    "region",
    "environment",
    "fingerprint",
    "config_plaintext",
    "algorithm",
    "report_signature",
    "cookie",
    "headers",
    "collect",
    "transport",
    "server",
)
UPDATABLE_JSONB_COLUMNS = frozenset(JSONB_COLUMNS)

_DEFAULT_PG_HOST = "127.0.0.1"
_DEFAULT_PG_PORT = 5432
_DEFAULT_PG_DATABASE = "shopee"
_DEFAULT_PG_USER = "shopee"
_DEFAULT_PG_SSLMODE = "prefer"
_DEFAULT_PG_CONNECT_TIMEOUT = 10

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_LOCAL_ENV_PATH = _PROJECT_ROOT / ".env"
_PG_ENV_KEYS = frozenset({
    "DATABASE_URL",
    "PG_DSN",
    "PGHOST",
    "PGPORT",
    "PGDATABASE",
    "PGUSER",
    "PGPASSWORD",
    "PGSSLMODE",
    "PGCONNECT_TIMEOUT",
})

_PACKAGE_REGION_MAP = {
    "com.shopee.id": "id",
    "com.shopee.br": "br",
    "com.shopee.tw": "tw",
    "com.shopee.th": "th",
    "com.shopee.vn": "vn",
    "com.shopee.my": "my",
    "com.shopee.ph": "ph",
    "com.shopee.sg": "sg",
}

_INSERT_ACCOUNT_SQL = f"""
    INSERT INTO {TABLE_NAME} (
        userid,
        app_version_3,
        sdk_version_1,
        package_name_19,
        email,
        password,
        exit_ip,
        exit_region,
        register_region,
        status,
        region,
        environment,
        fingerprint,
        config_plaintext,
        algorithm,
        report_signature,
        cookie,
        headers,
        collect,
        transport,
        server
    ) VALUES (
        %(userid)s,
        %(app_version_3)s,
        %(sdk_version_1)s,
        %(package_name_19)s,
        %(email)s,
        %(password)s,
        %(exit_ip)s::inet,
        %(exit_region)s,
        %(register_region)s,
        %(status)s,
        %(region)s::jsonb,
        %(environment)s::jsonb,
        %(fingerprint)s::jsonb,
        %(config_plaintext)s::jsonb,
        %(algorithm)s::jsonb,
        %(report_signature)s::jsonb,
        %(cookie)s::jsonb,
        %(headers)s::jsonb,
        %(collect)s::jsonb,
        %(transport)s::jsonb,
        %(server)s::jsonb
    )
    RETURNING id, userid, status, created_at
"""

_UPDATE_ACCOUNT_BY_ID_SQL = f"""
    UPDATE {TABLE_NAME}
    SET
        userid = %(userid)s,
        app_version_3 = %(app_version_3)s,
        sdk_version_1 = %(sdk_version_1)s,
        package_name_19 = %(package_name_19)s,
        email = COALESCE(%(email)s, email),
        password = COALESCE(%(password)s, password),
        exit_ip = COALESCE(%(exit_ip)s::inet, exit_ip),
        exit_region = COALESCE(%(exit_region)s, exit_region),
        register_region = %(register_region)s,
        status = %(status)s,
        region = %(region)s::jsonb,
        environment = %(environment)s::jsonb,
        fingerprint = %(fingerprint)s::jsonb,
        config_plaintext = %(config_plaintext)s::jsonb,
        algorithm = %(algorithm)s::jsonb,
        report_signature = %(report_signature)s::jsonb,
        cookie = %(cookie)s::jsonb,
        headers = %(headers)s::jsonb,
        collect = %(collect)s::jsonb,
        transport = %(transport)s::jsonb,
        server = %(server)s::jsonb
    WHERE id = %(id)s
    RETURNING id, userid, status, created_at
"""


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _read_pg_env_file(path: Path) -> dict[str, str]:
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
        if key not in _PG_ENV_KEYS:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        values[key] = value
    return values


class PgConfig(BaseModel):
    """PostgreSQL 连接配置；密码严禁硬编码，默认从环境变量或 .env 读取。"""

    host: str = _DEFAULT_PG_HOST
    port: int = Field(_DEFAULT_PG_PORT, ge=1, le=65535)
    dbname: str = _DEFAULT_PG_DATABASE
    user: str = _DEFAULT_PG_USER
    password: str = Field("", repr=False)
    sslmode: str = _DEFAULT_PG_SSLMODE
    connect_timeout: int = Field(_DEFAULT_PG_CONNECT_TIMEOUT, ge=1)

    @classmethod
    def from_dsn(cls, dsn: str) -> "PgConfig":
        """从完整 PostgreSQL 连接串解析配置（如 postgresql://user:pass@127.0.0.1:5432/shopee）。"""
        raw = str(dsn or "").strip()
        parsed = urlparse(raw)
        if parsed.scheme not in ("postgresql", "postgres") or not parsed.hostname:
            raise ValueError(f"无效的 PostgreSQL 连接地址 PG_DSN：{dsn!r}")
        qs = parse_qs(parsed.query)
        dbname = unquote(parsed.path.lstrip("/")) or _DEFAULT_PG_DATABASE
        timeout_raw = qs.get("connect_timeout", [str(_DEFAULT_PG_CONNECT_TIMEOUT)])[0]
        return cls(
            host=unquote(parsed.hostname),
            port=int(parsed.port or _DEFAULT_PG_PORT),
            dbname=dbname,
            user=unquote(parsed.username) if parsed.username else _DEFAULT_PG_USER,
            password=unquote(parsed.password) if parsed.password else "",
            sslmode=qs.get("sslmode", [_DEFAULT_PG_SSLMODE])[0],
            connect_timeout=int(timeout_raw),
        )

    @classmethod
    def from_env(cls, env_path: Path | None = None) -> "PgConfig":
        file_values = _read_pg_env_file(Path(env_path) if env_path is not None else _LOCAL_ENV_PATH)

        def pick(key: str, default: str = "") -> str:
            env_val = os.environ.get(key)
            if env_val is not None and env_val.strip():
                return env_val.strip()
            file_val = file_values.get(key)
            if file_val is not None and file_val.strip():
                return file_val.strip()
            return default

        dsn = pick("PG_DSN") or pick("DATABASE_URL")
        if dsn:
            return cls.from_dsn(dsn)

        port_text = pick("PGPORT", str(_DEFAULT_PG_PORT))
        timeout_text = pick("PGCONNECT_TIMEOUT", str(_DEFAULT_PG_CONNECT_TIMEOUT))
        return cls(
            host=pick("PGHOST", _DEFAULT_PG_HOST),
            port=int(port_text),
            dbname=pick("PGDATABASE", _DEFAULT_PG_DATABASE),
            user=pick("PGUSER", _DEFAULT_PG_USER),
            password=pick("PGPASSWORD", ""),
            sslmode=pick("PGSSLMODE", _DEFAULT_PG_SSLMODE),
            connect_timeout=int(timeout_text),
        )

    def connect_kwargs(self, *, require_password: bool = True) -> dict[str, Any]:
        if require_password and (not self.password or self.password == "[数据库密码]"):
            raise ValueError(
                "缺少 PostgreSQL 密码配置；请在 account/auto_register_pg.py 底部填写 PG_PASSWORD（或 PG_DSN），"
                "或通过环境变量/.env 注入 PGPASSWORD（当前 account_registration_config.md 仅写了占位符 [数据库密码]）"
            )
        kwargs: dict[str, Any] = {
            "host": self.host,
            "port": self.port,
            "dbname": self.dbname,
            "user": self.user,
            "sslmode": self.sslmode,
            "connect_timeout": self.connect_timeout,
        }
        if self.password:
            kwargs["password"] = self.password
        return kwargs


class AccountPgRecord(BaseModel):
    """提前提取并对齐好的 `public.account` 入库行结构。"""

    userid: str
    app_version_3: str | None = None
    sdk_version_1: int | None = None
    package_name_19: str | None = None
    email: str | None = None
    password: str | None = Field(None, repr=False)
    exit_ip: str | None = None
    exit_region: str | None = None
    register_region: str | None = None
    status: int = STATUS_AVAILABLE

    region: dict[str, Any] = Field(default_factory=dict)
    environment: dict[str, Any] = Field(default_factory=dict)
    fingerprint: dict[str, Any] = Field(default_factory=dict)
    config_plaintext: dict[str, Any] = Field(default_factory=dict)
    algorithm: dict[str, Any] = Field(default_factory=dict)
    report_signature: dict[str, Any] = Field(default_factory=dict)
    cookie: dict[str, Any] = Field(default_factory=dict)
    headers: dict[str, Any] = Field(default_factory=dict)
    collect: dict[str, Any] = Field(default_factory=dict)
    transport: dict[str, Any] = Field(default_factory=dict)
    server: dict[str, Any] = Field(default_factory=dict)

    def to_pg_params(self) -> dict[str, Any]:
        """转换为 psycopg 参数字典；JSONB 统一以非空 dict 封装为 Jsonb。"""
        params: dict[str, Any] = {
            "userid": self.userid,
            "app_version_3": self.app_version_3,
            "sdk_version_1": self.sdk_version_1,
            "package_name_19": self.package_name_19,
            "email": self.email,
            "password": self.password,
            "exit_ip": self.exit_ip,
            "exit_region": self.exit_region,
            "register_region": self.register_region,
            "status": int(self.status),
        }
        for col in JSONB_COLUMNS:
            val = getattr(self, col)
            params[col] = Jsonb(val if isinstance(val, dict) else {}, dumps=_json_dumps)
        return params


class PgRegistrationBatchResult(RegistrationBatchResult):
    """批量注册入库单项结果；在 ``RegistrationBatchResult`` 基础上补充 PG 主键与状态。"""

    account_id: int | None = None
    userid: str | None = None
    status: int | None = None
    created_at: datetime | None = None


def normalize_exit_ip(
    raw_ip: str | None,
    *,
    transport: TransportSettings | dict | None = None,
    allow_proxy_host: bool = False,
) -> str | None:
    """规范化并校验 INET 地址；非法字符串返回 None 避免 PG 类型报错。"""
    candidates: list[str] = []
    if raw_ip is not None and str(raw_ip).strip():
        candidates.append(str(raw_ip).strip())
    elif allow_proxy_host and transport is not None:
        for attr in ("http_proxy", "tcp_proxy"):
            proxy_val = (
                transport.get(attr) if isinstance(transport, dict) else getattr(transport, attr, "")
            )
            if isinstance(proxy_val, str) and proxy_val.strip():
                parsed = urlparse(proxy_val if "://" in proxy_val else f"http://{proxy_val}")
                if parsed.hostname:
                    candidates.append(parsed.hostname)

    for candidate in candidates:
        host = candidate.strip()
        if "://" in host:
            parsed = urlparse(host)
            host = parsed.hostname or ""
        elif host.startswith("["):
            host = host.split("]", 1)[0].lstrip("[")
        elif host.count(":") == 1 and "." in host:
            host = host.split(":", 1)[0]
        if not host:
            continue
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            continue
        if allow_proxy_host and raw_ip is None and (addr.is_loopback or addr.is_private):
            continue
        return str(addr)
    return None


def probe_exit_ip(
    ac: AppContext | None = None,
    *,
    transport: TransportSettings | None = None,
    url: str = "https://api.ipify.org?format=json",
    timeout: float = 8.0,
) -> str | None:
    """通过指定代理/TLS 上下文探测当前外网出口 IP；失败返回 None 不阻断主流程。"""
    proxy = ""
    if transport is not None:
        proxy = transport.http_proxy or transport.tcp_proxy or ""
    elif ac is not None:
        proxy = ac.transport.http_proxy or ac.transport.tcp_proxy or ""
    tls_kwargs = resolve_context_tls_kwargs(ac, fallback_transport=transport) if ac is not None else {}
    try:
        resp = tls_request(
            "GET",
            url,
            proxy=proxy or None,
            timeout=timeout,
            **tls_kwargs,
        )
        if getattr(resp, "status_code", 0) != 200:
            return None
        text = (getattr(resp, "text", "") or "").strip()
        try:
            payload = resp.json()
            if isinstance(payload, dict) and payload.get("ip"):
                text = str(payload["ip"])
        except Exception:
            pass
        return normalize_exit_ip(text)
    except Exception as exc:
        logger.debug("[pg] 探测出口 IP 失败（已忽略）：{}: {}", type(exc).__name__, exc)
        return None


def normalize_region_code(raw_region: str | None) -> str | None:
    if raw_region is None:
        return None
    cleaned = str(raw_region).strip()
    return cleaned.upper() if cleaned else None


def _sanitize_proxy_url(proxy_url: str) -> str:
    if not proxy_url or "@" not in proxy_url or "://" not in proxy_url:
        return proxy_url
    parsed = urlparse(proxy_url)
    if not parsed.hostname:
        return proxy_url
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    return parsed._replace(netloc=netloc).geturl()


def derive_account_status(
    context: RegistrationContext,
    *,
    strict_complete: bool = False,
) -> int:
    """结合注册状态与步骤明细推导 PG status（0可用 / 2不可用 / 3有验证码）。"""
    steps = context.account.steps or {}

    homepage_step = steps.get("homepage_info") or {}
    if isinstance(homepage_step, dict):
        if homepage_step.get("captcha_triggered") and not homepage_step.get("captcha_solved"):
            return STATUS_CAPTCHA_REQUIRED
        err_msg = str(homepage_step.get("error") or "")
        if "418" in err_msg or "验证" in err_msg:
            return STATUS_CAPTCHA_REQUIRED

    for step_name, step_info in steps.items():
        if not isinstance(step_info, dict) or step_info.get("ok") is not False:
            continue
        if step_name.endswith("_captcha") or step_info.get("http") == 418:
            return STATUS_CAPTCHA_REQUIRED

    uid = str(context.account.userid or getattr(context.app.cookie, "userid", "") or "").strip()
    has_uid = bool(uid and uid != "0")
    if not context.account.registered or context.account.registration_uncertain or not has_uid:
        return STATUS_UNAVAILABLE

    login_step = steps.get("login")
    if isinstance(login_step, dict) and login_step.get("ok") is False:
        return STATUS_UNAVAILABLE

    if strict_complete and not context.account.complete:
        return STATUS_UNAVAILABLE

    return STATUS_AVAILABLE


def _extract_app_metadata(
    region: dict[str, Any],
    algorithm: dict[str, Any],
    *,
    explicit_region: str | None = None,
) -> tuple[str | None, int | None, str | None, str | None]:
    app_version = (
        region.get("app_version_name")
        or algorithm.get("app_version_3")
        or algorithm.get("3")
    )
    if not app_version and isinstance(region.get("app_version"), int):
        v = region["app_version"]
        app_version = f"{v // 10000}.{(v // 100) % 100}.{v % 100}"
    app_version_3 = str(app_version).strip() if app_version else None

    raw_sdk = region.get("sdk_version")
    if raw_sdk is None:
        raw_sdk = algorithm.get("sdk_version_1", algorithm.get("1"))
    try:
        sdk_version_1 = int(raw_sdk) if raw_sdk is not None and str(raw_sdk).strip() != "" else None
    except (TypeError, ValueError):
        sdk_version_1 = None

    raw_pkg = region.get("package_name") or algorithm.get("package_name_19") or algorithm.get("19")
    package_name_19 = str(raw_pkg).strip() if raw_pkg else None

    reg = normalize_region_code(explicit_region or region.get("country") or region.get("code"))
    return app_version_3, sdk_version_1, package_name_19, reg


def _ensure_dict(val: Any) -> dict[str, Any]:
    return deepcopy(val) if isinstance(val, dict) else {}


def _normalize_jsonb_sections(
    raw: dict[str, Any],
    *,
    userid: str | None = None,
    username: str = "",
    strip_proxy_credentials: bool = False,
) -> dict[str, dict[str, Any]]:
    """统一抽取 11 个 JSONB 段落并完成关键状态对齐，保证非空字典。"""
    sections: dict[str, dict[str, Any]] = {}
    for col in JSONB_COLUMNS:
        if col == "cookie":
            val = raw.get("cookie") if "cookie" in raw else raw.get("cookies")
        else:
            val = raw.get(col)
        sections[col] = _ensure_dict(val)

    cookie = sections["cookie"]
    if userid and userid != "0" and not userid.startswith("uncertain:"):
        cookie["userid"] = userid
        if not cookie.get("SPC_U") or cookie.get("SPC_U") == "0":
            cookie["SPC_U"] = userid
    if username and not cookie.get("username"):
        cookie["username"] = username
    if cookie.get("userid") in ("", None):
        cookie["userid"] = "0"

    headers = sections["headers"]
    if cookie.get("csrftoken") and not headers.get("x_csrftoken"):
        headers["x_csrftoken"] = str(cookie["csrftoken"])

    server = sections["server"]
    if server.get("risk_token") and not headers.get("af_ac_enc_sz_token"):
        headers["af_ac_enc_sz_token"] = str(server["risk_token"])

    algo = sections["algorithm"]
    collect = sections["collect"]
    req_cnt = algo.get("request_count_7")
    if isinstance(req_cnt, int) and int(collect.get("signature_count") or 0) < req_cnt:
        collect["signature_count"] = req_cnt

    transport = sections["transport"]
    top_profile = raw.get("tls_profile")
    top_mode = raw.get("tls_mode")
    top_permute = raw.get("tls_permute")
    if isinstance(top_profile, str) and top_profile and not transport.get("tls_profile"):
        transport["tls_profile"] = top_profile
    if isinstance(top_mode, str) and top_mode and not transport.get("tls_mode"):
        transport["tls_mode"] = top_mode
    if top_permute is not None and transport.get("tls_permute") is None:
        transport["tls_permute"] = top_permute

    if strip_proxy_credentials:
        for key in ("http_proxy", "tcp_proxy"):
            if isinstance(transport.get(key), str) and transport[key]:
                transport[key] = _sanitize_proxy_url(transport[key])

    return sections


def _prepare_jsonb_sections_from_app(
    ac: AppContext,
    *,
    userid: str | None = None,
    username: str = "",
    strip_proxy_credentials: bool = False,
) -> dict[str, dict[str, Any]]:
    return _normalize_jsonb_sections(
        ac.model_dump(mode="json"),
        userid=userid,
        username=username,
        strip_proxy_credentials=strip_proxy_credentials,
    )


def _resolve_region_code_from_dict(data: dict[str, Any], default: str = "th") -> str:
    region = data.get("region")
    if isinstance(region, dict) and region.get("code"):
        return str(region["code"]).strip().lower()
    algo = data.get("algorithm")
    if isinstance(algo, dict):
        pkg = str(algo.get("package_name_19") or algo.get("19") or "").strip().lower()
        if pkg in _PACKAGE_REGION_MAP:
            return _PACKAGE_REGION_MAP[pkg]
    if data.get("register_region"):
        return str(data["register_region"]).strip().lower()
    return default


def _rebuild_context_from_partial(
    saved_like: dict[str, Any],
    *,
    region_code: str,
    region_dict: dict[str, Any] | None = None,
    environment_dict: dict[str, Any] | None = None,
    transport: TransportSettings | None = None,
) -> AppContext:
    """当仅有部分列或历史 {cookies, algorithm} 时，按准确版本号补全设备上下文。"""
    raw_cookies = saved_like.get("cookie") or saved_like.get("cookies")
    raw_algo = saved_like.get("algorithm")
    if not isinstance(raw_cookies, dict) or not isinstance(raw_algo, dict):
        raise ValueError("缺少重装上下文所需的 cookie 或 algorithm 数据")

    if isinstance(region_dict, dict) and region_dict:
        region_profile = RegionProfile.model_validate(region_dict)
    else:
        app_ver = raw_algo.get("app_version_3") or raw_algo.get("3")
        raw_sdk = raw_algo.get("sdk_version_1", raw_algo.get("1"))
        try:
            sdk_ver = int(raw_sdk) if raw_sdk is not None and str(raw_sdk).strip() != "" else None
        except (TypeError, ValueError):
            sdk_ver = None
        region_profile = expected_region(region_code, app_version=app_ver, sdk_version=sdk_ver)

    ac = generate_app_context(region_code=region_profile.code, region_profile=region_profile)
    if isinstance(environment_dict, dict) and environment_dict:
        from service.models.app.device.DeviceEnvironmentModel import DeviceEnvironment
        ac.environment = DeviceEnvironment.model_validate(environment_dict)
    ac.cookie = AppCookie.model_validate(raw_cookies)
    ac.algorithm = SignatureDevice.model_validate(raw_algo)

    if ac.cookie.SPC_DID:
        ac.environment.installation.device_id = ac.cookie.SPC_DID
    android_id = ac.algorithm.android_id_10 or (ac.cookie.SPC_F.split("_", 1)[0] if ac.cookie.SPC_F else "")
    if android_id:
        ac.environment.identity.android_id = android_id
    if ac.algorithm.advertising_id_33:
        ac.environment.identity.advertising_id = ac.algorithm.advertising_id_33
    if ac.algorithm.persistent_uuid_17:
        ac.environment.installation.persistent_uuid = ac.algorithm.persistent_uuid_17
    if ac.algorithm.mini_uuid_31:
        ac.environment.installation.mini_uuid = ac.algorithm.mini_uuid_31
    if ac.algorithm.mmp_id_37:
        ac.environment.installation.mmp_id = ac.algorithm.mmp_id_37
    if ac.algorithm.brand_35:
        ac.environment.hardware.brand = ac.algorithm.brand_35
    if ac.algorithm.model_36:
        ac.environment.hardware.model = ac.algorithm.model_36
    ac.config_plaintext = ConfigPlaintext(
        device_model=ac.environment.hardware.model,
        brand=ac.environment.hardware.brand,
    )
    ac.fingerprint = generate_report_data(ReportHelper(ac.environment, ac.region))
    ac.report_signature.plain = ac.algorithm.model_copy(deep=True)
    ac.report_signature.plain.stack_trace_26 = default_report_stack(ac.region)

    risk_token = str(saved_like.get("risk_token") or ac.algorithm.short_dfp_0 or "")
    ac.collect.signature_count = max(0, int(ac.algorithm.request_count_7))
    ac.server.risk_token = risk_token
    ac.server.risk_token_proxy = None
    ac.server.from_saved_snapshot = True
    ac.algorithm.short_dfp_0 = risk_token
    ac.report_signature.plain.short_dfp_0 = risk_token
    ac.headers.x_csrftoken = ac.cookie.csrftoken
    ac.headers.af_ac_enc_sz_token = risk_token
    saved_profile = str(saved_like.get("tls_profile") or "").strip()
    ac.tls_profile = saved_profile or choose_device_profile(ac.environment.installation.device_id)
    if transport is not None:
        ac.transport = transport.model_copy(deep=True)
    return ac


def extract_account_record(
    source: RegistrationContext | AppContext | dict[str, Any],
    *,
    email: str | None = None,
    password: str | None = None,
    exit_ip: str | None = None,
    exit_region: str | None = None,
    register_region: str | None = None,
    status: int | None = None,
    infer_exit_ip: bool = False,
    strict_complete: bool = False,
    strip_proxy_credentials: bool = False,
    allow_uncertain_userid: bool = True,
    template_region: str | None = None,
) -> AccountPgRecord:
    """从 RegistrationContext / AppContext / JSON dict 提前提取并优化组装入库行。"""
    if status is not None and status not in VALID_STATUSES:
        raise ValueError(f"status 必须属于 {sorted(VALID_STATUSES)}，收到：{status!r}")

    if isinstance(source, RegistrationContext):
        ac = source.app
        resolved_email = (email if email is not None else source.email).strip() or None
        resolved_password = (password if password is not None else source.password) or None
        raw_uid = source.account.userid or ac.cookie.userid
        uid = str(raw_uid or "").strip()
        if not uid or uid == "0":
            if allow_uncertain_userid and source.account.registration_uncertain and resolved_email:
                uid = f"uncertain:{resolved_email}"[:64]
            else:
                raise ValueError("RegistrationContext 缺少有效 userid，无法写入 public.account")
        resolved_status = status if status is not None else derive_account_status(
            source, strict_complete=strict_complete
        )
        sections = _prepare_jsonb_sections_from_app(
            ac,
            userid=uid,
            username=source.account.username,
            strip_proxy_credentials=strip_proxy_credentials,
        )
        transport_obj = ac.transport
    elif isinstance(source, AppContext):
        ac = source
        resolved_email = email.strip() if isinstance(email, str) and email.strip() else None
        resolved_password = password if password else None
        uid = str(ac.cookie.userid or "").strip()
        if not uid or uid == "0":
            raise ValueError("AppContext.cookie 缺少有效 userid，无法写入 public.account")
        resolved_status = STATUS_AVAILABLE if status is None else status
        sections = _prepare_jsonb_sections_from_app(
            ac,
            userid=uid,
            username=ac.cookie.username,
            strip_proxy_credentials=strip_proxy_credentials,
        )
        transport_obj = ac.transport
    elif isinstance(source, dict):
        data = deepcopy(source)
        resolved_email_raw = email if email is not None else data.get("email")
        resolved_email = (
            str(resolved_email_raw).strip()
            if resolved_email_raw is not None and str(resolved_email_raw).strip()
            else None
        )
        resolved_pwd_raw = password if password is not None else data.get("password")
        resolved_password = str(resolved_pwd_raw) if resolved_pwd_raw else None

        if isinstance(data.get("app"), dict):
            ac = AppContext.model_validate(data["app"])
            raw_uid = data.get("userid") or ac.cookie.userid
            uid = str(raw_uid or "").strip()
            if not uid or uid == "0":
                raise ValueError("账号快照缺少有效 userid")
            sections = _prepare_jsonb_sections_from_app(
                ac,
                userid=uid,
                username=ac.cookie.username,
                strip_proxy_credentials=strip_proxy_credentials,
            )
            transport_obj = ac.transport
        elif all(isinstance(data.get(col), dict) for col in ("region", "environment", "fingerprint", "algorithm")):
            cookie_obj = data.get("cookie") if "cookie" in data else data.get("cookies")
            cookie_uid = cookie_obj.get("userid") if isinstance(cookie_obj, dict) else None
            cookie_uname = cookie_obj.get("username") if isinstance(cookie_obj, dict) else ""
            uid = str(data.get("userid") or (cookie_uid if cookie_uid not in ("", "0", None) else "")).strip()
            if not uid or uid == "0":
                raise ValueError("账号 JSON 缺少有效 userid")
            sections = _normalize_jsonb_sections(
                data,
                userid=uid,
                username=str(cookie_uname or ""),
                strip_proxy_credentials=strip_proxy_credentials,
            )
            transport_obj = sections["transport"]
        elif isinstance(data.get("cookies") or data.get("cookie"), dict) and isinstance(data.get("algorithm"), dict):
            region_hint = (template_region or _resolve_region_code_from_dict(data)).lower()
            ac = _rebuild_context_from_partial(
                data,
                region_code=region_hint,
                region_dict=data.get("region") if isinstance(data.get("region"), dict) else None,
            )
            raw_uid = data.get("userid") or ac.cookie.userid
            uid = str(raw_uid or "").strip()
            if not uid or uid == "0":
                raise ValueError("SavedAccount JSON 缺少有效 userid")
            sections = _prepare_jsonb_sections_from_app(
                ac,
                userid=uid,
                username=ac.cookie.username,
                strip_proxy_credentials=strip_proxy_credentials,
            )
            transport_obj = ac.transport
        else:
            raise ValueError("不支持的字典输入格式：缺少 AppContext 关键字段或 {cookies, algorithm}")

        raw_exit_ip = exit_ip if exit_ip is not None else data.get("exit_ip")
        exit_ip = raw_exit_ip
        if exit_region is None and data.get("exit_region"):
            exit_region = str(data["exit_region"])
        if register_region is None and data.get("register_region"):
            register_region = str(data["register_region"])
        if status is None and data.get("status") in VALID_STATUSES:
            resolved_status = int(data["status"])
        else:
            resolved_status = STATUS_AVAILABLE if status is None else status
    else:
        raise TypeError(f"不支持的账号来源类型：{type(source).__name__}")

    app_version_3, sdk_version_1, package_name_19, reg_region = _extract_app_metadata(
        sections["region"],
        sections["algorithm"],
        explicit_region=register_region,
    )
    resolved_exit_ip = normalize_exit_ip(
        exit_ip,
        transport=transport_obj,
        allow_proxy_host=infer_exit_ip,
    )
    resolved_exit_region = normalize_region_code(exit_region)

    return AccountPgRecord(
        userid=uid,
        app_version_3=app_version_3,
        sdk_version_1=sdk_version_1,
        package_name_19=package_name_19,
        email=resolved_email,
        password=resolved_password,
        exit_ip=resolved_exit_ip,
        exit_region=resolved_exit_region,
        register_region=reg_region,
        status=resolved_status,
        region=sections["region"],
        environment=sections["environment"],
        fingerprint=sections["fingerprint"],
        config_plaintext=sections["config_plaintext"],
        algorithm=sections["algorithm"],
        report_signature=sections["report_signature"],
        cookie=sections["cookie"],
        headers=sections["headers"],
        collect=sections["collect"],
        transport=sections["transport"],
        server=sections["server"],
    )


def reassemble_app_context(
    row: dict[str, Any],
    *,
    transport: TransportSettings | None = None,
) -> AppContext:
    """从数据库行（全列或仅部分 JSONB 列）重组可签名的完整 AppContext。"""
    if not isinstance(row, dict):
        raise TypeError(f"数据库行必须是 dict，收到：{type(row).__name__}")

    core_ready = all(
        isinstance(row.get(col), dict) and row.get(col)
        for col in ("region", "environment", "fingerprint", "config_plaintext", "algorithm", "report_signature", "cookie", "headers")
    )
    if core_ready:
        payload = {col: deepcopy(row[col]) for col in JSONB_COLUMNS if isinstance(row.get(col), dict) and row.get(col)}
        tr = payload.get("transport") or {}
        if tr.get("tls_profile"):
            payload["tls_profile"] = tr["tls_profile"]
        if tr.get("tls_mode"):
            payload["tls_mode"] = tr["tls_mode"]
        if tr.get("tls_permute") is not None:
            payload["tls_permute"] = tr["tls_permute"]
        ac = AppContext.model_validate(payload)
    else:
        region_hint = _resolve_region_code_from_dict(row)
        cookie_data = row.get("cookie") or row.get("cookies")
        algo_data = row.get("algorithm")
        if not isinstance(cookie_data, dict) or not isinstance(algo_data, dict):
            raise ValueError("数据库行缺少重装所需的 region/environment 或 cookie/algorithm 数据")
        saved_like: dict[str, Any] = {
            "cookie": cookie_data,
            "algorithm": algo_data,
        }
        if isinstance(row.get("server"), dict) and row["server"].get("risk_token"):
            saved_like["risk_token"] = row["server"]["risk_token"]
        if isinstance(row.get("transport"), dict) and row["transport"].get("tls_profile"):
            saved_like["tls_profile"] = row["transport"]["tls_profile"]
        ac = _rebuild_context_from_partial(
            saved_like,
            region_code=region_hint,
            region_dict=row.get("region") if isinstance(row.get("region"), dict) else None,
            environment_dict=row.get("environment") if isinstance(row.get("environment"), dict) else None,
            transport=transport,
        )
        if isinstance(row.get("headers"), dict) and row["headers"]:
            ac.headers = AppHeaders.model_validate(row["headers"])
        if isinstance(row.get("collect"), dict) and row["collect"]:
            ac.collect = AppCollect.model_validate(row["collect"])
        if isinstance(row.get("server"), dict) and row["server"]:
            ac.server = ServerState.model_validate(row["server"])

    if transport is not None:
        ac.transport = transport.model_copy(deep=True)
    elif isinstance(row.get("transport"), dict) and row["transport"]:
        ac.transport = TransportSettings.model_validate(row["transport"])
        if ac.transport.tls_profile and not ac.tls_profile:
            ac.tls_profile = ac.transport.tls_profile
        if ac.transport.tls_mode and not ac.tls_mode:
            ac.tls_mode = ac.transport.tls_mode
        if ac.transport.tls_permute is not None and ac.tls_permute is None:
            ac.tls_permute = ac.transport.tls_permute

    return prepare_device_context(ac)


class PgAccountStore:
    """PostgreSQL `public.account` 数据访问层；每次操作使用独立短连接以安全支持高并发。"""

    def __init__(self, config: PgConfig | None = None):
        self.config = config or PgConfig.from_env()

    def connect(self):
        return psycopg.connect(**self.config.connect_kwargs(require_password=True), row_factory=dict_row)

    def insert_account(self, record: AccountPgRecord, *, upsert: bool = False) -> dict[str, Any]:
        params = record.to_pg_params()
        with self.connect() as conn:
            with conn.transaction():
                if upsert:
                    existing = conn.execute(
                        f"SELECT id FROM {TABLE_NAME} WHERE userid = %s ORDER BY id DESC LIMIT 1",
                        (record.userid,),
                    ).fetchone()
                    if existing is not None:
                        params["id"] = int(existing["id"])
                        row = conn.execute(_UPDATE_ACCOUNT_BY_ID_SQL, params).fetchone()
                    else:
                        row = conn.execute(_INSERT_ACCOUNT_SQL, params).fetchone()
                else:
                    row = conn.execute(_INSERT_ACCOUNT_SQL, params).fetchone()
        if row is None:
            raise RuntimeError("写入 public.account 未返回记录")
        return dict(row)

    def claim_available_account(self, register_region: str | None = None) -> dict[str, Any] | None:
        """在事务中领取一条 status=0 可用账号并原子标记为 status=1。"""
        normalized_region = normalize_region_code(register_region)
        where_clause = "WHERE status = 0"
        sql_params: list[Any] = []
        if normalized_region is not None:
            where_clause += " AND UPPER(register_region) = %s"
            sql_params.append(normalized_region)

        sql = f"""
            WITH selected AS (
                SELECT id
                FROM {TABLE_NAME}
                {where_clause}
                ORDER BY created_at, id
                FOR UPDATE SKIP LOCKED
                LIMIT 1
            )
            UPDATE {TABLE_NAME} AS a
            SET status = %s
            FROM selected
            WHERE a.id = selected.id
            RETURNING a.*
        """
        with self.connect() as conn:
            with conn.transaction():
                row = conn.execute(sql, [*sql_params, STATUS_IN_USE]).fetchone()
        return dict(row) if row is not None else None

    def get_account(self, account_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(f"SELECT * FROM {TABLE_NAME} WHERE id = %s", (account_id,)).fetchone()
        return dict(row) if row is not None else None

    def update_status(self, account_id: int, status: int) -> bool:
        if status not in VALID_STATUSES:
            raise ValueError(f"status 只能是 {sorted(VALID_STATUSES)}，收到：{status!r}")
        with self.connect() as conn:
            with conn.transaction():
                row = conn.execute(
                    f"UPDATE {TABLE_NAME} SET status = %s WHERE id = %s RETURNING id",
                    (int(status), int(account_id)),
                ).fetchone()
        return row is not None

    def update_cookie(self, account_id: int, cookie: dict[str, Any] | AppCookie) -> bool:
        cookie_dict = cookie.model_dump(mode="json") if isinstance(cookie, AppCookie) else _ensure_dict(cookie)
        return self.update_jsonb(account_id, "cookie", cookie_dict)

    def update_jsonb(self, account_id: int, column: str, data: dict[str, Any]) -> bool:
        if column not in UPDATABLE_JSONB_COLUMNS:
            raise ValueError(f"不允许更新的 JSONB 列：{column!r}")
        payload = Jsonb(_ensure_dict(data), dumps=_json_dumps)
        with self.connect() as conn:
            with conn.transaction():
                row = conn.execute(
                    f"UPDATE {TABLE_NAME} SET {column} = %s::jsonb WHERE id = %s RETURNING id",
                    (payload, int(account_id)),
                ).fetchone()
        return row is not None


def _resolve_store(store: PgAccountStore | None, db_config: PgConfig | None) -> PgAccountStore:
    return store if store is not None else PgAccountStore(db_config)


def _ensure_store_configured(pg_store: Any) -> None:
    if isinstance(pg_store, PgAccountStore):
        pg_store.config.connect_kwargs(require_password=True)


def save_account_to_pg(
    source: RegistrationContext | AppContext | dict[str, Any],
    *,
    db_config: PgConfig | None = None,
    store: PgAccountStore | None = None,
    email: str | None = None,
    password: str | None = None,
    exit_ip: str | None = None,
    exit_region: str | None = None,
    register_region: str | None = None,
    status: int | None = None,
    infer_exit_ip: bool = False,
    strict_complete: bool = False,
    strip_proxy_credentials: bool = False,
    allow_uncertain_userid: bool = True,
    template_region: str | None = None,
    upsert: bool = False,
) -> dict[str, Any]:
    """提前提取字段并把账号直接写入 PostgreSQL public.account。"""
    record = extract_account_record(
        source,
        email=email,
        password=password,
        exit_ip=exit_ip,
        exit_region=exit_region,
        register_region=register_region,
        status=status,
        infer_exit_ip=infer_exit_ip,
        strict_complete=strict_complete,
        strip_proxy_credentials=strip_proxy_credentials,
        allow_uncertain_userid=allow_uncertain_userid,
        template_region=template_region,
    )
    row = _resolve_store(store, db_config).insert_account(record, upsert=upsert)
    logger.success(
        "[pg] 账号已入库：id={}，userid={}，region={}，status={}，exit_ip={}",
        row.get("id"),
        row.get("userid"),
        record.register_region,
        row.get("status"),
        record.exit_ip,
    )
    return row


def claim_available_account(
    register_region: str | None = None,
    *,
    db_config: PgConfig | None = None,
    store: PgAccountStore | None = None,
) -> dict[str, Any] | None:
    return _resolve_store(store, db_config).claim_available_account(register_region)


def update_account_status(
    account_id: int,
    status: int,
    *,
    db_config: PgConfig | None = None,
    store: PgAccountStore | None = None,
) -> bool:
    return _resolve_store(store, db_config).update_status(account_id, status)


def update_account_cookie(
    account_id: int,
    cookie: dict[str, Any] | AppCookie,
    *,
    db_config: PgConfig | None = None,
    store: PgAccountStore | None = None,
) -> bool:
    return _resolve_store(store, db_config).update_cookie(account_id, cookie)


def update_account_jsonb(
    account_id: int,
    column: str,
    data: dict[str, Any],
    *,
    db_config: PgConfig | None = None,
    store: PgAccountStore | None = None,
) -> bool:
    return _resolve_store(store, db_config).update_jsonb(account_id, column, data)


def import_account_file(
    path: Path,
    *,
    db_config: PgConfig | None = None,
    store: PgAccountStore | None = None,
    region_code: str | None = None,
    exit_ip: str | None = None,
    exit_region: str | None = None,
    status: int | None = None,
    upsert: bool = False,
) -> dict[str, Any]:
    """将历史本地账号 JSON 文件优化补全并迁移写入 PostgreSQL。"""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"JSON 文件顶层必须是对象：{path}")
    return save_account_to_pg(
        payload,
        db_config=db_config,
        store=store,
        register_region=region_code,
        exit_ip=exit_ip,
        exit_region=exit_region,
        status=status,
        template_region=region_code,
        upsert=upsert,
    )


def import_account_directory(
    directory: Path,
    *,
    db_config: PgConfig | None = None,
    store: PgAccountStore | None = None,
    region_code: str | None = None,
    exit_ip: str | None = None,
    exit_region: str | None = None,
    status: int | None = None,
    upsert: bool = True,
    recursive: bool = True,
    skip_unconfirmed: bool = True,
) -> list[dict[str, Any]]:
    """批量扫描历史本地 JSON 存档目录并迁移写入 PostgreSQL。"""
    root = Path(directory)
    if not root.is_dir():
        raise NotADirectoryError(f"账号存档目录不存在：{root}")
    pg_store = _resolve_store(store, db_config)
    files = sorted(root.rglob("*.json") if recursive else root.glob("*.json"))
    results: list[dict[str, Any]] = []
    for path in files:
        if skip_unconfirmed and path.name.startswith("unconfirmed_"):
            results.append({"file": str(path), "ok": False, "skipped": True, "reason": "unconfirmed"})
            continue
        inferred_region = region_code
        if inferred_region is None and path.parent != root and len(path.parent.name) == 2:
            inferred_region = path.parent.name
        try:
            row = import_account_file(
                path,
                store=pg_store,
                region_code=inferred_region,
                exit_ip=exit_ip,
                exit_region=exit_region,
                status=status,
                upsert=upsert,
            )
            results.append({"file": str(path), "ok": True, **row})
        except Exception as exc:
            logger.error("[pg] 迁移文件失败 {}：{}", path, exc)
            results.append({"file": str(path), "ok": False, "error": f"{type(exc).__name__}: {exc}"})
    return results


def register_with_device_pg(
    ac: AppContext,
    *,
    email: str,
    mail_code: str,
    password: str,
    options: RegistrationOptions | None = None,
    db_config: PgConfig | None = None,
    store: PgAccountStore | None = None,
    exit_ip: str | None = None,
    exit_region: str | None = None,
    pn_token: str | None = None,
    infer_exit_ip: bool = False,
    probe_exit_ip_after: bool = False,
    strict_complete: bool = False,
    strip_proxy_credentials: bool = False,
    save_on_uncertain: bool = True,
    upsert: bool = False,
    keep_files: bool = False,
    output_dir: Path | None = None,
) -> RegistrationContext:
    """用已有设备上下文走完整注册并直接入库 PostgreSQL（默认不落本地文件）。"""
    if not email.strip() or "@" not in email or not mail_code.strip() or not password:
        raise ValueError("请填写email、完整接码地址mail_code和password")
    if options is None:
        options = RegistrationOptions(
            transport=local_transport(),
            visit_homepage_after_login=True,
        )
    settings = _prepare_options(options, mail_code)
    pg_store = _resolve_store(store, db_config)
    _ensure_store_configured(pg_store)

    logger.info("[account-pg] 使用设备上下文注册（目标 PostgreSQL），email={}，region={}", email, ac.region.code)
    ac.transport = settings.transport.model_copy(deep=True)
    context = RegistrationContext(app=ac, email=email.strip(), password=password, options=settings)
    file_target = Path(output_dir) if (keep_files and output_dir is not None) else None
    raised_error: BaseException | None = None
    try:
        with scoped_sessions():
            if pn_token is not None:
                initialize_device(ac, pn_token=pn_token)
            else:
                initialize_device(ac)
            return register_account(context, file_target)
    except BaseException as error:
        raised_error = error
        raise
    finally:
        resolved_exit_ip = exit_ip
        if (
            resolved_exit_ip is None
            and probe_exit_ip_after
            and (context.account.registered or (save_on_uncertain and context.account.registration_uncertain))
        ):
            resolved_exit_ip = probe_exit_ip(ac, transport=ac.transport)

        tcp_sess = getattr(context, "_tcp_session", None)
        if tcp_sess is not None:
            try:
                tcp_sess.close()
            except Exception:
                pass
            context._tcp_session = None
        release_context_lock(ac)

        should_save = context.account.registered or (save_on_uncertain and context.account.registration_uncertain)
        if should_save:
            try:
                saved_row = save_account_to_pg(
                    context,
                    store=pg_store,
                    exit_ip=resolved_exit_ip,
                    exit_region=exit_region,
                    infer_exit_ip=infer_exit_ip,
                    strict_complete=strict_complete,
                    strip_proxy_credentials=strip_proxy_credentials,
                    allow_uncertain_userid=save_on_uncertain,
                    upsert=upsert,
                )
                context.account.steps["pg_save"] = {
                    "ok": True,
                    "id": saved_row.get("id"),
                    "userid": saved_row.get("userid"),
                    "status": saved_row.get("status"),
                    "created_at": saved_row["created_at"].isoformat() if saved_row.get("created_at") else None,
                }
            except Exception as db_exc:
                context.account.steps["pg_save"] = {"ok": False, "error": f"{type(db_exc).__name__}: {db_exc}"}
                logger.error("[pg] 账号写入 PostgreSQL 失败，email={}：{}", context.email, db_exc)
                if raised_error is None:
                    raise


def main(
    *,
    email: str,
    mail_code: str,
    password: str,
    options: RegistrationOptions | None = None,
    region_code: str = "vn",
    seed: int | None = None,
    pn_token: str | None = None,
    db_config: PgConfig | None = None,
    store: PgAccountStore | None = None,
    exit_ip: str | None = None,
    exit_region: str | None = None,
    infer_exit_ip: bool = False,
    probe_exit_ip_after: bool = False,
    strict_complete: bool = False,
    strip_proxy_credentials: bool = False,
    save_on_uncertain: bool = True,
    upsert: bool = False,
    keep_files: bool = False,
    output_dir: Path | None = None,
) -> RegistrationContext:
    """生成指定地区设备，初始化并注册账号，直接入库 PostgreSQL。"""
    if not email.strip() or "@" not in email or not mail_code.strip() or not password:
        raise ValueError("请填写email、完整接码地址mail_code和password")
    logger.info("[account-pg] 初始化设备并注册，region={}，email={}", region_code, email)
    ac = generate_app_context(region_code=region_code, seed=seed)
    return register_with_device_pg(
        ac,
        email=email,
        mail_code=mail_code,
        password=password,
        options=options,
        db_config=db_config,
        store=store,
        exit_ip=exit_ip,
        exit_region=exit_region,
        pn_token=pn_token,
        infer_exit_ip=infer_exit_ip,
        probe_exit_ip_after=probe_exit_ip_after,
        strict_complete=strict_complete,
        strip_proxy_credentials=strip_proxy_credentials,
        save_on_uncertain=save_on_uncertain,
        upsert=upsert,
        keep_files=keep_files,
        output_dir=output_dir,
    )


def register_batch_pg(
    jobs: list[RegistrationJob],
    *,
    options: RegistrationOptions,
    max_workers: int = 3,
    db_config: PgConfig | None = None,
    store: PgAccountStore | None = None,
    exit_ip: str | None = None,
    exit_region: str | None = None,
    infer_exit_ip: bool = False,
    probe_exit_ip_after: bool = False,
    strict_complete: bool = False,
    strip_proxy_credentials: bool = False,
    save_on_uncertain: bool = True,
    upsert: bool = False,
) -> list[PgRegistrationBatchResult]:
    """高并发批量注册并直接入库 PostgreSQL；每项独占设备上下文，互不影响。"""
    if not 1 <= max_workers <= 256:
        raise ValueError("max_workers 必须在 1 到 256 之间")
    ensure_nofile_limit()
    emails: set[str] = set()
    for job in jobs:
        normalized = job.email.strip().casefold()
        if "@" not in normalized or not job.mail_code.strip() or not job.password:
            raise ValueError("每项必须填写 email、完整接码地址 mail_code 和 password")
        if normalized in emails:
            raise ValueError(f"批量注册不能使用重复邮箱：{job.email}")
        emails.add(normalized)
    if not jobs:
        return []

    pg_store = _resolve_store(store, db_config)
    _ensure_store_configured(pg_store)
    logger.info("[account-pg] 批量注册入库开始，数量={}，最大并发={}", len(jobs), max_workers)
    results: list[PgRegistrationBatchResult] = []
    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="account-register-pg") as executor:
        futures = [
            executor.submit(
                copy_context().run,
                main,
                email=job.email,
                mail_code=job.mail_code,
                password=job.password,
                options=options,
                region_code=job.region_code,
                store=pg_store,
                exit_ip=exit_ip,
                exit_region=exit_region,
                infer_exit_ip=infer_exit_ip,
                probe_exit_ip_after=probe_exit_ip_after,
                strict_complete=strict_complete,
                strip_proxy_credentials=strip_proxy_credentials,
                save_on_uncertain=save_on_uncertain,
                upsert=upsert,
            )
            for job in jobs
        ]
        for job, future in zip(jobs, futures):
            try:
                context = future.result()
            except Exception as error:
                message = f"{type(error).__name__}: {error}"
                logger.error("[account-pg] 批量注册单项失败，email={}：{}", job.email, message)
                results.append(PgRegistrationBatchResult(email=job.email, error=message))
            else:
                pg_step = context.account.steps.get("pg_save") or {}
                raw_created = pg_step.get("created_at")
                parsed_created = (
                    datetime.fromisoformat(raw_created)
                    if isinstance(raw_created, str) and raw_created
                    else raw_created
                )
                results.append(
                    PgRegistrationBatchResult(
                        email=job.email,
                        context=context,
                        account_id=pg_step.get("id"),
                        userid=pg_step.get("userid"),
                        status=pg_step.get("status"),
                        created_at=parsed_created,
                    )
                )

    saved_count = sum(result.account_id is not None for result in results)
    completed = sum(result.context is not None and result.context.account.complete for result in results)
    logger.info(
        "[account-pg] 批量注册结束，数量={}，入库成功={}，完整完成={}",
        len(results),
        saved_count,
        completed,
    )
    return results


if __name__ == "__main__":
    # 数据库配置（已按 account_registration_config.md 默认填入地址；请补充真实密码 PG_PASSWORD 或整串 PG_DSN）
    PG_DSN = ""
    PG_HOST = "127.0.0.1"
    PG_PORT = 5432
    PG_DATABASE = "shopee"
    PG_USER = "shopee"
    PG_PASSWORD = "CHANGE_ME_PG_PASSWORD"
    PG_SSLMODE = "prefer"

    # 注册配置
    REGION = "th"
    EMAIL = ""
    MAIL_DOMAIN = "example.org"
    MAIL_ENDPOINT = ""
    MAIL_TOKEN = ""
    PASSWORD = "Aa123456789@."
    COUNT = 49  # 先单号验证；确认能入库后再改回批量
    MAX_WORKERS = 1  # 批量注册的最大并发数

    # 网络与入库补充配置
    PROXY = LOCAL_PROXY  # 默认 http://127.0.0.1:7890
    EXIT_IP = None  # 可显式填写出口 IP；留空且 PROBE_EXIT_IP=True 时自动经代理探测
    EXIT_REGION = None  # 可显式填写出口地区（如 "TH"），留空后续补充
    PROBE_EXIT_IP = False
    UPSERT = False  # True 时按 userid 查重覆盖更新

    # 历史本地文件批量导库（日常注册保持 None；需导入本地历史目录时改为 Path(__file__).with_name("registered")）
    IMPORT_DIR = None

    env_cfg = PgConfig.from_env()
    if PG_DSN.strip():
        DB_CONFIG = PgConfig.from_dsn(PG_DSN)
    else:
        DB_CONFIG = PgConfig(
            host=PG_HOST or env_cfg.host,
            port=PG_PORT or env_cfg.port,
            dbname=PG_DATABASE or env_cfg.dbname,
            user=PG_USER or env_cfg.user,
            password=PG_PASSWORD or env_cfg.password,
            sslmode=PG_SSLMODE or env_cfg.sslmode,
            connect_timeout=env_cfg.connect_timeout,
        )

    if IMPORT_DIR is not None:
        rows = import_account_directory(
            Path(IMPORT_DIR),
            db_config=DB_CONFIG,
            exit_ip=EXIT_IP,
            exit_region=EXIT_REGION,
            upsert=UPSERT,
        )
        ok_count = sum(1 for item in rows if item.get("ok"))
        skip_count = sum(1 for item in rows if item.get("skipped"))
        fail_count = len(rows) - ok_count - skip_count
        logger.info("[pg] 历史存档迁库完成：成功 {}/{}，跳过 {}，失败 {}", ok_count, len(rows), skip_count, fail_count)
        sys.exit(0 if fail_count == 0 else 1)

    if COUNT < 1:
        raise ValueError("COUNT 必须大于等于 1")
    if COUNT > 1 and EMAIL.strip():
        raise ValueError("批量注册时请将 EMAIL 留空，避免重复注册同一邮箱")

    OPTIONS = RegistrationOptions(
        transport=local_transport(PROXY),
        mail_platform="json",
        mail_timeout=120,
        visit_homepage_after_login=True,
    )

    if COUNT == 1:
        target_email = EMAIL.strip() or f"{secrets.token_hex(5)}@{MAIL_DOMAIN}"
        mail_code = f"{MAIL_ENDPOINT}?email={quote(target_email, safe='@')}&token={MAIL_TOKEN}"
        main(
            email=target_email,
            mail_code=mail_code,
            password=PASSWORD,
            options=OPTIONS,
            region_code=REGION,
            db_config=DB_CONFIG,
            exit_ip=EXIT_IP,
            exit_region=EXIT_REGION,
            probe_exit_ip_after=PROBE_EXIT_IP,
            upsert=UPSERT,
        )
    else:
        jobs = []
        for _ in range(COUNT):
            target_email = f"{secrets.token_hex(5)}@{MAIL_DOMAIN}"
            mail_code = f"{MAIL_ENDPOINT}?email={quote(target_email, safe='@')}&token={MAIL_TOKEN}"
            jobs.append(
                RegistrationJob(
                    email=target_email,
                    mail_code=mail_code,
                    password=PASSWORD,
                    region_code=REGION,
                )
            )
        register_batch_pg(
            jobs,
            options=OPTIONS,
            max_workers=MAX_WORKERS,
            db_config=DB_CONFIG,
            exit_ip=EXIT_IP,
            exit_region=EXIT_REGION,
            probe_exit_ip_after=PROBE_EXIT_IP,
            upsert=UPSERT,
        )
