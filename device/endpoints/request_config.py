import binascii
import hashlib
import os
import threading

from loguru import logger

from algorithm.app.signature.v3_config import read_request_config
from clients.tls.rust_client import parse_permute_flag, resolve_profile_and_permute
from logs.trace import trace
from service.models.app.device.AppContextModel import AppContext
from service.models.app.device.RequestConfigModel import RequestConfig

_LOCKS_GUARD = threading.Lock()
_CONTEXT_LOCKS: dict[int, threading.RLock] = {}   # 按 id(ac) 存：AppContext 不可哈希，WeakKeyDictionary 会 TypeError


def _lock_for(ac: AppContext) -> threading.RLock:
    key = id(ac)
    with _LOCKS_GUARD:
        lock = _CONTEXT_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _CONTEXT_LOCKS[key] = lock
        return lock


def release_context_lock(ac: AppContext | None) -> None:
    """释放已结束账号的上下文锁条目，避免长批跑量时 _CONTEXT_LOCKS 持续增长。"""
    if ac is None:
        return
    key = id(ac)
    with _LOCKS_GUARD:
        _CONTEXT_LOCKS.pop(key, None)


def extract_x_sp_a_header(response) -> str | None:
    """从 HTTP 响应头大小写不敏感提取 X-Sp-A；缺失或空串返回 None。"""
    headers = getattr(response, "headers", None)
    if headers is None:
        return None
    raw = None
    if hasattr(headers, "get"):
        raw = headers.get("X-Sp-A") or headers.get("x-sp-a")
    elif hasattr(headers, "get_all"):
        vals = headers.get_all("X-Sp-A") or headers.get_all("x-sp-a") or []
        raw = vals[0] if vals else None
    if not raw and hasattr(headers, "items"):
        for key, value in headers.items():
            if str(key).lower() == "x-sp-a" and value:
                raw = value
                break
    if not isinstance(raw, str):
        return None
    stripped = raw.strip()
    return stripped or None


def sync_request_config(ac: AppContext, response) -> RequestConfig | None:
    """按 APK updateRequestCfg(X-Sp-A) 语义同步 ac.server.request_config 及槽 18。"""
    raw = extract_x_sp_a_header(response)
    if raw is None:
        return None
    try:
        config = read_request_config(raw)
    except (ValueError, binascii.Error, UnicodeDecodeError) as exc:
        logger.warning("[request_cfg] X-Sp-A 解包失败，保持原请求配置：{}", exc)
        trace(f"[request_cfg] X-Sp-A parse failed: {exc}")
        return None
    if config is None:
        return None
    with _lock_for(ac):
        ac.server.request_config = config
        ac.algorithm.config_timestamp_18 = config.timestamp
        ac.report_signature.plain.config_timestamp_18 = config.timestamp
    logger.info(
        "[request_cfg] 已从响应头 X-Sp-A 同步签名配置：version={}, ts={}, difficulty={}, urls={}",
        config.version, config.timestamp, config.difficulty, len(config.url_substrings),
    )
    trace(
        f"[request_cfg] updated from X-Sp-A: version={config.version} "
        f"ts={config.timestamp} difficulty={config.difficulty} urls={config.url_substrings}"
    )
    return config


def apply_state_load_profile(
    ac: AppContext,
    *,
    state_load_result: int = 6,
    state_count: int = 6,
    state_value: int = 703,
    metric_32: int = 106,
) -> None:
    """同步 SignatureDevice 槽 22..25（冷启 (1,1,0,0) vs 状态文件加载 (6,N,V,M)）及 report 外层 TLV。"""
    with _lock_for(ac):
        for target in (ac.algorithm, ac.report_signature.plain):
            target.state_load_result_22 = state_load_result
            target.state_count_23 = state_count
            target.state_value_24 = state_value
            target.metric_32_25 = metric_32
        tlv_updates = {
            41993: (state_count if state_load_result == 6 else 0).to_bytes(4, "little").hex(),
            61592: (state_value if state_load_result == 6 else 0).to_bytes(4, "little").hex(),
        }
        seen = set()
        for row in ac.report_signature.outer_fields:
            tag = row.get("tag")
            if tag in tlv_updates:
                row["hex"] = tlv_updates[tag]
                seen.add(tag)
        for tag, hex_val in tlv_updates.items():
            if tag not in seen:
                ac.report_signature.outer_fields.append({"tag": tag, "hex": hex_val})


def resolve_context_tls_options(
    ac: AppContext | None,
    explicit: str | None = None,
    *,
    fallback_transport=None,
    explicit_mode: str | None = None,
    explicit_permute: bool | None = None,
) -> tuple[str | None, str | None, bool | None]:
    """解析 (profile, mode, permute_extensions)，兼容 fixed / sticky / random 三种环境模式。"""
    env_mode = os.getenv("SHOPEE_TLS_MODE", "").strip()
    mode = explicit_mode or env_mode or None
    if mode is None:
        for obj in (fallback_transport, getattr(ac, "transport", None), ac):
            val = getattr(obj, "tls_mode", "") or ""
            if val.strip():
                mode = val.strip()
                break

    env_perm_raw = os.getenv("SHOPEE_TLS_PERMUTE")
    perm = explicit_permute
    if perm is None and env_perm_raw is not None:
        perm = parse_permute_flag(env_perm_raw)
    if perm is None:
        for obj in (fallback_transport, getattr(ac, "transport", None), ac):
            val = getattr(obj, "tls_permute", None)
            if val is not None:
                perm = val
                break

    if explicit and explicit.strip():
        chosen, eff_perm = resolve_profile_and_permute(
            explicit.strip(), mode=mode, permute_extensions=perm
        )
        return chosen, mode, eff_perm

    env_prof = os.getenv("SHOPEE_TLS_PROFILE", "").strip()
    if env_prof:
        chosen, eff_perm = resolve_profile_and_permute(
            env_prof, mode=mode, permute_extensions=perm
        )
        return chosen, mode, eff_perm

    # 如果全局/上下文明确切到 fixed 或 random 且未绑定特定覆盖 profile，则交给三模式解析器裁决
    if mode and mode.strip().lower() in ("fixed", "random"):
        for obj in (fallback_transport, getattr(ac, "transport", None)):
            tp = getattr(obj, "tls_profile", "") or ""
            if tp.strip():
                chosen, eff_perm = resolve_profile_and_permute(
                    tp.strip(), mode=mode, permute_extensions=perm
                )
                return chosen, mode, eff_perm
        chosen, eff_perm = resolve_profile_and_permute(None, mode=mode, permute_extensions=perm)
        return chosen, mode, eff_perm

    for tr in (fallback_transport, getattr(ac, "transport", None)):
        tp = getattr(tr, "tls_profile", "") or ""
        if tp.strip():
            chosen, eff_perm = resolve_profile_and_permute(
                tp.strip(), mode=mode, permute_extensions=perm
            )
            return chosen, mode, eff_perm
    cp = getattr(ac, "tls_profile", "") or ""
    if cp.strip():
        chosen, eff_perm = resolve_profile_and_permute(
            cp.strip(), mode=mode, permute_extensions=perm
        )
        return chosen, mode, eff_perm
    if mode is not None or perm is not None:
        chosen, eff_perm = resolve_profile_and_permute(None, mode=mode, permute_extensions=perm)
        return chosen, mode, eff_perm
    return None, None, None


def resolve_context_tls_profile(ac: AppContext | None, explicit: str | None = None, *, fallback_transport=None) -> str | None:
    """按 显式参数 > SHOPEE_TLS_PROFILE > 传输层覆写 > 设备粘性绑定 解析实际 TLS Profile。"""
    prof, _, _ = resolve_context_tls_options(ac, explicit, fallback_transport=fallback_transport)
    return prof


def resolve_context_tls_kwargs(
    ac: AppContext | None,
    explicit: str | None = None,
    *,
    fallback_transport=None,
) -> dict:
    """返回可直接 **展开传给 tls.request 的非空 {profile, mode, permute_extensions}。"""
    prof, mode, perm = resolve_context_tls_options(
        ac, explicit, fallback_transport=fallback_transport
    )
    out = {}
    if prof is not None:
        out["profile"] = prof
    if mode is not None:
        out["mode"] = mode
    if perm is not None:
        out["permute_extensions"] = perm
    return out


_NATIVE_DALVIK_OKHTTP_PROFILES = frozenset({
    "okhttp_android16",
    "okhttp_conscrypt_strict",
    "okhttp_shopee",
    "okhttp_410",
    "okhttp_412",
})


def resolve_dalvik_tls_kwargs(
    ac: AppContext | None,
    explicit: str | None = None,
    *,
    fallback_transport=None,
) -> dict:
    """为携带 Dalvik/2.1.0 UA 的风控 SDK 请求（df.infra.sz.*）匹配同代际原生 Conscrypt/OkHttp TLS 栈。

    若调用方或传输层显式锁定 fixed / 指定非自动 profile，则保持显式覆盖不变；
    默认 sticky/random 下避免出现 Dalvik/2.1.0 UA 顶着 Chromium Cronet GREASE/ALPS/Quiche H2 握手。
    """
    out = resolve_context_tls_kwargs(ac, explicit, fallback_transport=fallback_transport)
    env_prof = os.getenv("SHOPEE_TLS_PROFILE", "").strip()
    explicit_tr_prof = ""
    for obj in (fallback_transport, getattr(ac, "transport", None)):
        tp = getattr(obj, "tls_profile", "") or ""
        if tp.strip():
            explicit_tr_prof = tp.strip()
            break
    if explicit or env_prof or explicit_tr_prof or str(out.get("mode") or "").lower() == "fixed":
        return out

    cur_prof = str(out.get("profile") or "").strip().lower()
    if cur_prof in _NATIVE_DALVIK_OKHTTP_PROFILES:
        return out

    os_api = int(getattr(getattr(getattr(ac, "environment", None), "rom", None), "android_api", 35) or 35)
    if os_api <= 31:
        native_prof = "okhttp_shopee"
    else:
        ident = (
            getattr(getattr(ac, "cookie", None), "SPC_DID", "")
            or getattr(getattr(getattr(ac, "environment", None), "installation", None), "device_id", "")
            or "default"
        )
        idx = int.from_bytes(hashlib.sha256(f"dalvik:{ident}".encode("utf-8")).digest()[:4], "big") % 2
        native_prof = ("okhttp_android16", "okhttp_conscrypt_strict")[idx]

    updated = dict(out)
    updated["profile"] = native_prof
    updated["mode"] = "sticky"
    updated["permute_extensions"] = False
    return updated


def build_dalvik_user_agent(ac: AppContext) -> str:
    """生成与 DeviceReport.field_248 严格一致的 Dalvik/2.1.0 HTTP User-Agent（Build.<ID> 不带 release-keys）。"""
    env = ac.environment
    obs_ua = getattr(getattr(env.rom, "observations", None), "field_248", None)
    if isinstance(obs_ua, str) and obs_ua.startswith("Dalvik/2.1.0 "):
        return obs_ua
    short_build = (env.rom.build_id or "").split()[0]
    return f"Dalvik/2.1.0 (Linux; U; Android {env.rom.android_version}; {env.hardware.model} Build/{short_build})"
