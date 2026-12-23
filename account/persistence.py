import os
import re
from pathlib import Path

import redis
from loguru import logger
from pydantic import BaseModel, Field

from service.models.app.account.RegistrationContextModel import RegistrationContext
from service.models.app.device.AppContextModel import AppCookie
from service.models.app.signature.SignatureDeviceModel import SignatureDevice

_REDIS: redis.Redis | None = None


def _get_redis() -> redis.Redis | None:
    """默认禁用远端 Redis 推送；仅当显式开启 SHOPEE_ENABLE_REDIS=1 且提供连接配置时启用。"""
    global _REDIS
    if os.getenv("SHOPEE_ENABLE_REDIS", "").strip().lower() not in ("1", "true", "yes"):
        return None
    if os.getenv("SHOPEE_DISABLE_REDIS", "").strip().lower() in ("1", "true", "yes"):
        return None
    if _REDIS is None:
        redis_url = os.getenv("SHOPEE_REDIS_URL", "").strip()
        redis_host = os.getenv("SHOPEE_REDIS_HOST", "").strip()
        if redis_url:
            _REDIS = redis.Redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=5)
        elif redis_host:
            _REDIS = redis.Redis(
                host=redis_host,
                port=int(os.getenv("SHOPEE_REDIS_PORT", "6379")),
                db=int(os.getenv("SHOPEE_REDIS_DB", "0")),
                password=os.getenv("SHOPEE_REDIS_PASSWORD", ""),
                decode_responses=True,
                socket_connect_timeout=5,
            )
    return _REDIS


class SavedAccount(BaseModel):
    cookies: AppCookie
    algorithm: SignatureDevice
    email: str = ""
    password: str = Field("", repr=False)


def _push_to_redis(region_code: str, name: str, json_str: str):
    client = _get_redis()
    if client is None:
        return
    key = f"shopee:cookies:{region_code.upper()}_APP"
    try:
        client.hset(key, name, json_str)
        logger.info("[redis] 已写入 {} → {}，field={}", key, name, len(json_str))
    except Exception as exc:
        logger.warning("[redis] 写入失败 {} → {}：{}", key, name, exc)


def save_account(
        context: RegistrationContext, directory: Path, *, include_credentials: bool = False,
) -> Path:
    directory = Path(directory) / context.app.region.code.lower()
    directory.mkdir(parents=True, exist_ok=True)
    if context.account.username:
        name = context.account.username
    else:
        name = "unconfirmed_" + context.email
    name = re.sub(r"[^A-Za-z0-9_.@-]", "_", name)
    path = directory / f"{name}.json"
    payload = SavedAccount(
        cookies=context.app.cookie, algorithm=context.app.algorithm,
        email=context.email, password=context.password,
    )
    exclude = None if include_credentials else {"email", "password"}
    json_str = payload.model_dump_json(indent=2, exclude=exclude)
    path.write_text(json_str + "\n", encoding="utf-8")
    logger.info("[account] 保存账号：{}，registered={}，complete={}",
                path, context.account.registered, context.account.complete)
    full_json = payload.model_dump_json(indent=2)
    _push_to_redis(context.app.region.code, context.email, full_json)
    return path
