#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
keepalive_shop_info.py — 单机每分钟巡检一次线上 /get_shop_info 接口。

作用：由单台机器每 60 秒触发一次 ID / TH / VN 的 get_shop_info，
若遇到验证码由服务端过掉并回写 Redis (shopee:shop_info_AC_CERT_D)，
避免 60 台集群同时定时触发，同时保证业务方调用时直接命中已过码凭证。
"""

import argparse
import os
import time

import httpx
from loguru import logger

ALB_SHOP_INFO_URL = os.environ.get(
    "SHOP_INFO_URL",
    "http://alb-bmwkygzx5ev2q4763j.ap-southeast-3.alb.aliyuncsslbintl.com/api/v1/shopee/web/affiliate/get_shop_info",
)
API_TOKEN = os.environ.get("SHOP_INFO_TOKEN", "Bearer shopee&10086")
INTERVAL_SECONDS = int(os.environ.get("KEEPALIVE_INTERVAL", "60"))
FEISHU_WEBHOOK = os.environ.get(
    "FEISHU_WEBHOOK",
    "https://open.feishu.cn/open-apis/bot/v2/hook/6dc9f41a-6d36-4c35-b87f-0b14db07a875",
)
FEISHU_COOLDOWN = int(os.environ.get("FEISHU_COOLDOWN", "600"))
FEISHU_FAIL_THRESHOLD = int(os.environ.get("FEISHU_FAIL_THRESHOLD", "2"))

TARGETS = (
    ("ID", 164144231),
    ("TH", 12398136),
    ("VN", 645478575),
)

_fail_streak: dict[str, int] = {}
_stopped_cc: set[str] = set()


def _notify_feishu(client: httpx.Client, msg: str) -> None:
    if not FEISHU_WEBHOOK:
        return
    try:
        client.post(
            FEISHU_WEBHOOK,
            json={
                "msg_type": "text",
                "content": {"text": f'<at user_id="ou_ae4ab09893560016dd58ee3ffbedf5b5">Rolins</at>\n{msg}'},
            },
            timeout=10,
        )
    except Exception as exc:
        logger.warning(f"飞书通知发送失败: {exc}")


def _on_fail(client: httpx.Client, cc: str, sid: int, reason: str) -> None:
    _fail_streak[cc] = _fail_streak.get(cc, 0) + 1
    if _fail_streak[cc] >= FEISHU_FAIL_THRESHOLD:
        _stopped_cc.add(cc)
        msg = f"[shop_info巡检][{cc}] 店铺 {sid} 连续失败 {_fail_streak[cc]} 次，已停止该地区巡检: {reason}"
        logger.error(msg)
        _notify_feishu(client, msg)


def _on_ok(client: httpx.Client, cc: str, sid: int) -> None:
    _fail_streak[cc] = 0


def check_once(client: httpx.Client) -> None:
    headers = {"Authorization": API_TOKEN}
    for cc, sid in TARGETS:
        if cc in _stopped_cc:
            continue
        t0 = time.monotonic()
        try:
            resp = client.get(
                ALB_SHOP_INFO_URL,
                params={"country": cc, "shop_id": sid},
                headers=headers,
                timeout=60,
            )
            cost_ms = int((time.monotonic() - t0) * 1000)
            body = resp.json()
            code = body.get("code")
            name = ((body.get("data") or {}).get("data") or {}).get("name", "")
            if code == 200 and name:
                _on_ok(client, cc, sid)
                logger.success(f"[{cc}] shop={sid} code=200 name={name} cost={cost_ms}ms")
            else:
                reason = f"code={code} msg={body.get('message')}"
                logger.warning(f"[{cc}] shop={sid} {reason} cost={cost_ms}ms")
                _on_fail(client, cc, sid, reason)
        except Exception as exc:
            cost_ms = int((time.monotonic() - t0) * 1000)
            logger.error(f"[{cc}] shop={sid} 请求异常 cost={cost_ms}ms: {exc}")
            _on_fail(client, cc, sid, str(exc))


def main() -> None:
    parser = argparse.ArgumentParser(description="单机每分钟巡检线上 shop_info 接口")
    parser.add_argument("--once", action="store_true", help="仅执行一轮后退出")
    parser.add_argument("--interval", type=int, default=INTERVAL_SECONDS, help="巡检间隔秒数（默认 60）")
    args = parser.parse_args()

    logger.info(f"shop_info 巡检启动 url={ALB_SHOP_INFO_URL} interval={args.interval}s once={args.once}")
    with httpx.Client(trust_env=False) as client:
        if args.once:
            check_once(client)
            return
        while len(_stopped_cc) < len(TARGETS):
            started = time.monotonic()
            check_once(client)
            if len(_stopped_cc) >= len(TARGETS):
                logger.error("所有地区巡检均已停止，脚本退出")
                break
            sleep_s = max(1.0, args.interval - (time.monotonic() - started))
            time.sleep(sleep_s)


if __name__ == "__main__":
    main()
