"""独立过码执行辅助（仅由 workers/captcha_worker.py 导入，避免做任务进程加载 PyTorch/YOLO）。"""
from __future__ import annotations

import time
from typing import Any
from urllib.parse import quote

from captcha.flow import solve as captcha_solve
from service.models.app.device.AppContextModel import AppContext


def solve_captcha_for_context(
    ac: AppContext,
    body: dict[str, Any],
    *,
    app_key: str = "PDP.PC",
    max_draws: int = 8,
) -> tuple[bool, str | None]:
    tid = (body.get("6") or {}).get("0") or ""
    if not tid:
        return False, "missing_tid"
    page_url = (
        f"https://{ac.region.web_host}/verify/traffic"
        f"?client_id=2&redirect_type=2&should_replace_history=false&__mobile__=1"
        f"&app_key={quote(app_key or 'PDP.PC')}&scene=crawler_item&anti_bot_tracking_id={quote(tid)}"
    )
    cookies = {k: v for k, v in ac.cookie.model_dump().items() if v}
    last_err = "unknown"
    for idx in range(max(1, int(max_draws))):
        try:
            res = captcha_solve(
                page_url,
                proxy=ac.transport.http_proxy or None,
                cookies=cookies,
                sign_engine="pure",
                detail=True,
            )
        except Exception as exc:
            return False, f"exception:{type(exc).__name__}:{str(exc)[:80]}"
        if isinstance(res, dict) and res.get("ok") and res.get("x"):
            ac.cookie.AC_CERT_D = res["x"]
            return True, None
        stage = str((res or {}).get("stage") or "")
        last_err = str((res or {}).get("error") or stage or "unknown")
        if stage == "recognize" and idx + 1 < max_draws:
            time.sleep(0.4)
            continue
        break
    return False, last_err
