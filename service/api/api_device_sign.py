"""设备身份接口；report 保留原有导入入口，签名路由仍在 api_app_sign。"""
import time

from fastapi import APIRouter
from loguru import logger

from device.buildDevice import clientid
from models.clientid import (
    ClientIdRefreshData,
    ClientIdRefreshError,
    ClientIdRefreshRequest,
    ClientIdRefreshResponse,
)
from network.tcp.session import SessionError

from service.api.api_app_sign import report

router = APIRouter()


@router.post(
    "/v1/clientid/refresh",
    name="Device ClientId Refresh",
    response_model=ClientIdRefreshResponse | ClientIdRefreshError,
    description=(
        "传cookies、sdk_token、lang及原生TCP user_agent，无需device_model。"
        "ClientStats领取或确认client_id，只更新Cookie的SPC_CLIENTID；指纹从SPC_F计算。"
        "reset=true领取新值；reset=false使用cookies.SPC_CLIENTID。旧device格式继续兼容。"
        "options.region由本地设备环境自动填写，旧请求省略时沿用ID。失败沿用项目格式返回 status/message。"
    ),
)
def refresh_clientid(request: ClientIdRefreshRequest):
    started = time.monotonic()
    try:
        result = clientid.refresh(
            request.identity,
            reset=request.reset,
            update=False,
            timeout=request.options.timeout,
            interface=request.options.tcp_interface,
            proxy=request.options.tcp_proxy,
            region=request.options.region,
        )
        device = (request.device.model_copy(update={"client_id": result["client_id"]})
                  if request.device is not None else None)
        cookies = {**request.cookies, "SPC_CLIENTID": result["client_id"]}
        data = ClientIdRefreshData(
            device=device, cookies=cookies,
            previous=result["previous"], changed=result["changed"],
        )
    except clientid.ClientIdError as error:
        logger.warning("client_id refresh rejected: {}", error)
        return ClientIdRefreshError(status=400, message=str(error))
    except SessionError as error:
        logger.warning(
            "client_id refresh transport failed reset={} interface={} proxy={} timeout={} elapsed_ms={}: {}",
            request.reset, request.options.tcp_interface, bool(request.options.tcp_proxy),
            request.options.timeout, int((time.monotonic() - started) * 1000), error,
        )
        return ClientIdRefreshError(status=500, message=str(error))
    except Exception as error:
        logger.error("client_id refresh failed: {}: {}", type(error).__name__, error)
        return ClientIdRefreshError(status=500, message="client_id 刷新失败")
    return ClientIdRefreshResponse(
        data=data, elapsed_ms=int((time.monotonic() - started) * 1000),
    )


__all__ = ["router", "refresh_clientid", "report"]
