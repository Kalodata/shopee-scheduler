"""ClientStats client_id 领取与确认。"""
from clients.tcp.session import Session


class ClientIdError(Exception):
    pass


def refresh(identity: dict, *, reset: bool = True, update: bool = False,
            timeout: int = 25, interface: str = "", proxy: str = "",
            region: str = "id") -> dict:
    from clients.tcp.commands import parse_clientstats
    cookies = identity.get("cookies") or identity
    sdk_token = cookies.get("sdk_token") or cookies.get("SPC_F", "").split("_")[0]
    lang = cookies.get("lang") or cookies.get("language") or "id"
    previous = cookies.get("SPC_CLIENTID") or ""
    if not sdk_token:
        raise ClientIdError("缺少 sdk_token 或 SPC_F")
    host_map = {
        "id": "api.shopee.co.id", "br": "api.shopee.com.br",
        "tw": "api.shopee.tw", "th": "api.shopee.co.th", "vn": "api.shopee.vn",
    }
    host = host_map.get(region, host_map["id"])
    session = Session(host=host, timeout=timeout, interface=interface, proxy=proxy)
    try:
        result = parse_clientstats(session, sdk_token=sdk_token, lang=lang,
                                   client_id="" if reset else previous)
    except Exception as exc:
        raise ClientIdError(str(exc)) from exc
    finally:
        session.close()
    client_id = result.get("client_id") or previous
    return {"client_id": client_id, "previous": previous, "changed": client_id != previous}
