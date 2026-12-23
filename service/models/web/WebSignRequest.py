from typing import Any, Optional

from pydantic import BaseModel, Field


class WebSignRequest(BaseModel):
    """网页端 SAP 签名请求；对应 algorithm.web.signature.pure_signer.sign。"""

    url: str = Field(description="请求完整 URL；同一次查询参数不要同时放在 url 和 params")
    method: str = Field("GET", description="HTTP 方法；GET 时参数放在 url/params，body 必须为空")
    params: dict[str, Any] | list[list[Any]] | str | None = Field(
        default=None, description="requests 风格查询参数；None 值会被省略，list 值按 doseq 展开")
    body: str | bytes | dict | None = Field(
        default=None, description="POST 的最终 body；dict 会按紧凑 JSON 编码")
    sz_token: Optional[str] = Field(default=None, description="已有服务端凭据，原样放入 sz-token")
    af_token: Optional[str] = Field(default=None, description="已有服务端凭据，原样放入 af-ac-enc-sz-token")
