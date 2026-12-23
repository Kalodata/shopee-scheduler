from pydantic import BaseModel, Field


class WebV8SignRequest(BaseModel):
    """V8 版网页签名请求；对应 algorithm.web.signature.v8_auto.sap.sign。"""

    url: str = Field(description="请求完整 URL；签名前会去掉 query")
    method: str = Field("GET", description="HTTP 方法")
    body: str | dict | None = Field(default=None, description="POST 的最终 body；dict 会按紧凑 JSON 编码")
