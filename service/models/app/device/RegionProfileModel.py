"""各地区 Shopee 运行配置模型（由 device.apps 注册中心按版本装配生成）。"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class RegionProfile(BaseModel):
    """目标站点地区标识、宿主域名、APK 版本与 RN 运行清单配置。"""

    model_config = ConfigDict(frozen=True)

    platform: Literal["android"] = Field(default="android", description="客户端运行平台标识（固定 android）")
    code: str = Field(default="id", description="地区简写编码（id / br / tw / th / vn）")
    country: str = Field(default="ID", description="大写 ISO 3166-1 国家/地区代码")
    lang: str = Field(default="id", description="HTTP 请求头 x-shopee-language 使用的语言标识")
    package_name: str = Field(default="com.shopee.id", description="宿主应用包名，例如 com.shopee.th")
    app_version: int = Field(default=37028, description="Android versionCode 整数编码")
    app_version_name: str = Field(default="3.70.28", description="Android versionName 语义版本串")
    sdk_version: int = Field(default=5940, description="原生签名库版本号（5940 / 6410 / 6500）")
    body_sdk_version: int = Field(default=5940, description="上报报文与业务请求体使用的 SDK 版本编码")
    web_host: str = Field(default="shopee.co.id", description="Web 主站域名")
    check_email_has_input: bool = Field(default=True, description="邮箱账号检测接口是否发送明文 email 字段")
    mall_host: str = Field(default="mall.shopee.co.id", description="移动端主 API 网关域名")
    df_host: str = Field(default="df.infra.sz.shopee.co.id", description="设备指纹配置/上报安全网关域名")
    tcp_host: str = Field(default="api.shopee.co.id", description="长连接网关主机名")
    tcp_port: int = Field(default=20443, description="长连接网关 TLS 端口号")
    rn_version: int = Field(default=1794390466, description="React Native 清单版本时间戳")
    rn_bundle_version: str = Field(default="7024009", description="React Native Bundle 编号")
    rn_client_version: str = Field(default="6.95.5", description="React Native 业务包语义版本号")
