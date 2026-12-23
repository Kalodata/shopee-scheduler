"""多地区宿主应用、APK 发布版本与区域网络规格的数据模型。

该模块将站点域名前缀、区域语言环境与特定版本的 APK 二进制常量彻底解耦，
便于单一声明点升级任意国家/地区的客户端版本号、SDK 编码与原包静态特征。
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class RegionLocaleSpec(BaseModel):
    """区域默认的系统语言、运营商国家码与默认时区配置。"""

    model_config = ConfigDict(frozen=True)

    system_locale: str = Field(description="系统属性 persist.sys.locale 默认值，例如 th-TH / zh-TW")
    iso_country: str = Field(description="运营商及系统国家 ISO 两位小写编码，例如 th / tw / id")
    timezone: str = Field(description="设备默认 IANA 时区名称，例如 Asia/Bangkok")


class ApkReleaseSpec(BaseModel):
    """单个区域 APK 发布版本的静态契约参数（均以实包拆包及协议实采核对为准）。"""

    model_config = ConfigDict(frozen=True)

    app_version: int = Field(description="Android versionCode 整数编码，例如 38712")
    app_version_name: str = Field(description="Android versionName 版本串，例如 3.87.12")
    sdk_version: int = Field(description="原生安全库 libshpssdk.so 的内部 SDK 版本号（5940 / 6410 / 6500）")
    body_sdk_version: int = Field(description="上报报文及请求体对应的 SDK 版本编码")
    java_sdk_versions: str = Field(description="三个 Java 层安全组件版本号用下划线拼接的值，例如 500_0_11 / 493_1_11")
    app_label: str = Field(description="AndroidManifest 声明的应用展示名称（TW 为 蝦皮購物，其余地区为 Shopee）")
    maps_api_key: str = Field(description="AndroidManifest meta-data com.google.android.geo.API_KEY")
    metadata_keys: tuple[str, ...] = Field(description="Manifest meta-data 经原生过滤规则保留的键名元组")
    base_apk_size: int | None = Field(default=None, description="主 base.apk 文件精确字节大小（Report 字段 318）")
    app_component_factory: str | None = Field(default=None, description="AndroidManifest appComponentFactory 类名（Report 字段 165）")
    arm64_native_libs: tuple[str, ...] = Field(description="目标版本 split_config.arm64_v8a.apk 内置合法 SO 文件清单")
    af_ac_cli_id: str = Field(default="", description="高版本预取/业务请求的静态 af-ac-cli-id 头常量；空串表示该版本不附带")
    business_stack_trace: str = Field(default="", description="OkHttp 安全拦截器在 26 号槽采集到的典型 ART 栈轨迹模板")
    report_stack_trace: str = Field(default="", description="设备上报阶段在 26 号槽采集到的栈轨迹模板（高版本默认留空）")
    signing_cert_md5: str = Field(default="0efde111a560f04fb73e18fd00cc8afa", description="APK 签名证书 DER 的小写十六进制 MD5")
    rn_version: int = Field(default=0, description="线上 meta-manifest 的最近资源时间戳或 RN 版本号")
    rn_bundle_version: str = Field(default="0", description="线上 RN Bundle 版本串，例如 7027006")
    rn_client_version: str = Field(default="", description="线上 RN 客户端语义版本，例如 7.27.6")
    use_br_json_order: bool = Field(default=False, description="内层 JSON 成员序列化是否采用 3.85.37 顺序模板")


class RegionCatalog(BaseModel):
    """单个国家/地区的宿主站点与全版本 APK 发布目录。"""

    model_config = ConfigDict(frozen=True)

    platform: str = Field(default="android", description="客户端平台标识")
    code: str = Field(description="地区简写代码（id / br / tw / th / vn）")
    country: str = Field(description="大写 ISO 国家/地区代码")
    lang: str = Field(description="请求头 x-shopee-language 及站点语言标签")
    package_name: str = Field(description="宿主应用 Android 包名，例如 com.shopee.th")
    web_host: str = Field(description="站点 Web 主域名")
    mall_host: str = Field(description="移动端业务 API 域名")
    df_host: str = Field(description="风控网关上报与配置下发域名")
    tcp_host: str = Field(description="长连接网关主机域名")
    tcp_port: int = Field(default=20443, description="长连接网关 TLS 端口")
    check_email_has_input: bool = Field(default=False, description="check_account_exist 接口是否需显式传 email 入参")
    default_locale: RegionLocaleSpec = Field(description="该地区设备生成的基准系统 Locale 与默认时区")
    default_version: str = Field(description="默认选用的最新稳定版本名（versionName）")
    releases: dict[str, ApkReleaseSpec] = Field(description="该地区支持的所有历史与当前版本规格映射")
