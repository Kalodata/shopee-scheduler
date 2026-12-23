"""设备完整持久化会话上下文（AppContext）与附属传输/状态子模型定义。

保存与单台设备绑定的区域配置、软硬件环境、设备报告快照、签名 44 槽状态、
Cookie 凭证、请求统计计数及传输代理设定，所有字段名与别名与线上 JSON 快照严格兼容。
"""

from __future__ import annotations

import base64
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from service.models.app.device.DeviceEnvironmentModel import DeviceEnvironment
from service.models.app.device.RegionProfileModel import RegionProfile
from service.models.app.device.RequestConfigModel import RequestConfig
from service.models.app.device.report.config_model import ConfigPlaintext
from service.models.app.device.report.report_model import DeviceReport
from service.models.app.signature.SignatureDeviceModel import SignatureDevice


class AppHeaders(BaseModel):
    """客户端请求默认持久化的公共安全与环境 HTTP 头。"""

    model_config = ConfigDict(populate_by_name=True, extra="allow")

    client_timezone: str = Field(alias="x-shopee-client-timezone", description="设备当前 IANA 时区名称")
    client_request_id: str = Field(default="", alias="client-request-id", description="当前请求幂等追踪 ID（UUID.序号）")
    x_csrftoken: str = Field(alias="x-csrftoken", description="防跨站请求伪造令牌，与 Cookie csrftoken 保持一致")
    user_agent: str = Field(alias="user-agent", description="OkHttp 原生请求客户端 User-Agent")
    af_ac_enc_sz_token: str = Field(default="", alias="af-ac-enc-sz-token", description="report 返回的风控令牌短凭证")


class AppCookie(BaseModel):
    """端到端业务与 WebView 共用的持久化 Cookie 状态。"""

    model_config = ConfigDict(extra="allow")

    userid: str = Field(default="0", description="当前登录账号 UID，未登录为 '0'")
    shopid: str = Field(default="0", description="当前账号关联店铺 ID，未关联为 '0'")
    username: str = Field(default="", description="当前登录用户名")
    shopee_token: str = Field(default="null", description="旧版会话 Token，未登录为 'null'")
    UA: str = Field(description="URL 编码后的内置 WebView Beeshop User-Agent")
    SPC_AFTID: str = Field(description="端上广告标识 GAID 映射 Cookie")
    language: str = Field(description="当前地区页面语言标签")
    SPC_RNBV: str = Field(description="React Native Bundle 版本编号")
    shopee_app_version: str = Field(description="整型 APK 版本号字符串")
    shopee_rn_version: str = Field(description="RN 清单时间戳版本串")
    shopee_rn_bundle_version: str = Field(description="RN Bundle 版本编号")
    csrftoken: str = Field(description="32 位随机 Hex CSRF 令牌")
    SPC_DID: str = Field(description="平台分配并本地持久化的设备唯一 UUID")
    SPC_F: str = Field(description="设备指纹标识串（android_id + _unknown）")
    SPC_U: str = Field(default="", description="登录态用户凭证 Cookie")
    SPC_EC: str = Field(default="", description="加密会话认证凭证 Cookie")
    SPC_SEC_SI: str = Field(default="", description="安全会话密钥 Cookie")
    REC_T_ID: str = Field(default="", description="推荐链路追踪 Cookie")
    SPC_R_T_ID: str = Field(default="", description="风控追踪标识 Cookie")
    SPC_R_T_IV: str = Field(default="", description="风控追踪初始化向量 Cookie")
    SPC_T_ID: str = Field(default="", description="交易会话追踪标识 Cookie")
    SPC_T_IV: str = Field(default="", description="交易会话追踪向量 Cookie")
    SPC_SI: str = Field(default="", description="主会话凭证（服务端网关及 418 校验回填）")
    SPC_CLIENTID: str = Field(default="", description="长连接注册下发的客户端回执 ID")
    AC_CERT_D: str = Field(default="", description="滑块/风控验证码通过后签发的通行证书 Cookie")


class AppRequestStats(BaseModel):
    """按具体 API 接口路径独立统计的 RI 窗口呼叫与响应计数。"""

    total_count: int = Field(default=0, description="该接口累计发起签名的总次数")
    response_count: int = Field(default=0, description="该接口收到业务响应通知（notifyResponse）的总次数")
    window_started_second: int | None = Field(default=None, description="当前 120 秒统计窗口的起始秒数")
    window_calls: int = Field(default=0, description="当前 120 秒统计窗口内的请求次数")


class AppCollect(BaseModel):
    """原生安全组件全局原子计数器与生命周期起点记录。"""

    homepage_count: int = Field(default=0, description="homepage 探针成功请求次数")
    signature_count: int = Field(default=0, description="客户端全生命周期签名字节计数")
    report_count: int = Field(default=0, description="设备全量指纹 report 上报累计次数")
    clientstats_count: int = Field(default=0, description="TCP ClientStats 遥测包累计发送次数")
    first_sign_second: int | None = Field(default=None, description="首次业务接口触发签名时的时钟秒数")
    # 端上 elapsed_seconds_15 计算自原生进程启动而非首次业务签名
    process_start_second: int | None = Field(default=None, description="原生安全库随宿主进程拉起时的基准秒数")
    request_stats: dict[str, AppRequestStats] = Field(default_factory=dict, description="各 API 路径独立维护的请求频率统计")
    last_stats_bucket: str | None = Field(default=None, description="最近一次签名命中的模块统计桶名（同桶递增、切桶归1）")
    consecutive_bucket_calls: int = Field(default=0, description="最近连续命中同一模块统计桶的签名次数（对应槽27 window_count_27）")


class TransportSettings(BaseModel):
    """单设备绑定的 HTTP/TCP 代理与 TLS 指纹仿真网络参数。"""

    http_proxy: str = Field(default="", description="HTTP/HTTPS 代理 URL，支持 http:// 与 socks5h://")
    http_timeout: tuple[float, float] = Field(default=(15.0, 40.0), description="HTTP 连接与读取超时秒数 (connect, read)")
    tcp_proxy: str = Field(default="", description="TCP 长连接通道专用的上游代理地址")
    tcp_interface: str = Field(default="", description="多网卡环境下强制绑定的本地出口网卡名")
    tcp_timeout: float = Field(default=25.0, description="TCP 连接与单帧收发超时秒数")
    tcp_dns_mode: Literal["system", "doh"] = Field(default="system", description="长连接域名解析策略（系统解析或 DoH）")
    tcp_send_sni: bool = Field(default=True, description="TCP TLS 握手是否携带 SNI 扩展")
    tls_profile: str = Field(default="", description="指定的底层 TLS 指纹轮廓名")
    tls_mode: str = Field(default="", description="TLS 指纹选择策略（fixed / sticky / random 等）")
    tls_permute: bool | None = Field(default=None, description="是否启用 ClientHello 扩展顺序随机打乱")

    @property
    def proxies(self) -> dict[str, str] | None:
        """返回供 HTTP 客户端使用的代理映射字典；未配置代理时返回 None。"""
        return {"http": self.http_proxy, "https": self.http_proxy} if self.http_proxy else None


class ServerState(BaseModel):
    """服务端在初始化及业务运行期下发的策略配置与推送凭据缓存。"""

    risk_token: str = Field(default="", description="设备报告接口下发的风控令牌 riskToken")
    risk_token_proxy: str | None = Field(default=None, description="获取当前 risk_token 时绑定的出口代理快照")
    from_saved_snapshot: bool = Field(default=False, description="上下文是否源自本地持久化快照恢复")
    cloud_envelope: dict = Field(default_factory=dict, description="网关安全配置接口返回的加密外层包壳")
    cloud_configuration: dict = Field(default_factory=dict, description="网关下发的解密云端开关配置")
    request_config: RequestConfig | None = Field(default=None, description="当前生效的 updateRequestCfg（含 CV/难度/URL 白名单）")
    machine_code: str = Field(default="android_gcm", description="长连接推送渠道标识")
    pn_token: str = Field(default="", description="长连接注册持有的推送 Token")
    pn_target: str = Field(default="", description="长连接通道注册使用的目标地区简写")
    pn_registered_device: bool = Field(default=False, description="是否已完成 TCP 设备注册（CMD=1）")
    pn_registered_user: bool = Field(default=False, description="是否已通过 TCP 完成用户登录或注册绑定")


class ReportSignatureState(BaseModel):
    """设备全量上报专用的 44 槽明文模板及外层 TLV 附加槽位集合。"""

    plain: SignatureDevice = Field(description="用于 /v3/shpsec/report 内层 FlatBuffer 构造的签名设备状态")
    outer_fields: list[dict] = Field(description="report TLV 外层签名附带的附加字节槽位列表（tag/hex）")
    packet_type: int = Field(default=119, description="report TLV 协议外层包类型标记（默认 119）")
    header_flag: int = Field(default=1, description="report TLV 包头标志位")
    header_version: int = Field(default=1, description="report TLV 协议头版本号")


class AppContext(BaseModel):
    """完整虚机/客户端会话上下文模型：贯穿设备激活、账号注册登录与业务爬取全生命周期。"""

    model_config = ConfigDict(extra="forbid")

    region: RegionProfile = Field(description="目标国家/地区宿主配置及当前 APK 版本信息")
    environment: DeviceEnvironment = Field(description="虚机硬件、系统 ROM、身份 ID、文件挂载与动态传感环境")
    fingerprint: DeviceReport = Field(description="最新组装出的标准全量设备指纹报告模型（Report 字段 1..8353）")
    config_plaintext: ConfigPlaintext = Field(description="同步配置下发接口使用的品牌与机型明文负载")
    algorithm: SignatureDevice = Field(description="业务接口实时演进的 44 槽原生安全签名状态")
    report_signature: ReportSignatureState = Field(description="设备指纹上报阶段独立持有的签名内层及 TLV 外层状态")
    cookie: AppCookie = Field(description="全业务共用 HTTP Cookie 状态集合")
    headers: AppHeaders = Field(description="公共追踪与凭证 HTTP 请求头状态")
    collect: AppCollect = Field(default_factory=AppCollect, description="跨接口全局原生计数与频率统计信息")
    transport: TransportSettings = Field(default_factory=TransportSettings, description="代理与 TLS 指纹控制选项")
    server: ServerState = Field(default_factory=ServerState, description="服务端下发风控策略与动态配置快照")
    tls_profile: str = Field(default="", description="为当前设备绑定好的首选 TLS 轮廓名")
    tls_mode: str = Field(default="", description="当前生效的 TLS 轮廓调度策略")
    tls_permute: bool | None = Field(default=None, description="当前会话的 TLS 扩展随机乱序控制标识")

    @property
    def fingerprint_b64(self) -> str:
        """返回用于登录与注册长连接/业务接口传输的 SPC_F Base64 编码字符串。"""
        return base64.b64encode(self.cookie.SPC_F.encode()).decode("ascii")
