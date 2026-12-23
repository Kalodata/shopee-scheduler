"""Wi-Fi、接口、流量和系统LinkProperties原文。 字段定义与来源注释随模块保存。"""

from pydantic import BaseModel, Field


class NetworkFields(BaseModel):
    """Wi-Fi、接口、流量和系统LinkProperties原文。"""
    # 条件字段：仅第二台样本提交，未采集时None，不套用另一台的网络状态。
    # 来源：DEX组合VPN检查和HTTP代理结果；VPN命中加vpn，代理非空时加逗号及描述。
    field_39: str | None = Field(default=None, description='VPN与HTTP代理描述；仅第二台提交', examples=['vpn,127.122.17.118:35495'])

    # 来源：callback26枚举已启用NetworkInterface，首个匹配(tun|ppp|pptp)[0-9]*$的名称；
    # 无命中时，在网络状态权限允许的情况下检查已连接的VPN transport，命中返回vpn。
    field_87: str | None = Field(default=None, description='VPN接口名称或vpn回退标记；仅第二台提交', examples=['tun0'])

    # 录Wi-Fi BSSID的客户端采集结果，并写入report编号15；未确认额外下游用途。
    field_15: str = Field(description='已连接Wi-Fi的BSSID MAC地址（无权限/未连接为02:00:00:00:00:00）')
    field_16: str = Field(description='已连接Wi-Fi的SSID名称（无权限/未连接为<unknown ssid>）')

    field_27: str = Field(description='native系统属性 gsm.sim.state')

    field_34: str = Field(description='附近Wi-Fi去重列表')

    # 来源：__system_property_get("gsm.network.type")。
    # 规则：读取原生属性原文后缓存提交，不按数值外观换成TelephonyManager枚举。
    field_46: str = Field(description='native系统属性 gsm.network.type')

    # 来源：NetworkInterface.getDisplayName()
    # 规则：Java NetworkInterface.getDisplayName()返回原串；不是固定wlan0或从SSID生成。
    field_54: str = Field(description='IPv4接口的Java展示名称')

    # 来源：inet_ntop(AF_INET)
    # 规则：原native getifaddrs对应接口的sockaddr netmask→inet_ntop(AF_INET)文本；只改DhcpInfo.netmask不变；改native接口IPv4
    # prefix20→255.255.240.0；Java DHCP/NetworkInterface地址不是此槽输入。
    field_63: str = Field(description='native接口IPv4掩码文本')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原SO 0x2b918c先0x2b2c60选择接口名并与wlan0比较；0x2b8fc8建立AF_INET/SOCK_DGRAM
    # socket，以ifreq名称执行ioctl(SIOCGIFADDR=0x8915)，取ifreq+0x14的sin_addr交inet_ntoa转文本；仅改WifiInfo.getIpAddress为14.64.3.4仍为原值；只改native
    # wlan0地址为14.64.5.6即精确改变64；不是WifiInfo getter直接转字符串。
    field_64: str = Field(description='wlan0原生ioctl的IPv4地址')

    # 来源：WifiManager.getDhcpInfo()
    # 规则：WifiManager.getDhcpInfo().gateway的int，按Android
    # DHCP地址的little-endian四字节转点分IPv4；默认18786496→192.168.30.1；gateway与DHCP ipAddress、WifiInfo IP、wlan0
    # ioctl不同字段。
    field_66: str = Field(description='Wi-Fi DhcpInfo的网关IPv4')

    # 来源：__system_property_get("gsm.operator.iso-country")
    # 规则：原SO经__system_property_get("gsm.operator.iso-country")读取原字符串后提交。
    field_69: str = Field(description='原生系统属性 gsm.operator.iso-country')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：完整函数0x2c4394..0x2c43e0：GPS isProviderEnabled的低8位非零置2；Wi-Fi TYPE_WIFI=1
    # isConnectedOrConnecting非零置4；OR后十进制提交；没有其他置位指令，bit0在本版本收集器恒0；此前10组异常/空对象均不置bit0，与完整指令一致；不猜测未来版本中该位含义。
    field_98: str = Field(description='GPS与Wi-Fi/移动网络状态位掩码')

    # 来源：TrafficStats.getMobileRxBytes()
    # 规则：TrafficStats.getMobileRxBytes()J。
    field_99: str = Field(description='开机以来移动网络累计接收字节数（TrafficStats.getMobileRxBytes）')

    # 来源：TrafficStats.getMobileTxBytes()
    # 规则：TrafficStats.getMobileTxBytes()J。
    field_100: str = Field(description='开机以来移动网络累计发送字节数（TrafficStats.getMobileTxBytes）')

    # 来源：TrafficStats.getTotalRxBytes()
    # 规则：TrafficStats.getTotalRxBytes()返回的long，十进制文本。
    field_101: str = Field(description='整机累计接收流量字节数')

    # 来源：TrafficStats.getTotalTxBytes()
    # 规则：TrafficStats.getTotalTxBytes()返回的long，十进制文本。
    field_102: str = Field(description='整机累计发送流量字节数')

    # 来源：inet_ntop(AF_INET6)
    # 规则：原native getifaddrs的IPv6地址字节→inet_ntop(AF_INET6)文本；native
    # bytes改fe80::2929→296同值，JavaInet6Address.getHostAddress改fe80::1919%wlan0不改变296；不加Java scope后缀。
    field_296: str = Field(description='native链路本地IPv6文本')

    # 来源：ConnectivityManager.getAllNetworks()→getLinkProperties(Network)→toString()。
    # 规则：按网络返回顺序收集各LinkProperties的原toString文本并组成JSON数组；保留地址、路由、空格及代理描述，不从字符串反造上游对象。
    field_326: list[str] = Field(
        description='所有网络的LinkProperties原文；每项保留系统toString原文，不反造上游API成员',
    )
