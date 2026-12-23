# iOS 协议算法

与 `algorithm/app`（Android）、`algorithm/web` 并列。签名实现对应 TW iOS 3.87.12 / SDK 6300；report记录解析已在TH iOS 3.87.12真机样本上验证。

| 文件 | 职责 |
| --- | --- |
| [signature/core.py](signature/core.py) | `sign`、`decrypt`、`encrypt_slots` 请求模型入口 |
| [signature/system_b.py](signature/system_b.py) | 四/五项业务签名、32槽 FlatBuffer、长值编解码 |
| [signature/system_a.py](signature/system_a.py) | 上报两头签名、TLV 编解码、四种加密模式 |
| [signature/aether.py](signature/aether.py) | Aether HMAC-SHA256 签名及安全头组装 |
| [device/report.py](device/report.py) | report 正文编码、请求头计算、riskToken结构及压缩前记录流解析 |

```python
from algorithm.ios.signature import decrypt, encrypt_slots, sign
from algorithm.ios.signature.aether import build_aether_headers
from algorithm.ios.signature.system_a import sign_ios_system_a
from algorithm.ios.device.report import build_ios_report_headers
from service.models.app.signature.IosSignRequestModel import IOSSignRequest

headers = sign(IOSSignRequest(url="https://mall.shopee.tw/api/v4/homepage/get_homepage"))
```

共用算法直接复用 `algorithm/ciphers`：`selectors.py` 提供既有选择器哈希，`sap_hash.py` 提供 SDK CityHash32 和定制 SHA 轮函数，`sap_fields.py` 提供字节交错与 RI 尾部派生；流密码、RC6、Threefish、Base64、xxHash、混合器和密钥派生也沿用现有实现。iOS 的控制头、槽位布局、标志位和版本选择在本目录编排，selector 1 保留已验证的 SDK CityHash32 分支。

上报请求和响应摘要位于 [device/endpoints/ios_report.py](../../device/endpoints/ios_report.py)，使用本目录的纯计算函数。`algorithm/app` 保留 Android 实现，所有 iOS 算法和项目内调用均使用 `algorithm.ios`，旧的 `algorithm.app.signature.ios*` 文件已移除。请求模型仍位于 `service.models.app.signature`，本目录提供独立的 Python 入口。

签名输入、输出、复现方法及验证边界见 [签名说明](signature/README.md)。动态生成完整 report、设备配置/Mini 流程及真实注册仍未补齐；本次目录接入不代表服务端已验证。

在项目根目录运行 iOS 离线回归：

```sh
.venv/bin/python -m unittest tests.ios_3_87_12.test_report_records tests.ios_3_87_12.test_signatures tests.ios_3_87_12.test_ios_report tests.ios_3_87_12.test_business_signatures -v
```

`parse_ios_report_records(data)`接收压缩前记录流，返回时间头、归一化wire tag、长度和解码值，保留8字节不透明尾部。真机记录表与验证范围见 [TH报告分析](../../docs/device/th/ios_phone_report_20261215.md)，逐字段的脱敏说明、普通属性 API 线索和来源缺口见 [TH iOS字段详表](../../docs/device/th/TH_iOS_3.87.12_report字段来源详表.md)。
