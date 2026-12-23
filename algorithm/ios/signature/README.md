# Shopee TW iOS 3.87.12 四/五项业务签名

Python 入口为 `algorithm.ios.signature.sign(请求模型)`。iOS 使用 `IOSSignRequest` 和独立的32槽设备模型，代码在 [core.py](core.py)，字节计算在 [system_b.py](system_b.py)。当前实现对应 `ShopeeSecuritySDKManager genSignWithURL:data:`。

本目录提供独立的 iOS Python 签名入口；上报请求工具在 [device/endpoints/ios_report.py](../../../device/endpoints/ios_report.py)。设备生成与网络初始化独立于本目录的纯签名计算。

```python
from algorithm.ios.signature import sign
from service.models.app.signature.IosSignRequestModel import IOSSignRequest

request = IOSSignRequest(
    url="https://mall.shopee.tw/api/v4/item/get?itemid=123&shopid=456",
    body=None,
    device_model={
        "model_31": "iPhone15,2",
        "os_major_15": 17,
        "os_version_short_30": "17.2",
        "os_version_hex_5": "1102000000000000",
    },
)
headers = sign(request)
assert len(headers) == 4

request.body = b'{"itemid":123}'
headers = sign(request)
assert len(headers) == 5
```

示例展示机型参数的传递方法。设备标识、短指纹、计数和统计应由调用方传入同一设备的实际值。模型默认只填写本版本的已知常量，其余是空值或0，不自动生成安装身份。上例不代表已在该机型或服务端验证。

## 输入与输出

- `body=None`、空字符串和空字节返回四项；非空请求体返回五项。签名函数没有 HTTP method 入参，不能仅用 GET/POST 判断项数。
- 五项由 `x-sap-ri`、控制头、第一短值、第二短值和长值组成。四项省略第二短值。控制头按 path/query 逐字节计算 `h = h * 0x200f1 + byte`，截取低31位后输出十六进制。`371de439` 只对应已知的首页 URL。
- URL 的查询参数顺序、重复参数、百分号转义均参与计算。请求体按最终字节参与计算。`dict` 与现有 Android 入口一样使用 `json.dumps(..., separators=(",", ":"))`，中文默认转义。签名后应发送相同字节。
- 第二短值对 `body[:8192]` 计算 xxHash64，并写入这段前缀的长度。完整请求体仍由调用方发送。
- 长值包含32槽 FlatBuffer。四个版本分别使用 ChaCha20、RC6、Threefish-512 和 Salsa20。编码使用项目的 `APP_ALPHABET`。
- `ri_hash_9=None` 时按本次 RI 的 ASCII 文本计算 xxHash32。`tail_hash_20=None` 时按第一短值尾部计算摘要，选择器独立于三个头名选择器，缺省选用原生已观测的分支5。两项显式值均优先，包括0。
- `device_model` 支持语义字段名和字符串槽号别名。签名时不修改设备计数或统计。`runtime` 可覆盖 RI、时间、三个头名选择器、独立摘要选择器、动态字及各段随机材料；没有覆盖的材料现场生成。目前未复现 iOS 全部随机数播种时序。

## 解码和复现

```python
from algorithm.ios.signature import decrypt
from service.models.app.signature.IosSignRequestModel import IOSDecryptRequest

decoded = decrypt(IOSDecryptRequest(url=request.url, headers=headers))
replayed = sign(IOSSignRequest(
    url=request.url,
    body=request.body,
    device_model=decoded["device_model"],
    runtime=decoded["runtime"],
))
assert replayed == headers
```

`decrypt` 校验第一短值和长值的对应关系，并返回设备模型、运行材料和 `raw_buffer_hex`。第二短值需要请求体才能独立校验，此入口只提取其尾部。`raw_buffer_hex` 可用于原始明文回放，优先于设备模型；它与同次运行材料配套使用。`algorithm.ios.signature.encrypt_slots(request)` 可只返回长值。

解码模型中的槽9和槽20保留原值。用于新的请求时，可将其设为 `None` 重新计算。默认的随机选择器与随机材料不保证重现原生同一时刻的抽样，但显式传入材料可以逐字节复现参考输出。

## 本次分析与验证

本地回归包含33份原生完整输出。其中24份来自 Antigravity 历史任务，9份为本次补采，共覆盖6个 URL、四种长值版本、空体、中文体和8192/8193/10000字节请求体。所有明文参考均直接来自原生 `ReqDevEnc_IN`，源码验证同时检查模型重建、完整请求头及自动摘要。此后还用新rootfs副本复跑九次，新的9/9输出也通过相同比较。

本次修复了固定控制头名称、空体误生成第五头、大请求体长度、槽5 byte vector 对齐、槽16统计子表、槽20选择器以及零值标量省略的问题。

测试命令在项目根目录执行。当前有14项测试通过，另复核原有5项 iOS 测试通过；12组 Android 请求的完整输出与本次修改前一致。

```sh
python -m unittest tests.ios_3_87_12.test_business_signatures -v
```

[参考向量](../../../tests/ios_3_87_12/system_b_vectors.json)包含原生日志摘要与每条输入输出。[补采记录](/Users/a1234/gitDemo/unicorn_/tests/shopee_ios_tw/results/business-signatures-20261215/)保留源代码、日志和复现入口。普通业务服务端接受情况尚未验证，已有 report 换取 riskToken 的记录属于另一条流程。
