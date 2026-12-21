# 设备加密链路

设备注册/上报的明文与正文加密，按职责拆分；`fields.py` 只做明文字段运算。

| 文件 | 职责 |
|---|---|
| `fields.py` | 设备加密明文的字段级运算（`fieldNNN`、package/stat 等子字段）。新增注册字段加这里 |
| `encrypt.py` | 明文字段 → TLV/XOR → zlib → 白盒 AES-CTR/GHASH → Base64 正文 |
| `materials.py` | P-256 ECDH、nonce、IV、外层 prefix 等本次加密材料 |
| `decrypt.py` | 正文解密：Base64 → TLV → 白盒 AES → zlib → 字段字典 |
| `uuid_cache.py` | 安装绑定的 UUID TLV 缓存（编码/解码/损坏判定） |
| `cloud_cache.py` | kcldcfg 配置缓存（AES-GCM + TLV） |
| `config_response.py` | config 响应解密（外层 GCM → 内层 GCM/zlib/JSON） |
| `mini.py` | 字段 268 的固定版本 AES-GCM |
| `ids.py` | 本次会话 UUID 派生（预 twist MT19937） |
| `signature.py` / `signature_hash.py` | report 签名（另一条链，未并入正文加密） |
| `report_layout.py` / `state.py` | report 明文槽位顺序与静态 SDK 状态 |

密码原语位置：

- 白盒 AES 块、自定义 CRC：`algorithm/ciphers/whitebox.py`
- xxHash64：`algorithm/ciphers/xxhash.py`
- float32 / spread16 / salt_mask：`algorithm/ciphers/primitives.py`

调用示例：

```python
from algorithm.app.device.materials import make_body_params
from algorithm.app.device.encrypt import encrypt_body
from algorithm.app.device.decrypt import decode_body

params = make_body_params()                 # 需要可复现时传 nonce_seed_us/timestamp_ms/iv_seed_ns/private_scalar
body = encrypt_body(report, **params)       # report: {编号: 字符串}
fields = decode_body(body, params["mask_hex"])
```
