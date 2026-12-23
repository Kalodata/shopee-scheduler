# Clients TLS / HTTP2 架构、高并发底座与多账号隔离使用说明

本文档说明 `clients/` 下 Rust TLS (`clients/tls_rs`) 与 Python 封装 (`clients/tls`) 的底层高并发实现、默认官方 Cronet 对齐口径（`cronet_102` + `fixed`）、支持的三类运行模式（`fixed` / `sticky` / `random`）以及面向高并发业务（如单号 4 并发 × 多账号独立 IP 并发）的标准接入方式。

---

## 1. 核心架构与高并发底座

底层由 [clients/tls_rs](tls_rs/) 基于 `wreq`（`btls` Google BoringSSL + `http2` + `tokio`）编译为原生扩展 [clients/tls/shopee_tls_rs.so](tls/shopee_tls_rs.so)，通过 PyO3（调用时 via `py.detach` 完全释放 Python GIL）暴露给 Python：

- **统一请求入口**：[clients/tls/client.py](tls/client.py)（导出 `request` / `get` / `post` / `Session` / `ScopedSessionPool` / `scoped_sessions` / `ensure_nofile_limit` / `available_profiles` / `choose_device_profile`），底层委托给 [clients/tls/rust_client.py](tls/rust_client.py)。
- **默认对齐官方口径**：核心业务通过 Shopee APK 自打包的 `libcronet.102.0.5005.61.so` 发起请求，因此 `DEFAULT_PROFILE` 默认为 `"cronet_102"`，默认模式 `DEFAULT_TLS_MODE` 默认为 `"fixed"`（固定 Chrome101/Cronet102 BoringSSL 套件、ALPS、Brotli `ext 27`、GREASE、`517B` ClientHello、`permute_extensions=False` + Quiche H2）。
- **高并发底座优化（[client.rs](tls_rs/src/client.rs)）**：
  1. **全进程共享唯一 Tokio Runtime**：通过 `OnceLock<tokio::runtime::Runtime>` 复用 `4~16` 个 worker 线程（按 CPU 核数自适应）；百级独立账号 `Session` 同时存在也不额外起操作系统线程或触发 runtime 销毁卡顿。
  2. **自适应分片连接槽位（`MAX_IN_FLIGHT_PER_SHARD = 4`, `MAX_SHARD_CLIENTS = 8`）**：
     - 单 `Session` 顺序请求或并发 `<= 4` 时原子命中 `slots[0]`，保持 1 条 HTTP/2 连接内多路复用；
     - 单 `Session` 瞬时并发超过 `4` 后，自动平滑向 `slots[1..7]` 分流并共享同一个 `LruTlsSessionCache`（TLS 1.3 PSK 会话票据跨槽位复用），避免单条 H2 连接拥塞导致整批流连坐崩溃。
  3. **跨分片传输自愈重试与完整错误链**：
     - 修复 `wreq` 默认重试层 `.source()` 解包层级错位问题；对未处理/协议拒流（建连失败、`dispatch task is gone`、`GOAWAY(NO_ERROR)`、`REFUSED_STREAM`、`Canceled`）及幂等方法（`GET` / `HEAD` / `OPTIONS` / `DELETE` / `PUT`）的中途断连自动隔离重建坏槽位（`rebuild_if_matching`）并切换分片重试，同时严格受调用方总超时预算约束；
     - 响应错误输出完整 `caused by:` 源链，不再丢失底层 `h2`/`btls`/`io` 原因。
  4. **Python 全局池无竞态驱逐**：`_MAX_POOLED_SESSIONS = 64`，全局池淘汰旧条目时不再强行 `close()` 置空 `_inner`，消除并发线程刚取出句柄却命中 `session is closed` 的竞态。

---

## 2. Profile 清单与特征分类

当前共提供 **17 个**原生 Profile，明确分为**固定环境特征**与**动态扩展乱序**两组：

### 2.1 固定环境特征组（`permute_extensions = false`）

每次 TLS 握手 ClientHello 扩展顺序、长度与 JA3 恒定不变，用于对齐官方静态库与基线对照：

| Profile 名称 | TLS 基础栈 | HTTP/2 栈 | 说明 |
|---|---|---|---|
| `cronet_102`（默认） | Chrome 101 BoringSSL（ALPS, Brotli, GREASE, PSK） | Quiche H2 (`m,a,s,p`) | Shopee Android 3.86 内置 `libcronet.102` 官方对齐版（固定扩展） |
| `cronet_108_fixed` | Chrome 108 BoringSSL（PSK） | Quiche H2 v2（`enable_push=0`） | 较新 Cronet 栈，固定扩展顺序 |
| `cronet_116_fixed` | Chrome 116 BoringSSL（ECH GREASE, PSK） | Quiche H2 v2（`enable_push=0`） | 含 ECH GREASE，固定扩展顺序 |
| `cronet_120_fixed` | Chrome 120 BoringSSL（ECH GREASE, PSK） | Quiche H2 v3 | 含 ECH GREASE，固定扩展顺序 |
| `cronet_124_fixed` | Chrome 124 BoringSSL（Kyber768 PQ, ECH GREASE, PSK） | Quiche H2 v3 | 含后量子混合密钥交换，固定扩展顺序 |
| `okhttp_cronet_tls` | Chrome 101 BoringSSL（固定扩展） | OkHttp H2 (`m,p,a,s`, `WINDOW 16777216`) | 兼容旧混合栈（TLS 走 Cronet + H2 走 OkHttp） |
| `okhttp_android16` | Pixel 6 Android 16 真机 pcap 对齐（15 套件，无 3DES/GREASE） | OkHttp H2 | 真机 `wlan0` 系统 Conscrypt 还原指纹 |
| `okhttp_shopee` | OkHttp 3.12.4 `APPROVED_CIPHER_SUITES` | OkHttp H2 | APK `ConnectionSpec.MODERN_TLS` 还原 |
| `okhttp_conscrypt_strict` | Android 14-16 Conscrypt 严格 ECDHE 套件 | OkHttp H2 | 无 RSA-kex / 无 OCSP |
| `okhttp_410` | `wreq-util` `OkHttp4_10`（已清空自带示例头） | OkHttp 4 H2 | 原生 OkHttp 4.10 栈 |
| `okhttp_412` | `wreq-util` `OkHttp4_12`（已清空自带示例头） | OkHttp 4 H2 | 原生 OkHttp 4.12 栈 |

### 2.2 动态扩展乱序组（`permute_extensions = true`）

每次新建 TLS 连接时由 BoringSSL (`SSL_CTX_set_permute_extensions`) 动态重排 ClientHello 扩展顺序：

| Profile 名称 | TLS 基础栈 | HTTP/2 栈 | 典型特征 |
|---|---|---|---|
| `cronet_102_perm` | Chrome 101 BoringSSL + 动态扩展重排 | Quiche H2 | 517B ClientHello，保持 ALPS/Brotli，每次握手扩展顺序变化 |
| `cronet_108` | Chrome 108 BoringSSL + 动态扩展重排 | Quiche H2 v2 | `enable_push=0`，每次握手扩展顺序变化 |
| `cronet_116` | Chrome 116 BoringSSL + 动态扩展重排 | Quiche H2 v2 | ECH GREASE + 动态扩展顺序 |
| `cronet_120` | Chrome 120 BoringSSL + 动态扩展重排 | Quiche H2 v3 | ECH GREASE + Quiche v3 + 动态扩展顺序 |
| `cronet_124` | Chrome 124 BoringSSL + 动态扩展重排 | Quiche H2 v3 | Kyber768 PQ + ECH GREASE + 动态扩展顺序 |
| `okhttp_cronet_perm` | Chrome 101 BoringSSL + 动态扩展重排 | OkHttp H2 | OkHttp H2 框架 + 动态重排扩展 |

---

## 3. 三种运行模式与配置优先级

[rust_client.py](tls/rust_client.py) 支持 `fixed`、`sticky`、`random` 三种模式：

1. **`fixed`（默认推荐：全员对齐官方 `libcronet.102`）**
   - 跨设备与跨连接统一锁定单一官方静态指纹（未显式指定时为 `cronet_102`），自动将 `permute_extensions` 置为 `False`。
2. **`sticky`（按 `device_id` 粘性分化，单设备生命周期一致）**
   - 通过 `SHOPEE_TLS_MODE=sticky` 启用，新生成设备（[generate_app_context.py](../device/generated/generate_app_context.py)）按 `device_id` 确定性映射至 `STICKY_PROFILE_POOL`。
3. **`random`（全随机动态扩展重排）**
   - 从 `DYNAMIC_CRONET_POOL` 随机抽取 Profile，并自动将 `permute_extensions` 置为 `True`。

### 配置与覆盖优先级

[device/endpoints/request_config.py](../device/endpoints/request_config.py) 按以下顺序解析生效参数：
1. 函数显式传参：`profile=` / `mode=` / `permute_extensions=`
2. 环境变量：`SHOPEE_TLS_PROFILE` / `SHOPEE_TLS_MODE` / `SHOPEE_TLS_PERMUTE`
3. 传输配置：[TransportSettings](../service/models/app/device/AppContextModel.py) 上的 `tls_profile` / `tls_mode` / `tls_permute`
4. 设备级绑定字段：[AppContext](../service/models/app/device/AppContextModel.py) 上的 `tls_profile` / `tls_mode` / `tls_permute`
5. 全局兜底：`DEFAULT_PROFILE` (`"cronet_102"`) / `DEFAULT_TLS_MODE` (`"fixed"`)

---

## 4. 高并发与一账号一 IP 隔离接入规范

> **重要**：TLS 特征一致 ≠ 连接池共享。多账号并发跑量（尤其一账号一独享 IP）时，绝不应让不同账号混用全局 `_SESSION_POOL` 里的同一条长连接与 TLS 1.3 Ticket Cache。

### 4.1 单线程运行单账号全链路：`with scoped_sessions():`
直接包裹账号初始化或业务循环，作用域内所有调用 `tls.request` / `tls.get` / `tls.post` 的现成模块（`device/endpoints/*.py`、`account/endpoints/*.py`、`pdp_gate` 等）自动隔离到该账号私有连接池；离开作用域立即关闭所有 socket 与 FD，零跨号串连：

```python
from clients.tls import ensure_nofile_limit, scoped_sessions

ensure_nofile_limit()  # 大并发入口统一拉高 RLIMIT_NOFILE（如 65536）

with scoped_sessions(session_key=str(ac.cookie.SPC_DID)):
    initialize_device(ac)
    register_account(context)
```

### 4.2 单账号内部 4 并发 × 百号同时并发（`100 × 4 = 400` 负载模型）
1. **单号内共享线程安全连接池 / Session**：
   - 每个账号建立一个 `ScopedSessionPool`（或直接持有专属 `Session`），账号内 `<= 4` 并发在 Rust 底层恰好全部复用该账号自己的同一条 `slots[0]` H2 长连接：
   ```python
   from concurrent.futures import ThreadPoolExecutor
   from clients.tls import Session, ScopedSessionPool, scoped_sessions

   # 方式 A：显式账号级 Session（4 线程直接调同一 thread-safe sess，完事 close）
   with Session(profile="cronet_102", mode="fixed", proxy=acct_proxy, timeout=25) as sess:
       ...

   # 方式 B：用 ScopedSessionPool 包住既调 endpoint 又并发打品的代码
   with ScopedSessionPool(session_key=acct_id) as pool:
       with ThreadPoolExecutor(max_workers=4) as ex:
           # 子线程直接传 session_pool=pool（或用 copy_context().run）
           ...
   ```
2. **账号级签名锁与并发发包分离**：
   - `build_headers` / `sign` 会递增 `ac.collect.signature_count` 与 `ac.algorithm.stats_16`，同一个 `ac` 下的 4 个并发线程取签名时需加账号级 `threading.Lock()`（微秒级），**释放锁后再并发执行 `sess.get(...)` / `tls_request(...)`**。
   - 账号跑完或退休后，务必调用 `release_context_lock(ac)` 清理 [request_config.py](../device/endpoints/request_config.py) 的锁表，并确保关闭 `context._tcp_session`。
3. **多进程横向扩展防 Python GIL 竞争**：
   - 10 核机器跑到 ~100 账号 × 4 并发时，推荐拆成 **`4` 进程 × 每进程 `25` 账号 × 每号 `4` 并发**，避免 400 条 Python 线程在同一进程争抢 GIL 做 JSON/签名解析。

---

## 5. 常见调用、编译与自检命令

### 代码层直接调用
```python
from clients.tls import client

# 1) 默认即对齐官方 cronet_102（fixed，不乱序）
r = client.get("https://mall.shopee.co.th/api/v4/pdp/get")

# 2) 按需切到特定栈或随机扩展模式
r = client.get("https://mall.shopee.co.th/api/v4/pdp/get", profile="cronet_120_perm", mode="random")
```

### 编译与回归测试
```bash
PATH="$HOME/.cargo/bin:$PATH" cargo test --release --manifest-path clients/tls_rs/Cargo.toml
PATH="$HOME/.cargo/bin:$PATH" cargo build --release --features python --manifest-path clients/tls_rs/Cargo.toml
cp clients/tls_rs/target/release/libshopee_tls_rs.dylib clients/tls/shopee_tls_rs.so
```

离线验证命令：
```bash
.venv/bin/python -u tests/pdp_get/test_rust_tls.py
SHOPEE_DISABLE_REDIS=1 .venv/bin/python -m unittest clients.test_proxy_and_socks5.TlsAndRetryTests clients.test_proxy_and_socks5.Socks5AndConnectTunnelTests account.test_registration device.test_anti_cluster -v
```
