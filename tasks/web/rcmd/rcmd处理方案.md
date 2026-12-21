# Shopee `rcmd_items` 采集与静态代理绑定处理方案

本文档整理 `rcmd_items` 采集链路（采集调度端 + FastAPI 签名代理服务端 + Bright Data 静态 IP 持久化绑定 + 账号自动注册分流）的整体架构、Redis 数据结构、调度与容错策略以及日常运维方法。

---

## 一、整体架构

```mermaid
flowchart LR
    Reg["账号注册分流<br/>auto_register_classify.py"] -->|items/验证码| PoolIL["shopee:cookies:{CC}_APP_ITEM_LIST"]
    Reg -->|其他| PoolApp["shopee:cookies:{CC}_APP"]
    RcmdPool["shopee:rcmd_cookie:ID<br/>(AccountPool, 500次/小时)"] --> Collector["采集调度<br/>rcmd_items_collector_algo_ID.py / 店铺收录rcmd.py"]
    Sync["静态IP同步<br/>sync_proxy_pool.py"] --> ProxyPool["shopee:proxy:pool:ID (3000 IP)<br/>shopee:proxy:bind_count:ID"]
    Collector -->|POST /seller/rcmd_items<br/>携带 cookies| API["FastAPI 签名服务 (60台集群)<br/>seller.py:get_rcmd_items"]
    API <-->|HGET / HSETNX| BindMap["shopee:proxy:userid_bind:ID<br/>(userid -> zone|ip 永久绑定)"]
    ProxyPool --> API
    API -->|zone-id / unlimited_* -ip-{ip}| BD["Bright Data 静态出口"]
    BD --> Shopee["Shopee /api/v4/shop/rcmd_items"]
    API -->|parquet.gz| S3["AWS S3 (rcmd_items)"]
```

### 核心文件清单

| 模块 | 文件路径 | 职责 |
| --- | --- | --- |
| 采集调度（主任务） | `E:\verify\tasks\web\rcmd\rcmd_items_collector_algo_ID.py` | 消费 `shopee:pt_tasks:ID`，管理账号领取/冷却/换号、验证码解锁、调用线上接口入 S3 |
| 采集调度（店铺收录） | `E:\verify\tasks\web\rcmd\店铺收录rcmd.py` | 定时拉取未收录店铺并采集 `get_shop_info` + `rcmd_items` 上传 S3 |
| 通用账号池 | `E:\verify\account_pool_app.py` | 提供 `AccountPool`（Redis 原子锁、小时调用计数、休眠、封号隔离、验证码超时恢复） |
| 线上签名与绑定 | `E:\git\data-api-hub-shopee\src\shopee\app\seller.py` | 买家端 `x-sap-ri`/`x-sap-sec` 签名、Redis 持久化 `userid -> 静态IP` 绑定、直传 S3 |
| 静态 IP 池同步 | `E:\git\data-api-hub-shopee\src\shopee\sync_proxy_pool.py` | 调用 Bright Data `route_ips` API 同步方案 A 的 3,000 个印尼静态 IP 到 Redis |
| 账号注册与分流 | `E:\git\shopee_base_service\account\auto_register_classify.py` | 注册账号后请求线上 `/items_list`，按返回商品/验证码自动分流写入 Redis |

---

## 二、Redis 键空间设计（阿里云 RDS）

所有键共用 `r-bp16m1jqrpnx9i4rl9pd.redis.rds.aliyuncs.com:6379`，**任务键、账号池键、IP 绑定键三者完全隔离**，清理任务或账号队列时不会破坏账号与 IP 的绑定关系。

### 1. 代理与 `userid -> IP` 持久化绑定键（`seller.py` / `sync_proxy_pool.py`）

| Redis Key | 类型 | 说明 |
| --- | --- | --- |
| `shopee:proxy:pool:{CC}` | `SET` | 当前可用静态出口集合，成员格式 `{zone}\|{ip}`（如 `id\|103.104.92.100`） |
| `shopee:proxy:bind_count:{CC}` | `ZSET` | 各 `{zone}\|{ip}` 当前挂载的账号数（用于最小负载分配，支持 1 IP 对多账号且分布均匀） |
| `shopee:proxy:userid_bind:{CC}` | `HASH` | `field = userid`，`value = {zone}\|{ip}`；永久持久化，不会因任务结束或清理账号池而丢失 |

### 2. `rcmd_items` 主采集任务与账号池键（`rcmd_items_collector_algo_ID.py`）

| Redis Key | 类型 | 说明 |
| --- | --- | --- |
| `shopee:rcmd_cookie:{CC}` | `HASH` | `field = phone/userid`，`value = {"phone", "cookies", "domain", "email", "verifyed"}` |
| `shopee:rcmd_lock:{CC}` | `SET` | 当前正在被 Worker 占用的账号锁 |
| `shopee:rcmd_count:{CC}:{phone}` | `STRING` | 单账号小时请求计数（TTL `3600s`，上限 `ACCOUNT_LIMIT = 500`） |
| `shopee:rcmd_sleep:{CC}:{phone}` | `STRING` | 签名异常休眠标记（TTL `4 * 3600s`） |
| `shopee:rcmd_captcha_ts:{CC}:{phone}` | `STRING` | 验证码失败冷却时间（`30` 分钟后尝试恢复 `verifyed=True`） |
| `shopee:pt_tasks:{CC}` | `SET` | 待采集店铺 ID 集合（`SPOP` 原子领取） |
| `shopee:pt_processing:{CC}` | `HASH` / `SET` | `PROC_SET`（处理中集合）+ `TMOUT_KEY`（`shop_id -> 时间戳`，超时 `1800s` 自动回收） |
| `shopee:pt_done_shops:{CC}` | `SET` | 已完成店铺集合 |
| `shopee:pt_item_count:{CC}` | `STRING` | 已上传 S3 的累计商品数 |
| `shopee:banned_list` / `shopee:available_cookies_band` | `SET` / `HASH` | 全局封禁账号记录（各池共享） |

### 3. 店铺收录任务键（`店铺收录rcmd.py`）

- 账号池：`shopee:available_cookies_rcmd`、`shopee:available_cookies_locked`、`shopee:cookie_count:{phone}`（上限 `200`/小时）、`shopee:cookie_sleep:{phone}`（`5` 小时）。
- 队列：`shopee_shop_daily:shop_pending_{CC}`（SET）、`shopee_shop_daily:shop_processing_{CC}`（HASH，超时 `600s` 回收）、`shopee_shop_daily:shop_done`（SET）。

---

## 三、方案 A：Bright Data 静态 IP 持久化绑定机制

### 1. 为什么采用方案 A（印尼 3,000 个无限流量静态 IP）
- **IP 规模充足且无流量计费**：Bright Data 账号下 4 个 `country=id` 无限流量静态 Zone（`type=static`, `bw=unlimited`）去重后共 **`3,000` 个独立印尼本土 IP**：
  - `id`：`1,500` 个
  - `unlimited_datacenter_us_excl`：`500` 个
  - `unlimited_datacenter_gb1`：`500` 个
  - `unlimited_datacenter_china`：`500` 个
- **解决 60 台集群 IP 乱跳 & Bright Data 会话 5 分钟失效问题**：
  - Bright Data `-session-{id}` 仅维持 5 分钟空闲，冷却或休眠后就会换 IP；
  - 本方案使用 `-ip-{ip}` 固定出口，配合 Redis `shopee:proxy:userid_bind:ID`，无论请求落到线上 60 台集群哪台服务器、隔了多久，同一个 `userid` 始终使用同一个固定静态 IP。
- **避免 `hash % len(ips)` 变更雪崩**：
  - 采用 Redis 持久化映射而不是下标取模，后续即使向池中扩容（如追加 `TH`/`VN` 或新买 IP 段），已有账号的绑定关系完全不受影响。

### 2. 服务端绑定与自愈流程（`seller.py:get_rcmd_items`）
1. **提取账号标识**：只读取请求体 `cookies["userid"]`（仅 `rcmd_items` 启用绑定，`items_list`/`search`/`products_info` 暂保持原有配置不动）。
2. **本地进程内缓存（TTL `300s`）**：缓存 `_PROXY_POOL_CACHE` 与 `_USER_IP_CACHE`，绝大多数请求不产生额外 Redis/HTTP 延迟。
3. **原子分配与并发防重**：
   - 未绑定 `userid` 先从 `shopee:proxy:bind_count:ID` 取挂载账号数最少的前 10 个活跃 IP 中随机选 1 个；
   - 使用 **`HSETNX shopee:proxy:userid_bind:ID <userid> "{zone}|{ip}"`** 原子抢占（防止 60 台服务器并发首次使用同账号时绑定出不同 IP），抢占成功才对 `bind_count` 执行 `ZINCRBY +1`。
4. **失效 IP 自愈（`response 400`）**：
   - 若 Bright Data 返回 `400`（`client_10060: Requested IP ... is not allocated to this zone`），`_evict_stale_proxy` 自动把该失效 `{zone}|{ip}` 从 `pool` 和 `bind_count` 剔除，清除 `userid` 旧绑定后重新分配活跃 IP 并立即重试 1 次。
5. **返回观测字段**：接口返回 `data` 中透出 `proxy_ip` 与 `proxy_zone`。
6. **关于 `401`（`client_10050: ip_blacklisted`）的说明**：
   - 若调用 Bright Data 出现 `CONNECT tunnel failed, response 401`，是调用方机器（本地代理出口或某台服务器公网 IP）命中了对应 Zone 在 Bright Data 后台的 `Denylisted IPs`，需在 Bright Data 控制台 `access_params` 检查并清理黑名单，而不是业务代码异常。

---

## 四、采集调度与容错优化

### 1. `rcmd_items_collector_algo_ID.py`
- **纯 `no_more` 翻页**：完全依据 Shopee 服务端返回的 `data.no_more` 判断是否结束翻页（缺失时默认 `True`，保留 `MAX_PAGES = 200` 兜底上限），不再用 `offset + PAGE_LIMIT >= total` 提前截断。
- **HTTP 长连接复用**：每线程通过 `threading.local()` 复用 `requests.Session`（`HTTPAdapter(pool_connections=16, pool_maxsize=16)`），减少到 ALB 的 TCP 握手耗时。
- **常驻 Worker 线程池**：默认 `RCMD_CONCURRENT = 15`；线程常驻运行直到 `TASK_SET` 和 `PROC_SET` 同时为空，消除旧版“每轮 `threads.join()` 等最慢店铺”的木桶阻塞；主线程每 30 秒执行一次 `_recover()` 回收超时任务。
- **账号级冷却开关**：支持 `REQUEST_GAP`（默认 `0` 不限速；设为大于 0 时仅针对同一 `phone` 补足间隔，换号不白等）。
- **按进程精准释放账号锁**：进程内维护 `_held_phones`，退出/`atexit` 时只 `SREM` 自己持有的锁，不再全量 `DELETE` 锁键；启动清理受 `CLEAR_LOCKS`（默认 `"1"`，多机并行启动可设为 `"0"`）控制。
- **异常店铺快速踢出**：连续 3 次返回 `error=1000000`（`service_err`）直接返回 `"drop"`，移出 `PROC_SET` 与 `TMOUT_KEY` 不再重试；其他未知 `error` 连续 5 次返回 `"retry"` 避免死循环。
- **单店失败指数退避**：`_collect` 返回 `"retry"` 或瞬时网络/Redis 异常时按 `1.5s -> 3s -> 6s -> 12s -> 24s -> 30s` 退避，避免雪崩。
- **账号状态保护**：统一通过 `_swap_account` 在归还旧号后置空 `phone`，防止换号失败时 `finally:` 重复放锁或覆盖 Redis 状态。
- **验证码处理**：支持 `type == 5 / 10 / 11`，`solve_captcha` 通过后回写 `AC_CERT_D` 到 Redis；单轮收紧为 `CAPTCHA_RETRY = 3`、`MAX_CAP_ROUNDS = 1`，避免坏号长时间阻塞线程。
- **飞书通知降噪（仅重大故障告警）**：
  - 已屏蔽瞬时 `requests`/`httpx`/`RedisError`/`TimeoutError`/`ConnectionError`、单号被封、账号临时全部冷却、单店/单轮普通异常；
  - 仅在 **号池彻底清空（`rds.hlen(RCMD_POOL[cc]) == 0`）**、**授权过期（`user_is_unauthorizedUser`）**、**主调度连续异常 5 次进程退出** 三种重大故障时通知飞书。

### 2. `店铺收录rcmd.py` 同步修复
- 兼容 `data.centralize_item_card.item_cards` 与 `data.items` 两种返回结构，避免漏采上传；
- 修复此前将 `res_items['6']['0']`（`tracking_id`）误写入 `cookies['AC_CERT_D']` 的问题，并支持 `type == 5 / 10 / 11`；
- 同步纯 `no_more` 翻页（默认 `True`）、线程 `Session` 长连接、`pipeline` 批量查账号池、按进程放锁、连续 3 次 `error=1000000` 踢出（写入 `SHOP_DONE_KEY` 防止定时拉取重入队）及 `get_shop_info` 异常保护。

---

## 五、账号注册、分流与写入任务 Redis

### 1. 注册后按能力分流（`auto_register_classify.py`）

- 位置：`E:\git\shopee_base_service\account\auto_register_classify.py`（配置项写在 `if __name__ == "__main__":`，与 `auto_register.py` 一致，直接修改配置变量运行）。
- 注册完保存本地 JSON 后，先携带新 `cookies` 请求线上 `/api/v1/shopee/web/seller/items_list`（`upload_s3=false`）：
  - 测试店铺映射：`ID -> 23634825`、`TH -> 129900333`、`VN -> 69045540`、`BR -> 325979263`；
  - 返回商品（`items_count > 0`）或验证码（`response['6']`）→ 写入 `shopee:cookies:{REGION}_APP_ITEM_LIST`；
  - 其余情况（无商品无验证码 / 拒绝报错）→ 写入 `shopee:cookies:{REGION}_APP`。
- 设 `CLASSIFY_EXISTING_ONLY = True` 可直接对 `OUTPUT_DIR/{REGION}` 存量账号重测并分流写入 Redis。

### 2. 把账号写入任务 Redis 账号池（`shopee:rcmd_cookie:ID`）

- **数据结构要求**：`rcmd_items_collector_algo_ID.py` 通过 `AccountPool` 从 Hash 键 `shopee:rcmd_cookie:{CC}` 领号：
  - `field`：`userid`（作为 `phone` 主键，确保与 `seller.py` 的 `cookies["userid"]` 一致）
  - `value` JSON 格式：
    ```json
    {
      "phone": "14699797093",
      "cookies": { "userid": "14699797093", "SPC_U": "14699797093", "...": "..." },
      "domain": "seller.shopee.co.id",
      "email": "xxxx@babykindness.org",
      "verifyed": true
    }
    ```
  - 对应各国家 `domain`：`ID -> seller.shopee.co.id`、`TH -> seller.shopee.co.th`、`VN -> banhang.shopee.vn`。
- **从本地目录 `E:\git\shopee_base_service\account\registered\id` 导入任务 Redis**：
  - 导入时只需把账号写入 `shopee:rcmd_cookie:ID`；**`shopee:proxy:userid_bind:ID` 会在账号首次请求 `/seller/rcmd_items` 时自动原子绑定**，也可在导入后调用 `_get_bound_proxy` 提前预绑定。
  - 示例导入命令（只写 `ID`，不改动 `TH`/`VN`）：
    ```powershell
    @'
    import json, sys
    from pathlib import Path
    sys.path.insert(0, r"E:\verify")
    from account_pool_app import rds

    d = Path(r"E:\git\shopee_base_service\account\registered\id")
    for f in sorted(d.glob("*.json")):
        o = json.loads(f.read_text(encoding="utf-8"))
        ck = o.get("cookies") or {}
        uid = str(ck.get("userid") or ck.get("SPC_U") or "").strip()
        if not uid or not ck:
            continue
        entry = {
            "phone": uid,
            "cookies": dict(ck),
            "domain": "seller.shopee.co.id",
            "email": o.get("email") or f.stem,
            "verifyed": True,
        }
        rds.hset("shopee:rcmd_cookie:ID", uid, json.dumps(entry, ensure_ascii=False))
    print("当前 shopee:rcmd_cookie:ID 数量:", rds.hlen("shopee:rcmd_cookie:ID"))
    '@ | E:\verify\.venv\Scripts\python.exe -
    ```
- **如需清理旧任务账号重新测试**：
  - 仅删除任务账号池及状态键：`shopee:rcmd_cookie:ID`、`shopee:rcmd_lock:ID`、`shopee:rcmd_sleep:ID:*`、`shopee:rcmd_count:ID:*`、`shopee:rcmd_captcha_ts:ID:*`；
  - **不要删除** `shopee:proxy:pool:ID`、`shopee:proxy:bind_count:ID`、`shopee:proxy:userid_bind:ID`，以保留已分配的 `userid -> IP` 持久化绑定。

---

## 六、常用操作与部署检查

1. **同步/更新 Bright Data 静态 IP 池**（定期或新增 IP 后运行，不清空已有 `userid_bind`）：
   ```powershell
   E:\git\data-api-hub-shopee\.venv\Scripts\python.exe E:\git\data-api-hub-shopee\src\shopee\sync_proxy_pool.py --country ID
   ```
2. **启动 ID `rcmd_items` 采集**：
   ```powershell
   # 默认并发 15，启动时清空残留锁
   E:\verify\.venv\Scripts\python.exe E:\verify\tasks\web\rcmd\rcmd_items_collector_algo_ID.py
   ```
   - 可选环境变量：`RCMD_CONCURRENT`（并发数，默认 `15`）、`REQUEST_GAP`（单账号间隔秒数，默认 `0`）、`CLEAR_LOCKS`（多机部署第 2 台起设为 `0`）、`SAVE_LOG`（`0` 关闭本地文件日志）。
3. **上线前检查清单**：
   - `data-api-hub-shopee` 服务端代码部署后，确认调用 `/seller/rcmd_items` 返回的 `data.proxy_ip` 与 `data.proxy_zone` 有值；
   - 若线上节点出现 `401 CONNECT tunnel failed`，到 Bright Data 控制台对应 Zone（`id`、`unlimited_datacenter_us_excl`、`unlimited_datacenter_gb1`、`unlimited_datacenter_china`）移除对应集群服务器出口 IP 的黑名单限制；
   - 本地 S3 凭证默认无 `s3:PutObject` 权限，正式上传 S3 需走线上 ALB 服务。
