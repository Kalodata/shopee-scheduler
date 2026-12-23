# 独立任务执行框架（登录态）

全栈独立部署于单台任务服务器：本地 PostgreSQL（账号池 `shopee_accounts` + 邮箱池 `shopee`）、本地 Redis、本地 `email-registry` 邮箱服务（`127.0.0.1:8002`）与登录态任务执行进程。无 TG 推送、无非登采集模块。

## 目录结构

- `tasks/`：登录态任务插件目录：
  - `redis_pdp.py`：从外部机器 Redis（`SOURCE_REDIS_URL`）拉取任务并执行，未对接时自动待机。
  - `th_pdp.py`：HTTP 上游登录态商详任务模板。
- `workers/`：4 个独立常驻进程：
  - `task_feeder.py`：按优先级从外部任务源（如外部机器 Redis）拉取任务写入本机 Redis Stream。
  - `task_worker.py`：多进程轻量化执行（不加载模型），领号抓单后提交并 `XACK`，遇 418 推入过码队列立刻换号。
  - `captcha_worker.py`：单进程多线程（加载 `type10`/`type11` 模型），消费过码队列刷新 `AC_CERT_D` 回写 PG `status=0`。
  - `account_keeper.py`：监控 PG 存活水位，低于水位并发注册补号并回收超时锁，注册时调用本机 `email-registry`。
- `email_registry/`：独立邮箱管理服务（FastAPI + Fernet 加密 + Outlook OAuth2 刷新/收码），连接本机 PostgreSQL `shopee` 库。
- `core/`：PG 账号池长连接封装、Redis Stream/Queue 封装、邮箱服务客户端、代理重绑与过码工具。
- `docs/`：部署与数据库交接文档。
