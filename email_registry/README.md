# 邮箱资料与项目使用管理

本服务负责邮箱入库、按平台领取、状态和项目使用记录，以及授权查活。验证码由业务程序自行获取。其他 AI 对接时阅读 [使用.md](使用.md)，建表定义见 [schema.sql](schema.sql)。

当前表有 11 个字段，其中 status 表示邮箱状态，shopee、ins、tiktok、facebook 分别记录各项目是否使用过或检出历史注册、验证邮件。

| status | 含义 |
| --- | --- |
| 0 | 可用 |
| 1 | 正在用 |
| 2 | 不可用 |

平台字段为 0 表示未使用或未检出历史记录，为 1 表示已使用或查到历史注册、验证邮件。领取条件是 status=0 且对应平台标记=0，领取仅把 status 改为 1。项目使用完成后调用 PATCH，提交 status=0、platform=shopee、used=1，邮箱即可留给其他项目使用。

首次检查使用 `check_all.py --all --history`，会检查全部状态的邮箱，查活通过后检索历史邮件。只读取发件人和主题，查到后将对应平台标记设为 1，不保存验证码，不清空已有标记。历史验证邮件仅提供使用线索，不能证明注册最终完成，未查到也不能证明从未注册。

授权刷新沿用令牌原来已获授权的范围，优先使用已授权的 Outlook/IMAP；Graph 授权使用 Graph 接口。不会强行请求新的 Graph 权限。历史扫描只用于本次一次性检查，每天 6 点任务不扫描历史。

## 服务器

源码为 `/home/demo/tasks/email_registry`。验收地址为 [http://192.168.51.50:8000/docs](http://192.168.51.50:8000/docs)，填写 .env 中的 API_KEY 即可调用。

数据库使用 `tasks-postgres` 容器中的 PostgreSQL 17，库名为 `tasks`，业务账号为 `taskapp`。密码和刷新令牌在数据库里加密，查询和领取时解密返回。数据库数据保存在 `tasks-postgres-data` Docker 卷中，容器设置为随系统启动。

Navicat 新建 PostgreSQL 连接，SSH 通道填写服务器 `192.168.51.50`、端口 `22`、用户 `demo`；数据库主机填写 `127.0.0.1`、端口 `5432`、数据库 `tasks`、用户 `root`，使用原数据库密码。数据库端口只监听服务器本机，通过 SSH 通道访问。

首次部署时生成 .env。已有配置要继续保留原来的 FERNET_KEY。

```bash
cd /home/demo/tasks/email_registry
python3 setup_env.py
sudo docker build -t email-registry:local .
sudo docker run -d --name email-registry \
  --restart unless-stopped --network tasks-net \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/.env:/app/.env:ro" \
  -p 8000:8000 email-registry:local
```

Docker 和容器已设置随 Ubuntu 启动。查看和重启服务可执行以下命令。

```bash
sudo docker ps --filter name=email-registry
sudo docker logs --tail 30 email-registry
sudo docker restart email-registry
```

## 每天北京时间 6 点查活

系统任务按 Asia/Shanghai 时区每天 06:00 启动，只检查 status=0，不复查 2，也跳过 1。错过不补跑，不在开机时触发。项目使用标记不影响查活，也不会被查活修改。

任务顺序执行，每个间隔 1 秒，遇到限流等待 Retry-After。连续 5 次接口或网络错误停止本轮，单轮最多 4 小时。日志只有进度和计数，不保存验证码。

```bash
sudo systemctl list-timers email-registry-check.timer
sudo journalctl -u email-registry-check.service -n 20 --no-pager
```

重新部署时安装定时任务文件。

```bash
sudo install -m 644 email-registry-check.service email-registry-check.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now email-registry-check.timer
```

启动前还会校验北京时间为 06:00 这一分钟，延迟到其他时间的触发会跳过。其他时间手动启动该 systemd 服务也会跳过。

## 调用示例与测试

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python example_client.py
```

示例通过 platform=shopee 领取邮箱，业务确认使用后再记录项目标记。

```bash
pip install pytest httpx
pytest -q
```

接口集成测试需要 PostgreSQL 专用测试库，配置 `TEST_DATABASE=email_registry_test_...` 和 `DB_HOST`、`DB_PORT`、`DB_USER`、`DB_PASSWORD`。测试库名称必须使用该前缀。微软接口响应在测试中模拟，不调用真实邮箱。

## MySQL 数据迁移

`migrate_mysql_to_postgres.py` 是一次性工具，生产服务不依赖 MySQL。迁移时先停止 API 和定时任务，冻结原库写入，目标 `emails` 表必须为空。

```bash
pip install -r requirements-migrate.txt
# 在环境变量中设置 MYSQL_HOST、MYSQL_PORT、MYSQL_USER、MYSQL_PASSWORD、MYSQL_DATABASE
# 以及 PGHOST、PGPORT、PGUSER、PGPASSWORD、PGDATABASE
python migrate_mysql_to_postgres.py
python migrate_mysql_to_postgres.py --verify-only
```

工具在内存中转存 11 个字段，保留 ID、入库时间、加密资料、状态、平台标记和下一自增值，不生成数据转储文件。提交前比较全部字段的数据指纹。核验通过后将服务 `.env` 的 `DB_HOST` 改为 `tasks-postgres`、`DB_PORT` 改为 `5432`，保留原来的 `API_KEY`、`FERNET_KEY` 和数据库密码，再重新构建和启动服务。确认接口正常后停止 MySQL；原数据卷保留，不占用运行内存。

授权依据见 [微软刷新令牌说明](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow#refresh-the-access-token) 和 [IMAP OAuth 文档](https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth)。
