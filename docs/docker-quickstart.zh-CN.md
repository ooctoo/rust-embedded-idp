# Docker Compose 快速启动

[English](docker-quickstart.md) | [简体中文](docker-quickstart.zh-CN.md)

这是 **本机试用与宿主集成** 的参考服务，不是面向公网的生产部署。
需要 Docker Engine 或 Docker Desktop，以及支持 `up --wait` 的 Docker Compose v2。
脚本默认从 GHCR 拉取 `ghcr.io/ooctoo/rust-embedded-idp` 预构建镜像（传入 `--build` 或设置
`IDP_DOCKER_BUILD=1` 可改为从当前 checkout 源码构建），不需要本机安装 Rust、Node.js、pnpm 或 PostgreSQL。

这个入口使用 `tenant_v6` 提供标准管理后台。如需体验个人门户、租户自助治理和报告产品，请使用[完整 V4 体验](v4-local-experience.zh-CN.md)，它会另建临时数据库。镜像版本和数据库结构版本的区别见[兼容性说明](compatibility.zh-CN.md)。

## 首次启动

在仓库根目录执行：

```bash
./scripts/docker_quickstart.sh admin@example.test
```

按提示输入你自己选择的管理员密码（不回显，不写入环境文件，也不作为命令行参数）。
脚本启动独立的 PostgreSQL、初始化默认 `tenant_v6` schema、创建初始平台管理员，
然后等待应用就绪。打开 [http://127.0.0.1:9200/](http://127.0.0.1:9200/)，
使用上述邮箱和密码登录。默认启用多租户，初始管理员属于平台管理域 `0`；
可在平台界面创建租户和第一个租户管理员。
需要换端口时先设置 `export IDP_DOCKER_PORT=19200`，后续命令保持同一个值。
浏览器须使用显示的 `127.0.0.1` 地址，不能换成 `localhost`，因为浏览器会话校验完整来源。

PostgreSQL 没有发布到宿主机；仅在 Compose 私有网络内可访问。Web 端口仅绑定宿主
回环地址。未配置 SMTP，注册验证邮件默认使用参考服务的本地日志模式；
只对合成测试账号使用该模式，不要暴露日志或用它处理真实用户。
TLS、公开域名、邮件、密钥轮换、生产数据库权限及备份恢复由部署方负责。

## 日常使用和持久化

```bash
docker compose ps
docker compose logs idp
docker compose down
docker compose up -d --wait
```

普通 `down` 保留命名卷：`postgres-data` 保存数据库，`signing-keys` 保存签名密钥。
首次生成的数据库密码保存在本机忽略的 `.local/docker/db.env`，并由 Compose 注入容器；
有 Docker 管理权限的人可以读取容器配置。请与卷一起妥善保管该文件，不要改写或提交。
不要用 `down -v` 做日常停止，它会删除数据库和签名密钥。
不要切换 Compose 项目名后期待读到同一批卷。
应用启动时会解析 Compose 的数据库地址。如果单独更换了数据库容器，
用 `docker compose restart idp` 刷新连接地址。

启动遇到问题可先检查 `docker compose logs db idp` 和
`curl --fail http://127.0.0.1:9200/readyz`。第一次初始化中断可用**相同管理员**重试
同一条命令；它不会覆盖已存在的签名密钥、重置密码或自动迁移旧 schema。
如卷或签名密钥已丢失，应从备份恢复，而不是重新生成来覆盖已有环境。
