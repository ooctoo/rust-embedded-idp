# 本机体验 V4

[English](v4-local-experience.md) | [简体中文](v4-local-experience.zh-CN.md)

本次体验在临时数据库中使用 [`tenant_v8`](compatibility.zh-CN.md)，不会改动 [Docker 快速启动](docker-quickstart.zh-CN.md)使用的数据卷。

准备 Docker、OpenSSL、Python 3、Rust、Node.js 22、pnpm 10.30.1 和已将 5432 端口映射到宿主机的本机 PostgreSQL 18 **测试容器**。脚本在容器内以该容器配置的管理员身份运行 `psql`，创建临时数据库和登录角色，并启动 Mailpit 用于邮箱验证。请在仓库根目录运行以下命令，按需将 `pg` 换成实际测试容器名。

没有测试容器时，可以启动一个只监听本机随机端口的临时容器。在同一终端操作，下文命令优先使用 `demo_pg` 指向的容器，未设置时使用 `pg`。重复执行第二条命令，看到 `accepting connections` 后再启动体验。体验脚本退出后运行 `docker stop "$demo_pg"`，即可删除本次临时容器及其数据。

```sh
demo_pg=$(POSTGRES_PASSWORD="$(openssl rand -hex 24)" docker run --rm -d \
  -e POSTGRES_PASSWORD -p 127.0.0.1::5432 postgres:18.6-bookworm)
docker exec "$demo_pg" pg_isready -U postgres -h 127.0.0.1
```

## 启动体验

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
cargo build --locked -p embedded-idp-app
docker pull axllent/mailpit:v1.27.8
python3 -B scripts/run_v4_experience.py --pg-container "${demo_pg:-pg}"
```

启动完成后，终端输出各入口的本机地址。两个预置账号为 `admin@example.test` 和 `reports-owner@example.test`，密码保存在输出的 `password_file` 中。示例产品使用临时的本机 HTTPS 证书。按 Ctrl+C 结束本次体验，脚本会回收本次的数据库、邮件和服务。

| 从哪里进入 | 可以体验的操作 |
| --- | --- |
| `personal` 个人门户 | 用新邮箱注册，在 `inbox` 打开邮件并完成验证。首次登录时租户列表为空。创建租户后可用同一账号进入租户管理台。 |
| `management` 租户管理台 | 使用新租户 owner 登录，在「租户治理」调整注册入口、邮箱规则和租户用户名要求，生成邀请。在独立浏览器窗口用另一账号加入。返回管理台，搜索新成员，任命管理员或转移所有权。 |
| `platform` 平台管理台 | 用平台账号创建租户、管理账号安全、处置租户所有权。在租户上下文查看治理状态及配置。 |
| `product` 报告示例 | 用 `reports-owner@example.test` 分别体验浏览器和服务端登录。两种方式均在 IDP 页面输入密码；使用服务端登录[验证授权和撤权](#验证一份报告的授权和撤权)，只授予 `sample-report` 读取权限，`other-report` 应始终拒绝。 |

### 体验存量租户指定首任所有者

标准体验数据在创建时已经有 owner。如需亲自操作“指定首任所有者”，先在与 `embedded-idp-app` 相同的 Cargo target 目录构建 tenant_v7 初始化程序，再启用存量示例：

```sh
cargo build --locked -p embedded-idp-storage-postgres --example bootstrap_local_postgres
python3 -B scripts/run_v4_experience.py --pg-container "${demo_pg:-pg}" --legacy-example
```

此模式在本次隔离数据库中先用 tenant_v7 初始化平台，并通过平台管理 API 创建 `legacy-claim` 租户及其管理员；随后执行正式 v4 schema 升级。启动前会核对该租户迁移为 `legacy_unclaimed` 且没有 owner。没有禁用触发器或直接改写治理状态。原有 `reports` 报告示例仍会照常建立。

在输出的 `management` 租户管理台使用 `legacy-owner@example.test` 登录，密码读取输出的 `password_file`。选择 `legacy-claim` 后，在「租户治理」中指定首任所有者。实例和数据库会在脚本运行期间保留；按 Ctrl+C 才会回收。同时传入 `--legacy-example` 和 `--browser-check` 可在隔离数据库验证存量用户补验邮箱、租户目录与首任所有者认领。

要体验固定产品入口注册，用示例报告团队的 owner 在「租户治理」开启注册，勾选「固定产品入口 · report-spa」，选择邮箱及用户名规则并保存。从产品首页点击「注册租户账号」，在 IDP 页面填写资料并验证邮箱。管理员关闭该入口后，再次打开会显示当前未开放注册。

### 体验日常管理与登录页定制

- **多租户切换**　在个人门户创建第二个租户，再用同一邮箱登录租户管理台。选择器只显示当前可管理的租户。通过邀请加入后成为普通成员。租户在「租户治理」开启「允许普通成员在账号中心查看本租户」后，本人即可在个人门户查看租户及可用的自助操作。
- **独立创建租户**　在固定产品注册并验证邮箱后，用同一账号访问个人入口的 `/personal/#create`，填写新租户名称并确认。新团队创建者为所有者；原产品所在租户的普通成员自助开关只控制该租户的显示。
- **应用凭证**　在示例报告团队的租户管理台打开「应用凭证」，登记业务 `reports`、令牌配置 `report-bff`。将一次展示的密钥交给产品后端。需要读取当前登录用户的资料及带范围的角色权限时，登记时勾选资料读取授权。[接口合同](integration-decisions-design.zh-CN.md)
- **所有权转移**　先让第二个账号通过邀请加入当前租户，再由 owner 在「租户治理」选择成员并确认转移。在另一个浏览器窗口用接任者登录，可以看到「我是所有者」。原 owner 保留成员身份。
- **品牌发布与回滚**　在租户管理台编辑登录页的显示名称、说明、语言、主色和 PNG Logo。保存草稿后可预览，发布后从产品站重新发起登录即可看到效果。再发布一版，可选择回滚到上一版。
- **安全回调**　在平台管理台查看 `reports` 的登录渠道并读取客户端 `report-spa`。租户管理台可以从已获准的回调和浏览器来源中选择启用项。移除产品正在使用的回调后，从产品发起的新登录会被拒绝；恢复该回调后可再次登录。
- **账号冻结与找回**　在平台管理台的账号安全操作中填写原因并确认冻结。用原来的个人门户窗口刷新即可验证会话失效。解冻后需要重新登录。普通用户退出最后一个租户后，仍能在个人门户使用邮箱找回密码。

### 验证一份报告的授权和撤权

1. 在报告产品选择「服务端登录（BFF）」，登录后点「读取示例报告」，初次应显示无权读取。
2. 在管理台进入 `reports` 租户，选择业务 `reports`。为 `reports-owner@example.test` 绑定「报告读者」角色，资源类型填 `report`，实例填 `sample-report`。
3. 回到已登录的产品窗口，再次读取示例报告应返回内容，另一份报告依然拒绝。撤销该绑定后，下一次读取示例报告应立即拒绝。

报告服务使用自身的受限凭证逐次调用 IDP。独立验收脚本另外验证服务凭证轮换、撤销、停用和 IDP 中断时拒绝返回报告，运行方式见[报告产品说明](../examples/http-report-product/README.zh-CN.md)。

服务凭证生命周期由管理 API 提供。体验环境已为报告后端登记了服务。可以在租户管理台的「应用凭证」中查看绑定范围、凭证状态和轮换结果。编程接入见[服务管理 API 合同](integration-decisions-design.zh-CN.md)。要完整演练撤销或停用，运行独立报告验收脚本即可使用另一套测试数据，并保留当前可交互的报告产品。

### 重跑浏览器验收

```sh
pnpm --dir scripts/n2-ci install --frozen-lockfile
pnpm --dir scripts/n2-ci exec playwright install --no-shell chromium
python3 -B scripts/run_v4_experience.py --pg-container "${demo_pg:-pg}" \
  --browser-check scripts/n2-ci/node_modules/playwright/index.mjs --result /tmp/idp-v4-browser.json
```

此命令在同一 `pg` 容器中分别为账号治理和品牌流程创建测试数据，每组结束后回收。结果文件记录参考宿主构建摘要和通过的场景名称。存量演练从 `tenant_v7` 开始，执行升级并验证备份恢复，详细步骤见[实施方案](platform-account-tenant-governance-plan.md)。
