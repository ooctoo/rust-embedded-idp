# 多租户用户与权限管理：接入验收

目标是让独立部署的 IDP 实例复用本仓库的通用账号、注册、认证、
管理 API 和 Web 管理界面。一个接入产品映射为一个租户；产品内部的
企业、工厂、工作区及资源归属仍由产品负责。本仓库不决定具体接入产品、
域名、邮件服务、密钥存放或部署环境。

## 首个可运行切片：共享账号，隔离成员和角色

使用有租户模式、独立的 PostgreSQL 测试实例以及合成产品 A/B。管理和两个
产品登录入口运行于同一个显式配置的服务进程：

1. 平台管理员创建 A/B，分别配置各自的管理员，A 开放注册，B 只允许受控开通。
2. 创建一个只属于 A 的账号。确认 B 查不到该成员，随后由平台管理员
   把同一个账号绑定到 B。两个租户看到的是同一账号 ID、各自的成员记录。
3. A/B 建立同名业务权限。只在 A 授予业务角色；授权结果是 A 允许、
   B 拒绝。按产品发放会话；A/B 不接受对方的会话令牌。
4. A 租户管理员不能修改 B 的成员，也不能调用平台账号目录。
   暂停 A 的成员后，A 的授权和原会话失效；B 的成员和既有会话保持不变，
   同一个账号仍可登录 B。
5. 即使 B 已挂载注册路由，租户策略仍拒绝注册且不创建账号。A 可以发起
   注册并进入待验证状态；不能借用 B 已有账号的邮箱加入 A。验证前不能登录；
   从本地 SMTP 邮箱取得验证码后，可激活并首次登录 A，验证码不能重复使用，
   同一账号仍不能登录 B。

使用与管理 UI 相同的 HTTP API，不直接修改身份表准备这些数据。
测试仅对隔离库做只读断言；注册发信经真实 SMTP 交互投到仅本机监听的测试邮箱，不代表外部邮件服务交付。
初始开通使用固定平台域的管理入口，后续租户管理使用可选择业务租户的入口。
测试使用参考宿主证明接口装配和存储行为；它不等于生产宿主或浏览器验收。
产品宿主仍须按租户查业务资源并调用权限检查，不能只凭 UI 是否显示按钮决定放行。

### 运行

使用专用测试数据库，不指向现有的共享或线上数据库。测试会创建并清理
随机命名的 schema；其余启动环境要求见 [CONTRIBUTING](../CONTRIBUTING.md)。

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
# 在当前 shell 注入隔离测试库的 EMBEDDED_IDP_TEST_PG_CONNECTION_URI。
cargo test --locked -p embedded-idp-app --test live_reference_host \
  shared_account_membership_and_permissions_are_isolated_between_products \
  -- --ignored --test-threads=1
```

### 浏览器授予与撤销

在同一夹具、同一管理入口中，用两个独立浏览器上下文登录两个租户。
通过界面在 A 的共享成员上授予及撤销业务角色，分别读取服务端授权决定。
A 的结果必须为拒绝 → 允许 → 拒绝，B 始终拒绝且不出现这笔绑定。
正常的实库用例不依赖浏览器；设置 Playwright 路径后才额外执行本验收。

```sh
pnpm --dir scripts/n2-ci install --frozen-lockfile --ignore-scripts --config.engine-strict=true
pnpm --dir scripts/n2-ci exec playwright install --only-shell chromium
export IDP_MULTI_TENANT_PLAYWRIGHT_PATH="$PWD/scripts/n2-ci/node_modules/playwright/index.mjs"
# 如 node 不在 PATH 中，可设置 IDP_MULTI_TENANT_NODE；重复运行上面的 cargo test。
```

Runner 只访问夹具的本机地址；合成凭据通过标准输入传递，不写入仓库或报告。
浏览器通过不代表旧数据迁移或目标环境已就绪。

## 私有实例接入前的后续门槛

| 门槛 | 验收内容 |
| --- | --- |
| 管理界面 | 此用例覆盖同一实例的双租户授权与撤销；目标环境仍须复验代理、管理会话及部署配置。 |
| 注册交付 | 本用例覆盖本机 SMTP、验证和首次登录；下游仍须以目标域名和邮件供应商验证送达、超时与重试。邀请未交付前不开放。 |
| 收敛分支与数据 | 在独立集成工作中逐项吸收主线，核对 schema 准备、显式迁移、签名默认值与旧宿主。针对已有数据做预演，不能把测试用的新建 schema 当作迁移证据。 |
| 目标环境 | 下游固定上游版本并提供生产装配；确认管理源、TLS、真实邮件与密钥、管理员强认证、审计、数据库备份恢复及回退。 |

集成基线保留 RS256 / Ed25519 默认策略，ML-DSA-44 仍为显式选项。
账号安全数据库扩展的本轮目标仍是 `tenant_v6`；不要在同一 schema 中把它
和需要 `tenant_v7` 的 ML-DSA 设备证明当作已验收组合，也不要自动迁移。

产品注册开关、成员、角色与权限由服务和数据库维护，不通过启动配置
覆盖在线授权状态。全局账号操作和租户成员操作保持不同权限和审计边界；
产品管理员不代管全局凭证。部署由下游仓库单独办，不随本验收自动执行。

## 同一浏览器中的双管理入口

构建 [宿主示例](react-ui-integration-design.zh-CN.md#宿主嵌入租户成员目录) 并启用同页的
Playwright 验收。额外设置 `IDP_DUAL_MANAGEMENT_BROWSER=1` 后，夹具会在同一个
临时 schema 上启动两个显式配置的参考进程：平台 `Fixed(0)` 使用独立管理客户端与
`/platform-api`；租户 `Choose` 使用 `/api`。两个入口故意共用回环主机名、分开端口，
所以测试不会把端口误当作 Cookie 隔离。两边各自同源并使用不同 Cookie 名称及管理路径。

验收在同一个 Chromium 上下文内打开平台后台与租户嵌入页，核对：

1. 两个登录会话的角色范围、客户端和会话 ID 正确，各自刷新页面后恢复原会话。
2. 从一边退出仅清除该入口的 Cookie，另一边仍能恢复。两个方向都验证。
3. 宿主扩展发出的真实成员详情查询在返回前切换租户，旧详情不能复现；
   切回后必须再次读取才能显示。退出后清除宿主详情和成员目录。

回环验收证明应用装配和浏览器行为，不替代目标域名、反向代理、HTTPS / Secure Cookie、
实际强认证、真实 SMTP 或私有实例的运行验收。日志仅报告断言，不保存 Cookie 或凭证。


### GitHub Actions

`integration` 继续执行原有 PostgreSQL/HTTP 测试，之后用独立 React 宿主安装本次构建的
SDK tarball，执行 Chromium 成员管理和双入口回归。三个浏览器检查都需报告成功，
仅通过 Rust 测试而未执行浏览器不能让此门槛通过。结果记录在 integration artifact 的
`multiTenantBrowser` 字段；本地不带浏览器选项时为 `not_requested`。
此门槛使用锁定版本的 Chromium headless shell；独立 E2E 工作仍使用完整 Chromium。
失败诊断只保留固定检查名和仓库内测试源码位置，原始日志不公开。

本地有 Docker、预装固定版本 PostgreSQL 镜像及锁定 Chromium 时，可运行同一门槛：

```sh
scripts/run_ci_integration.sh --output-dir /tmp/idp-integration-new-run \
  --multi-tenant-playwright scripts/n2-ci/node_modules/playwright/index.mjs
```

该门槛在临时库上运行，不证明已有部署数据的升级或私有环境验收。
