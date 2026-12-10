# rust-embedded-idp

可嵌入 Rust 宿主的身份与访问控制模块，提供账号、租户、角色、资源权限、设备证明和 OAuth/OIDC。仓库另有 React 管理后台、宿主可嵌入的 React 登录组件，以及用于开发的独立参考服务。参考服务不是生产宿主。

当前开发分支面向 **4.0.0**。本轮存量演练从 `tenant_v7` 直接升级到 `tenant_v8`，保留设备 PQC 数据。空库可使用 `v4-schema init` 单独初始化。升级前预检、备份与回退的要求见[平台账号与租户治理实施方案](docs/platform-account-tenant-governance-plan.md)。3.1 的签名及设备算法配置见[密码算法说明](docs/post-quantum-signatures.md)。

要在本机体验个人注册、租户治理及报告产品登录，请使用已有 PostgreSQL 容器，按[本地 V4 体验指南](docs/v4-local-experience.md)启动。

## 设计目标与边界

授权设计：[租户内业务标识与业务管理员](docs/business-domain-authorization-design-v1.md)，包含业务权限隔离、`business_admin`、IDP 管理角色重命名及 `tenant_v2 → tenant_v3` 显式迁移。这是 2.0.0 的破坏性授权契约升级。

设备生命周期与扫码登录采用通用宿主边界：IDP 管理身份、设备证明、会话与审计，宿主提供业务准入、真实设备资料和交互。参考应用及分层验收记录用于接入验证；实体扫码设备、目标平台和生产容量由宿主验收。

- **按模块接入**：Core 定义身份和授权规则，Axum 提供可组合路由，PostgreSQL 适配器由宿主注入数据库配置。宿主决定外层路由前缀、业务资源归属及运行环境。
- **两种租户模式**：`disabled` 使用单一业务域 `0`；`enabled` 使用真实租户，保留 `0` 作为平台管理域。模式由启动配置固定，不由请求选择。用户创建时必须属于一个域，同一 user ID 和凭证可以加入多个租户。
- **先认证、再授权**：业务会话绑定租户。用户可查看自己的角色；宿主在实际业务接口中以经过认证的用户、租户、资源类型、动作和资源 ID 调用权限检查。IdP 不代替宿主检查报告等业务资源是否存在或属于该租户。
- **租户内业务权限动态管理**：IdP Core 按 `(tenant_id, business_id, resource_type, action)` 管理业务权限定义；Enabled 模式中相同的 `report::read` 在不同租户是独立记录，可有不同的说明和启停状态，Disabled 模式固定在 `0`。具备目标域管理权限的人可手动创建权限、维护角色与分配，既可使用 IdP 独立管理后台，也可使用宿主控制台。IdP 只管理标识与授权，具体业务含义和实际检查位置由宿主决定。
- **管理与业务隔离**：管理登录、令牌用途和路由独立；管理 API 只服务管理端。参考服务默认使用 RS256 和 Ed25519，ML-DSA-44 需显式选择，不把开发身份 Header、旧 API key 或空 JWKS 作为生产默认值。

独立部署使用一个 IdP 数据库和一个服务（管理端 + 对外 API）。嵌入部署时，宿主组合 Core、存储和所需的 Axum 路由；IdP 管理端可独立运行、由宿主挂载，或不对外提供。需要在宿主控制台管理权限时，可复用 IdP 的管理接口与前端能力。管理端与宿主中的 IdP 模块始终连接**同一 IdP 数据库和 schema**；宿主自行选择业务表所在数据库和 schema，只要不与 IdP 对象重名，也可与 IdP 共用 schema。见[宿主集成说明](docs/host-integration-v1.md)。

| Crate | 职责 |
| --- | --- |
| `embedded-idp-core` | 模型、服务规则、存储与安全契约 |
| `embedded-idp-security` | 生产密码学适配器 |
| `embedded-idp-email` | 邮件契约 |
| `embedded-idp-axum` | 可组合 HTTP 路由 |
| `embedded-idp-storage-postgres` | PostgreSQL 连接池、SQL 与显式 schema 初始化 |
| `embedded-idp-app` | 开发参考服务、环境加载、管理页面与离线命令 |

## 当前能力与限制

当前两种租户模式默认均使用 `tenant_v6`，显式启用后量子设备证明需新建 `tenant_v7`；2.0.0 的历史基线为 `tenant_v3`。已接通注册与邮箱验证、登录与选租户、会话/refresh、OIDC、租户设备、角色与资源授权，以及租户/成员/角色/权限目录/设备/会话/客户端/审计管理。业务权限定义可按租户和业务标识创建、读取、修改、启停和归档，并与同租户同业务角色关联。React 管理后台接入真实 API；本地 `@embedded-idp/react` 主入口提供登录、租户选择和本人角色列表，`/admin` 子入口提供权限目录、租户成员目录及显式启用的成员操作组件，React 19 由宿主提供。

仓库提供[无租户嵌入宿主示例](examples/no-tenant-host/README.md)：另起 Axum 业务进程，复用 IdP 业务路由和 React 登录组件，并在宿主报告接口中检查 `report::read::<id>`。该示例的配置模板和启动命令均在 `examples/no-tenant-host` 内，不依赖根目录的开发环境脚本；[Enabled嵌入宿主示例](examples/tenant-host/README.md)现已提供Fixed/Choose、租户报告隔离、授权过滤列表和独立管理组件，并完成局部验证。`web/embedded/demo.html` 仍只使用模拟响应。设备自助已提供[A04-A本人列表、详情、解绑和回执恢复组件](docs/a04-a-integration.md)；[A04-B登记、宿主signer/admission接入与恢复组件](docs/a04-b-integration.md)也已完成局部实施。[A04-C双签轮换与结果核对组件](docs/a04-c-integration.md)已完成局部实施。[A04-D双向扫码、交付确认及恢复组件](docs/a04-d-integration.md)已完成局部实施。原生持钥接入及性能验收仍未完成；管理后台本地整体验收及未覆盖环境见[UI-F报告](docs/ui-f-implementation-result.md)。

业务权限目录已按租户隔离；内置管理权限受保护。宿主可调用 Core 服务或选装 Axum 管理路由。独立管理应用提供完整页面；本地 `@embedded-idp/react/admin` 入口提供可嵌入的权限目录及租户成员组件，可从本地 tarball 安装，尚未发布到 npm。组件使用独立的管理会话与管理 API，不使用业务登录令牌；接入方式见 [React 集成说明](docs/react-ui-integration-design.md)。

## Docker 快速启动

想先试用多租户管理后台？在仓库根目录运行
`./scripts/docker_quickstart.sh admin@example.test`，按提示设置管理员密码，再打开
[http://127.0.0.1:9200/](http://127.0.0.1:9200/)。
仅需 Docker 和 Compose v2。从源码构建，默认仅监听本机。
初始化、持久卷和重启方式见 [Docker 启动指南](docs/docker-quickstart.md)。

## 本地开发

需要 Rust stable、Node.js 22、pnpm 10.30.1 和 PostgreSQL。先安装并构建 Web 资源；Rust 参考服务会在编译时嵌入 `web/dist/management`：

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
```

本地配置分为共享 `.env` 和模式文件 `.env.disabled` / `.env.enabled`。首次创建时运行：

```sh
./scripts/dev_env.sh disabled init
./scripts/dev_env.sh enabled init
```

配置共享 `.env` 中的 `EMBEDDED_IDP_APP_PG_URI`。脚本不会覆盖已有配置。两模式默认使用同一个 PostgreSQL 连接下的 `embedded_idp_disabled_v2` / `embedded_idp_enabled_v2` schema，分别监听 `127.0.0.1:9100` / `127.0.0.1:9200`。模式文件中的值覆盖共享配置；已有 `.env.disabled` / `.env.enabled` 需手动把 schema 名改为 `_v2`，脚本不会覆盖原文件。

首次准备各 schema，并生成一份两模式共用的本地签名私钥：

```sh
./scripts/dev_env.sh disabled key-init
./scripts/dev_env.sh disabled db-init
./scripts/dev_env.sh enabled db-init
```

`key-init` 只在密钥不存在时创建默认的 `.local/idp-signing-key.der`，不会覆盖。`db-init` 在目标 schema 中创建默认的 `tenant_v6` IdP 对象（显式启用后量子设备证明时则为 `tenant_v7`），允许保留不冲突的宿主对象；重复执行只核对同模式的现有结构和状态，不清除数据，也不创建管理员。对象重名、旧版或不兼容的 IdP 结构会被拒绝；启动不会自动迁移旧 schema。

支持数据库管理员预建 schema，并向初始化账号授予该 schema 的 `USAGE`、`CREATE` 权限；账号无需数据库级 `CREATE` 或 schema 所有权。已有 schema 不再执行创建 schema 的语句，首次建表会在同一事务内校验结构后提交；schema 缺失时仍按账号权限创建。本地开发脚本保留固定 schema 名称，自定义名称使用[直接初始化入口](docs/standalone-app-v1.md#initialize-an-administrator-provisioned-schema)或宿主注入配置。对象权限与在线角色授权由部署方管理，详见[设计与实施方案](docs/precreated-schema-initialization-design.md)。

每个模式需单独执行一次**离线管理员初始化**，邮箱由你指定，密码只能通过标准输入传入，不能放进命令参数或 `.env`。下面是在 zsh/bash 中输入不回显密码的示例：

```sh
read -rs ADMIN_PASSWORD
printf '\n'
printf '%s\n' "$ADMIN_PASSWORD" | ./scripts/dev_env.sh disabled bootstrap-admin --email admin@example.test --password-stdin
printf '%s\n' "$ADMIN_PASSWORD" | ./scripts/dev_env.sh enabled bootstrap-admin --email admin@example.test --password-stdin
unset ADMIN_PASSWORD
```

两模式的账号在不同 schema 中；重复 bootstrap 只检查现有有效管理员，**不会重设密码**。正常启动不传管理员账号或密码：

```sh
./scripts/dev_env.sh disabled start
# 另开终端
./scripts/dev_env.sh enabled start
```

管理页面分别在 [无租户模式](http://127.0.0.1:9100/) 和 [有租户模式](http://127.0.0.1:9200/)；就绪检查在各自的 `/readyz`。Enabled 管理登录默认固定平台 `0`，先创建租户及其管理员；租户管理员登录策略见[参考服务指南](docs/standalone-app-v1.md)。管理 API 在 `/api/admin/*`，业务模块路由保留 `/auth`、`/devices`、`/oidc` 根路径。`start` 先检查已准备的 schema、签名密钥与有效管理员，不运行迁移或修复身份数据；缺失的参考客户端会被创建，已有客户端配置不会被覆盖。

## 权限接入示例

独立产品后端可以通过服务凭证和原用户 access token 调用 `POST /integration/v1/decisions`，按具体报告实例或一批候选 ID 获取当前授权结果。产品保留业务数据和读取接口，IDP 负责校验服务范围、用户会话与有效授权。见[参考宿主启用步骤](docs/standalone-app-v1.md#product-backend-decisions)、[接口合同](docs/api/integration-decisions-openapi.json)和[独立报告示例](examples/http-report-product/README.md)。

假设宿主有 10 个业务动作，管理员先选择目标租户，在权限目录列表中按需筛选业务标识，并在创建表单填写业务标识，创建对应的 10 个 `resource_type::action` 定义；再在角色与权限中按业务筛选、关联角色，并按资源类型或具体 ID 将角色分配给用户。也可创建该业务唯一的 `business_admin`，直接分配用户后覆盖该业务全部有效权限。宿主仍须以明确的 `business_id` 在对应业务操作中调用 `AuthorizationService::check` 或 `check_many`；IdP 不解释这些标识的业务含义。权限目录以数据库为准，新增业务权限无需在进程内 `PermissionCatalog` 声明；该目录仍用于受保护的内置管理权限。

例如租户 `t1` 创建 `report::read`，租户 `t2` 也可创建同名权限，两者的说明、状态和角色关联互不影响。`t1` 给用户分配 `report` 类型级范围，可覆盖该租户所有报告；分配实例范围 `r001`，只能覆盖 `t1` 中的 `r001`。宿主读取报告时先按 `(tenant_id, report_id)` 查找资源，再检查当前用户对该租户的 `report::read::r001` 授权。新增一份报告不需要新增权限定义。详细契约见[租户/角色/权限设计](docs/tenant-role-permission-design-v1.md)。

## 验证与文档

- [多租户用户与权限管理接入验收](docs/multi-tenant-management-acceptance.md)：共享账号、租户隔离与后续部署门槛。

- [剩余产品能力技术设计](docs/product-capability-completion-design.md) / [分阶段实施方案](docs/product-capability-completion-plan.md)（2026-10-25：覆盖既定接入缺口、设备自助与租户嵌入，以及安全/身份/运行软件的候选增强；A01、A02A、A02B-B1及配套A03已实施并完成局部验证，见各批实施记录；未做完整验收或部署；候选增强不自动纳入首版）

```sh
node scripts/test_dev_env.mjs
node scripts/test_device_proof_vectors.mjs
pnpm --dir web test
pnpm --dir web build
pnpm --dir web test:embedded-bundle
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo test --workspace --locked
```

管理列表支持 `sort_order=asc|desc`，省略时默认时间倒序。管理页面只选择租户；同租户内权限、角色、绑定列表默认展示全部授权业务，并支持业务标识筛选。权限、角色、绑定的管理游标升级为 v3，并绑定可选业务筛选；本人角色和角色权限游标升级为 v2，绑定必填的精确业务标识。改变业务、过滤条件或排序方向须从第一页开始。权限列表增加 `business_id` 稳定排序键，其他账号、成员、设备、会话列表不增加业务语义。

已有 `tenant_v2` 数据必须停机并按[业务隔离迁移说明](docs/business-domain-authorization-design-v1.md#10-tenant_v2--tenant_v3-显式迁移)提供显式业务映射，通过 `scripts/migrate_business_scope.sh` 执行迁移；不能直接启动新版本或用旧列表排序脚本代替本次迁移。运行时不自动升级。业务标识没有默认值，旧调用方必须更新；现有 schema 名称可保留，数据库内的 `access_state.module_version` 才是结构版本。

完整升级链见[统一升级手册](docs/device-scan-login-upgrade.md)，其中 v3→v4 的撤销规则见[设备生命周期迁移步骤](docs/device-identity-lifecycle-upgrade.md)。迁移脚本默认预演；正式应用须停写、验证备份并审阅撤销清单。数据库连接通过 libpq 环境变量传递，不放在命令参数中。

内置角色键为 `idp_system_admin`（IDP管理员）、`idp_tenant_security_admin`（IDP租户管理员），其 kind 和职责不变；`business_admin` 只授予所属租户、业务下的业务权限，不授予 IDP 管理能力。

- [M1-01 设计核对交接任务](docs/m1-01-design-review-task.md) / [UP-M1-01 r2](docs/m1-01-compatibility-handoff.md) / [设计核对回传](docs/m1-01-design-review-result.md)（M1-02 兼容依据；M1-01 设计核对记录）
- [M1-02 审查调整交接说明](docs/m1-02-design-adjustments-handoff.md) / [配置与共同装配设计修订 3](docs/m1-02-configuration-composition-design.md) / [逐项设计回传](docs/m1-02-design-adjustments-result.md)（设计调整历史记录；后续实施与验收见收尾回传）
- [参考服务配置与启动](docs/standalone-app-v1.md)
- [M1-02 显式配置与仅管理启动实施结果](docs/m1-02-implementation-result.md)（旧参考行为保留；含示例、验收范围与后续边界）
- [M1-02 修订 3 收尾与验收回传](docs/m1-02-closure-result.md)（可选 browser/UI、完整管理生命周期及归一偏差修复；保留旧参考行为；M1-03–06、试点与部署待定）
- [开发、自动化与生产运行拓扑](docs/validation-runtime-topology.md)（Mac开发及既有Mac/Linux专项记录；当前CI按质量设计收敛，生产配置、架构和部署由下游仓库决定）
- [N2 GitHub Actions实际功能补验](docs/n2-github-actions-functional-execution-result.md) / [完整证据（历史附件）](docs/n2-evidence-archive.md)（2026-10-25：最终`14dd919`限定H01/arm64 CI组合八套264组通过，清理与artifact核对完成；失败历史保留，收尾材料随本轮本地归档、未新增推送，未部署，未扩大为整体N2/生产验收）
- [开源仓库CI质量设计](docs/ci-quality-design.md)、[分阶段实施计划](docs/ci-quality-implementation-plan.md)与[N2退役映射](docs/n2-retirement-plan-and-mapping.md)（当前设计：构建/UT、真实集成、关键E2E；旧N2编排已删除，选定断言迁入、全量逐页UI保证退出；生产配置与CD归下游；实现及验证见[实施记录](docs/ci-quality-implementation-result.md)）
- [历史CI边界复审与提速方案](docs/ci-speed-minimal-implementation-plan.md)（已由上述设计替代，不作为当前待办）
- [N2 workflow同步与执行版本冻结](docs/n2-ci-workflow-sync-result.md) / [本轮离线证据（历史附件）](docs/n2-evidence-archive.md)（2026-10-25：main修正精确同步，124项离线工具检查通过；仅相关改动提交并推送验收分支并冻结新执行SHA，未触发实际N2补验、未部署，缩放/旁白不测，M1-03–06未启动）
- [N2功能选集、CI驱动与workflow适配回传](docs/n2-functional-ci-tooling-result.md) / [离线证据（历史附件）](docs/n2-evidence-archive.md)（工具实施阶段历史记录，2026-10-25：工具实现和122项离线检查通过，264项功能断言仅登记未实跑；缩放/旁白不测，未改产品、未执行实际补验、仅本地提交归档、未推送/部署，M1-03–06未启动）
- [历史N2功能补验方案](docs/management-console-n2-github-actions-functional-plan.md)（已完成限定组合补验，结果见执行报告；保留手动专项，不作为普通CI或发布的必跑集合）
- [N2 Linux Docker 补验最小执行方案](docs/management-console-n2-linux-docker-execution-plan.md)（2026-10-25：推荐先做Linux arm64、Debian/glibc、release默认features及Mac Chrome的H01隔离补验；完整复审后补齐准备依赖顺序、布局开关、容器重建及清理边界，仅四份相关文档本地归档、未推送；方案归档时未准备环境或执行，后续实际结果见下一条，M1-03–06未启动）
- [N2 Linux Docker 实际补验](docs/n2-linux-docker-execution-result.md) / [独立证据（历史附件）](docs/n2-evidence-archive.md)（2026-10-25：按后续授权准备隔离环境并实跑，单架构H01适用补验及清理完成；提交前完整复审修复短屏焦点裁切并补齐工具错误路径、16项离线回归及实际复验，相关改动本地归档；历史失败保留，不扩大为整体N2或生产验收；不推送、不部署，M1-03–06未启动）
- [N2 Mac 子批执行与补验](docs/n2-mac-execution-result.md) / [独立证据（历史附件）](docs/n2-evidence-archive.md)（2026-10-24：桌面Chrome实际补验，含提交前复审的三项产品修复及复验；真实中文IME与执行者视觉复核完成；旁白按用户决定移出，需求方视觉签认单列，不扩大为完整N2或生产验收；本地归档，不推送、不部署，M1-03–06未启动）
- [M1-02 实现审查调整交接说明](docs/m1-02-implementation-adjustments-handoff.md) / [A01–A05 静态核对与调整计划回传](docs/m1-02-implementation-adjustments-result.md)（实施前计划；后续处置与运行证据见收尾回传）
- [M1-02 实际代码完整审查](docs/m1-02-code-review.md) / [原设计修订 2 固定快照](docs/m1-02-configuration-composition-design-r2.md)（修复前审查与固定基线；问题处置与运行证据见收尾回传）
- [N2 推荐选项与首批补验执行计划](docs/management-console-n2-options-and-first-batch-plan.md)（修订2完整复审及提交前核对完成，随本批文档本地归档、未推送：六项待确认推荐、只读环境盘点与分批前提，补齐缩放高度、Windows执行/宿主依赖及证据与签认边界；D02–D07未冻结，未准备环境或运行验收）
- [N2 目标环境、无障碍与宿主嵌入补验设计](docs/management-console-n2-target-validation-design.md)（修订2复审及提交前核对完成，随本批文档本地归档、未推送：token刷新、宿主协调/构建前提、分类恢复及夹具/证据边界；D02–D07待决，28项断言待执行；未准备环境、未运行验收；N3–N5与M1-03–06未启动，试点和部署待定）
- [N1 最小实现与验收回传](docs/n1-implementation-result.md) / [本地证据](docs/design/n1/README.md)（报告修订2及提交前核对完成，随本批本地提交归档、未推送：dot-only寻址、误登记防护、分阶段回读及专项补验；D02–D07待决；归档时N2–N5与M1-03–06未启动，当前N2文档进展见上）
- [N1 既有 ID 兼容专项设计](docs/management-console-n1-id-compatibility-design.md)（修订2复审及提交前核对完成，本地归档、未推送：dot-only寻址、响应/错误语义、分阶段回读与29项待执行断言；作为设计归档基线保留，当前实现与边界见N1回传；D02–D07待决；归档时N2–N5与M1-03–06未启动，当前N2文档见上）
- [N0 支持范围与交付基线设计](docs/management-console-n0-support-baseline-design.md)（修订2复审及提交前核对完成，本地归档、未推送：支持矩阵与验收分级，补齐客户端/服务端环境和Cookie入口隔离；首批桌面家族已确认，其余范围待决；归档时N1–N5与M1-03–06未启动，当前N1设计见上）
- [管理后台交付总结与后续实施计划](docs/management-console-delivery-summary-and-plan.md)（修订2，UI-A–F交付、兼容限制、未覆盖项及后续门槛；复审与提交前核对完成，随本批文档本地归档、未推送；原归档时候选任务未启动，后续文档进展见汇总，试点与部署待定）
- [管理后台与社区能力补齐详细设计](docs/management-console-capability-design.md)（修订2设计基线；UI-A至UI-F进展另见交付记录，新增社区能力未实施）
- [UI-B 后台壳层与导航实施验收](docs/ui-b-implementation-result.md) / [运行截图](docs/design/ui-b/README.md)（已完成本地实现、审查收尾与提交前核对，未推送；后续进展见UI-C报告）
- [UI-C 列表与详情样板实施验收](docs/ui-c-implementation-result.md) / [运行截图](docs/design/ui-c/README.md)（客户端列表、ID定位、配置确认与异常恢复；本地实现、专项补验及提交前核对完成，本批随UI-C提交归档，未推送；后续进展见UI-D报告）
- [UI-D 租户准备与授权实施验收](docs/ui-d-implementation-result.md) / [运行证据](docs/design/ui-d/README.md)（复用既有租户、成员、权限及授权能力；审查收尾、专项补验及提交前核对完成，随UI-D提交归档、未推送；后续进展见UI-E报告）
- [UI-E 账号与安全处置实施验收](docs/ui-e-implementation-result.md) / [运行证据](docs/design/ui-e/README.md)（全局账号、设备与绑定、目标域会话、诊断及审计；实现、审查补验与提交前核对完成，随UI-E提交归档、未推送；后续进展见UI-F报告）
- [UI-F 整体核对与实施验收](docs/ui-f-implementation-result.md) / [运行证据](docs/design/ui-f/README.md)（既有任务整体验收与键盘、异常呈现收尾；修订2审查及提交前核对完成，随本批UI-F提交归档、未推送；M1-03–06未启动，试点与部署待定）
- [开发与嵌入指南](docs/developer-and-integration-guide.md)
- [宿主集成边界](docs/host-integration-v1.md)
- [租户/角色/权限设计](docs/tenant-role-permission-design-v1.md)
- [破坏性升级记录](CHANGELOG.md)
- [当前进度与历史验证记录](docs/tenant-access-execution-plan.md)
- [浏览器 Cookie 会话设计](docs/browser-session-design.md)
- [React 管理与嵌入组件](docs/react-ui-integration-design.md)
- [无租户嵌入宿主示例](examples/no-tenant-host/README.md)
- [生产安全要求](docs/rust-embedded-idp-production-security-delivery-v2.md)
- [注册邮件 v1 契约与身份底座](docs/registration-email-v1-foundation.md)（D0/I1 历史记录；后续见 runtime 与存储验收）
- [旧 adapter 物理截止与 worker 生命周期](docs/storage-adapter-worker-lifecycle-2026-10-23.md)（统一容量、析构、共享关停截止和验收边界）
- [注册存储物理截止与验收边界](docs/registration-email-physical-deadline-2026-10-23.md)（新注册 profile 的数据库 driver 截止；其他同步 adapter 与完整 I4/I5 仍未放行）
- [通用扫码授权设备登录设计](docs/device-scan-login-design-v1.md)（双向扫码、宿主准入、Pending 交付恢复、ACK 与原操作终止）
- [扫码授权设备登录升级手册](docs/device-scan-login-upgrade.md)
- [扫码授权设备登录验证记录](docs/device-scan-login-validation.md)
- [JSON v2 多入口扫码组合设计与配置](docs/a02b-b3-technical-design.md) · [局部实施记录](docs/a02b-b3-implementation-result.md)
- [私网 HTTP 开发接入](docs/development-private-http.md)及[验收记录](docs/development-private-http-validation.md)

`docs/*-v1.md` 中的早期模型和切片文档保留作历史背景；以当前设计、执行计划、代码和测试为准，不把旧开发适配器示例用于生产接入。
