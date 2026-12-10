<!-- to-plan:conversation-plan:v1 id=b70b67b0-214c-4a9a-b698-36b9a265bf49 -->

# 平台个人账号与租户治理实施方案

**Planned against:** `codex/management-ui-usability` at `ec132cfd6abca50e7e281bb074ddf5c0dca2c09a`。
**基线与候选验证。** 制订计划时的[基线 CI](https://github.com/ooctoo/rust-embedded-idp/actions/runs/47636913060)覆盖当时已有的五个作业。V4 的本机入口、测试数据和浏览器验收命令见[本机体验说明](v4-local-experience.md)，存量演练及独立报告的逐项结果见[v7 升级验收记录](design/integration-decisions/e2e-v4-v7-checkpoint.json)。

后续修订与分阶段验收见[租户应用接入、凭证授权与账号中心修订方案](tenant-application-access-design-and-plan.md)。

## 交付合同

**V4 统一发布。** T1–T10 与本轮联合鉴权改动进入同一 V4 候选。存量升级和恢复演练只取 `tenant_v7` 快照；空库新装单列。T7 验证治理切片，V4 发布签收使用集成 T10 后的最终构建。

本地验收记录按参考宿主 SHA-256 标识候选，包含个人门户、平台与租户治理、品牌、产品登录和报告授权的浏览器结果，以及需要现场验证的范围。[V4 验收记录](design/v4-local-acceptance.json)

Enabled 模式提供可登录的全局个人账号，验证后允许零业务租户，不把公众放入管理域 0。自助建租户自动任唯一 owner，平台建租户保留并可指定 owner、恢复治理；owner 和管理员是本租户有效成员。owner 享有日常管理、任免管理员、转移所有权和归档租户的权力。转出后默认普通成员。管理员可管普通成员并开放本租户注册，不能直接或通过成员操作使同级管理员、owner 失权。仅迁移时标记的待指定存量租户，允许现任有效管理员一次性指定同域有效成员，首个成功提交者胜出。

平台主动建租户入口复用原邮箱账号，按平台资格和配额受理，不检索账号的注册租户来决定能否创建。个人目录按每个租户的成员角色和普通成员自助开关过滤。租户管理目录只列可管理租户，成员搜索只查当前域，平台有全局治理能力。已验证个人用户可持 B 的专属链接主动确认加入 B；在 A 任职不改变其在 B 的资格。这条路径不提供全局租户检索，不授予管理或报告权限。Disabled、已有业务登录、平台专用账号、旧租户直注、OIDC 和实例鉴权继续有自己的契约。[技术设计与 HTTP 合同](platform-account-tenant-governance-design.md)

## 实施边界与代码归属

| 归属 | 现有落点及实施责任 |
|---|---|
| Core | [账号/租户变更](../crates/embedded-idp-core/src/access/admin.rs)、[管理权限映射](../crates/embedded-idp-core/src/access/service.rs)、[账号安全](../crates/embedded-idp-core/src/access/admin/account_security.rs)负责状态、版本、授权与事务边界。新增账户级个人服务和治理命令。 |
| 认证与注册 | [业务与管理认证](../crates/embedded-idp-core/src/access/authentication.rs)、[邮件注册](../crates/embedded-idp-core/src/access/registration.rs)、[恢复启动](../crates/embedded-idp-core/src/access/recovery_start.rs)、[恢复完成](../crates/embedded-idp-core/src/access/recovery_completion.rs)及对应 PG 适配器分别复查资格。 |
| PostgreSQL | [基础布局和 readiness](../crates/embedded-idp-storage-postgres/src/access.rs)、[写事务和锁](../crates/embedded-idp-storage-postgres/src/access/admin.rs)、[选租户查询](../crates/embedded-idp-storage-postgres/src/access/authentication.rs)。新增显式版本迁移、个人状态与审计、治理和加入链接存储。 |
| HTTP、组装 | [建租户](../crates/embedded-idp-axum/src/tenant_management_admin.rs)、[管理员路由](../crates/embedded-idp-axum/src/security_admin.rs)、[参考宿主组装](../crates/embedded-idp-app/src/bootstrap.rs)、[配置](../crates/embedded-idp-app/src/composition_config.rs)。HTTP 解析和映射错误，Core 决定权限；schema 写入只通过 CLI。 |
| Web 与联调 | `web/management`、`web/embedded`、`crates/embedded-idp-app/tests/reference_host`、[既有浏览器门禁](../scripts/check_multi_tenant_management_ui.mjs)。公开个人页面与后台认证上下文分离。 |

以已提交基线定位符号。实施前比对实际集成分支：当前联合鉴权同时使用 `bootstrap.rs`、`composition_config.rs`、`access/mod.rs`、OpenAPI 和 CI；既有 UI 修改使用 `web/management/app.tsx`、`shell.tsx`、`styles.css`。由集成负责人串行合并这些文件并复跑两侧合同，不覆盖任一改动。`.codegraph/` 和其他 scratch 文件未作为产品输入。最终签收前集成联合鉴权并续验其报告用例。

## 实施顺序

基础治理分为 T1–T7，后续注册策略、渠道和品牌分为 T8–T10，详见文末扩展。T1 建立持久化前提。T2 与 T3 可在独立模块和私有测试 schema 上开展；T2 的个人服务归认证负责人，T3 的治理服务归授权负责人。各自先完成独立契约后再合并公共 trait、账号撤销钩子和路由注册。T4 消费两者的已验证能力；T5 对管理目录及其他管理 HTTP 入口落实保护；T6 在接口稳定后完成界面；T7 负责治理集成检查。共享数据库迁移编号、库导出、CLI、编排脚本及目录合同均由对应负责人一次合并。以下命令从仓库根执行。新测试名均为后续交付项，过滤结果必须显示实际执行的具名用例，不接受零匹配。

### T1　升级 schema 并验证旧版隔离

**Task ID:** `T1`  
**Depends on:** `none`

存储负责人从 `tenant_v7.sql`、`validate_layout`、`inspect_access_schema` 和 `initialize_access_schema` 追踪所有版本/能力校验。给 V4 最终布局使用可识别的新版本并保留 v7 设备 PQC 能力；提供新建、预检、升级、状态检查 CLI，启动只读检查。按设计调整注册来源/复合外键/延迟触发器，建立治理、个人会话、挑战、链接、审计和去重对象。区分普通个人资格与平台专用保护；迁移全部非零租户为待指定，现有普通账号、管理员绑定、邮箱和历史事件 ID 原样保留。迁移完成前维持维护窗口；新版接管后才允许恢复旧 API 写入。

新增 PG 目标 `live_platform_account_governance`。检查所有使用 module_version 的鉴权 SQL、ready 探针、旧账号 DTO/列表和可选安全能力，防止升级后正常授权全部被拒或列表解码 NULL 失败。用空库验证新装；从 tenant_v7 快照（含活跃、暂停、归档租户、两名管理员、共享账号、平台账号及 PQC 设备）验证升级，检查既有行计数、来源 FK、无伪成员、已认领重跑、名称冲突/事务回滚/并行迁移；用旧版二进制演练实际启动拒绝或证明部署层隔离。迁移回退演练先做备份，再于独立副本验证可恢复，保留宿主自有表和可选能力。设置一次性 `EMBEDDED_IDP_TEST_PG_CONNECTION_URI` 后运行 `cargo test --locked -p embedded-idp-storage-postgres --test live_platform_account_governance migration -- --ignored --test-threads=1`。任何旧写入者能绕过规则、或 v7 被降级，均阻断后续切片。

### T2　个人注册、零租户会话与账号安全

**Task ID:** `T2`  
**Depends on:** `T1`

认证负责人新增 `PersonalActor` 及个人注册/验证/登录/登出、个人资料和按租户可见性过滤的有效成员列表；在 PG 中以 account ID 绑定个人会话和邮件挑战，Axum 增设个人路由，参考宿主配置独立来源和会话 Cookie。更新所有读取 `registration_tenant_id` 的解码器、原有注册冲突和邮箱恢复查询、现有改密/撤销服务和 worker。未验证时不能执行业务操作；混合或专用平台账号在公开验证、找回、登录路径均受保护。现有业务与管理验证器一律拒绝个人会话。为公开注册预留宿主预算，并在 T4 接入建租户限额；限制公开注册/建租户频率和调用预算，按宿主策略注入；依赖超时、邮件暂时不可达按既有受理/重试合同处理。

Core 新增 `personal_account` 用例；实库新增 `personal_identity` 分组。已有手工开通但缺少邮箱验证证据的账号须先验证原凭据再补验，不可从公开注册接管。普通个人账号验证后查看空页，退出最后一租户后仍可重登；试错域验证码、找回重复消费、重置前后会话、凭据用途串用、公开邮件枚举以及找回期间升任管理员。运行 `cargo test --locked -p embedded-idp-core personal_account` 和 `cargo test --locked -p embedded-idp-storage-postgres --test live_platform_account_governance personal_identity -- --ignored --test-threads=1`。完成标志是个人账号和现有带成员账号都通过真实持久化验证，邮箱流程没有产生新的入租能力。

### T3　治理、认领、转移、平台恢复与归档

**Task ID:** `T3`  
**Depends on:** `T1`

授权负责人建立 tenant governance 聚合；对旧平台建租户命令和新自助创建共用的初始化原语、受保护绑定、版本、审计、事务锁排序和重放回执统一实现。保留旧平台 API 输入与权限，不把 `ManageTenants` 整体授权给普通用户或租户管理员。补上成员编辑、普通角色授权、集中账号禁用/注销、平台代办、暂停/恢复/归档租户各入口的治理保护。对旧版平台修改租户状态或注册开关的调用，同步执行相同的链接作废和治理检查。平台恢复在暂停/归档且没有合格候选成员时，允许具备恢复和跨域绑定权限的平台操作者以 `prepare_membership=true`，为未在本域建成员行的有效账号原子准备成员并指定 owner。覆盖缺少任一权限、审计失败全回滚、恢复期间及恢复后仍不可登录。另实现平台认证冻结/解冻命令、认证代次和审计；冻结提交后拒绝新登录、旧会话、换码及刷新，同时保留 A/B 的 owner。测试平台单独恢复 A、B 的归属不变，解冻后旧凭据链仍不能续用。

新增 `tenant_governance` Core 测试和 `ownership` PG 分组。分别用两条独立连接测试同时认领、同时转移、转移撞上移除/禁用/归档、审计写失败回滚、提交后丢响应；转移/归档测试覆盖缺少近期认证，归档后重新启用仍拒绝归档前的租户 refresh，其他域不受影响。旧 owner、旧管理员持旧会话在提交后发起新操作，立即拒绝。确认新建与首次认领都不会让旧接口产生第二个 owner。运行 `cargo test --locked -p embedded-idp-core tenant_governance` 和 `cargo test --locked -p embedded-idp-storage-postgres --test live_platform_account_governance ownership -- --ignored --test-threads=1`。资格、并发、回滚任一失败，停在 T3。

### T4　接通自助建租户、链接入租及本人离租

**Task ID:** `T4`  
**Depends on:** `T2, T3`

个人入口负责人按请求区分平台级创建与目标租户内自助。创建按平台资格校验，账号中心的本人离租和设置用户名按目标租户可见性及操作权限校验。连接个人 actor 与治理服务，实现创建、链接预览并建立短期入租意图、按意图确认和离租；管理员/owner 使用窄的注册设置与链接轮换接口。成员写入复用身份库事务，冲突时按当前状态处理，禁止根据邮箱或请求中的 subject 决定账号。强制服务端生成自助租户 ID、作用域绑定、请求去重、相同链接并发加入唯一成员、关闭后的首个请求拒绝。将账户级审计投影到目标租户可见的适当范围；不得把其他成员关系列到事件正文。从 v7 受信宿主配置清点并明确登记已挂载的固定直注入口。后台显示总开关及有效渠道；新租户只预选专属链接。获准链接渠道的存量租户可由有权操作者生成首个链接。跨两个渠道验证关停后首个请求失败，旧客户端局部更新开关保留渠道与策略。专属链接从一次显示到失效的生命周期可追溯。

新增 Axum `personal_tenant_onboarding` 合同和实库 `onboarding` 分组。借 A 管理会话、租户 B 的邮箱、伪造域 Header、已撤销链接分别尝试加入；合法个人会话能加入，同账号在 A 的角色不复制，离开最后业务租户后个人会话仍可用。运行 `cargo test --locked -p embedded-idp-axum personal_tenant_onboarding` 和 `cargo test --locked -p embedded-idp-storage-postgres --test live_platform_account_governance onboarding -- --ignored --test-threads=1`。验证首次创建和加入的每个写入均由当前会话驱动。

### T5　管理目录、会话边界与接口合同

**Task ID:** `T5`  
**Depends on:** `T2, T3`

管理认证负责人为管理 chooser 增加按实际管理资格过滤的查询；独立验证按 ID 选择、切换、固定租户管理登录、refresh 和当前会话。继续支持域 0 平台入口；普通业务成员仍可通过自己的业务入口登录。复核租户成员列表、精确邮箱查询、账号详情、分页游标、管理员任免及相关审计在服务端均限域。覆盖个人、业务、管理与平台认证混用；保留宿主合法委派的既有管理权限，按实际管理入口资格测试，避免误把业务管理员当治理管理员。补齐个人和治理的 OpenAPI、DTO、响应机密性、路由清单、配置启停及启动前提。

新增 `governance_scope` Core 与 Axum 测试；401/403/404 对照、改 URL/ID/游标和旧会话的服务端负例与正常列表共同通过。运行 `cargo test --locked -p embedded-idp-core -p embedded-idp-axum governance_scope`、`./scripts/check_api_contracts.sh`。只有存在可管理权限的目标进入管理选择；返回数量、has_more 及游标均按授权后的集合计算。

### T6　个人门户、租户管理与平台代办界面

**Task ID:** `T6`  
**Depends on:** `T4, T5`

Web 负责人在个人入口区分可见租户列表与成员关系，用“暂无可在账号中心查看的租户”呈现空列表；提供独立建租户入口、注册/验证/登录、创建和持链接确认入租；管理后台提供 owner/管理员成员标识、受限切换、注册开关、认领、任免、转移与归档确认；平台恢复显示操作者、目标、理由。首位设置明确告知“同租户管理员中首个成功提交者决定”。所有权转移显示目标账号和原 owner 的降级结果，使用同域成员选择器；归档文案说明对访问的影响。关闭/刷新页面后用服务端状态处理冲突或写结果未知，不自动重放危险操作。切换 A→B 时包含旧请求晚到、浏览器后退和焦点恢复的验证。

在 `web/management/client.test.mjs` 和现有 Web 测试机制补选择及错误分支；真实浏览器方案使用 T7 夹具。运行 `pnpm --dir web test`、`pnpm --dir web build`。完成标志是独立入口可用键盘走完整路径，空状态、失败、并发冲突和不可见目标均有明确反馈。

### T7　集成验收与升级演练

**Task ID:** `T7`  
**Depends on:** `T6`

在 `crates/embedded-idp-app/tests/reference_host` 添加具名 `platform_account_governance_e2e`，集成到既有 `live_reference_host`。使用真实 PostgreSQL、隔离测试 SMTP、个人/租户/平台三个浏览器上下文和 A/B/C 三个租户。同一主体是 A 的 owner、B 的管理员、C 的普通成员；管理选择器只显示 A/B。C 关闭普通成员自助时个人页只列 A/B，开启后列 A/B/C。两种状态下直接选 C 进入管理端均被拒绝。部署同一 schema 的独立入口；补一条旧版平台客户端建租户、一条现行产品登录及资源判断的对照。CI 既有 live runner 明确加入新目标及期望目标集合，浏览器门禁新增具名步骤；记录实际测试数，漏跑或 skipped 视为未验收。保存脱敏用例 ID、状态码、事务先后、构建及 schema 版本、清理结果，无邮箱、Cookie、链接、报告正文或数据库 DSN。

隔离库运行 `cargo test --locked -p embedded-idp-app --test live_reference_host platform_account_governance_e2e -- --ignored --test-threads=1`。T7 的浏览器 fixture 须由 CI 明确启用并验证每个页面操作已运行。再从升级前副本演练中断、重跑、旧写入者拒绝、平台恢复、归档后状态及关停公开入口；真实部署/下游数据与产品签收单独进行。

## 验收矩阵

| 编号 | 操作与可观察通过条件 | 负责切片 |
|---|---|---|
| G01 | 注册并验证后无域 0 成员，个人登录返回空租户列表；未验证账号发起建租户/加入均拒绝。 | T1、T2、T7 |
| G01a | 通过 A 的产品注册，A 默认关闭普通成员自助；产品登录可用。用户主动在平台用原邮箱验证身份，个人列表为空，直接读写 A 均拒绝。创建 B 前后为同一账号 ID、同一条 A 成员关系；B 只产生一个 owner。个人列表和管理选择器均只见 B。 | T2、T4、T6、T7 |
| G01b | 对同一账号保持会话并开启 A 自助，个人列表出现 A，A 的成员、角色及凭证管理仍拒绝。再次关闭后，旧页面对 A 的本人操作立即拒绝，分页和计数不含 A；B 仍可管理。用原邮箱重复注册不产生第二个账号。 | T2、T5、T6、T7 |
| G02 | 普通用户自助创建立即为唯一 owner；平台旧接口指定另一首任 owner，平台操作者不入租。注入写失败时无租户、绑定或半份审计。 | T3、T4 |
| G03 | 以 tenant_v7 存量 A 的两个管理员同时指定不同目标，仅一笔成功，重复迁移不重开；新租户、非本域用户、暂停/归档租户不能认领。 | T1、T3 |
| G04 | owner 任免管理员后成员资格仍在；普通管理员直接任免、暂停/移除 owner 或同级管理员、借普通角色/API 变相授权都被拒绝。 | T3、T5 |
| G05 | 转给跨租户或暂停成员失败；两次并发转移最多一次成功。原 owner 的下次专属写失败，同一账号其他租户角色无变化。 | T3、T7 |
| G06 | 冻结多租户 owner 后新登录、在线鉴权与刷新即拒，A/B 的 owner 记录都保留；仅恢复 A 后 B 不变。归档且零候选成员可由平台在事务内准备新成员并指定 owner，审计失败全部回滚。归档后旧租户会话/深链接和产品访问被拒绝，其他域正常。 | T3、T5、T7 |
| G07 | A 的管理员凭个人会话及 B 链接确认加入 B 后仅为普通成员；仅开放链接时，无链接和旧固定入口不能入租；显式开放的固定入口可注册新账号，伪造邮箱无法绑定已有账号。总开关关闭后两个渠道均拒绝形成新有效成员。 | T4、T7 |
| G08 | 已加入者重复确认保留角色；暂停或被管理移除的成员用公开链接重入失败；自愿退出再加入没有旧角色或旧会话；公开注册既有入口仍与策略一致，错误不暴露额外全局目录。 | T2、T4 |
| G09 | 治理 A/B、仅是 C 成员的账号在管理端只见 A/B；个人页仅在 C 开启普通成员自助时可见 C。猜 ID、伪造游标、精确邮箱、旧切换票据、不授权的详情深链接均无跨租户数据。 | T5、T6、T7 |
| G10 | 个人 Cookie、业务 token、管理 Cookie、服务凭证互换均无法增加权限；租户治理身份本身不能读取未授权的报告。 | T2、T5、T7 |
| G11 | 找回、重置、注销和撤销不会复活成员/旧会话；新 owner/管理员及专用平台账号不因个人门户获得低权限找回通道；离开最后一个业务租户仍能正常个人登录。 | T2、T3、T4 |
| G12 | tenant_v7 快照直接升级到 V4，空库单验新装；校验 Enabled/Disabled 既有行为、PQC、缺能力启动、并发迁移、冲突回滚和备份恢复。HTTP 不自动迁移，审计/回执不包含凭据。 | T1、T7 |


## 租户注册规则、终端登录与自建页面扩展

本轮增补的设计见[技术设计第六节](platform-account-tenant-governance-design.md#六按租户配置注册与登录)。T8–T10 与前七个切片统一进入 V4。下面是后续实现顺序；部署到真实域名和商店签名应用的验证需单独记录。拟新增的测试分组必须实际执行具名用例。

### T8　按租户执行注册策略、验证及用户名合同

**Task ID:** `T8`  
**Depends on:** `T2, T4`

在 Core 注册服务及账户级 join/tenant 直注路径共享生效策略判定。在 PG 新增版本化策略、已验证邮箱事实/本次挑战用途、成员登录别名及租户内规范化唯一索引；存量默认复用已验证邮箱，无域限制、无别名。旧设置页只修改开放开关。前后端均提供精确域/含子域选项；服务端负责 IDNA 与公共后缀校验。租户 alias 解析限定可信的固定租户业务入口，然后按原密码和业务认证流程签发；错误和速率限制覆盖邮箱、别名两种方式。邮箱域约束落在提交点，包括旧入口验证码消费；每条 admission 路径均复核渠道、总开关与版本变化。实现设计中的 preview、challenge、challenge/verify、confirm 四个 HTTP 合同，按个人会话、邮箱、租户、链接代次和策略版本绑定意图。固定入口直注使用同一策略服务，在原邮箱验证流程检查别名及入租资格。

- **L01**　A 要求已验证的指定邮箱域，B 接受所有已验证邮箱。同一账号在 B 可加入、在 A 被拒；区分精确域及真正子域，覆盖大小写、国际化域、近似后缀和无可信邮箱事实。规则收紧不撤现有成员。
- **L02**　A 要求本次入租再验证，旧账号不得跳过；同一意图只验一次。邮箱/租户/用途不符、过期、并发消费或发送至确认之间关停，该请求均不能形成新有效成员。从真实 HTTP 依次预览、发码/重发、验证和确认；旧码、跨意图证明、过期意图均失败，成功确认丢响应后同键重试不增加成员。真实 SMTP 仅向合格目标发信。
- **L03**　必填/选填/关闭三种模式；两个租户可使用同一别名，一个租户争用同名最多一个成功；别名冲突时不消费已有证明，改名后用新键完成同一意图。用 A 别名不能在 B 认证成 A 用户；全局邮箱登录、公众找回、旧租户无别名成员、离租/再入和精确邮箱搜索有回归。

运行 `cargo test --locked -p embedded-idp-core tenant_registration_policy`，并在 T1 的 live 目标执行 `cargo test --locked -p embedded-idp-storage-postgres --test live_platform_account_governance registration_policy -- --ignored --test-threads=1`。确认旧直接注册和已登录 join 两条入口都执行。

### T9　客户端类型、回调、Origin 和端侧关联

**Task ID:** `T9`  
**Depends on:** `T3, T5`

扩展 `OidcClient`、客户端登记 DTO、数据库类型约束、host 配置、OIDC authorize/token 和路由清单；校验器复用于配置、管理写入及运行期。为每个新增 client 绑定 tenant、入口、渠道、精确回调和必要 Origin；平台维护已核准域名、回调及应用包/签名身份，租户仅能在自己名下收窄集合。新 profile 强制 S256；验证可信端登记的机密性、授权码绑定和换码时的当前状态。上线前生成旧登记盘点及迁移报告，运营方核准兼容窗口和设备。跨域 SPA 的 token 请求使用精确 CORS，IDP 管理/个人 Cookie 端点继续执行同源策略。调整当前 OIDC 无条件创建刷新凭据的签发、PG 存储及 HTTP 投影分支：SPA 只发短期 access token 和适用的 ID token；BFF 的独立客户端策略保留。

- **L04**　机密 Web 在后端换码，公开 SPA 使用 S256 且无 secret，实测 `/oidc/token` 响应无 `refresh_token`、库中无该次刷新记录，到期须新开授权；普通手机浏览器通过 Web 客户端完整登录。覆盖 redirect 路径、Origin（含端口）、state、nonce、client、issuer 不匹配和错用其他租户的登记。白名单移除后的旧码不可兑换。
- **L05**　桌面回环仅允许已登记 IP、路径和声明的端口例外。私有 scheme 须按专属客户端完整匹配。迁移区分已有 `scheme://…`、新反写 scheme 和已关联 HTTPS 三类；普通 HTTPS 域登记无法使 public client 变为机密 client。
- **L06**　在实际 iOS/Android 各用一个获准身份的签名 App 验证系统浏览器→已验证 HTTPS 链接→原 App 成功。错误包名、签名/关联移除、未安装 App 不得把授权结果交给其他产品；落到 Web 时重新发起独立授权。留存 OS、构建、受控域、关联结果及换码成功与否，脱敏保存。无真机和受控域时标记待现场验证。

运行 `cargo test --locked -p embedded-idp-core -p embedded-idp-axum oidc_login_channel`，在 live 目标增加 `login_channel` 分组，通过真实授权、换码、撤回和跨租户拒绝；执行 `./scripts/check_api_contracts.sh`。L06 的真实系统关联不能由字符串单测替代。

### T10　托管品牌、浏览器授权事务和开发者入口

**Task ID:** `T10`  
**Depends on:** `T7, T8, T9`

IDP 负责同源交互入口、短期服务端事务、品牌草稿/发布/回滚和资源渲染。React 管理页负责预览及发布；Web 包增加与凭据组件分开的跳转 SDK 导出、类型、接入文档和 BFF / SPA 示例。托管页以服务端确定的入口/租户选择主题及注册表单。独立产品示例从自身来源打开系统浏览器或顶层浏览器；真实输入平台密码时浏览器地址属于 IDP，回到产品后仅有本客户端业务身份。登记 iOS/Android 链接所需文件由应用域名持有方部署。

- **L07**　A/B 同时打开，主题、缓存、预览可见性和字段不串域。未发布草稿不可公开访问；无效 Logo/配色被拒；品牌读取故障回退平台模板；回滚主题不回滚身份或注册策略。
- **L08**　从独立锁文件安装打包产物，自建产品页调用跳转 SDK，完成真实浏览器登录、取消及重复回调；跨标签页、过期/已用事务、错误租户和 state 均不签发产品会话。检查产品来源接收的请求及浏览器存储中没有平台密码、邮箱验证码、管理 Cookie 或前端 secret。
- **L09**　更新策略/主题/客户端配置使用版本检查；普通成员和跨租户管理员无法查看草稿或写入；管理员不能凭配置把自己的站点升级为平台凭据来源。已授权旧嵌入式 UI、平台/租户管理后台、多租户报告授权均走原合同。

从仓库根运行 `pnpm --dir web test`、`pnpm --dir web build`、`pnpm --dir web test:embedded-bundle`，增设 `cargo test --locked -p embedded-idp-app --test live_reference_host tenant_login_experience -- --ignored --test-threads=1`。该用例与 Playwright 操作须随 CI 明确启用并检查具名通过记录；以独立站点、IDP 两个来源和真实 OIDC 码流签收。T7 内部检查结束后保留已认领、新建租户及旧回调样本，集成 T8–T10 再验证所有权、认领关闭及回调处置记录。最终以 V4 完整构建重新从原始 tenant_v7 快照直接升级，执行 G01–G12（含 G01a、G01b）、L01–L09 和原有工作区验证；无需部署 T7 中间版本。


## 最终验证与交付条件

在集成候选根目录按仓库顺序执行：

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web test
pnpm --dir web build
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo test --locked --workspace
./scripts/check_api_contracts.sh
```

运行 `.github/workflows/ci.yml` 定义的 integration、e2e、docker-quickstart 和 native-pqc。本机 integration 使用同版本 Playwright、已有的 PostgreSQL 18 容器 `pg` 和新输出目录，例如 `scripts/run_ci_integration.sh --pg-container pg --output-dir /tmp/idp-governance-ci-001 --multi-tenant-playwright scripts/n2-ci/node_modules/playwright/index.mjs`。在同一个 V4 最终候选中，从 tenant_v7 建立并查验基线后完成升级，再按联合鉴权[实施计划](integration-decisions-implementation-plan.md)重跑独立报告 E01–E11；验收夹具显式选用并断言起始 `module_version`，记录升级后的版本、构建摘要及清理状态，默认新建 schema 的历史结果单列。真实产品仍单独验收。核对浏览器、实库、旧宿主和故障用例的具名结果；只有离线用例通过时不可签收。

复核重点是旧接口旁路、隐式域 0、同一账号跨域、单次认领重开、并发转移、邮箱找回绕过、静态列表掩盖直接选租户和旧程序写新库。常规实现或夹具修正记录在对应切片。若基线假设不符，先定位一次，最多两轮有针对性修正；涉及授权扩大、租户可见性、物理删除或不可恢复迁移须更新设计再实施。本轮为设计及实施计划修订，实施、提交、发布与生产操作均另行授权。
