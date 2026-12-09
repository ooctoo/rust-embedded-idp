<!-- to-plan:conversation-plan:v1 id=7c412d60-10e8-4159-82f8-72b5ffd2ff96 -->

# 产品后端联合鉴权实施计划与报告验收

**Planned against:** `codex/idp-embedded-tenant-members` at `ec132cfd6abca50e7e281bb074ddf5c0dca2c09a`，PR #27。
**Local state:** Unrelated changes present。本次以提交对象为准。工作区三个 `web/management` 文件的界面调整和 `.codegraph/` 均不参与本计划。基线 [CI 47636913060](https://github.com/ooctoo/rust-embedded-idp/actions/runs/47636913060) 的 check、integration、e2e、docker-quickstart、native-pqc 均成功。这些结果只覆盖基线。

后续修订与分阶段验收见[租户应用接入、凭证授权与账号中心修订方案](tenant-application-access-design-and-plan.md)。

## 交付合同

本能力随产品 V4 发布；`/integration/v1` 仍为 API 契约版本。发布演练使用 `tenant_v7` 快照，按[统一 V4 实施方案](platform-account-tenant-governance-plan.md)升级后在同一候选构建上重跑 E01–E11，记录起始及最终布局版本。既有上游联调记录作为历史回归对照。

交付一个可独立挂载的 `POST /integration/v1/decisions`，用受限服务凭证和原用户 access token 联合判定；交付管理 API，支持服务登记、一次性签发、查状态、受控轮换、撤销与停用。产品通过自己的 HTTP 接口提供报告，不再链接 IDP 的 Rust 授权库或连接 IDP 数据库。原托管登录、OIDC 回调、成员及角色授撤权继续复用。详细设计中的字段、受信 profile、管理操作、错误映射和并发边界是实现合同。[详细设计](integration-decisions-design.md)

验收分为上游参考实现和首个实际产品两层。仓库内可重跑的独立报告进程证明协议可接入；最终产品验收使用实际产品构建、实际部署接线和报告 HTTP 入口。当前材料没有给出下游仓库、版本或环境，因此不把 `examples/tenant-host` 指认为已经接入的产品。

## 实施路径和约束

决策与生命周期先在 Core 定义，再由 Axum 展开 HTTP 接口。存储在 `embedded-idp-storage-postgres`，密码实现复用宿主注入的安全适配器，入口与校验器绑定在 `embedded-idp-app` 或嵌入宿主。`examples/tenant-host/src/reports.rs` 保留为已有嵌入式示例和授权结果对照，使用同一业务语义构造独立 HTTP 消费方。

- 服务授权域和用户有效会话两者都成立才进入资源查询。产品端不持有管理 token，不把 UI 权限、过往成功响应、解码后的 JWT 或缓存报告当作读取凭据。
- 迁移显式执行，普通离线测试不依赖数据库；live 测试仅使用可丢弃的 PostgreSQL。测试证据只记录公开标识、时间、请求关联 ID 与结果，不输出凭证、token、报告正文、私有 DSN 或原始 HTTP 抓包。
- 如果现场 token profile 的 audience/client 无法由受信入口证明、下游需要另一种持有证明、或者实际报告读路径绕过产品后端，先定位差异并更新对应设计，再接入。普通路径/夹具调整可在相同契约内修正并重跑相关检查。方案与事实不符时先定位一次，至多两轮有针对性的修正；涉及权限扩张、迁移破坏性或产品行为变化须重新评审。

## 实施切片

以下命令均从仓库根运行。文中标明“新增”的文件、测试名、命令入口是该切片的交付物。Cargo 过滤运行必须显示目标用例且有非零通过数；`--ignored` 仅用于明确标注的 live 目标。CI 使用仓库规定的工具链、已构建的 Web 资源和独立数据库。

### T1　把用户与受信 token profile 绑定

**Task ID:** `T1`  
**Depends on:** `none`

Core 负责人从 `crates/embedded-idp-core/src/access/authentication.rs` 的 `validate_token`、`locked_token_session` 和 `authentication/oidc.rs` 追实际登录、回调和受限业务入口。新增窄的 integration subject 验证端口，在受信 profile 上验证业务 access token，返回已认证 actor 与明确的入口绑定；保留现有 `authenticate` 调用合同。参考 JWT 路径沿用 `crates/embedded-idp-security/src/jwt.rs` 的 issuer、audience、用途和有效期校验。配置改变不允许同名 profile 无声改义。

首个前置验证用正常 OIDC 授权码流程取得的**业务 access token**调用此端口；相邻控制组使用同流程 ID token、另一个 client / audience、已注销会话。前者得到与业务会话一致的用户及租户，后者各自被拒绝。补测业务入口的会话、成员、账号、设备失效条件和验证依赖异常。使用可信测试签发器生成有效签名的错 audience 样本，避免只测到签名错误。若真实报告 token 无法绑定 profile，T3/T4 不得用跳过验证推进。

验证：新增 `integration_subject` 命名的 Core 契约测试，运行 `cargo test --locked -p embedded-idp-core integration_subject`；实际 OIDC 回调的跨进程回归在 T4/T6 重跑。

### T2　持久化服务与凭证的完整生命周期

**Task ID:** `T2`  
**Depends on:** `none`

Core 新增 `access/integration_credentials.rs`（服务、绑定、操作权限、策略、状态机及 store 端口）；沿用 `client_secret.rs` 的接口和受限计算预算。PostgreSQL 新增 `src/sql/integration_decisions_v1.sql`、显式准备/检查逻辑、事务适配器；参考 `registration_email_migration.rs` 对预建 schema 和重复准备的处理。增加参考宿主 `integration-decisions-init` 离线子命令，状态检查与错误消息应指出实际使用的能力版本。

交付登记→签发→重叠→退役→补发/停用的完整写路径和只读投影。始终校验管理 actor/目标；使用同一事务写状态、管理审计与去重记录。将可信时间固定在测试时钟，直接验证截止前后（含等号）。在两条独立数据库连接同时轮换同一旧证，最多产生一个新证；同 request ID 重试不会再次签发。注入提交前失败、提交后丢响应、停用与轮换竞争，复查无孤儿凭证、无双重当前证、无明文回读。验证普通业务管理员、跨租户管理员和只读操作员的拒绝路径。

验证：`cargo test --locked -p embedded-idp-core integration_credentials`；在显式设置 `EMBEDDED_IDP_TEST_PG_CONNECTION_URI` 的一次性实例运行新增目标 `cargo test --locked -p embedded-idp-storage-postgres --test live_integration_credentials -- --ignored --test-threads=1`。V4 签收使用 tenant_v7 来源的测试 schema，重复执行准备命令、构造同名不兼容对象检查回滚，清点已有 IDP 记录与新增审计；检查数据库、管理列表和已捕获的测试日志没有测试用明文。

### T3　实现单次决策与独立 HTTP 合同

**Task ID:** `T3`  
**Depends on:** `T1, T2`

Core 新增 `access/integration_decisions.rs`，连接服务凭证校验、允许的绑定、T1 用户验证和 `AuthorizationService::check_many`。每请求读取当前已提交状态；只使用 Core 的 actor 和登记业务构造查询；一批只验证一次服务、一次用户，调用一次授权批查。新增 `embedded-idp-axum/src/integration_decisions.rs`，独立路由、有限体积 JSON、拒绝未知字段、固定错误映射及 `no-store`。新增公开合同 `docs/api/integration-decisions-openapi.json`，接入 `scripts/check_api_contracts.sh` 和路由清单。

用窄 spy 确认非法服务无法触发用户验证，租户不符无法触发授权查询；故障不降级为 deny 或 allow。HTTP 测试覆盖大小边界、1/100/101 项、单批混合结果和重复实例保序、非法项整批拒绝，验证服务/用户两类 401 与依赖 503。检查未知/缺失决策项不能返回部分成功。

验证：`cargo test --locked -p embedded-idp-core integration_decisions`、`cargo test --locked -p embedded-idp-axum integration_decisions`、`./scripts/check_api_contracts.sh`。验收结果以实际 HTTP 状态、正文和 cache header 为准。

### T4　暴露受控管理 API 并完成宿主接线

**Task ID:** `T4`  
**Depends on:** `T1, T2, T3`

Axum 新增 `integration_admin.rs`，沿用 `tenant_admin` 的受信管理上下文和目标解析；在 Core 重验具体动作权限。按设计发布管理端点、分页 DTO、一次性响应与操作重放错误，将管理合同纳入导出/清单检查。`embedded-idp-app/src/composition_config.rs`、`bootstrap.rs` 负责类型化能力开关、从真实业务入口构造 profile 和选择性挂载；两种租户模式均测试。同名 profile 指向变更后的 client/audience 时，旧绑定失配。独立管理系统和独立决策处理器使用同一授权数据源。管理流程可通过受控 API 完成，新增控制台页面不作为本批依赖。

验证：`cargo test --locked -p embedded-idp-axum integration_admin`；`cargo test --locked -p embedded-idp-app integration_decision`；`./scripts/check_api_contracts.sh`。新增真实宿主测试通过外层前缀访问两类路由，验证不开启时无路由、开启但缺迁移时启动失败、管理身份的目标限制、首次显示 secret、读取/重放不回显、合法产品决策与已撤销会话拒绝。相关 live 用例纳入一次性 Postgres CI，不能仅编译或保持 ignored。

### T5　完成 HTTP 报告消费方并移除直连

**Task ID:** `T5`  
**Depends on:** `T3, T4`

在上游新增 `examples/http-report-product/` 作为**独立进程**的最小 HTTP 消费样例，只有产品自己的报告数据和服务器侧的 IDP 地址、固定租户、业务/profile 与服务凭证。夹具可用进程私有测试报告集；实际产品保留原业务库。导出 `GET /api/reports/:id` 和列表；每次读取都从当前用户请求拿业务 token，与服务凭证在后端调用决策接口。单次读取只发一次决策请求，禁止自动跟随重定向传递凭据，设置有限超时。核验响应后按确认租户和 ID 查报告。列表对候选 ID 做有上限的批查；错误或响应不完整时不返回部分报告。产品的授权中间件、报告正文/下载或同一业务读取的缓存命中路径均须执行相同决策。

用本地合成 IDP HTTP 响应测试 200 allow、200 deny、两类 401、范围 403、不可用、超时、非法批量响应及合法 allow 后报告不存在；检查产品 HTTP 和读库次数。增加 `node --test examples/http-report-product/client.test.mjs`。下游实施时由报告产品维护者记录实际仓库/commit、报告入口、依赖树和运行配置；用构建清单证明没有 IDP 授权库，用隔离网络与数据库权限证明产品无法访问 IDP 数据库。不要删除仍用于托管登录或 OIDC 回调的正常依赖。

### T6　真实协议联调和首个产品签收

**Task ID:** `T6`  
**Depends on:** `T4, T5`

增设 `scripts/run_integration_decisions_e2e.py`，复用已运行的 PostgreSQL 18 容器 `pg`。每次分配独立数据库和受限登录角色，结束时清理该次夹具。沿用真实参考宿主、超时清理和脱敏证据输出方式；在 CI 注册，固定运行下表全部适用用例。脚本从产品 HTTP 发读取请求，从管理 API 登记、授撤权与管理凭证。使用真实数据库和独立产品进程；只能在故障用例中截断其到 IDP 的连接。新增入口 `python3 scripts/run_integration_decisions_e2e.py --pg-container pg --output /tmp/idp-decisions-e2e-001`，输出目录每次取未使用的新路径。每个用例要有具名断言、独立结果及清理记录；漏执行或 skipped 不能标记通过。

随后在首个产品的隔离验收环境，按下表换成实际产品构建与 HTTP 地址再执行。实际后端缺位时交付状态为“上游联调通过，产品待验收”。产品维护者与 IDP 维护者分别确认业务入口、决策调用和对应变更提交顺序。

## 报告产品端到端验收

**夹具。** 服务 `reports-a` 绑定租户 A、业务 `reports`、profile `reports-web`。验收 profile 允许 A、B 的正常用户登录，服务登记仍只限 A，以便 E06 能单独验证服务租户边界。同一租户预置两份有不同可识别内容且真实存在的报告 A1（`sample-report`）、A2（`other-report`）；另一租户 B 预置同 ID 的 B1，内容标记不同。创建普通用户 U、权限 `report::read` 和只含该权限的普通角色。初始 U 无相关授权、无其他类型级/业务级角色。管理操作与报告读取使用不同身份。用真实登录/回调取得一枚有效期足以覆盖测试的用户业务 token U1；E01–E05 复用内存中同一值，测试程序断言相等，全程不刷新，不把值或指纹写入结果。

| 编号 | 操作 | 可观察的通过条件 |
|---|---|---|
| E01 | 用正常服务和 U1 读 A1，尚未授予角色 | 产品 `403`，无正文；观察到一次决策，IDP 返回 `200 deny`。 |
| E02 | 管理 API 给 U 在 `reports` 下分配 A1 的实例范围；等待写请求成功，立即读 A1、A2 | A1 `200` 且内容等于 A1 夹具；A2 `403`。核对每次读取各发一次决策，不预调 `/auth/session` 或管理诊断。 |
| E03 | 授权期间请求同时包含 A1、A2 的报告列表 | 该批 IDP 返回 `allow, deny`；产品只列 A1。保留相同顺序的重复输入另在 T3 验证。 |
| E04 | 先成功读取 A1，再只切断产品到 IDP 的连接，保持产品和报告数据正常；立即重读 A1，再恢复连接 | 断开期间 `503` 且无报告正文；重连后 A1 `200`。故障不能通过报告缓存或旧 allow 绕过。 |
| E05 | 撤销 E02 的实例分配；以管理 API 提交成功为屏障，立即开始第一次 A1 读取 | 同一 U1 返回 `403`，无等待窗口、轮询到通过或重新登录。记录写成功、读开始的先后和首读状态。 |
| E06 | 重新授予 A1，使用 A 服务配 B 租户有效 token；用 A token 对 A1 正常读取并检查内容 | 跨租户拒绝且无正文，正常读只得到 A1，永远不出现 B1。另验未登记业务/profile 为 `403 service_scope_denied`。 |
| E07 | 正常服务配已注销/过期业务 token、管理 token、ID token、其他 client 或错误 audience 的有效签名样本 | IDP 按选定合法 profile 返回 `401 invalid_subject_token`，产品不返回报告；另用正常 U1 与无效服务凭证，得到 `401 invalid_service_credential`，产品 `503`。注销 U1 的实验放在最后，或使用单独用户会话。 |
| E08 | 用两个产品实例模拟换密，分别加载新旧证；重叠期分别读获授权报告，随后提前退役旧证 | 重叠内均 `200`；退役提交后的首次读取，旧证产品 `503`、新证产品 `200`。另以测试时钟跨越自然截止，旧证自动失效。 |
| E09 | 创建两证重叠，停用服务；分别读同一已授权报告 | 两证均被拒绝；重启 IDP 后仍拒绝。单证撤销通过 E08/T2 验证与整服务停用的区别。 |
| E10 | 只读身份查详情、尝试轮换；合法签发后模拟响应丢失并用同键重试 | 只读查询成功、写入拒绝；成功签发以外的详情、重放与审计均无明文；重放不增加凭证数，可按设计安全补发。 |
| E11 | 检查产品构建依赖、容器/进程配置和连通性，再仅启用产品业务库与到决策 API 的网络路径 | 产品能访问自己的报告数据，无法连接 IDP 数据库；E01–E05 仍通过。记录实际运行的产品版本，避免仅凭源码搜索签收。 |

通过证据保存产品与 IDP 的版本、schema 能力版本、隔离拓扑、操作序号、去敏后的请求关联 ID、产品/IDP 状态码、报告内容比对的布尔结果和清理结果。测试失败保留脱敏断言，不上传登录记录、完整响应体或请求头。

## 依赖顺序、验收映射与最终验证

依赖图为 T1、T2 → T3 → T4 → T5 → T6。T1 可独立验证用户入口，T2 可独立验证生命周期及真实事务；两者共享的 `access/mod.rs` 导出、宿主启动注册、数据库测试资源必须串行集成，各 live 用例独占临时 schema。T3 消费两项的已验证行为；可先准备下游报告夹具数据，但 T4/T5 的联调结果须按依赖顺序产生。

| 交付要求 | 负责人及切片 | 签收证据 |
|---|---|---|
| 受信用户会话、服务绑定、越界拒绝 | Core / 宿主，T1、T3、T4 | 正确 profile 与负对照、E06/E07 |
| 一次联合判断、逐项实例权限和新请求立即撤权 | Core / Axum / 产品，T3、T5 | E01–E05、T3 批量负例 |
| 登记、查看、定期换密、撤销、停用与失密恢复 | Core / 存储 / 管理适配，T2、T4 | E08–E10、并发/事务/日志检查 |
| 去除产品侧授权库与 IDP 数据库连接 | 实际报告产品，T5、T6 | E11 及在该产品上运行 E01–E10 的记录 |

集成候选从仓库根执行 `pnpm --dir web install --frozen-lockfile`、`pnpm --dir web build`、`cargo fmt --all -- --check`、`cargo check --workspace --all-targets --locked`、`cargo test --workspace --locked`、`./scripts/check_api_contracts.sh`。再运行 T2 的显式 live 目标和 T6 的真实跨进程套件，复跑原有 integration、e2e、docker-quickstart CI。离线 workspace 通过不能替代事务故障、依赖断路或产品验收。最终复核重叠时间边界、提交后的首次读取、相同报告 ID 的租户隔离，以及是否存在绕过决策的报告读取路径。
