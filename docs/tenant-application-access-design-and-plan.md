<!-- to-plan:conversation-plan:v1 id=f6079da0-2743-4029-bd8f-abadb59246e5 -->

# 租户应用接入、凭证授权与账号中心修订方案

**状态**　技术设计与实施提案，2026-12-09。新路径、字段、默认值、迁移版本及验收编号均为拟实施合同。
**设计基线**　`codex/management-ui-usability`，HEAD `ec132cfd6abca50e7e281bb074ddf5c0dca2c09a`，以及本分支尚未提交的 V4 治理与 `integration_decisions_v2` 实现。单独检出该 SHA 缺少本方案的前置实现。接手时先核实下表中的入口及现行制品。

## 目标与交付边界

租户管理员可以为一个产品后端开通所需的 API 权限，独立收回其中某项，安全地部署和轮换凭证，并确认旧凭证是否仍有流量。普通成员从租户产品获得服务。业务决策和个人信息查询都保留真实用户、租户和业务边界。全局账号继续允许用户主动创建自己的租户。

本方案补充[个人账号与租户治理](platform-account-tenant-governance-design.md)、[治理验收矩阵](platform-account-tenant-governance-plan.md)、[服务凭证合同](integration-decisions-design.md)和[报告产品验收](integration-decisions-implementation-plan.md)。已部署合同以对应版本的 OpenAPI 为准。落地某一阶段时同步修订对应设计、生成制品、宿主文档和示例。交付顺序为已知偏差修复、细粒度授权与即时收回、接入页与按密钥诊断、标准 OAuth 应用令牌与企业认证。每一阶段均可独立验收。

产品参照取三项可用能力：借鉴 Microsoft Entra 将应用资格与登录用户授权分别核验；借鉴 Stripe 通过具体密钥定位请求和安排轮换；借鉴 Auth0 将应用认证材料登记、轮换与客户端身份分别管理。本产品所有个人资料接口仍要求用户业务令牌，企业认证只改变产品后端证明自身身份的方式。[Entra 权限与同意](https://learn.microsoft.com/en-us/entra/identity-platform/permissions-consent-overview) · [Stripe API 密钥](https://docs.stripe.com/keys) · [Auth0 应用凭证](https://auth0.com/docs/secure/application-credentials)

| 当前入口或资产 | 已核实的现状 | 后续责任 |
|---|---|---|
| [建租户事务](../crates/embedded-idp-storage-postgres/src/access/personal_tenant_onboarding.rs)、[个人 HTTP 入口](../crates/embedded-idp-axum/src/personal_tenant.rs) | 去重分支按账号取回执，HTTP 固定返回 active/owner | Core 定义有效回执，PG 串行化和复核，HTTP 投影结果 |
| [注册策略](../crates/embedded-idp-axum/src/tenant_registration_settings.rs)、[策略治理](../crates/embedded-idp-core/src/access/admin/registration_policy.rs) | 只允许省略普通成员自助字段，其余字段为全量输入 | Axum 解码差量，Core 在已授权的管理事务中合并版本 |
| [个人工作区](../web/management/personal.tsx)、[产品注册页](../web/management/signup.tsx) | 分页追加旧数据，验证完成仅提示用户返回产品 | Web 管理游标、页面状态与受信返回操作 |
| [服务管理](../crates/embedded-idp-core/src/access/integration_credentials.rs)、[业务令牌绑定](../crates/embedded-idp-core/src/access/integration_decisions.rs) | 服务有稳定 ID 和一组绑定，单个开关授予资料、邮箱及业务角色权限；验证结果主要是 AccessActor | Core 拥有权限、认证证据与资源检查；宿主注入受信入口 |
| [PG 服务凭证](../crates/embedded-idp-storage-postgres/src/access/integration_credentials.rs)、[凭证管理接口](../crates/embedded-idp-axum/src/integration_admin.rs) | 绑定详情已有 client、issuer、audience；签发、轮换、撤销和去重已实现 | 复用已有记录、锁序、一次性密钥与审计 |
| [管理端客户端](../web/management/client.ts)、[凭证页面](../web/management/application-credentials.tsx)、[集成请求日志](../crates/embedded-idp-axum/src/integration_decisions.rs) | 绑定投影丢失三个字段；请求结果日志只关联服务 | 新增受限绑定选项、部署说明、凭证级诊断 |
| [共享 OIDC 合同](api/shared-oidc-openapi.json)、[宿主配置](../crates/embedded-idp-app/src/composition_config.rs) | 共享令牌端点面向用户授权码流程；用户、管理、服务凭证有不同验证器 | 独立挂载应用授权服务器，继续由宿主决定外层前缀、TLS、时钟和密钥实现 |

## 一、修复现有五项偏差与一项 CI 遗漏

| 项目 | 修订后的实现合同 | 可观察的验收结果 |
|---|---|---|
| R1 建租户回执 | 在同一事务、现有锁序下校验个人会话。遇到本人同键回执后锁定原目标，检查活动租户、有效成员和当前 owner。先检查资格再比较规范化参数。已失权返回 403，不附原租户版本或其他回执字段。仍有资格且同参返回原 201 最小回执，采用首次提交的版本；同键异参 409。HTTP 仅投影通过检查的创建结果。新建配额检查置于确认无已提交回执后、分配业务 ID 和落库之前。以账号和请求键串行仲裁，并发相同请求只受理一次创建；入口一般限流仍逐次进行。宿主现有 AbuseAdmission 计的是新建尝试；事务故障可消耗一次该预算，租户、owner、回执和审计一起回滚。若宿主另设按已建租户数计算的硬配额，须在同一事务按账号核算。 | 首次提交后丢响应，配额已用尽仍能取回同一结果；两条连接并发仅一个租户、一条 owner 与创建审计。转移、移除或归档后重试原键均不再报告 owner；失效个人会话 401。覆盖姓名规范化、异参冲突、事务故障回滚。 |
| R2 注册策略部分更新 | PATCH 必须有 `expected_version` 和至少一个可编辑字段。可编辑项为 member_self_service、allow_registration、channels、email_proof、email_domains 和 username_mode。缺省保留，显式 false 生效，显式空数组按整组替换后走原业务校验；null、未知字段或只有版本报 400。锁住目标后读取、合并、归一化并对比。已过期一律 409；有效无变化返回当前版本；有变化才记事件。管理版本对所有变更推进，准入版本只对准入规则变化推进。同一次修改总开关和其他规则时协调已有 trigger，仅记录一次逻辑更新。完整旧表单继续接受。 | 只传普通成员自助开关即可成功；注册渠道、有效邀请、待验证注册保持有效；两名管理员或平台与租户管理员同时保存，陈旧写入 409。注册规则真的收紧后，在途操作按现有规则重新判定。 |
| R3 绑定元组可见 | 从已登记服务的服务端响应保留并呈现每条绑定的业务、profile、用户业务 client_id、issuer 和 audience。详情显示登记时固定的值。登记确认页在提交前展示所选条目的可信完整元组，提交时服务端复核，选项变化须重新确认。阶段二将手动选定改为目录选择；现有详情若与当前受信配置失配，标注需重新登记。 | 相同业务的两个 profile 能被区分；平台切换管理目标后旧详情消失。核对时能够分清服务 ID 与业务登录客户端 ID。 |
| R4 产品注册完成回跳 | 由宿主在固定注册入口显式配置经过校验的完整产品登录/首页 URL，按租户与 entry 绑定，配置变更走同一可信部署边界。仅允许明确登记的 HTTPS 目的地址，开发夹具允许已登记的回环 HTTP。检查协议、主机、端口、路径，拒绝用户信息、fragment 和动态续跳参数；页面忽略 query、Referer 和任意客户端传来的目的地址。入口 fields 在注册开启时提供该地址，成功后同页显示「返回产品登录」，用户点击普通链接，使用 no-referrer；不传会话、邮箱、挑战码或 token。上线前给现有启用的托管注册入口补配置并预检；缺项时拒绝启用新托管完成页并给运维可定位的原因。将注册 API 是否开放与是否托管产品注册页分别装配；参考宿主在入口配置显式声明托管页面，未指定模式的旧托管入口在切流预检中须显式迁入托管模式并配置 URL。API-only 入口不挂该页面，可以独立提供注册 API。 | 从报告产品进入注册，在同一个标签页验证并点击返回，落在配置的产品路由，能够正常发起登录。另一租户入口、无效回跳配置、取消和失败路径单测覆盖。 |
| R5 分页撤权可见性 | 个人页改为上一页／下一页。每次导航用服务端游标重查并替换当前页，仅保留页首游标历史。返回上一页、窗口重新获焦或恢复页面时重新查询；过滤始终在数据库排序、取页前。目标或会话变化时清空选择和历史；等待时停用旧行操作，迟到响应按请求代次丢弃。401 清会话；读取失败清除旧行并可重试；过期游标或末页消失回到首页。页面停留期间的离租和别名操作仍由服务端即时复核。 | 超过一页的可见租户中，A 位于第一页；别处关闭 A 后，翻页、返回或恢复焦点均不再出现 A。B 的 owner 资格正常；慢请求、失败和两标签页登出不会恢复旧列表。 |
| R6 旧凭证迁移进入 CI | 现有 `upgrade_existing_decision_services_preserves_credentials_without_user_info_access` 是带 ignore 的库测试，PG lane 只跑具名 integration targets。保留该用例及私有 layout 夹具，在 PG lane 的独立步骤用全限定名称运行单个库测试，验证输出具名且恰好 1 passed；单独计数，保留原 target 清单的完整性检查。 | CI 在一次性 PG 上自动创建旧服务与凭证，升级两次，核实旧摘要与资料授权；当前版本库测试零匹配、被忽略或失败时该步骤失败。阶段一另增下一代布局迁移，历史用例保留其原断言。 |

## 二、细粒度授权与即时收回

### 授权对象与用户身份

服务 ID 标识租户的一套产品后端，凭证 ID 标识具体的一把密钥。授权的最小单元为一条已登记的 `(service_id, business_id, token_profile)`。每项权限有明确用途，同一服务的两个业务可分别授权。绑定的租户、业务、用户客户端、issuer 和 audience 继续固定。轮换只替换认证材料。应用授权只决定产品可以询问什么；用户当前的成员状态和业务授权决定查询结果。普通成员个人门户开关只影响 IDP 个人自助。

| 建议权限名 | 对产品开放的能力 | 用户侧证据或返回值 |
|---|---|---|
| `decisions.check` | 询问当前用户对一批具体业务实例的授权决策 | 沿用已核准业务入口的实时业务会话与逐项判定，拒绝结果仍是正常决策 |
| `userinfo.profile` | 读取本人基本资料 | OIDC 业务 token 有 openid、profile；返回 display_name，未设置为 null |
| `userinfo.email` | 读取本人邮箱 | OIDC 业务 token 有 openid、email；返回 email |
| `userinfo.entitlements` | 读取本人在当前业务的有效角色、范围和权限 | OIDC 业务 token 有 openid 和新增的可选用户 scope `integration.entitlements`；返回 roles，保留每项绑定的实例或类型限制，无角色时为空数组 |

用户 scope 来自与本次 token 对应的受信验证器和有效会话。给集成验证端口增加可选的经验证主体投影，包括 actor、业务 client、授权来源和已获用户 scopes。OIDC 使用已验证 token 与持久会话授权范围的交集；签发、受信客户端允许范围、授权决定、发现文档及合同测试同步支持新增作用域，未启用该能力的宿主保留现有发现内容。对参考宿主的非 OIDC 密码业务会话，以及只实现旧 actor 验证的嵌入方，默认只允许决策。宿主若已保存等价的用户授权，可用显式注入的验证器给出相同语义；上游请求正文、登录来源标签、应用权限都不能充当这份证据。资料操作拒绝 ID token、服务 token、管理 token 和设备策略不允许作为普通 Bearer 的 token。用户在产品登录流程完成所需授权。每个用户客户端分别登记允许请求的上限；授权来源为用户实际确认的授权记录，或受信租户／宿主为该用户和该客户端已明确登记且仍有效的预授权。仅配置服务器支持某一 scope 或产品在请求中声明 scope，均不得产生授权；拒绝或撤销后签发及在线读取均排除相应权限。

### API 与兼容行为

- 保留 `POST /integration/v1/decisions`，要求匹配绑定具备 `decisions.check`。新增 `POST /integration/v2/userinfo`，请求保留 business_id、token_profile、subject_token，另外必填非空且无重复的 `fields`，值为 profile、email、entitlements。服务端对所有请求组检查应用权限和用户资格，全部通过才返回 200。固定返回 account_id、tenant_id、business_id；只查询和序列化请求且获准的字段组。被拒绝的组合整包 403，无部分数据；未知字段、空组、重复组或指定其他主体为 400。保持 no-store、大小上限、受信头和实时会话规则。
- v1 userinfo 保留成功报文的完整形状，相当于请求全部三个组；任一组未授权则 403。应用权限不足沿用 `service_scope_denied`；v2 将用户授权不足标为 `insufficient_user_scope`（403），v1 仍使用既有 403 错误码并在开发者文档说明两种纠正办法。会话本身无效为 401 invalid_subject_token，服务凭证无效为 401 invalid_service_credential，实时依赖不可用为 503。业务产品按原因区分运维错误、需要重新授权和正常的业务拒绝。
- 示例：显示登录者姓名的应用只选 `userinfo.profile`，用户授权 openid profile，业务后端请求 `fields:["profile"]`。响应含 account_id、tenant_id、business_id、display_name。没有邮箱、角色或权限字段；同一产品后台的成员目录仍需既有管理授权。
- 新管理客户端登记服务显式提交绑定及每条绑定的 scopes，允许纯资料服务；UI 初始只勾选决策，提交前显示准确范围。旧客户端只提交原 DTO 的，false 或省略映射为每条绑定仅决策，true 映射为决策及三组资料。登记需至少一条有效绑定，重复绑定、重复权限、未知权限、混用旧开关与新 scopes 均返回 400。新详情为每条绑定返回 scopes、服务级 grant_version；旧字段作为只读兼容摘要，仅当所有绑定均具有全部资料组时为 true。以逐绑定授权集为执法依据。
- 拟增 `PUT /admin/integration/services/{id}/grants`，输入 `expected_version, request_id, bindings[{business_id,token_profile,scopes}]`，替换当前服务全部既有绑定上的授权，要求逐条列全绑定，可传空 scopes 收回该绑定的全部调用能力。禁止增删或重定义绑定。沿用 manage 及目标租户鉴权；只读和仅轮换身份均无权改授权。扩权时另传 confirmed_additions（逐绑定的新增权限）和非空 reason；服务端将确认的新增集合与实际差集比对。已签发的直连密钥受管理员确认后的新策略约束，界面在确认前说明对哪些凭证生效。缩权保留 service_id 和密钥。
- 在服务行锁内重验操作者、服务状态和目标，查去重，再做版本 CAS，规范化绑定和权限排序；版本冲突 409。重复同键返回原操作的非秘密回执，重读详情获当前权限；复用键换参数或主体返回冲突。同一事务提交权限差异、版本、真实操作者、原因和审计。相同集合的新键不增版本；停用为终态。原登记/签发去重仍沿用历史指纹算法，新增格式采用独立带版本的指纹，旧登记请求重试不会签发第二把密钥。
- 即时生效以成功提交为界。随后开始的请求从主库或具备等价提交可见性的存储复核服务、具体密钥、绑定、应用授权、用户会话和当前业务角色。无跨请求正向授权缓存。变更前已经开始的请求允许按其读取次序完成。撤掉邮箱后，用同一服务密钥和用户 token 再读邮箱立即失败，决策和仍获授权的姓名查询继续成功。

**产品后端接入示例。** 示例产品在租户 reports、业务 reporting 下只展示登录者姓名。它在后端取得应用凭证和当前登录用户的业务 access token，按下列合同请求。管理台只生成占位示例，部署时由产品的密钥存储和用户会话分别提供这两个值。

```http
POST /integration/v2/userinfo HTTP/1.1
Authorization: Bearer <application-credential-or-access-token>
Content-Type: application/json

{"business_id":"reporting","token_profile":"reports-web","subject_token":"<user-business-access-token>","fields":["profile"]}
```

成功响应示例为 `{"tenant_id":"reports","business_id":"reporting","account_id":"example-account","display_name":"林一"}`。若用户已授权邮箱但管理员只开通姓名，同一次请求增加 email 将收到 403；产品可继续只请求姓名。若产品确需与某个业务实例相关的允许／拒绝结果，调用 decisions 即可，无须先下载角色或权限列表。

### 数据与升级

下一目标能力版本建议为 `integration_decisions_v3`。服务新增 grant_version，新增逐绑定授权表，以现有绑定复合主键为外键，权限名采用有限枚举，杜绝重复授权。审计将授权版本、增减权限和操作结果与原事件关联。兼容旧登记的原始授权与去重记录独立于当前授权。扩展既有 `integration-decisions-init` 的显式迁移，在同一迁移锁和事务中验证旧布局签名，建表、回填、核对计数、更新能力签名。保留所有 service_id、绑定元组、credential_id、摘要、签发/轮换状态、重叠截止和回执。v1 先沿既有路径到 v2，再映射 v3；v2 false 和 true 按上文旧 DTO 规则转换。停用服务同样迁移且保持停用；零服务的数据库正常升级。新装走相同目标布局。

**兼容代价**　保留旧服务的应用授权上限，不代表原用户 token 具有新定义的用户授权。当前示例采用仅 openid 的授权码 token 就能读取完整资料；切换后同一请求将收到 403。上线前盘点旧 true 服务及调用方，先发布可申请所需作用域的登录入口，更新产品请求并让用户重新授权；若只需要部分字段，切到 v2。只有就绪的环境才整体启用新规则。禁止通过回退到宽松的 v1 路由恢复资料访问。回滚应用时先停相关流量或关闭整个资料能力，禁止旧二进制使用新布局继续提供宽松读取。回滚恢复演练在隔离副本进行；线上恢复旧备份须单独核对升级后发生的撤权和撤销，避免恢复已经失效的权限。

## 三、租户接入页面与按凭证诊断

**绑定目录。** T03 的精确预览拟采用下述接口加必填 business_id、token_profile 过滤条件，仅允许已批准的目标。T09 在受信的租户目录准备后开放无精确过滤的分页查询。新增管理端只读绑定选项接口 `GET /admin/integration/binding-options`，支持现有管理目标和分页合同。宿主显式声明目标租户获准的业务/profile 对，Core 与受信 profile 的元组、当前有效业务目录及该入口的租户策略取交集。选择型入口也要显式批准目标域。使用受管业务标识与显示名，租户管理者只能列本域选项。登记 POST 使用同一提供方重新验证整个所选集合，目录和保存之间发生变化时拒绝，提示重新读取。历史服务详情展示登记快照；已登记绑定的调用仍受当前可信配置和授权约束。将“可新登记”与“停用现有绑定”作为两个明确的运维动作。平台需停用已登记范围时收回 grants 或停用服务；受信身份元组漂移后的原绑定直接拒绝。迁移预检提示为各租户配置选项，缺少配置时新登记拒绝，不根据历史服务或全局 profile 列表推断新登记资格。

**管理员的操作。** 沿用租户导航和 Ant Design。登记时选择获准业务与登录客户端，显示完整绑定、权限、有效期及宿主上限。详情分成接入配置、授权和凭证三部分，显示服务 ID、当前调用模式、受信绑定和准确的资源端点。示例使用宿主核准的外部 HTTPS 基址、服务密钥的环境变量名和用户业务 token 占位符。区分服务公开 ID、每把密钥的公开 ID 与用户登录 client_id。密钥只在首次成功响应短暂展示，关闭后清除，不出现在代码示例、持久浏览器存储或日志。授权编辑提供变更前后对照。轮换提供可选过渡期、旧证最终截止时间、撤销与未知写结果核对。现行参考默认有效期 30 天、重叠 1 小时，最大分别 90 天和 24 小时，UI 从宿主策略获取实际限制。

**诊断。** 服务鉴权成功后在进程内携带经验证的 service_id、credential_id 和调用方式。把当前服务级结构化请求日志扩展为按凭证关联的结果记录；仅成功验证的凭证可产生归属。对资源操作记录最后一次已认证调用、最后成功响应、接口、服务器时间及稳定结果类别。业务决策返回 200 deny 也说明旧证仍被使用；区分凭证有效、应用权限不足、用户 token 失效与业务 deny。持久化每把凭证的最近时间与按小时聚合的调用数，阶段二记录直接调用；阶段三接入令牌端点及资源端点后分别记录应用令牌签发和派生令牌使用。认证失败且无法核实来源时只记宿主级失败计数。只保存必要元数据，不写 subject、邮箱、请求体、鉴权头或令牌。公开请求关联 ID 支持排障，跨租户读诊断与读详情使用同一授权。

**查询合同。** 拟增 `GET /admin/integration/services/{id}/credentials/{credential_id}/usage?from=&to=`，由服务详情的 read 权限和相同的目标租户检查保护，只对属于该服务的凭证响应。采用 UTC 整点的左闭右开区间，默认最近 24 个完整小时，最大 30 天。返回公开凭证标识、last_authenticated_at、last_success_at、observed_through、completeness，以及按小时、调用方式、接口和结果分组的计数。最后时间可为空，仅在覆盖完整的时间窗口中将缺失桶解释为零；时间范围错误返回 400，无权进入管理目标沿用现行拒绝，在已授权目标内查不到对应服务或凭证返回 404。单个请求关联 ID 供宿主支持人员查脱敏日志，租户接口只返回聚合结果。

**展示与故障。** 建议小时统计保留 30 天，最后一次记录保留到凭证元数据清理；登记日期、截止日期和撤销时间来自权威凭证记录。异步聚合按有界队列写入，时间戳取较大值，按事件标识处理重复消费，失败标记观测区间不完整，呈现「暂无记录／统计延迟／数据不完整」及统计截至时间；仪表信息不参与鉴权。若宿主未提供可靠消费和完整性水位，只展示可确认的最后使用时间和「完整流量未知」。新旧密钥并排显示过渡期间的数据。到期前 7 天和 24 小时在管理台分级提示，已撤销和已停用项排除；阈值可随宿主收紧。管理员可据部署确认和观测决定提前退役，系统按硬截止自动失效。配置、权限与密钥写入原有的事务审计失败仍必须回滚。

## 四、标准 OAuth 应用令牌与企业认证

### 令牌交换与资源调用

由宿主独立启用应用授权服务器。例如外部 issuer 为 `https://idp.example.test/integration/oauth`，令牌地址为 `/integration/oauth/token`，API 资源标识为宿主配置的集成 API audience。为带路径 issuer 提供 RFC 8414 元数据地址 `/.well-known/oauth-authorization-server/integration/oauth`；带额外宿主前缀时从受信外部 issuer 按规范生成。元数据声明 issuer、token_endpoint、grant_types_supported=[client_credentials]、response_types_supported=[]，并列出实际 scopes_supported 和 token_endpoint_auth_methods_supported；开启私钥 JWT 时声明 token_endpoint_auth_signing_alg_values_supported。与用户 `/oidc/token`、管理登录、用户 discovery、JWKS 和客户自有路由在启动时查冲突。只开管理面、只开资源面、令牌签发与资源独立部署均须验证配置一致性。授权服务器不可用时停止签发，资源端仍按主库复核已签发的有效令牌。

1. 客户端是机密产品后端。公开 client_id 使用稳定的 service_id；用户登录的 OIDC client_id 仍属于用户 profile。令牌端点接收 form-urlencoded 的 `grant_type=client_credentials`，客户端采用它登记的认证方法。共享密钥模式为 HTTP Basic，用户名是 service_id，密码为该服务的一次性签发密钥；同时检查可定位的 credential_id、摘要及服务归属。禁止从请求参数切换租户。应用侧 scope 为第二节的名称，以空格分隔；请求超出已获准集合返回 invalid_scope。省略 scope 时仅请求 decisions.check；纯资料应用须显式请求资料权限。
2. 每个令牌只面向一个受信集成 audience。多业务服务的 token 内部保存签发时允许的“绑定 → 请求 scopes 与该绑定授权交集”，剔除空绑定。请求的每项 scope 至少落在一个绑定上；实际资源调用逐条匹配业务和 profile，禁止把两个绑定的权限拼成新组合。认证方法、绑定或 profile 漂移、服务停用和凭证撤销均由服务端执行。调用现有决策、v1 或 v2 资料 API 时，Authorization 头放应用 access token，JSON 中仍提供独立的用户业务 token。两个 token 的类型、主体、audience 和验证路径分别匹配。
3. 建议首版使用 256 位以上随机值的不透明应用令牌，独立前缀和摘要域。返回 `access_token, token_type=Bearer, expires_in, scope`，no-store，附 Pragma: no-cache，不签发 refresh token、ID token 或用户会话。参考 TTL 为 5 分钟，截止取 token TTL、实际认证凭证到期及已知退役截止的最早者；客户端可在到期前重取。令牌签发失败采用 OAuth 错误格式；无效 Basic 返回 401 invalid_client 并给对应认证挑战，非法 scope／grant／请求返回适用的 400 错误。OAuth 资源按 RFC 6750 返回 WWW-Authenticate：缺凭证返回 Bearer challenge，应用 token 无效返回 401 invalid_token，已认证应用权限不足返回 403 insufficient_scope。JSON 保留服务／用户的稳定业务码；正文用户 token 无效时返回 401 invalid_subject_token，产品引导用户重登录，只在应用 token 无效时重新换取一次应用令牌。[RFC 6750 §3](https://www.rfc-editor.org/rfc/rfc6750#section-3)[RFC 6749 §4.4](https://www.rfc-editor.org/rfc/rfc6749#section-4.4) · [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)
4. 持久记录 token 摘要、服务、租户、来源凭证或公钥/证书 ID、授权版本、签发时权限上限、audience、截止及可选证书指纹。按到期清理，记录无需保存原始 token。签发在事务内检查服务状态、授权版本及来源材料。资源端每次核对 token 有效期、当前服务和来源材料仍可用、当前权限限制及版本。授权变更推进版本，旧版应用 token 整体失效，重新交换后可继续其他获准操作；产品对该类 401 最多重新换取一次应用令牌，403 不自动扩大 scope。撤销旧密钥只使该密钥派生的令牌失效，停用服务使全部失效，撤销会话或角色按用户侧规则立即生效。token 存储不可用返回依赖故障。以上语义同样适用于多个 IDP 进程，禁止仅依靠 TTL 或本地缓存实现撤销。
5. 每个服务的资源调用模式显式为 direct、dual 或 oauth_only，存量初始 direct。管理员启用 dual 后让产品逐步切换，观察直接调用、签发及派生令牌流量，再确认切换 oauth_only。oauth_only 的共享密钥只在令牌端点用于客户端认证；资源请求遇到认证失败按已识别凭证种类终止，不尝试其他类型。变更模式要求 manage、版本与审计。紧急收回任何权限前后均执行同一授权判定；恢复 direct 须显式重新授权调用模式，禁止重新启用已撤销材料。direct 模式关闭令牌交换及派生 token 使用。认证策略通过 `PUT /admin/integration/services/{id}/authentication` 原子替换调用模式和允许的认证方法，携带 expected_version、request_id、原因和确认差异。策略版本独立于 grant_version；移除方法后其存量 token 即时失效，模式禁用 OAuth 时全部派生 token 立即拒绝。企业专用策略要求 oauth_only 并排除 client_secret_basic；切换前先登记可用的企业材料，切换后直连和共享密钥交换均拒绝。

### 企业客户端认证

| 方式 | 登记与运行合同 | 交付验证 |
|---|---|---|
| 私钥 JWT | 平台管理员配置算法白名单，租户登记公开 JWK 和 kid；拒收私钥字段。私钥由产品本地生成和保管。客户端提交 client_assertion 和 client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer；校验算法、已登记且有效的 kid、签名、iss/sub=应用 client_id、exp、iat 和 jti。aud 仅允许应用授权服务器在 RFC 8414 元数据公布的 issuer，按字符串精确比较，令牌端点 URL、多受众及用户 issuer 均拒绝。客户端按 RFC 10070 建议使用 typ=client-authentication+jwt；该断言与资源 access token 使用独立验证器。参考最大 assertion 有效期 2 分钟，宿主限定时钟偏差，事务性防重放跨实例共享，到期后回收。禁止由请求指向外部密钥地址。资源收到应用 token 后仍复核签发来源 kid。算法、外部 audience 及发现声明与宿主实际支持保持一致。 | 公钥登记、签发、重叠轮换、撤销、禁用、已用 assertion、错误受众或签名、跨租户同名 kid 和故障回滚，按认证方法覆盖。参考先对接 RS256；需要其他算法时按仓库签名策略分别测试并声明。[RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) · [RFC 10070 §3](https://www.rfc-editor.org/rfc/rfc10070#section-3) · [签名策略](post-quantum-signatures.md) |
| mTLS 客户端认证及证书绑定令牌 | 首版采用 PKI `tls_client_auth`，宿主管理可信 CA、有效期和撤销策略，令牌请求必须携带 client_id，先定位登记的服务，再核对受信证书链、已登记 SAN 约束和有效证书记录；缺失或不匹配直接拒绝。记录叶证书 SHA-256 指纹（x5t#S256）。受信 TLS 终止层向 Axum 注入已经验证的对端身份，外部提供的普通 HTTP 头不能作为证明。将令牌与签发时的证书指纹绑定，令牌端点与资源端点都须有同一可信传输能力；元数据声明 tls_client_certificate_bound_access_tokens，使用别名时公布 mtls_endpoint_aliases；资源请求实时验证证书和指纹。实际另设 mTLS 端点时在元数据公布对应别名及证书绑定能力。 | 通过真实 TLS 握手验证信任链、过期、轮换双证、旧证撤销、缺失或不匹配的证书。转发部署验证外部无法注入对端元数据。宿主不具备可信 TLS 证据或证书状态服务时不启用该方法。[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) |

企业材料纳入该服务的凭证列表、详情、轮换与撤销审计。新增登记输入带认证方法标识和公钥或证书元数据，服务端生成稳定的材料 ID，kid 按服务、方法唯一。公钥／证书管理只接受公共部分，禁止上传私钥。read 查看公开元数据及诊断，manage 登记材料并变更方法，rotate 仅在当前允许的方法内轮换。首次配置企业方法允许 manage 预登记材料，验证并切换策略后才用于签发。应用认证方法允许范围按服务登记。增加或切换认证方法须有 manage、版本检查、差异确认和审计；rotate 只更换既有方法的同类材料。材料显示公开指纹、状态、最后使用时间和过渡截止，重叠期间保留两个可区分的公开 ID。撤销、退役和停用通过统一的材料状态判断作用于已经签发的令牌。身份认证扩展继续由宿主注入，具体密钥和受信 TLS 终止属于部署责任。企业工作负载身份联合如需支持，应单独明确外部 issuer 及信任关系；本方案的企业验收以私钥 JWT 和 mTLS 为界。[OAuth 安全最佳实践](https://www.rfc-editor.org/rfc/rfc9700)

## 五、实施顺序、验证与发布

### 工作包

下表给出验收顺序，命令编号对应下一节。每个工作包需先交付可独立验证的行为，并更新涉及的公开请求、响应、错误和可选挂载合同；后继工作使用已通过验收的接口。前五项是可单独合入的现有偏差修复。

| 工作包 | 依赖 | 实施责任、文件与完成条件 | 验证 |
|---|---|---|---|
| T01 创建回执 | 无 | Core personal_tenant_onboarding、PG 同名模块及 axum/personal_tenant。给存储事务提供新建分支的限额／ID 分配入口。回执授权、去重与提交原子，达成 R1。 | G、A；PG 两连接和现有个人 HTTP 入口 |
| T02 注册策略 PATCH | 无 | axum/tenant_registration_settings、Core admin/registration_policy、PG access/onboarding；同步个人治理 OpenAPI 和 Web 差量提交。沿用已有管理锁，达成 R2。 | G、A、W、B；包括全量旧客户端 |
| T03 绑定详情 | 无 | web/management/client.ts 严格解析服务端 binding 元组，application-credentials.tsx 展示固定值；先提供按所填业务/profile 精确预览可信元组的管理查询（同一授权域，按第三节的目标约束解析），由服务登记和预览共用受信解析。无法确认的组合禁止提交，达成 R3；T09 在同一解析器上增加分页目录。 | W、B；平台／租户身份各查一次 |
| T04 产品返回 | 无 | app 的 EntryConfig、固定注册 fields 与路由装配、web/management/signup.tsx、报告产品和 V4 夹具。完成页在原标签返回正确产品，达成 R4。 | A、W、B；回环开发、生产 HTTPS 和无效配置 |
| T05 个人页分页 | 无 | web/management/personal.tsx、personal-tenants.tsx，沿用现有游标 API 和服务端限域资格。第 R5 行全部浏览器状态通过。 | W、B；构造超过默认 50 行或显式的小分页夹具跨两页 |
| T06 迁移测试纳入 CI | 无 | scripts/ci-quality/integration.py 与 scripts/test_ci_integration.py；使用该 runner 注入的一次性 PG，独立执行原库测试并核对退出码、具名结果及恰好 1 passed，达成 R6。 | M、C；模拟零匹配须使 runner 失败 |
| T07 授权与迁移 | T06 | Core integration_credentials、PG access/integration_credentials 和版本化 SQL；先加可信服务权限快照和 CAS，明确旧指纹；管理 HTTP/生成契约与新管理客户端支持新授权集。 | M、G、A、E；核对 v1／v2 true／false、旧重放、一次性密钥、并发及回滚 |
| T08 生效的用户与应用授权 | T07 | Core integration_decisions、authentication/oidc 及受信业务验证端口；app 注入用户验证器与授权来源，Axum integration_decisions、OpenAPI；产品 HTTP 示例与授权页请求所需 scope。新旧 API 均执行第二节。 | A、E；相同用户 token 在撤权提交前后连续请求；v1 完整报文、v2 精确字段、无 scope 和 scope 不足 |
| T08A 授权编辑 | T03、T08 | 在现有凭证页实现登记时按绑定授权及已登记服务的授权编辑，呈现实际增减权限、受影响凭证与扩权确认；读、管理、轮换三种操作者分别验收。 | W、A、B、E；同一密钥收回后重试、陈旧页面和多绑定纯资料服务 |
| T09 租户接入及登记页 | T08A | 宿主受信选项目录、integration_admin、client.ts、application-credentials.tsx。绑定可选且登记复验，展示可复制接入信息，登记确认时可复核受信元组及权限，支持受控轮换。 | W、A、B、E；跨租户切换、受限操作者、旧版登记、选项过期与未知写结果 |
| T10 凭证诊断与提醒 | T09 | Core 凭证验证结果携带凭证 ID，集成 HTTP 与宿主产生脱敏事件；PG 诊断存储与管理端只读接口、凭证详情、过渡期与到期提示。 | A、B、E；两个活跃凭证可分辨，依赖失败、延迟、乱序、重启和水位受限场景 |
| T11 OAuth 机密应用 | T10 | app 配置/路由/元数据、Core 应用令牌签发和在线验证、PG 令牌存储与能力检查、Axum form 和 Bearer 路径、HTTP 报告产品。实现第四节交换流程和模式迁移。 | A、E、C；标准客户端成功换取令牌，多进程撤销、跨用途拒绝、双模式迁移 |
| T12 私钥 JWT | T11 | Core 客户端认证端口，security 签名验证适配器、PG 公钥／jti 去重、app 组装、凭证页公钥管理。通过前述私钥 JWT 用例后开放该认证方法。 | A、E、C；正常企业客户端、公钥轮换、两进程重复 assertion |
| T13 mTLS | T11 | 宿主可信 TLS 终止、security 证书身份适配、Axum 请求证据、PG 材料／指纹、元数据和管理页。使用真实 TLS 端到端验证后开启。 | A、E、C；真实握手、证书绑定资源调用和撤销 |
| T14 集成交付 | T01、T02、T04、T05、T12、T13 | 串起上游独立报告产品、V4 升级、治理和运维交接；形成可回溯的候选构建、输入版本及逐场景结果。真实产品用自己的 API 部署另行签收。 | M、G、W、A、B、E、C、F |

T01 至 T06 的业务可独立验证；T02/T04 的 OpenAPI 及 T02–T05 的浏览器总入口须由一人串行集成。T12 与 T13 的认证适配及专用测试可以并行，客户端注册数据结构、迁移编号、元数据、Axum 装配、同一 CI 文件及共享 UI 串行编辑。阶段一在 T07、T08、T08A 一起通过后放行。T07 可以先合入并在隔离环境迁移，但生产新授权写入和新格式登记默认关闭。须确认所有资源实例的新旧 API 都执行新策略、旧程序已隔离，才开放管理写入与 UI。用户 scope 签发和客户端授权申请可提前独立发布；应用授权服务器与其独立 issuer 到 T11 再启用。新增能力由宿主显式启用，库级接口先行，参考宿主随后接线。

### 验证命令与证据

从仓库根执行。G、M 使用显式 `EMBEDDED_IDP_TEST_PG_CONNECTION_URI` 指向一次性 PostgreSQL 18；绝对禁止指向体验或业务库。B、E、C 由现有脚本在指定容器申请独立库。Web 依赖和浏览器按仓库现有 CI 的锁文件安装。结果目录用空的临时目录；本机放在 `/Volumes/Workspace/tmp`，CI 使用 RUNNER_TEMP。先运行 W 构建 Web，再运行 B/E 使用的 Rust 参考宿主，避免拿到旧的嵌入静态资源。

| 编号 | 命令与检查条件 |
|---|---|
| M | `cargo test --locked -p embedded-idp-storage-postgres --lib access::integration_credentials::tests::upgrade_existing_decision_services_preserves_credentials_without_user_info_access -- --ignored --exact`；必须出现具名测试和 1 passed。v3 后用独立兼容断言钉住 v1→v2，再运行 v1/v2→最新目标的真实 CLI 升级用例。 |
| G | `cargo test --locked -p embedded-idp-storage-postgres --test live_platform_account_governance --test live_integration_credentials -- --ignored --test-threads=1`，另运行 `cargo test --locked -p embedded-idp-storage-postgres --test live_access_admin integration_credentials:: -- --ignored --test-threads=1` 与 `cargo test --locked -p embedded-idp-core`。核对新增案例名称、事务状态与失败分支。 |
| A | `bash scripts/check_api_contracts.sh`、`cargo test --locked -p embedded-idp-axum --features openapi` 和 `cargo test --locked -p embedded-idp-app --bin embedded-idp-app`。验证生成物、错误形状、旧路由、开关组合和新增路由冲突，扩展 route inventory 与发布文档。 |
| W | `pnpm --dir web test`、`pnpm --dir web build`、`pnpm --dir web test:embedded-bundle`。单测覆盖输入归一化、空值、投影与状态恢复，浏览器验证真实 UI。 |
| B | `cargo build --locked -p embedded-idp-app`、`cargo build --locked -p embedded-idp-storage-postgres --example bootstrap_local_postgres` 后执行 `python3 -B scripts/run_v4_experience.py --pg-container pg --legacy-example --browser-check scripts/n2-ci/node_modules/playwright/index.mjs --result "$RESULTS/v4.json"`。扩展 REQUIRED_CHECKS，检查 R1–R5 及凭证授权与切换的具名结果。 |
| E | `node --test examples/http-report-product/client.test.mjs`、`python3 -B scripts/run_integration_decisions_e2e.py --pg-container pg --output "$RESULTS/report"`。正式发布 lane 同时传 `--previous-host "$V7_APP"`，用现有 CI 方法生成 V7 二进制。保存 E01–E11 和本方案新增验收的具名结果；同一业务报告继续观察 403→200→403。 |
| C | `python3 -B scripts/test_ci_integration.py`、`bash scripts/run_ci_integration.sh --pg-container pg --output-dir "$RESULTS/pg" --multi-tenant-playwright scripts/n2-ci/node_modules/playwright/index.mjs`。检查独立库测试结果、既有 target 清单和清理回执。CI 在启用企业认证阶段增加本地测试 CA/证书夹具，禁止使用真实客户材料。 |
| F | `cargo fmt --all -- --check`、`cargo check --workspace --all-targets --locked`、`cargo test --workspace --locked`、`python3 -B scripts/run_ci_e2e.py --pg-container pg --playwright scripts/n2-ci/node_modules/playwright/index.mjs --output "$RESULTS/critical"`。全量检查在集成候选运行。 |

### 交叉验收矩阵

| 编号 | 必须用同一组输入观察到的结果 | 归属 |
|---|---|---|
| X01 | 产品 A 普通成员可用同一账号主动创建 B；A 关闭个人自助时在产品继续登录；独立创建、在途注册、原 owner 失权、分页及安全返回分别通过 R1、R2、R4、R5 | T01–T05，G/B |
| X02 | 先验历史密钥与摘要，再连续升级两次；存量 read_user_info=false 没有资料权限、true 的每条绑定无额外业务范围。去重请求返回已签发的公开标识，故障中断无半迁移 | T06、T07，M/G/E |
| X03 | 同一服务绑定 A/业务甲与 A/业务乙，甲只准姓名、乙只准邮箱；含两个用户 scope 也不能在甲读邮箱。在 B 的同名业务、跨 profile 或交换服务/用户令牌同样拒绝 | T07、T08，A/E |
| X04 | 只给基本资料，回包无邮箱及角色；缺用户授权不能借应用授权补齐；v1 少一组即整包拒绝。客户端可申请但用户拒绝且无既有授权时不签发相应 scope；恢复完整资格时 v1 形状与旧合同一致 | T08，A/E |
| X05 | 同一 key、同一有效用户 token，管理员收回邮箱，下一次 v1、v2 读邮箱拒绝；读姓名仍可用。随后撤销用户角色，下一次决策拒绝、角色列表也移除；无跨请求放行缓存 | T07、T08、T08A，G/E |
| X06 | 只读、仅轮换、跨域管理员、陈旧版本、请求回执重放和停用终态逐一覆验；确认扩权有可追溯差异，失败不签发密钥或写入部分权限 | T07、T08A，G/B |
| X07 | 登记提交前显示业务、profile、client、issuer 和 audience，保存后核对相同绑定；管理台以可选绑定完成接入并获得一条可运行的脱敏示例；换租户或更改配置后旧选项不可登记。轮换后新旧证分别产生计数，deny 也显示使用；迟到或丢失观测显示不完整，密钥与用户资料不入日志 | T03、T09、T10，B/E |
| X08 | 直接密钥与 OAuth 令牌并存迁移；旧密钥撤销只影响旧密钥链；同服务新密钥仍可用。收权、停用、轮换到期、grant_version 变更在未到期 token、两进程及重启后都按新状态判断 | T10、T11，G/E |
| X09 | OAuth 服务令牌单独传入不能读取任何用户资料或进行用户决策；授权服务器发现与实际挂载、Bearer challenge、客户端身份、证书绑定一致；移除认证方法或退回 direct 后旧令牌马上拒绝，普通 OIDC 用户流程保持可用 | T11–T13，A/E |
| X10 | 私钥和证书各自完成登记、正向调用、轮换和旧材料撤销；参考宿主缺可信条件时启动或启用失败。独立 HTTP 产品无数据库或 IDP Rust 库依赖 | T12–T14，E/C/F |

### 上线、回滚与复核结论

1. **偏差修复**先交付 R1–R6，以迁移前后同一账号及真实产品上下文验收。R3 可先显示后端已返回的字段。
2. **授权切换**分成客户端准备、迁移预检、暂停旧写入者、备份／隔离恢复演练、显式升级、统一切流和 E2E 验收。上线前盘点现行用户授权来源、调用场景和只支持完整 v1 正文的消费方。复核服务、凭证、绑定、审计、摘要和跨租户数据不变式。记录旧程序拒绝新布局或证明部署互斥。
3. **接入与诊断**具备可信绑定目录后开放登记；部署记录使用的采集适配器和延迟上限。在可见统计标为未知的窗口，不根据零观测自动撤证。独立诊断和 OAuth 存储使用各自可选的能力版本、迁移锁与签名验证。宿主启用了能力但数据库未准备时，启动失败并给出对应的显式准备指引。
4. **OAuth 和企业认证**按服务逐步启用。元数据、签发拓扑、时间同步、撤销读路径、TLS 终止和企业公钥运维均用真实预发布配置验收。阶段三的回退先关闭新签发／相应认证方法并终止其令牌使用，再按服务确认切换；只有仍获准的既有模式能够承接流量。禁止回退绕开已发生的撤权。
5. **设计双检**覆盖六项历史问题和四条执行路径：直连凭证＋传统业务 token、直连凭证＋具 scope 的用户 token、共享密钥换取的应用 token、企业认证换取的应用 token。每条路径都回答了谁是应用、谁是用户、权限从哪里来、撤销何时生效、故障如何呈现。CI 与示例产品的通过证明上游合同；首个真实产品仍需自己的构建、登录授权、网络边界、密钥交接和撤权结果。本文件完成的是设计复核，X01–X10 的运行结果随各工作包交付。

**2026-12-09 设计复核时的基线。** 当前工作区的 Web 单测 241 项通过，API 合同检查通过（其中 OpenAPI 验证 25 项），独立报告产品客户端单测通过。R6 指定的历史凭证升级用例在一次性 PostgreSQL 18 数据库中两次具名运行，均为 1 passed。账号治理 PG 套件首次 17/18，首次运行只留存了汇总，失败用例及原因尚未确定；在另两个独立数据库中分别单跑、按原顺序与迁移用例串跑，均为 18/18。验收 G、C 应保留首次失败的具名输出和脱敏错误信息，不以重跑覆盖。已校验本文的相对链接、现有资源路由、示例 JSON 和工作包依赖；新增能力的浏览器、迁移、跨进程和真实 TLS 场景仍须在相应实施阶段执行。

## 参考宿主配置与接入

固定产品入口通过 `business_entries[].signup_return_url` 开启托管注册完成页。部署者填写完整产品登录 URL，例如 `https://reports.example.test/sign-in`。配置 `registration_enabled` 即可保留纯 API 注册入口。将各存量托管入口所需的返回地址加入对应部署配置后再切换。

`runtime.integration_decisions.binding_options` 登记允许新建服务的租户、业务和令牌 profile 三元组，管理台用它构建绑定选项。例如 `{"tenant_id":"reports","business_id":"reports","token_profile":"reports-web"}`。精确预览和保存共用同一目录，保存还核对预览确认的登录客户端、签发方与受众。存量没有目录的宿主保留原 API 的登记合同，管理台的新登记流程需要先配置目录。

启用 `enforce_user_grants` 需要同时启用资源路由并显式配置绑定目录。参考宿主使用部署者登记的预授权，每条 `user_preauthorizations` 记录包含 tenant_id、account_id、token_profile 和 scopes。允许的个人资料范围为 profile、email、integration.entitlements。对应用户令牌仍须经产品的授权码流程签发并实际包含所需 scope。配置预授权前，宿主应确认授权人的主体、所属租户及其已获准范围。全部资源实例使用一致配置启动后，才向租户管理员开放写入流量。配置移除从所有资源实例切换完成时生效，服务权限收回则在 PostgreSQL 提交后对下一次调用生效。

设置 `usage_enabled: true` 后执行既有 `integration-decisions-init --config <path>`。诊断记录按小时聚合，支持密钥直连、应用令牌交换和 OAuth 资源调用。参考宿主使用有界内存队列采集，页面标明完整流量未知。每把材料的最近认证调用和最近成功响应独立保留。管理接口的诊断窗口采用 Unix 秒，以 UTC 整点为边界。

启用 OAuth 时在同一集成配置中提供 `oauth.issuer` 和 `oauth.audience`，再运行同一显式准备命令，初始化可选能力。参考宿主按 issuer 路径挂载令牌端点及 RFC 8414 元数据。例如 issuer `https://idp.example.test/integration/oauth` 对应令牌端点 `/integration/oauth/token` 和发现路由 `/.well-known/oauth-authorization-server/integration/oauth`。新服务初始为直连。开启 OAuth 双模式后，报告示例后端可通过 `REPORT_TOKEN_ENDPOINT` 及 `REPORT_CLIENT_ID` 使用令牌交换。资源调用仍需传递当前登录用户的业务令牌。

- `oauth.private_key_jwt: true` 开启 RS256 客户端断言。应用保管私钥并向管理台登记公开 RSA JWK，模数须为 3072 至 8192 位，与宿主签名密钥策略一致；更短的密钥在登记时以 `invalid_request` 拒绝。令牌请求的 client_assertion_type 为 `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`，断言 aud 为上面的 issuer。应用账号、kid、有效期和 jti 由服务器校验。两个宿主实例共享断言去重状态。
- `oauth.mtls` 配置独立 TLS 监听。字段为 external_origin、bind_addr、certificate_der_file、key_der_file、client_ca_der_file，以及按部署启用的 client_crl_der_file。元数据用 mtls_endpoint_aliases 发布独立证书端点，标准端点继续服务共享密钥和私钥 JWT。参考宿主采用单个 DER 服务证书、DER 私钥和客户端 CA，检查客户端链以及 DNS SAN。登记时提交叶证书指纹的十六进制字符串及精确 DNS SAN。TLS 终止层从已验证对端生成请求证据，产品访问证书绑定令牌的资源端点必须继续使用同一证书。当企业证书由外部 CA 签发时，部署方将该 CA 的信任链、CRL 更新与证书退役纳入运行管理。

切换到企业认证前，先登记至少一份有效材料。切换操作需要管理权限、版本号和显式确认。一旦启用企业认证，该服务将以仅 OAuth 模式调用，原共享凭证无法继续直连或交换令牌。公钥或证书轮换通过新材料和旧材料截止时间控制；撤销后，来源为该材料的应用令牌立即失效。
