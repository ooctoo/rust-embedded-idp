# 产品后端联合鉴权与服务凭证详细设计

[English](integration-decisions-design.md) | [简体中文](integration-decisions-design.zh-CN.md)

设计基线为 [PR #27](https://github.com/ooctoo/rust-embedded-idp/pull/27) 的 `ec132cfd6abca50e7e281bb074ddf5c0dca2c09a`。本文定义 v1 契约。上游参考宿主和独立报告示例已通过 E01–E11，真实产品单独验收。[实施计划](integration-decisions-implementation-plan.md) · [上游端到端记录](design/integration-decisions/e2e-execution.json)

后续修订与分阶段验收见[租户应用接入、凭证授权与账号中心修订方案](tenant-application-access-design-and-plan.md)。

## 1. 目标与现有边界

产品继续使用托管登录或 OIDC 获取用户业务 access token。读取报告时，产品后端带自己的受限服务凭证，将同一用户 token 和实例操作交给 IDP。一次 HTTP 往返完成服务身份、用户有效会话、服务可查询范围和当前实例授权四项检查。产品继续拥有报告数据、租户隔离和最终 HTTP 响应。管理侧沿用成员、角色和授撤权流程。

| 已有入口或实现 | 在本设计中的作用 |
|---|---|
| [报告详情与列表](../examples/tenant-host/src/reports.rs) | 现有进程内实现提供对照。列表先取本租户候选 ID，再逐项鉴权和读取获准报告。 |
| [业务会话](../crates/embedded-idp-core/src/access/authentication.rs) | `validate_token` 及 `locked_token_session` 复用当前入口的签名验证、用途、client、租户、账号、会话和适用的设备绑定检查。 |
| [JWT 适配器](../crates/embedded-idp-security/src/jwt.rs) | 参考实现按配置校验 issuer、audience 和 token 用途。`ValidatedAccessToken` 有 client、没有 audience；`AccessActor` 只有租户、用户和会话。 |
| [Core 授权](../crates/embedded-idp-core/src/access/service.rs)与[批量查询](../crates/embedded-idp-core/src/access/query.rs) | 复用 `AuthorizationService::check_many` 的当前有效授权和逐项顺序。已有批量上限为 100。业务管理员、类型级与实例级授权继续服从 Core。 |
| [管理诊断](../crates/embedded-idp-axum/src/access_diagnostic.rs)及[现有路由](api/route-inventory.md) | 管理诊断接受管理员指定的 subject；OIDC introspection 描述 token 状态。二者均保留原契约。 |

## 2. 服务登记、受信入口与管理权限

每个服务有稳定的 `service_id`、名称、一个目标租户和一组显式绑定。每条绑定是 `(business_id, token_profile)`；组合逐条匹配，不能把两列展开成任意组合。单域目标固定为 `0`；启用租户时首版报告业务使用真实租户，不允许平台管理域凭证下探所有租户。业务标识使用现有普通业务 ID 校验，排除保留的 `idp` 域。同一产品跨租户部署时分别登记凭证。首版绑定登记后固定；需要扩大或变更范围时新建服务、切换并停用旧服务，避免旧凭证静默扩权。

`token_profile` 是参考宿主从**实际业务入口**组装的稳定名字，每个名字精确绑定一个业务 client、issuer、预期 access-token audience 和相应的验证器/会话服务。例如 `reports-web` 可以对应 OIDC 客户端 `report-web` 和宿主配置的 audience `embedded-api`。登记及详情显示这组有效约束；服务记录保存其预期身份元组。宿主配置若改变其含义，旧绑定必须失配并拒绝，直到重新登记。嵌入方可注入其他 token 格式的等价验证器。只接受能保证该 audience、client、业务用途及实时会话校验的入口；需要额外逐请求持有证明或有未实现委托限制的入口不得注册为普通 Bearer profile。首个报告入口须验证真实登录获得的 access token 与该 profile 相容。

产品在服务器配置中选择 profile 和业务；用户浏览器只有用户 token。服务凭证默认只可询问决策；显式启用 `read_user_info` 可读取当前用户资料。服务凭证不能登录管理端、代用户换 token、指定任意 subject 或修改权限。服务的凭证、业务用户 token、管理员 token 使用独立校验路径。

管理路由复用已有管理身份和目标域解析。Core 对每次操作检查目标租户及操作权限。首版参考宿主允许现有 IDP 系统管理员在其合法管理目标操作，租户安全管理员仅在其合法目标租户操作。普通业务管理员无登记或轮换权。管理动作区分 `read`、`manage`（登记、签发、撤销、停用）与 `rotate`（限定时间的轮换及提前退役该次轮换旧证）；管理宿主可在既有受信管理授权边界内进一步收窄。运维身份需取得相应显式授权；首版无需新建“运维”内置角色。若无可授予的独立运维权限，由现有有权管理员执行。只读权限永远只返回元数据。

## 3. 决策 HTTP 契约

`POST /integration/v1/decisions`，独立挂载一次，外层前缀由宿主选择。生产使用 TLS；产品从服务器配置取固定目的地址。同一调用里，`Authorization: Bearer <service-credential>` 只承载服务凭证，`subject_token` 只承载用户业务 access token。不接受 query、Cookie、subject/actor/tenant 覆盖头或第二种认证方式。响应统一 `Cache-Control: no-store`。

```json
{
  "business_id": "reports",
  "token_profile": "reports-web",
  "subject_token": "<user-access-token>",
  "checks": [
    {"resource_type": "report", "action": "read", "resource_id": "sample-report"},
    {"resource_type": "report", "action": "read", "resource_id": "other-report"}
  ]
}
```

合法查询返回 `200`。`tenant_id` 来自已核验的用户会话且匹配服务租户。`results` 与输入等长、同序；`index` 从 0 连续递增，即使输入重复也保留各自的位置。产品校验租户、业务、长度、序号与枚举后才消费结果；缺项、重排或未知值按依赖故障处理。列表中每个结果只适用于该次请求对应的候选实例。

```json
{
  "tenant_id": "tenant-a",
  "business_id": "reports",
  "results": [{"index": 0, "decision": "allow"}, {"index": 1, "decision": "deny"}]
}
```

每批 1–100 项、一个业务、一个 profile、一个 token；每项必填非空实例 ID，以 Core 的业务、资源类型、动作、实例标识规则校验。产品仍可通过既有的类型级授权读取具体实例。整包含非法项则 `400`，不返回部分决策。首版 JSON 上限 128 KiB，用户 token 上限 16 KiB，超限分别返回 `413` 或 `400`；JSON 拒绝未知字段，错误不回显输入。

| HTTP / 稳定错误码 | 触发条件 | 产品处理 |
|---|---|---|
| `200` / `deny` | 查询范围合法，当前用户对指定实例没有有效授权 | 详情 `403`；列表不返回该项 |
| `401 invalid_service_credential` | 缺失、未知、过期、撤销、退役的凭证或服务已停用 | 后端接入故障，产品返回 `503` 并通知运维；不触发用户重登录 |
| `403 service_scope_denied` | 服务身份有效，但请求的业务/profile 未登记，或已验证的用户租户与服务租户不符 | 产品返回 `403`，记录接入范围错误，不向浏览器披露范围 |
| `401 invalid_subject_token` | 在已登记 profile 下，用户 token 无效、过期、用途/client/audience 不符，或会话已失效 | 产品返回 `401`，按原用户登录流程处理 |
| `400 invalid_request` / `413 request_too_large` | 请求结构、批量或体积不合规 | 修复后端请求；不把协议失败当作授权结果 |
| `503 decision_unavailable` | 凭证存储、认证、授权依赖不可用，无法判定或有效决策数量异常 | 产品 `503`，超时、连接失败和协议不完整同样处理 |

错误正文固定为 `{"error":"…"}`。Axum 负责传输校验和大小限制；合规报文由 Core 先验服务、再验登记范围、再验用户，最后查授权。任一依赖错误终止整批。产品只把正常 `allow` 作为读取依据；详情的 `404` 仅在已允许且本租户业务库确无报告时返回。

### 查询当前用户

租户应用的后端将服务凭证放在 `Authorization: Bearer` 请求头中，调用 `POST /integration/v1/userinfo`。JSON 请求体只需 `business_id`、`token_profile` 和 `subject_token`，与决策接口采用相同的业务入口绑定。当前用户由 IDP 验证用户业务 token 决定。租户在「应用凭证」登记服务时显式选择 `read_user_info`；已有服务和仅需决策的新服务默认关闭。细粒度模式另提供 `POST /integration/v2/userinfo`（额外必填 `fields` 数组，见 [OpenAPI 合同](api/integration-decisions-openapi.json)）。

成功响应含 `tenant_id`、`business_id`、`account_id`、`email`、`display_name` 和 `roles`。角色按当前用户在本业务的实际绑定列出，每项保留角色 ID、名称、类型或实例作用域，以及该范围内的权限。例如，绑定在报告 A 上的读取权限仅适用于报告 A。产品后端执行具体资源操作时继续调用决策接口。接口不会返回其他用户的角色、成员目录或服务密钥；获取资料和修改账号是独立权限边界。

## 4. 判定时序与数据一致性

1. IDP 根据凭证公开 ID 定位候选记录并验证 secret。用服务端时间读取已提交的凭证及服务状态，计算到期/重叠截止；服务全部凭证共享同一停用门槛。
2. 在服务绑定中查找准确的业务/profile 组合。将原始用户 token 交给宿主绑定的业务入口，复用其受信验证器和实时会话路径。成功后从该路径取得 actor；client/audience 保证来自成功验证的绑定上下文。请求中的名字不能替代受信结果。无需给所有既有 `AccessActor` 增加字段，也无需把 JWT 当作通用宿主格式。
3. 比对服务租户与 actor 租户，以该 actor 的 subject、租户和已核准业务构造一批 `AccessQuery`。调用一次 `check_many`；不在产品或 HTTP handler 重写角色、业务管理员或实例范围算法。依赖使用主库或具备等价提交可见性的读取路径。
4. **即时生效边界**为变更提交成功后才开始的新请求。服务、凭证、会话和授权均重新检查；禁止跨请求缓存放行或使用滞后副本。提交前已开始的请求可能按其读取顺序完成；一次 HTTP 往返并不承诺跨 IDP 与产品数据的分布式事务。产品每次报告读取重新鉴权，包括上一请求已获准的同一报告；用户专属响应禁止共享缓存。

对于多租户列表，产品先用其可信后端配置/请求上下文缩小本租户的候选集，最多 100 个 ID；用同一批决策过滤，再按 `(已核准 tenant_id, report_id)` 读详情。一批全部拒绝可以得到空页。若产品尚未建立可信租户，首个产品用服务登记的固定租户，决策响应仍须匹配；不能用浏览器提交的租户或未验证 JWT 内容选库。业务分页继续由产品控制。

## 5. 管理 API 与凭证生命周期

管理根为 `/admin/integration/services`，使用管理 Bearer 和既有管理目标上下文。以下路径相对此根；返回时间均为服务端 Unix 秒。所有写操作带调用方生成的 `request_id`（UUID）；同一目标内相同 ID 只执行一次。GET 列表沿用仓库游标分页格式，详情包含服务状态、绑定、凭证列表（公开 ID、状态、签发/到期/重叠截止/撤销时间），不返回摘要、明文或用户 token。

| 方法与路径 | 输入、成功结果 | 约束 |
|---|---|---|
| `POST /` | 名称、绑定列表、首证有效期；`201` 返回服务元数据、credential ID 和一次性明文 | 服务、绑定、首证和审计同一事务提交 |
| `GET /`、`GET /{id}` | `200` 目标域列表、详情 | 空域返回空列表；跨域单项按既有管理可见性规则处理 |
| `POST /{id}/credentials` | 有效期；`201` 一次性新证 | 仅在服务有效且已无可用凭证时补发；其他情况使用轮换 |
| `POST /{id}/credentials/{old}/rotate` | 新证有效期和 `overlap_seconds`；`201` 新证与旧证最终截止 | 同一事务激活新证，并将旧证限期退役；不能延长旧证原有效期 |
| `POST /{id}/credentials/{kid}/revoke` | `200` 返回该证终态 | manage 可撤销任一证；rotate 仅可提前结束正在重叠的旧证 |
| `POST /{id}/disable` | `200` 返回停用服务 | 对所有凭证立即生效；v1 停用为终态，重新接入使用新服务 |

登记请求示例（示例值均为非秘密占位数据）：

```json
{
  "request_id": "32cb9747-82de-455f-9344-d00a52b10f30",
  "name": "报告产品后端",
  "bindings": [{"business_id": "reports", "token_profile": "reports-web"}],
  "ttl_seconds": 2592000
}
```

目标租户由受信管理上下文和已获准的目标选择解析。首次签发响应至少含 `service_id`、`credential_id`、`credential_secret`（可直接作为服务 Bearer 的完整值）和 `expires_at_unix_secs`。轮换的写入请求使用 `request_id`、`ttl_seconds`、`overlap_seconds`；成功响应另含 `old_credential_id` 与 `old_valid_until_unix_secs`。撤销和停用仅需 `request_id`。元数据区分服务 `active/disabled` 和单证 `current/retiring/expired/revoked/retired`；若服务停用，所有单证的 `usable` 均为 false。读取权限不足返回 `403`，未认证管理身份返回 `401`，合法目标域无该记录返回 `404`，输入或策略范围无效返回 `400`，状态冲突返回 `409`，依赖故障返回 `503`。管理响应同样使用 `no-store`。

参考宿主策略选值为有效期默认 30 天、最多 90 天；重叠默认 1 小时、最多 24 小时，可传 0 立即切换。宿主可通过类型化策略收紧，超过策略上限拒绝，所有截止取服务端时间。`now >= deadline` 即不可用。每服务最多一个当前证和一个重叠旧证；重叠中再次轮换返回 `409 rotation_in_progress`。到期按时间计算，无需定时任务才能失效。服务停用优先于单证一切状态。

凭证采用可定位的公开 ID 与至少 256 位密码学随机 secret，传输串包含专用版本前缀。Core 注入生成和哈希/验证端口，参考实现复用现有带计算预算的 secret codec。公开 ID 可见；只持久化验证摘要。明文仅在成功提交后的首次签发响应出现。显示方不把响应持久化进浏览器；产品从服务器侧秘密存储加载。日志、审计、链路追踪、代理请求体及错误记录均不得包含服务密钥、用户 token、摘要或原始鉴权头。

**失败与并发。** 生命周期写操作按服务行串行化，复核旧证与租户，写入状态、审计、去重记录后统一提交。登记由 `(目标租户, request_id)` 唯一约束仲裁；去重记录绑定操作、目标、规范化参数和管理主体。重复非签发操作可返回已有非秘密结果；签发类若已成功，重放仅返回 `409 secret_already_issued` 和可查询的公开 ID，不能再次取回明文。相同键被用于不同操作/参数/主体返回 `409 request_conflict`，不泄露其他主体数据。响应丢失时，管理员先查询状态；新证丢失则撤销，必要时结束旧证重叠后补发，安排后端切换。事务失败全回滚，旧证不提早失效；所有失败均不能产生第二个未登记 secret。重复撤销/停用返回已有终态。管理授权每次重验，包括重放。

## 6. 存储、挂载与可观测性

PostgreSQL 独立能力版本为 `integration_decisions_v2`。对现有 v1 布局执行 `integration-decisions-init`，以默认关闭资料读取的方式升级并保留服务与凭证。在 IDP schema 内用独立版本记录显式准备，产品 V4 的存量升级演练从 `tenant_v7` 出发，同时校验联合鉴权能力布局和凭证数据。本轮发布口径见[V4 委派与治理实施方案](platform-account-tenant-governance-plan.md)。服务表保存租户、状态、名称和时间；绑定表按服务、业务、profile 唯一，保存受信身份元组；凭证表使用全局唯一公开 ID、服务外键、验证摘要、签发/到期/退役/撤销时间。去重记录保存非秘密结果引用，管理审计记录 actor、目标租户、动作、服务及凭证公开 ID、时间和结果。去重键保留到对应服务生命周期结束，v1 不开放物理删除。列表查询按租户索引；所有按 ID 的管理操作同样带租户条件。

宿主通过显式配置启用服务管理面和决策面，各自独立挂载；默认关闭。已有 base schema、路由前缀、OIDC 客户端、签名/设备算法和数据库权限模型继续使用。准备命令检查版本、表结构和对象冲突，失败回滚；开启但未准备好时启动失败并给出修复命令，不能自动建表或放行。回退顺序是先停止接入流量、关闭新挂载，再回退应用；保留记录供恢复与审计。原有嵌入模式依然可用，已切换的报告产品在决策面不可用时返回 `503`。

管理写入审计与同一事务绑定。决策侧记录请求关联 ID、可安全披露的服务公开 ID、结果分类、批量大小和耗时；协议或依赖错误可与产品日志关联。只读运维诊断通过服务详情和上述分类完成。产品首次交付、故障注入及凭证轮换的通过条件以[验收矩阵](integration-decisions-implementation-plan.md#报告产品端到端验收)为准。
