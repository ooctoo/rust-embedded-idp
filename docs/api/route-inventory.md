# 当前 HTTP 路由清单（A03 第二批基线）

核对范围：修订4技术设计 §6、实施方案 §4.4；Axum crate 的公开 router、reference app 的条件装配、no-tenant-host 示例。路径均为模块/应用内路径。Axum crate 导出的 router 不添加外层前缀；嵌入方负责 mount/nest 和反向代理前缀。`RouteMountPlan`用于生成外部路径，不会自动改写已返回 router。Reference app 直接装配时采用下表实际路径；管理 API 可按配置前缀 nest，管理 UI 使用独立配置前缀。

这是路由清单，不是 OpenAPI/schema 全集。响应常见为 JSON；流式、静态字节和重定向另行标明。状态码列为源码可观察的主要结果，不穷举所有 service error、extractor rejection、method-not-allowed 和中间件错误。JSON body 的字段/schema 尚未完整盘点。

## 装配与条件

| Router / 所有者 | 装配条件与组合 | 源码 |
| --- | --- | --- |
| `embedded-idp-axum::router` | 合并 public、subject、token、client-authenticated、admin API；是通用组合 router，不包含 tenant 专用 router、management auth、browser session、scan router 或静态 UI | [`lib.rs`](../../crates/embedded-idp-axum/src/lib.rs) |
| 按认证用途导出的 `public_router`、`subject_router`、`token_router`、`client_authenticated_router`、`admin_router` | 嵌入方可单独装配；其边界由函数名/服务认证逻辑表达，不自动套参考宿主的管理认证 | [`lib.rs`](../../crates/embedded-idp-axum/src/lib.rs) |
| 租户路由族 | 由宿主显式 merge。LegacyReference 配置 `reference_business` 时装配完整业务协议；v1 `business_entries` 按入口前缀装配普通认证/refresh/logout/self-roles、可选browser及显式注册，不暴露OIDC/device/scan。`Enabled` tenancy 还受各 service / `TenancyMode` 策略约束 | [`bootstrap.rs`](../../crates/embedded-idp-app/src/bootstrap.rs) |
| Management auth/API | Reference app 根据管理配置装配；API 在 auth middleware 下。启用 tenancy 且策略为 `ChooseAfterAuthentication` 时才加租户选择三路由。管理 API 可嵌套至配置 `mount_prefix` | [`management_auth.rs`](../../crates/embedded-idp-axum/src/management_auth.rs), [`bootstrap.rs`](../../crates/embedded-idp-app/src/bootstrap.rs) |
| Management UI | 有 UI base path 且编译嵌入资源时装配；独立前缀，根页、带斜杠页、重定向和带hash的资产路径 | [`admin_ui.rs`](../../crates/embedded-idp-app/src/admin_ui.rs), [`build.rs`](../../crates/embedded-idp-app/build.rs) |
| Scan login | Reference app 设置 scan_login 时才 nest browser、UI、device 三组路由；service/host context 缺失不挂载 | [`bootstrap.rs`](../../crates/embedded-idp-app/src/bootstrap.rs), [`device_scan_login.rs`](../../crates/embedded-idp-axum/src/device_scan_login.rs), [`scan_ui.rs`](../../crates/embedded-idp-app/src/scan_ui.rs) |
| Health | Reference app always；no-tenant-host 自行提供 `/healthz` | [`bootstrap.rs`](../../crates/embedded-idp-app/src/bootstrap.rs), [example main.rs](../../examples/no-tenant-host/src/main.rs) |

## Axum core router

公共路径的 body limit 由 `AUTH_DEVICE_BODY_LIMIT_BYTES`（16 KiB）设定；subject/token子router也使用该上限；旧单域client-authenticated router未设置该layer，Form沿Axum默认限制及宿主层配置。受限请求超限由 Axum 以 413 拒绝。Json/Form extractor 按 handler 声明工作；以响应投影为准，不能据此认定已有完整 schema。

| 方法与路径 | 用途 / 凭证 | Body / 主要状态 | 来源 |
| --- | --- | --- | --- |
| POST `/auth/register` | 注册；公开，registration service/policy 可拒绝 | JSON；202/服务错误 | [`lib.rs`](../../crates/embedded-idp-axum/src/lib.rs) |
| POST `/auth/verify-email` | 邮箱验证；公开 | JSON；200/验证错误 | 同上 |
| POST `/auth/resend-verification` | 重发验证；公开 | JSON；202/服务错误 | 同上 |
| POST `/auth/login` | 单域登录；公开凭证交换 | JSON；200 或认证错误 | 同上 |
| POST `/devices/provision`, `/device-proof/challenges`, `/devices/complete`, `/devices/heartbeat` | 单域设备配置/证明挑战/完成/心跳；proof/device 身份按流程校验，proof headers/body签名规则见 `proof_http.rs`；不是无认证写入 | JSON，受16 KiB限制；201/200/认证或状态错误 | [`lib.rs`](../../crates/embedded-idp-axum/src/lib.rs), [`proof_http.rs`](../../crates/embedded-idp-axum/src/proof_http.rs) |
| POST `/oidc/token` | 单域 OIDC token exchange；客户端认证按 grant/client 类型 | Form（application/x-www-form-urlencoded）；200/协议错误 | [`lib.rs`](../../crates/embedded-idp-axum/src/lib.rs) |
| GET `/.well-known/openid-configuration`, `/oidc/jwks` | discovery/JWKS；公开 | JSON；200；reference app 在 JWKS 返回 ETag 与 `Cache-Control: public, max-age=300` | [`lib.rs`](../../crates/embedded-idp-axum/src/lib.rs), [`bootstrap.rs`](../../crates/embedded-idp-app/src/bootstrap.rs) |
| GET `/devices`, `/devices/:device_id` | 单域设备读取；subject router，需认证主体 | JSON；200/401/403/404 | [`lib.rs`](../../crates/embedded-idp-axum/src/lib.rs) |
| POST `/devices/bind`, `/devices/unbind`, `/devices/rotate-key` | 单域设备账号绑定/解绑/密钥轮换；需认证主体及服务端授权 | JSON；200/状态错误 | 同上 |
| GET `/oidc/authorize` | 单域 OIDC authorize；须宿主注入AuthenticatedSubject，客户端/redirect/PKCE 由服务验证，成功时重定向至登记的 redirect URI | query；307/协议错误 | 同上 |
| POST `/auth/refresh`, `/auth/logout` | 刷新与退出；refresh/logout token；proof-bound 配置可要求设备证明 | JSON；200/认证错误 | 同上 |
| GET/POST `/oidc/userinfo` | Bearer userinfo；GET与POST均注册 | 仅读取Bearer，不提取query/body；200/401/403 | 同上 |
| POST `/oidc/revoke`, `/oidc/introspect` | OIDC client-authenticated revoke/introspection | Form（application/x-www-form-urlencoded）；200 或客户端认证错误 | 同上 |

## 租户认证、注册与用户自助

| 方法与路径 | 装配/认证 | Body、结果与来源 |
| --- | --- | --- |
| POST `/auth/login` | `tenant_auth_router`；匿名凭证登录，proof要求由 entry policy决定 | JSON；200/认证拒绝；[`tenant_auth.rs`](../../crates/embedded-idp-axum/src/tenant_auth.rs) |
| GET `/auth/access/capabilities`, `/auth/session` | tenant auth router；capabilities公开，session需Bearer access token | JSON；200/401；同上 |
| GET `/auth/tenant-selection/tenants`, POST `/auth/me/tenant-selection` | 仅Enabled + `ChooseAfterAuthentication`；列表使用selection ticket，切换使用Bearer session | GET无body，切换POST不提取body；200/认证错误；同上 |
| POST `/auth/tenant-selection/complete` | 普通tenant_auth在Enabled + Choose时注册；tenant_device_auth替代普通router并提供proof-aware完成，配置只绑定外部签名路径，不控制是否挂载 | JSON，设备分支按会话策略要求proof；200/拒绝；[`tenant_device_auth.rs`](../../crates/embedded-idp-axum/src/tenant_device_auth.rs) |
| POST `/auth/register`, `/auth/verify-email`, `/auth/resend-verification` | `tenant_registration_router`显式装配；公开，受租户注册策略限制 | JSON；注册/重发202，验证200；新增密码工作预算耗尽503 `temporarily_unavailable`/no-store，其他拒绝按既有错误映射；[`tenant_registration.rs`](../../crates/embedded-idp-axum/src/tenant_registration.rs) |
| GET `/auth/me/roles` | `tenant_self_router`；需认证subject和access service | JSON；200/401/拒绝；[`tenant_self.rs`](../../crates/embedded-idp-axum/src/tenant_self.rs) |

## Tenant devices 与 device-auth

`tenant_device_router` 和 `tenant_device_auth_router` 是不同 router；业务自助路由不会自动获得 proof challenge。Reference app 提供二者并以 service/config决定能力；示例宿主单独 merge device-auth router。设备写入需可信 admission/provider及适用的证明流程，列表/详情/operation读取须当前租户主体授权。

| 方法与路径 | 用途 | 来源 |
| --- | --- | --- |
| POST `/auth/login`, `/auth/refresh`, `/devices/proof/challenges` | tenant device-auth登录、普通及设备绑定刷新、challenge；同时复用capabilities/session/Choose列表与切换路由，不可再整体merge tenant_auth_router | [`tenant_device_auth.rs`](../../crates/embedded-idp-axum/src/tenant_device_auth.rs) |
| POST `/auth/tenant-selection/complete` | 仅Enabled + Choose时注册；proof-aware选择完成 | 同上 |
| POST `/devices/provision`, `/devices/registration-result`, `/devices/complete`, `/devices/rotate-key`, `/devices/unbind`, `/devices/heartbeat` | 租户设备注册/回执/完成/轮换/解绑/心跳；JSON；provision/result需可信admission；complete需登记公钥proof；rotate需本人身份和双签；unbind需本人身份/版本；heartbeat按设备proof合同 | [`tenant_devices.rs`](../../crates/embedded-idp-axum/src/tenant_devices.rs) |
| GET `/devices`, `/devices/:device_id`, `/devices/:device_id/keys/:key_id`, `/devices/operations/:operation_id` | 本租户设备、密钥元数据与操作结果读取；Bearer subject及租户范围 | 同上 |

第四批 B2 JSON v2 device-enabled entry有独立[设备合同](device-openapi.json)，不扩大原17项普通合同：host以显式device配置选择该路由族，device-auth替代同一入口普通`/auth/login`和`/auth/refresh`，不得同时merge以免路由冲突；Choose选择路由由Tenancy配置决定。设备proof头可选或按entry/session策略要求，存在时以原始请求字节、HTTP method、含嵌入host prefix的外部path、tenant和audience做proof校验；合同profile为现有`EMBEDDED-IDP-DEVICE-AUTH-V2`及`EMBEDDED-IDP-DEVICE-REQUEST-V2`。共享OIDC仍按B1全局只装配一次；只有显式启用device-bound OIDC的entry才向exchange启用真实proof能力。`x-embedded-idp-device-admission`为宿主签发的短期私有grant，仅provision/registration-result使用，不作为业务token或URL参数；host每次请求重新校验，服务端registration记录按tenant/client/scope/request_id寻址。registration scope必须保持稳定；entry_id不在B2 grant或Core admission上下文中，当前只可用于SDK本地target/journal隔离。完全相同的provision请求在相同scope/request_id下幂等，改动字段会冲突；registration-result须用同scope重新授权读取。`/devices/complete`不使用admission或Bearer，原子消费一次性challenge并完成登记，重复提交旧signature不幂等，未知响应后重新授权查询registration-result。`/devices/proof/challenges`返回HTTP 200不证明challenge已存入，也不证明登记可以完成。 `/devices/rotate-key`要求当前人员及active本人binding；旧/新key共同签署`DEVICE-KEY-ROTATION-V2`规范消息，expected key id/version执行CAS，单次rotation challenge、密钥切换及审计在Core事务内完成。没有idempotency key或操作receipt；未知结果结合相同binding、设备当前proof-key指针和key元数据恢复，不能把单个历史metadata当回执。

## 租户 OIDC

| 方法与路径 | 用途 / 认证 | Body / 响应 / 来源 |
| --- | --- | --- |
| GET `/oidc/authorize` | authorization endpoint；必须恰有一个 Authorization Bearer access token，且租户上下文需匹配；service校验client/redirect/PKCE | query；成功307；[`tenant_oidc_authorization.rs`](../../crates/embedded-idp-axum/src/tenant_oidc_authorization.rs) |
| POST `/oidc/token` | token endpoint；Form body，client认证可Basic或form字段；设备绑定code按策略校验proof，非绑定code不强制proof | `application/x-www-form-urlencoded`；200/协议错误；同上 |
| GET `/oidc/userinfo` | Bearer access token | 无body；JSON或协议错误；[`tenant_oidc_resource.rs`](../../crates/embedded-idp-axum/src/tenant_oidc_resource.rs) |
| POST `/oidc/introspect`, `/oidc/revoke` | client-authenticated；Form body，凭证可Basic或form字段 | `application/x-www-form-urlencoded`；协议响应；同上 |
| POST `/auth/logout` | Form body；client/session认证及精确撤销 | `application/x-www-form-urlencoded`；200/协议错误；同上 |

## Management auth 与管理 API

以下`admin_api.rs`四类旧单域路由本身不验证管理Bearer，也没有自动租户/purpose隔离；必须由宿主提供管理鉴权边界。它们不用于当前reference host。其余细粒度租户管理router要求宿主注入受信`AccessAdminContext`，reference host通过`management_router`验证Bearer后注入；不能把单独merge这些router当作已接通JWT认证。

`management_router` 把已装好的管理 API 套 `authenticate_management` Bearer middleware 后 merge 登录面；management auth自身端点不受该保护路由层约束。auth响应加 no-store。细粒度管理API body使用JSON，列表参数使用query；management auth为16 KiB；role/permission admin为64 KiB，account/security-admin/client/tenant/device/session/binding admin及access diagnostic为16 KiB；无本地layer的读取路由沿宿主限制。主要输出JSON，成功常见200，创建201，错误由service映射。

| 路由族及路径 | 方法 | 认证 / 主要语义 | 来源 |
| --- | --- | --- | --- |
| `/admin/auth/capabilities`, `/admin/auth/session` | GET | capabilities公开；session需已有管理认证凭证。支持账号资料的宿主返回当前账号的 `account_name`（显示名，缺省时为邮箱）；Core 非0管理会话附带 `tenant_workspace`，包含当前租户的 `tenant_name`，以及当前入口是否允许切换且存在另一可管理租户的 `can_switch_tenant` | [`management_auth.rs`](../../crates/embedded-idp-axum/src/management_auth.rs) |
| `/admin/auth/login`, `/admin/auth/refresh`, `/admin/auth/logout` | POST | 登录匿名；refresh/logout使用管理凭证/refresh凭证 | 同上 |
| `/admin/auth/tenant-selection/tenants` GET；`/admin/auth/tenant-selection/complete`, `/admin/auth/me/tenant-selection` POST | 如左列 | 仅Enabled + ChooseAfterAuthentication | 同上 |
| `/admin/accounts`, `/admin/accounts/:account_id` | GET；collection另有POST创建 | 旧单域：宿主负责管理鉴权 | [`admin_api.rs`](../../crates/embedded-idp-axum/src/admin_api.rs) |
| `/admin/accounts/activate`, `/admin/accounts/disable`, `/admin/accounts/set-password`, `/admin/accounts/revoke-sessions` | POST | 旧单域：宿主负责管理鉴权 | 同上 |
| `/admin/sessions`, `/admin/sessions/:session_id` | GET；`/admin/sessions/revoke` POST | 旧单域：宿主负责管理鉴权 | 同上 |
| `/admin/clients`, `/admin/clients/:client_id` | GET；`/admin/clients/upsert` POST | 旧单域：宿主负责管理鉴权；路径来自`http_paths.rs` | 同上 |
| `/admin/devices`, `/admin/devices/:device_id` | GET；`/admin/devices/unbind`, `/admin/devices/disable`, `/admin/devices/revoke` POST | 旧单域：宿主负责管理鉴权 | 同上 |
| `/admin/access/roles` | GET, POST；`/admin/access/roles/:role_id` GET, PATCH, DELETE；`/admin/access/roles/:role_id/permissions` GET, PUT；`/admin/access/business-admin` GET, POST | 管理Bearer；body JSON；主要200/201/错误 | [`role_admin.rs`](../../crates/embedded-idp-axum/src/role_admin.rs) |
| `/admin/access/permissions` GET, POST；`/admin/access/permissions/:resource_type/:action` GET, PATCH, DELETE；`/admin/access/permissions/:resource_type/:action/enabled` POST；`/admin/platform/permissions` GET | 如左列 | 管理Bearer；body JSON | [`permission_admin.rs`](../../crates/embedded-idp-axum/src/permission_admin.rs) |
| `/admin/access/subjects/:subject_id/role-bindings` | GET, POST；`/admin/access/role-bindings/:binding_id` DELETE | 管理Bearer；body JSON | [`role_binding_admin.rs`](../../crates/embedded-idp-axum/src/role_binding_admin.rs) |
| `/admin/access/audit-events`, `/admin/platform/audit-events` | GET；详情为`/admin/access/audit-events/:id`及`/admin/platform/audit-events/:id` | 管理Bearer | [`audit_admin.rs`](../../crates/embedded-idp-axum/src/audit_admin.rs) |
| `/admin/access/check` | POST | 管理Bearer；权限诊断 | [`access_diagnostic.rs`](../../crates/embedded-idp-axum/src/access_diagnostic.rs) |
| `/admin/access/security-admins/:subject_id` | GET, POST, DELETE；`/admin/platform/security-admins/:subject_id` GET, POST, DELETE | 管理Bearer；tenant/platform安全管理员关系 | [`security_admin.rs`](../../crates/embedded-idp-axum/src/security_admin.rs) |
| `/admin/platform/accounts` | POST；`/admin/platform/accounts/:account_id/status` POST；`/admin/platform/accounts/:account_id/password` POST | 管理Bearer；平台账户管理 | [`account_security_admin.rs`](../../crates/embedded-idp-axum/src/account_security_admin.rs) |
| `/admin/platform/accounts/:account_id/display-name` | POST | 管理Bearer；平台 `idp.platform/users.security` | [`account_security_admin.rs`](../../crates/embedded-idp-axum/src/account_security_admin.rs) |
| `/admin/tenants` | GET, POST, PATCH；`/admin/tenants/:tenant_id` GET, PATCH | 管理Bearer；仅Enabled装配；collection PATCH通过body tenant_id定位更新 | [`tenant_management_admin.rs`](../../crates/embedded-idp-axum/src/tenant_management_admin.rs) |
| `/admin/members/:account_id/status`, `/admin/members/:account_id/bind` POST；`/admin/platform/accounts`, `/admin/platform/accounts/:account_id` GET | 如左列 | 管理Bearer；members写入仅Enabled | [`account_admin.rs`](../../crates/embedded-idp-axum/src/account_admin.rs), [`account_security_admin.rs`](../../crates/embedded-idp-axum/src/account_security_admin.rs) |
| `/admin/devices` GET；`/admin/devices/:device_id` GET；`/admin/devices/:device_id/keys/:key_id` GET；`/admin/devices/:device_id/operations/:operation_id` GET；`/admin/devices/:device_id/bindings/:binding_id` GET；`/admin/devices/:device_id/enable` POST；`/admin/devices/:device_id/disable` POST；`/admin/devices/:device_id/revoke` POST；`/admin/devices/:device_id/bindings` GET；`/admin/devices/:device_id/bindings/:binding_id/unbind` POST | 如左列 | 管理Bearer；租户设备管理 | [`tenant_device_admin.rs`](../../crates/embedded-idp-axum/src/tenant_device_admin.rs) |
| `/admin/sessions`, `/admin/sessions/:session_id` | GET；`/admin/sessions/:session_id/revoke` POST；`/admin/accounts/:account_id/sessions/revoke` POST | 管理Bearer | [`tenant_session_admin.rs`](../../crates/embedded-idp-axum/src/tenant_session_admin.rs) |
| `/admin/clients` GET; `/admin/clients/-/lookup` GET; `/admin/clients/:client_id` GET; `/admin/clients/upsert` POST | 如左列 | 管理Bearer；另一个 client-admin router，与 core admin-api同前缀，实际 reference host仅在相应管理装配分支选用其一 | [`client_admin.rs`](../../crates/embedded-idp-axum/src/client_admin.rs), [`bootstrap.rs`](../../crates/embedded-idp-app/src/bootstrap.rs) |

> 管理 API 中仍有按tenancy mode生成的条件路由及router替代关系。`bootstrap.rs` 的具体merge选择是运行时依据；`account_admin` 与 `account_security_admin` 在 `/admin/platform/accounts` 分别提供只读与写操作，GET/POST方法互补，参考宿主实际共同合并；client管理实现也有 `admin_api` 与 `client_admin` 两套，不得假定可同时合并。各route模块的 `.route()` 清单已按方法和路径列出；此处不声称 DTO schema 全覆盖。

## Browser session

`browser_session_router`按purpose固定root为`/auth/browser`或`/admin/auth/browser`，宿主可加外层前缀，JSON请求/响应，浏览器cookie承载refresh/session流程；CSRF、来源检查及cookie属性依 `BrowserSessionHttpConfig`。五条均为POST，具体路径为 `{root}/login`, `{root}/tenant-selection/complete`, `{root}/restore`, `{root}/refresh`, `{root}/logout`，见 [`browser_session.rs`](../../crates/embedded-idp-axum/src/browser_session.rs)。租户reference使用 `/auth/browser`，management browser session可在相应配置启用时 merge到management routes。

## Scan login

以下路径在 scan router 自身是相对路径；reference host nest后外部路径如下。协议调用均POST JSON，UI与资产为GET。browser操作由绑定的浏览器session/CSRF与origin规则保护；device操作使用设备凭据/proof/host context。主要返回JSON；exchange/recover/ack/abort的结果与幂等状态按service合同。

| 相对路径 | Reference host路径 | 来源 |
| --- | --- | --- |
| `/context`, `/phone-codes`, `/attach`, `/inspect`, `/approve`, `/deny`, `/cancel`, `/status` | `/auth/browser/device-scan`加左列各完整相对路径 | [`device_scan_login.rs`](../../crates/embedded-idp-axum/src/device_scan_login.rs) |
| `/create`, `/claim`, `/status`, `/lookup`, `/cancel`, `/exchange`, `/recover`, `/acknowledge`, `/abort`, `/close-origin` | `/auth/device-scan`加左列各完整相对路径 | 同上及 [`bootstrap.rs`](../../crates/embedded-idp-app/src/bootstrap.rs) |
| UI `/`, `/assets/:asset` | `/auth/browser/device-scan/ui/`及`/auth/browser/device-scan/ui/assets/:asset` | [`scan_ui.rs`](../../crates/embedded-idp-app/src/scan_ui.rs) |

独立[scan-openapi.json](scan-openapi.json)覆盖以上18个POST JSON操作；`scan_profile(browser_prefix, device_prefix)`为browser和device操作分别设置宿主前缀。DTO为严格字段对象，body上限16 KiB，响应`Cache-Control: no-store`。browser guard联合要求精确Origin、固定`x-embedded-idp-browser: 1`，并拒绝tenant header；device proof使用`EMBEDDED-IDP-DEVICE-SCAN-V2`，签名绑定proof字段、原始body、POST、外部路径、tenant与audience，并追加 unpadded base64url 的`scan-context-sha256`。该值是`EMBEDDED-IDP-SCAN-CONTEXT-V1`域分隔符与长度前缀编码的`purpose_str`、可信`target_client_id`、`entry_id`的SHA-256；后三者来自host路由配置，不是请求值。create/claim遇到未知响应时以原始operation_id和相同请求重试；lookup的`scan_not_found` 404不是终态，客户端保留原始action、operation_id及delivery secret继续恢复。exchange/recover固定issuance_operation_id，响应可为进度或Pending bundle；acknowledge只回进度，`delivery_state=acknowledged`表示目标session已激活。abort返回409 `already_acknowledged`表示ACK已先提交，应保留bundle/session并查询或recover；close-origin的`already_activated`也表示已激活且不执行logout。UI与静态资源不属于JSON API合同。

## 探针、静态资源、redirect与宿主示例

| 方法/路径 | 行为 | 来源 |
| --- | --- | --- |
| GET `/healthz` | JSON `{"status":"ok"}`，活性探针，不代表DB readiness | [`bootstrap.rs`](../../crates/embedded-idp-app/src/bootstrap.rs), [example main.rs](../../examples/no-tenant-host/src/main.rs) |
| GET `/readyz` | Reference app检查数据库/catalog准备情况；失败返回服务不可用 | [`bootstrap.rs`](../../crates/embedded-idp-app/src/bootstrap.rs) |
| GET management UI base及规范末尾斜线路径（根配置仅`/`） | 根路径可能308到规范末尾斜线；提供嵌入管理HTML | [`admin_ui.rs`](../../crates/embedded-idp-app/src/admin_ui.rs) |
| GET management UI `{asset_prefix}/*path` | 仅编译嵌入的静态文件；带hash文件可缓存；缺失404 | 同上 |
| GET scan UI `/`、`/assets/:asset` | 编译嵌入scan UI和manifest资产；缺失404 | [`scan_ui.rs`](../../crates/embedded-idp-app/src/scan_ui.rs) |
| GET `/`、`/assets/:name`, `/api/reports/:id` | no-tenant-host示例页面、静态示例资产和受业务认证保护的报告读取；不是IDP library router | [`main.rs`](../../examples/no-tenant-host/src/main.rs), [`reports.rs`](../../examples/no-tenant-host/src/reports.rs) |

## A01 第一批历史边界

A01 管理 client 显式准备仅涉及现有管理 client API/CLI 的准备流程；第一批当时没有新HTTP endpoint，也没有新增路由族。A03 第一批仅提供路由盘点，未安装 utoipa、未生成OpenAPI；第二批现已增加普通业务合同，见下节及[合同说明](README.md)。后续其他模块schema批次须逐个对照本清单、handler DTO、`Json`/`Form`/query提取器、动态 `json!` 响应和内容类型，再标注已建模/未建模；状态码、鉴权逻辑、proof精确字节、cookie/CSRF语义需人工合同检查。

租户认证/注册/设备、OIDC、browser及scan路由请求上限为16 KiB（`proof_http.rs`常量），本人roles为GET且没有单独body-limit layer。写接口的no-store由相应router/handler添加；分页读取的tenant/client/business与cursor由各service校验，不能由裸资源ID推断授权。本人roles要求business_id；租户管理查询的tenant_id是目标范围，不是认证身份来源。

## V4 个人身份与租户治理

以下新增合同见[个人身份与租户治理 OpenAPI](personal-governance-openapi.json)，服务器仍需显式装配对应 router；OpenAPI server 是模块本地 `/`，不表示 reference host 已默认启用这些能力。

新增完整路径：`/auth/personal/registrations`、`/auth/personal/registrations/verify`、`/auth/personal/registrations/resend`、`/auth/personal/login`、`/auth/personal/logout`、`/auth/personal/me`、`/auth/personal/tenants`、`/auth/personal/recovery/start`、`/auth/personal/recovery/complete`、`/auth/personal/recovery/result`、`/auth/personal/tenants/{id}/leave`、`/auth/personal/tenant-membership/leave`、`/auth/personal/tenants/{id}/username`、`/auth/personal/tenant-membership/username`、`/auth/personal/tenant-join/preview`、`/auth/personal/tenant-join/intents/{id}/challenge`、`/auth/personal/tenant-join/intents/{id}/challenge/verify`、`/auth/personal/tenant-join/intents/{id}/confirm`、`/auth/register`、`/auth/verify-email`、`/auth/resend-verification`、`/auth/signup/`、`/auth/signup/fields`、`/admin/tenant-governance/self/registration`、`/admin/tenant-governance/self/registration/rotate-link`、`/admin/tenant-governance/self`、`/admin/tenant-governance/self/admins/{subject}`、`/admin/tenant-governance/self/claim-owner`、`/admin/tenant-governance/self/transfer-owner`、`/admin/tenant-governance/self/archive`、`/admin/tenant-governance/self/owner-recovery`、`/admin/tenants/{tenant_id}/owner-recovery`、`/admin/accounts/{account_id}/authentication`、`/admin/accounts/{account_id}/authentication-freeze`、`/admin/accounts/{account_id}/authentication-unfreeze`、`/admin/tenant-branding/self`、`/admin/tenant-branding/self/publish`、`/admin/tenant-branding/self/rollback`、`/admin/tenant-branding/self/logo`、`/admin/tenant-branding/self/logo-preview/{asset}`、`/admin/tenants/{tenant}/branding`、`/admin/tenants/{tenant}/branding/publish`、`/admin/tenants/{tenant}/branding/rollback`、`/admin/tenants/{tenant}/branding/logo`、`/admin/tenants/{tenant}/branding/logo-preview/{asset}`、`/branding/assets/{asset}`。

| 方法与路径 | 装配、认证与边界 |
| --- | --- |
| POST `/auth/personal/registrations`, `/auth/personal/registrations/verify`, `/auth/personal/registrations/resend`, `/auth/personal/login` | `personal_account_router` 接收 JSON，要求 Origin 与宿主配置的个人 origin 精确相同。注册和重发返回 202，验证成功返回 204，登录成功返回 200 并设置 HttpOnly 个人会话 Cookie。原密码有效且需补验邮箱时，登录返回 202 和 `{"status":"verification_required"}`，邮箱验证完成后重新登录。[`personal_account.rs`](../../crates/embedded-idp-axum/src/personal_account.rs) |
| POST `/auth/personal/logout` | 同上；个人 Cookie + 精确 Origin；204并清除个人 Cookie；无 Cookie时也清除本地 Cookie。伪造/过期 Cookie 不会撤销会话。 |
| GET `/auth/personal/me`, `/auth/personal/tenants` | 同上；个人 Cookie；返回本人账号资料以及当前本人可见的有效租户成员关系（所有者、管理员或该租户已开启普通成员自助）；租户摘要带 `can_set_username` 和 `can_leave`；分页游标绑定本人账号。 |
| POST `/auth/personal/recovery/start`, `/complete`, `/result` | `personal_password_recovery_router`；无登录 Cookie；要求宿主配置的 Origin 精确匹配；start返回202，complete/result返回 `{completed}`；个人域零租户账号可恢复，历史有效业务成员账号继续沿用原有资格规则。 |
| POST `/auth/personal/tenants`, `/auth/personal/tenant-membership/leave`, PUT `/auth/personal/tenant-membership/username` | `personal_tenant_router`；个人 Cookie + 精确 Origin；创建返回201，退出/设置用户名返回204；受租户创建配额、owner/受保护管理员和当前注册策略约束；[`personal_tenant.rs`](../../crates/embedded-idp-axum/src/personal_tenant.rs) |
| POST `/auth/personal/tenants/{id}/leave`, PUT `/auth/personal/tenants/{id}/username` | 同上，tenant id取自路径；按 body 提供 tenant_id 的会员操作也继续挂载。 |
| POST `/auth/personal/tenant-join/preview`, `/auth/personal/tenant-join/intents/{id}/challenge`, `/auth/personal/tenant-join/intents/{id}/challenge/verify`, `/auth/personal/tenant-join/intents/{id}/confirm` | 同上；每次调用重验个人会话、租户开放策略及链接状态；预览200，发送挑战202，验证204，加入201或幂等200；[`personal_tenant.rs`](../../crates/embedded-idp-axum/src/personal_tenant.rs) |
| GET/PATCH `/admin/tenant-governance/self/registration`, POST `/admin/tenant-governance/self/registration/rotate-link` | `tenant_registration_settings_router`；管理身份和当前租户授权；JSON；读取/更新/轮换返回200；更新带 `expected_version`，链接轮换使用 request id；[`tenant_registration_settings.rs`](../../crates/embedded-idp-axum/src/tenant_registration_settings.rs) |
| GET `/admin/tenant-governance/self`, PUT/DELETE `/admin/tenant-governance/self/admins/{subject}`, POST `/admin/tenant-governance/self/claim-owner`, `/transfer-owner`, `/archive`, `/owner-recovery`, `/admin/tenants/{tenant_id}/owner-recovery` | `tenant_governance_router`；管理身份与授权租户范围；变更以版本和 request id 进行并发控制；owner recovery另需目标租户和审计原因；[`tenant_governance.rs`](../../crates/embedded-idp-axum/src/tenant_governance.rs) |

| GET `/admin/accounts/{account_id}/authentication`, POST `/admin/accounts/{account_id}/authentication-freeze`, `/admin/accounts/{account_id}/authentication-unfreeze` | `account_security_admin_router`；平台管理身份；可选 tenant header 仅接受 `0`，business header 禁止；冻结/解冻 JSON 需 reason、expected_version、request_id，可选 `credentials_secured`；返回当前 frozen/version 或变更回执；[`account_security_admin.rs`](../../crates/embedded-idp-axum/src/account_security_admin.rs) |

## 第一批复审更正（2026-10-25）

核实实际常量后，将auth/device/OIDC/browser/scan上限从误写的64 KiB更正为16 KiB；role/permission管理仍为独立64 KiB。明确旧单域admin路由不自带Bearer验证、tenant_device_auth包含公共认证读路由且支持普通刷新、Choose路由按mode/policy而非路径配置启用。设备绑定OIDC code才要求proof；注册/重发成功状态为202，邮箱验证为200。源码路由声明、常量、handler提取器和reference/example装配联合核对；清单不等同完整schema或运行验收。

## A02A 新入口与 A03 合同覆盖

[生成合同](business-openapi.json) 的唯一源码为 `crates/embedded-idp-axum/src/openapi.rs`，通过可选 `openapi` feature 使用 utoipa 生成。该文件覆盖27项既有普通业务/安全操作，并定义6项双开关启用的密码恢复操作；历史管理、device、OIDC、scan 等仍以以上完整路由清单为准，未声称历史全量 schema 已交付。旧 `business_profile` 与 `business_profile_with_account_security` 均默认排除恢复；`business_profile_with_recovery` 仅在 `account_security && recovery_email` 时加入三个业务路径，browser路径还要求browser启用。server URL表示宿主 mount_prefix，模块path不硬编码外层前缀。

| 方法/路径 | 权威 HTTP 实现 / 条件 |
| --- | --- |
| POST `/auth/refresh` | `tenant_refresh.rs` → 与 device-auth 共用响应映射；普通 refresh，拒绝设备证明/tenant header；raw_json超限为JSON 413，媒体类型不支持为空415 |
| POST `/auth/logout` | `tenant_oidc_resource.rs::tenant_logout_router`；Form/Basic client，复用原 resource logout 实现；空200 |
| POST `/auth/login`, GET `/auth/access/capabilities`, GET `/auth/session` | `tenant_auth.rs`，所有普通入口 |
| GET `/auth/tenant-selection/tenants`, POST `/auth/me/tenant-selection`, POST `/auth/tenant-selection/complete` | `tenant_auth.rs`，仅 Enabled+Choose |
| GET `/auth/me/roles` | `tenant_self.rs`，Bearer，business_id必填，cursor绑定tenant/business/subject；next_cursor始终存在、可null |
| GET `/auth/security/sessions` | `self_sessions.rs`，Bearer本人查询；全域按subject隔离、cursor绑定subject，actor必须是`scope=null`第一方会话；列表可显示本人委托会话 |
| POST `/auth/browser/login`, `/auth/browser/tenant-selection/complete`, `/auth/browser/restore`, `/auth/browser/refresh`, `/auth/browser/logout` | `browser_session.rs`，browser启用时全部挂载；Fixed的browser选择路由存在但服务拒绝选择 |
| POST `/auth/browser/security/sessions` | `browser_session/self_sessions.rs`，配置匹配的业务browser身份只读查询；expected identity必需、16 KiB JSON限制、不轮换cookie |
| POST `/auth/password-recovery/start`, `/complete`, `/result` | `password_recovery.rs::password_recovery_router`，仅account security与recovery email同时启用；匿名账号全域操作，不接受tenant/business selector、query、Bearer或Cookie |
| POST `/auth/browser/password-recovery/start`, `/complete`, `/result` | `password_recovery.rs::browser_password_recovery_router`，上述双开关且browser启用；复用Origin/browser header guard，无Cookie身份或Set-Cookie |
| POST `/auth/register`, `/auth/verify-email`, `/auth/resend-verification` | `tenant_registration.rs`，显式注册开关、Fixed策略及邮件依赖 |

新router不会隐式提供OIDC资源接口、challenge或设备管理接口。普通refresh的reuse结果在Core提交撤销后映射401；logout只撤销凭证对应会话/refresh family。Browser JSON没有refresh_token；Cookie/Origin/固定请求头是联合要求，Sec-Fetch-Site若出现必须same-origin。

检查命令：`./scripts/check_api_contracts.sh`。它比对确定性生成物，并执行唯一operationId、schema引用、清单覆盖、profile条件及真实Axum响应（状态、Content-Type、no-store、DTO与错误）检查；本批真实宿主生命周期/隔离测试另见第二批实施记录。

本人会话查询的management对称路由为 GET `/admin/auth/security/sessions` 和 POST `/admin/auth/browser/security/sessions`。目前 management 路由没有生成完整OpenAPI schema；这两项由[本人会话查询专用合同](self-session-contract.md)记录，不计入 business-openapi.json。

密码恢复的management对应路由为 POST `/admin/auth/password-recovery/start`, `/complete`, `/result` 与 POST `/admin/auth/browser/password-recovery/start`, `/complete`, `/result`。它们沿用同一账号全域服务；只在account security与recovery email同时启用时挂载，browser三项另要求management browser启用。当前只列入路由清单，由[密码恢复HTTP合同](recovery-http-contract.md)定义wire约束；未生成management OpenAPI schema，也不表示宿主已自动挂载。

业务OpenAPI中的六个完整路径为 POST `/auth/password-recovery/start`, `/auth/password-recovery/complete`, `/auth/password-recovery/result`, `/auth/browser/password-recovery/start`, `/auth/browser/password-recovery/complete`, `/auth/browser/password-recovery/result`。管理对应路径为 POST `/admin/auth/password-recovery/start`, `/admin/auth/password-recovery/complete`, `/admin/auth/password-recovery/result`, `/admin/auth/browser/password-recovery/start`, `/admin/auth/browser/password-recovery/complete`, `/admin/auth/browser/password-recovery/result`。

A03复审补充：roles/tenant列表的Query提取失败是text/plain 400；登录不允许tenant header。正常browser模式无Cookie退出204，受限development_login模式仍先要求expected_session。既有合同局部测试覆盖27项操作成功响应的递归schema及profile路由；恢复profile测试另覆盖双开关和browser条件，不把fixture投影当作Core事务或真实宿主隔离验收。

## A02B-B1 共享 OIDC 合同

[共享 OIDC 合同](shared-oidc-openapi.json) 与普通入口合同分开：新 v2 `business_entries[].oidc.enabled=true` 至少出现一项时，宿主只装配一次共享 `/oidc/*` 与 `/.well-known/openid-configuration`。authorize/token 复用租户 OIDC 授权处理器，userinfo/introspect/revoke 使用仅三项的 `tenant_oidc_protocol_resource_router`；不合并旧 resource router 所带的 `/auth/logout`。这七项包括 GET authorize（Bearer、S256）、POST token（authorization_code form）、GET userinfo、POST introspect/revoke、GET discovery/JWKS。v1拒绝`oidc`配置字段；普通业务profile后续加入本人安全与恢复增量，当前覆盖范围见上方A02A章节。共享发现元数据不暴露设备端点；legacy/reference OIDC路由语义仍按前文历史清单保留。

## A04-A 前端消费（2026-10-26）

`EmbeddedDeviceClient`/`DeviceSelfService`消费现有device合同的五个本人操作：GET /devices、GET /devices/:device_id、GET /devices/:device_id/keys/:key_id、POST /devices/unbind、GET /devices/operations/:operation_id。认证和入口沿用同一个EmbeddedIdentityClient的内存Bearer、base、transport及revision；不新增HTTP路由，不改变管理接口。前端intent绑定入口对象和tenant/account/client；现有服务端本人receipt按tenant/account/operation ID查询，不宣称新增client隔离。详见[A04-A设计](../a04-a-technical-design.md)。

## A05 Enabled 示例宿主（非IdP库路由）

`examples/tenant-host` 在 `/fixed` 和 `/choose` 下分别组合普通 Fixed tenant-a 与 Choose auth/refresh/logout/self/browser，固定入口不暴露选租户路由。模块本地根路径未改。每个入口另挂 `GET /api/reports` 和 `GET /api/reports/:id`，由宿主完成真实身份/精确授权和双列资源查询；列表受40候选预算及绑定scope/filter的签名游标约束。详情未授权403，授权后缺失404。示例有 `/`、`/fixed`、`/choose`、`/assets/:name`、`/example-config`、`/healthz`；可选 `/management` UI与 `/control/admin/auth/*`、`/control/admin/access/permissions*`、`/control/admin/platform/permissions`。管理router只组合权限目录，目录使用独立Management Bearer，Cookie仅用于认证生命周期。

独立[示例合同](../../examples/tenant-host/api-contract.json)与 `scripts/check_tenant_host_contract.mjs`核对路由/query/响应字段和预算；已加入check_api_contracts.sh。它不扩充IdP business-openapi.json；真实响应和安全行为由示例限定live测试覆盖。

### S01-B 宿主准入层

参考app与两个嵌入示例的所有写方法（POST/PUT/PATCH/DELETE）附加来源/global预算；指定匿名账号路径再检查跨入口账号预算。无新增业务路由；附加状态、原始body/可信peer边界见[合同](host-admission-contract.md)。未包装的独立库router不隐式改变行为。后续新增恢复/邀请等入口须同步分类和局部测试。

## S03-A3 可选本人撤销与收据

参考宿主仅在显式配置 `runtime.account_security` 且security foundation/runtime检查通过时挂载；外层management/business entry prefix仍由宿主决定。所有响应no-store，JSON最大16KiB，无Set-Cookie；来源/global预算由宿主共享admission层承担。业务OpenAPI新增4项，管理保持独立清单与[专用合同](self-session-revocation-contract.md)。

| 方法 | 模块路径 | 认证与范围 |
| --- | --- | --- |
| POST | `/auth/security/sessions/revoke` | Business Bearer，事务内当前第一方actor，仅本人复合tenant/session目标 |
| POST | `/auth/security/sessions/revoke/result` | operation+256-bit receipt secret，仅boolean；无Bearer依赖，禁止tenant/business选择头 |
| POST | `/auth/browser/security/sessions/revoke` | Business Cookie、Origin/browser头与expected identity |
| POST | `/auth/browser/security/sessions/revoke/result` | Origin/browser头与receipt能力；不要求Cookie/expected |
| POST | `/admin/auth/security/sessions/revoke` | Management Bearer，事务内本人actor；不要求管理员权限 |
| POST | `/admin/auth/security/sessions/revoke/result` | receipt能力，无Management token依赖，仅boolean |
| POST | `/admin/auth/browser/security/sessions/revoke` | Management Cookie、Origin/browser头与expected identity |
| POST | `/admin/auth/browser/security/sessions/revoke/result` | Origin/browser头与receipt能力，不要求Cookie/expected |

结果能力按同一部署全局验证，持有同operation/secret可从另一入口核对同一boolean；不暴露账号/目标或授权新写。没有配置时这些写/结果路径不挂载，已有本人列表不受影响。无参数legacy环境入口默认不启用，使用显式JSON配置启用。

## S03-A5 本人改密（显式account_security）

以下8个POST仅在runtime.account_security启用时挂载，模块根外prefix由宿主决定。业务schema纳入business-openapi条件profile；管理路由仍以专用合同描述。

| POST路径 | 身份/能力 |
| --- | --- |
| /auth/security/password | 本业务入口Bearer第一方actor |
| /auth/security/password/result | operation+secret收据能力，无需Bearer |
| /auth/browser/security/password | 本业务Cookie+expected+原browser guard |
| /auth/browser/security/password/result | 收据能力+原browser guard，无需Cookie |
| /admin/auth/security/password | 管理Bearer第一方actor |
| /admin/auth/security/password/result | 收据能力，无需Bearer |
| /admin/auth/browser/security/password | 管理Cookie+expected+原browser guard |
| /admin/auth/browser/security/password/result | 收据能力+原browser guard，无需Cookie |

16KiB/no-store/无Set-Cookie，固定JSON拒绝及结果未知语义见[self-password-change-contract.md](self-password-change-contract.md)。此处不增加密码恢复候选路由，Web尚待实施。

## V4 注册规则、登录渠道与品牌

| 操作 | 模块路径 | 调用条件与效果 |
| --- | --- | --- |
| 注册规则与邀请 | GET、PATCH `/admin/tenant-governance/self/registration`，POST `…/registration/rotate-link` | 受保护租户管理员或有权的平台管理员可读取、配置、轮换。邀请明文仅签发时显示。 |
| 预览与确认入租 | POST `/auth/personal/tenant-join/preview`、`…/intents/{id}/challenge`、`…/challenge/verify`、`…/intents/{id}/confirm` | 绑定本人个人会话、链接和策略版本。需要新邮箱证明时，先完成挑战。 |
| 补录本域用户名 | PUT `/auth/personal/tenants/{id}/username` 或 `/auth/personal/tenant-membership/username` | 有效成员本人按当前注册规则补录，后者在请求体传租户 ID。 |
| 平台核准渠道 | GET、PUT `/admin/clients/{client_id}/login-profile` | 有权平台管理会话，按预期版本核准独立客户端的租户、应用身份、回调和 Origin。 |
| 租户管理已核准渠道 | GET、PATCH `/admin/tenant-governance/self/login-clients/{client_id}` | 当前租户受保护管理员可在平台核准集合内调整生效回调、Origin 及启用状态。 |
| 打开托管登录页 | GET `/auth/hosted/authorize` | 顶层浏览器提交 OIDC 授权参数。固定租户与当前渠道校验通过后返回同源表单和短期 HttpOnly Cookie。 |
| 提交或取消登录 | POST `/auth/hosted/login`、`/auth/hosted/cancel` | 同源表单、临时 Cookie 与 CSRF。登录成功后以 303 将授权码与原 state 交给精确匹配的产品回调。 |
| 固定租户注册页面 | GET `/auth/signup/`、`/auth/signup/fields` | 由宿主绑定固定租户与入口；fields 只读取固定注册表单，开放时返回 `tenant_id`、`tenant_name`、`username_mode` 和发布主题 `theme`；关闭或暂不可用分别返回 404 或 503。 |
| 租户品牌草稿和发布 | GET、PUT `/admin/tenant-branding/self`，POST `/admin/tenant-branding/self/publish`、`/admin/tenant-branding/self/rollback`；平台对应 `/admin/tenants/{tenant}/branding`、`…/publish`、`…/rollback` | 本域管理会话或平台管理会话。self 路径由当前域解析目标；平台路径只接受平台上下文。草稿 JSON 字段为 `display_name`、`tagline`、`locale`、`primary_color`、`logo_asset_id`、`expected_version`、`request_id`；发布与回滚仅需后两项。 |
| 暂存与预览 Logo | PUT `/admin/tenant-branding/self/logo`、`/admin/tenants/{tenant}/branding/logo`；GET 对应 `/logo-preview/{asset}` | 管理路径下授权操作。上传 `image/png`，请求体不超过262144字节，必须带 If-Match 与 Idempotency-Key；响应提供 `logo_asset_id`。预览返回 `image/png` 与 `Cache-Control: no-store`。 |
| 读取发布的 Logo | GET `/branding/assets/{asset}` | 公开读取仅返回活动租户当前发布的 PNG；替换、回滚或停用后的旧地址返回 404。 |

[渠道与托管登录合同](oidc-login-profiles-openapi.json) · [原生及桌面回调示例](../oidc-native-login-examples.md)

## 联合鉴权与服务凭证管理

[独立 OpenAPI 合同](integration-decisions-openapi.json)包含两组可独立挂载的路由，外层前缀由宿主确定。

| 操作 | 模块路径 | 所需身份 |
|---|---|---|
| 单项或批量决策 | POST `/integration/v1/decisions` | 服务 Bearer 加正文中的业务 access token |
| 当前用户资料和业务内角色、权限 | POST `/integration/v1/userinfo` | 服务显式获授 `read_user_info`，绑定的租户、业务和令牌配置须与当前业务用户匹配 |
| 登记或列举服务 | POST、GET `/admin/integration/services` | 认证管理上下文及目标域的对应权限 |
| 获取详情 | GET `/admin/integration/services/{id}` | 同上；只返回元数据 |
| 补发凭证 | POST `/admin/integration/services/{id}/credentials` | 目标域管理权限 |
| 轮换、撤销 | POST `/admin/integration/services/{id}/credentials/{kid}/rotate`、`/admin/integration/services/{id}/credentials/{kid}/revoke` | 目标域管理或受限轮换权限 |
| 停用服务 | POST `/admin/integration/services/{id}/disable` | 目标域管理权限 |
| 选择或核对应用绑定 | GET `/admin/integration/binding-options` | 管理目标内获准的业务及令牌配置。传业务和 profile 可核对单条完整元组 |
| 按字段读取当前用户资料 | POST `/integration/v2/userinfo` | 相交应用权限与用户授权，启用细粒度模式后可用 |
| 保存应用授权 | PUT `/admin/integration/services/{id}/grants` | 管理权限、乐观版本和同事务审计 |
| 查看凭证或企业材料的调用记录 | GET `/admin/integration/services/{id}/credentials/{kid}/usage` | 依赖已启用的诊断存储，查询与凭证详情使用相同的目标域授权 |
| 读取或更新认证方式 | GET、PUT `/admin/integration/services/{id}/authentication` | 更新时需要管理权限、现行版本和显式确认 |
| 登记、轮换和撤销企业材料 | GET、POST `/admin/integration/services/{id}/materials`，POST `/admin/integration/services/{id}/materials/{kid}/revoke` | 管理公开公钥和证书身份。轮换可指定旧材料和过渡期 |
| 发现授权服务器及签发应用令牌 | GET `/.well-known/oauth-authorization-server/integration/oauth`，POST `/integration/oauth/token` | 示例路径从宿主应用 issuer 派生。机密客户端使用 `client_credentials`，支持的认证方法从元数据读取 |
