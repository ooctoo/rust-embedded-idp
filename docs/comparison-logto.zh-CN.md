# 与 Logto 的功能对比

本文对比 `rust-embedded-idp`（**v4.0.0**）与 [Logto](https://logto.io/)，帮助你按架构需求做技术选型。两个项目没有绝对优劣之分——它们针对的是不同的部署形态和安全边界。

[English](comparison-logto.md) | [简体中文](comparison-logto.zh-CN.md)

---

## 核心区别

**Logto** 是独立身份平台（TypeScript / Node.js）。你将其作为独立服务运行（或使用 Logto Cloud），通过 HTTP 和 OIDC 接入。Logto 自行管理数据库、托管登录体验（SIE）、管理控制台、社交连接器、MFA 以及企业级 SSO 联邦认证。

**rust-embedded-idp** 是一组可组合的 Rust crate（`embedded-idp-core`、`embedded-idp-axum`、`embedded-idp-security`、`embedded-idp-storage-postgres`），直接编译进你的 Rust 宿主进程；同时提供严格的跨语言联合鉴权 HTTP API（`POST /integration/v1/decisions`），让独立或非 Rust 产品后端也能实时获取实例级授权裁决。身份、授权和你的 Rust 业务逻辑运行在同一进程边界内，并可共用同一个 PostgreSQL 实例或 Schema（保留宿主业务表，冲突原子拒绝），无需强制引入额外的网络跳转。

实际取舍：如果你需要社交登录、MFA、Passkey、SAML 或托管云服务，Logto 能更快落地；如果你希望把身份编进 Rust 服务、需要资源实例级权限、涉及实体设备身份与双向扫码登录、要求宿主完全掌控 Schema 与运维边界，或现在就需要后量子签名支持，`rust-embedded-idp` 更有优势。

---

## 功能对比

### 认证

| 功能 | rust-embedded-idp（v4.0.0） | Logto |
| --- | --- | --- |
| 邮箱 + 密码登录 | ✅ | ✅ |
| 注册时邮箱验证 | ✅ | ✅ |
| 密码重置 / 找回 | ✅（可选启用，需同时开启 `account_security` + `recovery_email`） | ✅ |
| 社交登录（Google、GitHub 等） | ❌ | ✅ |
| Passkey / WebAuthn | ❌ | ✅ |
| 短信 / 手机 OTP | ❌ | ✅ |
| MFA（TOTP、备用码） | ❌ | ✅ |
| 企业 SSO（SAML、OIDC IdP） | ❌ | ✅ |
| Magic-link 登录 | ❌ | ✅ |
| 同源 HttpOnly Cookie 会话 | ✅（含跨标签页同步） | ✅ |
| 托管登录页（`GET /auth/hosted/authorize`） | ✅ | ✅（Sign-in Experience） |
| 会话刷新与撤销 | ✅ | ✅ |
| 内置 Argon2id CPU 预算与匿名登录准入 | ✅（`PasswordWorkBudget`、`AnonymousLoginBudget`） | 不适用（外部独立服务扩容） |

Logto 的认证方式覆盖面更广（社交登录、Passkey、MFA、SAML）。`rust-embedded-idp` 聚焦邮箱/密码、OIDC 与密码学设备/扫码登录，并内置密码计算预算与匿名请求准入控制，防止高并发登录耗尽宿主进程 CPU。

### 授权

| 功能 | rust-embedded-idp（v4.0.0） | Logto |
| --- | --- | --- |
| 基于角色的访问控制（RBAC） | ✅ | ✅（全局角色 + 组织模板角色） |
| 资源实例级范围（`report::read::r001`） | ✅ | ❌（在 API 资源 / Scope 级，不在具体对象级） |
| 按租户、按业务的权限目录 | ✅ | ✅（组织模板与 API Scope） |
| `business_admin` 快捷绑定 | ✅ | ❌ |
| 批量实例授权检查（单次最多 100 项） | ✅（`check_many` 与 `POST /integration/v1/decisions`） | ❌ |
| 进程内零网络跳鉴权 | ✅（`AuthorizationService::check` / `check_many`） | ❌（始终走 HTTP / JWT） |
| 跨语言后端决策与用户信息 API | ✅（`/integration/v1/decisions`、`v1/v2/userinfo`） | ✅（OIDC 令牌 + Management API） |
| 机器对机器服务凭证 | ✅（`client_secret_basic`、`private_key_jwt`、`tls_client_auth` + 重叠轮换） | ✅（M2M OAuth 应用） |
| 细粒度权限生命周期（启用/停用/归档） | ✅ | ❌ |

授权的核心差异在于**粒度与实时性**。Logto 的 RBAC 运行在 API 资源与 OAuth Scope 层面；`rust-embedded-idp` 在 `(租户, 业务, 资源类型, 动作)` 层面定义权限，可按类型范围（`report::read`）、具体实例范围（`report::read::r001`）或 `business_admin` 授权，支持进程内同步检查或单次 HTTP 最多 100 项批量裁决，撤销立即生效。

### 多租户与治理

| 功能 | rust-embedded-idp（v4.0.0） | Logto |
| --- | --- | --- |
| 多租户组织 / 工作空间 | ✅（`enabled` 模式） | ✅（Organizations） |
| 单租户部署 | ✅（启动与 Schema 级显式固化 `disabled` 模式） | ✅（可选——不启用 Organizations 即为单租户） |
| 同一用户加入多个租户 | ✅ | ✅ |
| 全局个人门户（零租户注册、自助建租户） | ✅（V4 `tenant_v8`） | 需基于 Management API 自建 |
| 按租户定制登录页品牌 | ✅（草稿、预览、发布、回滚） | ✅（按组织品牌化 / BYUI） |
| 租户注册策略与邮箱规则 | ✅（固定入口 + 专属邀请链接双渠道独立开关、邮箱与用户名规则） | ✅（组织邀请 + 企业邮箱域名 JIT 自动入组） |
| 按租户收窄安全回调 / 来源白名单 | ✅ | 应用级配置 |
| 所有权转移与平台冻结 / 代办恢复 | ✅ | 需基于 Management API 自建 |
| 平台管理台（跨租户） | ✅ | ✅ |

两者都支持多租户和单租户。Logto 将 Organizations 作为可选层叠加在同一实例上；`rust-embedded-idp` 在启动与 Schema 边界将 `disabled` / `enabled` 显式固化，并内置开箱即用的 V4 租户治理闭环（双渠道注册控制、所有权转移、品牌发布/回滚、平台冻结与代办恢复）。

### 设备身份

| 功能 | rust-embedded-idp（v4.0.0） | Logto |
| --- | --- | --- |
| 绑定请求字节的密码学设备证明 | ✅ | ❌ |
| 带准入授权的宿主审批设备注册 | ✅ | ❌ |
| 带 CAS 保护的双签名密钥轮换 | ✅ | ❌ |
| 双向扫码登录（设备显码 `device_display` & 手机显码 `phone_display`） | ✅ | ❌ |
| Pending 会话交付确认与 `close_origin` 恢复 | ✅ | ❌ |
| 无人员会话的纯设备请求验签（`client_sync_transport`，保护离线同步上传） | ✅ | ❌ |
| 可嵌入设备自助 React 组件 | ✅（A04-A..D 组件与客户端；宿主提供原生签名器/扫码枪） | ❌ |

实体设备身份、请求字节级密码学绑定与双向扫码登录是 `rust-embedded-idp` 的核心差异化能力，Logto 没有对应功能。如果产品涉及工业终端、产线/工厂设备登记、工位扫码登录或离线同步上传验签，这是最关键的选型分水岭。

### 密码学与安全

| 功能 | rust-embedded-idp（v4.0.0） | Logto |
| --- | --- | --- |
| RS256 JWT | ✅（默认） | ✅ |
| Ed25519 设备证明 | ✅（默认） | ❌ |
| ML-DSA-44 后量子签名（FIPS 204 / RFC 9964） | ✅（可选启用，JWT 与设备证明相互独立） | ❌ |
| 四重凭证隔离（个人 / 业务 / 管理 / 服务凭证） | ✅ | 区分用户令牌与 M2M 令牌 |
| 写操作幂等回执与响应丢失恢复 | ✅（设备、扫码、服务凭证、账号安全） | 常规 REST |
| 标准 JWKS 与 OIDC Discovery | ✅ | ✅ |

### 协议与互操作

| 功能 | rust-embedded-idp（v4.0.0） | Logto |
| --- | --- | --- |
| OIDC（授权码流程 + PKCE S256） | ✅ | ✅ |
| OAuth 2.1 | ✅（部分） | ✅ |
| SAML（SP 或 IdP） | ❌ | ✅ |
| LDAP | ❌ | ❌ |
| 机器校验的 OpenAPI 3.1 合同 | ✅（6 份模块化规范，CI 持续校验） | ✅（Management API OpenAPI） |

### 开发体验、前端集成与运维

| 功能 | rust-embedded-idp（v4.0.0） | Logto |
| --- | --- | --- |
| 实现语言 | Rust crate 集合 | TypeScript / Node.js 服务 |
| 部署模型 | 嵌入 Rust 宿主进程（或配合 HTTP 联合决策服务） | 独立 HTTP 服务 |
| 数据库 | PostgreSQL（宿主注入，可安全与宿主业务表共用 Schema） | PostgreSQL（Logto 自管） |
| Schema 迁移 | 显式离线 CLI（`db-init`、`v4-schema`），启动绝不静默迁移 | Logto 自动管理 |
| 托管 SaaS / SOC2 / HIPAA | ❌（自托管 / 宿主自管） | ✅（Logto Cloud） |
| 可嵌入 UI 组件 | ✅（`@embedded-idp/react` 零 AntD 业务/设备组件 + `/admin` 权限/成员管理组件） | 托管登录页（SIE）/ BYUI 整包上传 + React 认证 Hook |
| 外部事件 Webhook | ❌（仅内部加密事务邮件 Outbox，无通用业务 Webhook） | ✅（Webhooks + Actions） |
| 多语言客户端 SDK 生态 | Rust crate + React/TS SDK + OpenAPI 3.1 HTTP | 覆盖 20+ Web/移动端/后端框架的官方 SDK |
| 分发方式 | Git / workspace 路径与本地 npm tarball（`publish = false`、`private: true`） | 官方 Docker 镜像、npm、Logto Cloud |

---

## 适合选择 rust-embedded-idp 的场景

- 你在构建 Rust 服务（或 Rust 平台底座 + 通过 `/integration/v1/decisions` 接入的多语言业务产品），希望身份编译在宿主进程边界内。
- 你需要资源实例级授权（`report::read::r001`）、批量候选 ID 过滤（单次最多 100 项）和即时撤权，而不愿为每个业务对象建一个 OAuth API 资源。
- 你的产品涉及实体设备登记、密码学设备证明、双向扫码登录或离线同步上传的纯设备验签。
- 你希望在自己的控制台里直接嵌入登录、设备自助、权限目录和租户成员管理 React 组件，而不强制跳转到独立后台。
- 你在离线、内网或高合规环境中运行，需要显式离线 Schema 控制、启动零黑盒迁移，以及现即可选启用的 ML-DSA-44 后量子签名。

## 适合选择 Logto 的场景

- 你近期就需要开箱即用的社交登录、Passkey、短信 OTP 或 MFA。
- 你需要 SAML 或企业级 SSO 联邦认证。
- 你希望直接使用托管云（Logto Cloud）及 SOC2 / HIPAA 合规背书。
- 你需要面向外部系统的异步事件 Webhook / Actions，以及官方维护的多框架 SDK 生态。
- API Scope 级别的 RBAC 已经满足你的授权需求。

---

## 汇总对比表

| 维度 | rust-embedded-idp（v4.0.0） | Logto |
| --- | --- | --- |
| 集成模型 | Rust 进程内库 + HTTP `/integration/v1/decisions` | 独立 HTTP 服务 |
| 认证方式 | 邮箱/密码、OIDC、密码学设备与双向扫码登录 | 邮箱、社交、Passkey、短信、MFA、SAML/SSO |
| 授权粒度 | 资源实例级（`report::read::r001`）+ 单次 100 项批量 | API 资源 / OAuth Scope 级 |
| 设备身份 | 完整生命周期、双向扫码、后量子设备证明 | 不支持 |
| 后量子密码学 | ML-DSA-44 可选启用（JWT 与设备证明） | 不支持 |
| 多租户 | 启动固化 `disabled`/`enabled` + V4 租户治理闭环 | 可选 Organizations |
| 可嵌入 React UI | 零 AntD 业务/设备组件 + `/admin` 管理组件 | 托管 SIE / BYUI + 认证 SDK Hook |
| 外部事件 Webhook | 不支持（仅内部邮件 Outbox） | Webhooks + Actions |
| 托管云 | ❌ | ✅（Logto Cloud） |
| Schema 控制 | 显式离线 CLI，宿主掌控 PostgreSQL | Logto 管理 PostgreSQL |

参考资料：[Logto 文档](https://docs.logto.io/introduction)、
[Logto GitHub](https://github.com/logto-io/logto)、
[Logto OSS vs Cloud](https://blog.logto.io/logto-oss-vs-cloud)。
