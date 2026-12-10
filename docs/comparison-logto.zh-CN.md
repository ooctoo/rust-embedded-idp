# 与 Logto 的功能对比

本文对比 `rust-embedded-idp` 与 [Logto](https://logto.io/)，帮助你判断哪个更适合你的场景。两个项目没有绝对的优劣之分——它们解决的是不同的问题。

[English](comparison-logto.md) | [简体中文](comparison-logto.zh-CN.md)

---

## 核心区别

**Logto** 是独立身份平台。你把它作为独立服务运行，通过 HTTP 调用其 API。你的应用信任 Logto 颁发的 JWT，并调用其管理 API 来控制用户、角色和组织。Logto 自己管理数据库、登录和管理 UI，以及扩容。

**rust-embedded-idp** 是一个库。你把它加入 Rust 工作区，注入数据库连接和安全适配器，把它的路由挂到 Axum 路由器里，你的宿主进程就成为了身份服务。身份、业务授权和你的领域逻辑共享同一个进程边界和同一个 PostgreSQL 数据库（或者不同 schema，由你决定）。

实际影响：对独立 Web 应用来说，Logto 更快上手。当你希望身份规则成为编译服务的一部分、不产生额外的进程跳转，或者当你的授权模型与业务领域紧密耦合时，`rust-embedded-idp` 更合适。

---

## 功能对比

### 认证

| 功能 | rust-embedded-idp | Logto |
| --- | --- | --- |
| 邮箱 + 密码登录 | ✅ | ✅ |
| 注册时邮箱验证 | ✅ | ✅ |
| 密码重置 / 找回 | ✅ | ✅ |
| 社交登录（Google、GitHub 等） | ❌ | ✅ |
| Passkey / WebAuthn | ❌ | ✅ |
| 短信 / 手机 OTP | ❌ | ✅ |
| MFA（TOTP、备用码） | ❌ | ✅ |
| 企业 SSO（SAML、OIDC IdP） | ❌ | ✅ |
| Magic-link 登录 | ❌ | ✅ |
| 浏览器 HttpOnly Cookie 会话 | ✅ | ✅ |
| 会话刷新与撤销 | ✅ | ✅ |

Logto 提供更多认证方式。`rust-embedded-idp` 专注于邮箱/密码和完善的会话模型，其他认证方式留给宿主或未来扩展。

### 授权

| 功能 | rust-embedded-idp | Logto |
| --- | --- | --- |
| 基于角色的访问控制（RBAC） | ✅ | ✅ |
| 资源实例级范围（`report::read::r001`） | ✅ | ❌（范围在 API 资源级，不在对象级） |
| 按租户、按业务的权限目录 | ✅ | ✅（按组织） |
| `business_admin` 快捷绑定 | ✅ | ❌ |
| 批量授权检查（候选 ID 列表） | ✅ | ❌ |
| 进程内 `check` / `check_many` 调用 | ✅ | ❌（始终走 HTTP） |
| 机器对机器服务凭证 | ✅ | ✅ |
| 细粒度权限状态（启用/归档） | ✅ | ❌ |

授权的核心差异在于粒度。Logto 的 RBAC 在 API 资源和 OAuth Scope 层面工作。`rust-embedded-idp` 在 `(资源类型, 动作, 资源 ID)` 层面定义权限——可以单独授予 `report::read::r001` 而不授予 `report::read::r002`，不需要为每份报告管理一个 API 资源。

### 多租户

| 功能 | rust-embedded-idp | Logto |
| --- | --- | --- |
| 多租户组织 | ✅ | ✅ |
| 同一用户加入多个租户 | ✅ | ✅ |
| 按租户定制登录页品牌 | ✅ | ✅ |
| 租户固定登录流程 | ✅ | ✅ |
| 认证后选择租户 | ✅ | ✅（组织选择器） |
| 租户注册策略和邮箱规则 | ✅ | ❌ |
| 所有权转移 | ✅ | ❌ |
| 平台管理台（跨租户） | ✅ | ✅ |
| 单租户（disabled）模式 | ✅ | ❌（始终多租户） |

### 设备身份

| 功能 | rust-embedded-idp | Logto |
| --- | --- | --- |
| 密码学设备证明 | ✅ | ❌ |
| 宿主审批的设备注册 | ✅ | ❌ |
| 双签名密钥轮换 | ✅ | ❌ |
| 双向扫码登录 | ✅ | ❌ |
| 交付确认与恢复 | ✅ | ❌ |
| 设备自助 UI 组件 | ✅（部分完成） | ❌ |
| 离线设备同步传输 | ✅ | ❌ |

设备身份和对请求字节的密码学绑定是 `rust-embedded-idp` 的核心特性，Logto 没有对应功能。如果你的产品涉及实体设备、工厂注册、扫码访问控制或离线同步，这是主要的差异点。

### 密码学与安全

| 功能 | rust-embedded-idp | Logto |
| --- | --- | --- |
| RS256 JWT | ✅ | ✅ |
| Ed25519 设备证明 | ✅ | ❌ |
| ML-DSA-44（后量子，可选） | ✅ | ❌ |
| 真实 JWKS 端点 | ✅ | ✅ |
| OIDC Discovery | ✅ | ✅ |
| 生产环境无开发令牌捷径 | ✅ | ✅ |

### 协议与互操作

| 功能 | rust-embedded-idp | Logto |
| --- | --- | --- |
| OIDC（授权码流程） | ✅ | ✅ |
| OAuth 2.1 | ✅（部分） | ✅ |
| SAML（SP 或 IdP） | ❌ | ✅ |
| LDAP | ❌ | ❌ |
| 标准 JWKS 和 Discovery | ✅ | ✅ |

Logto 在协议支持上更广，特别是用于企业集成的 SAML。`rust-embedded-idp` 覆盖了典型 Web 和移动客户端所需的 OIDC 和 OAuth。

### 开发体验与运维

| 功能 | rust-embedded-idp | Logto |
| --- | --- | --- |
| 语言 | Rust 库 | TypeScript 服务 |
| 部署模型 | 嵌入宿主进程 | 独立 HTTP 服务 |
| 数据库 | PostgreSQL（注入） | PostgreSQL（自管） |
| Schema 所有权 | 宿主控制，显式初始化 | Logto 管理 |
| Docker 快速启动 | ✅ | ✅ |
| 托管 SaaS 选项 | ❌ | ✅（Logto Cloud） |
| SOC2 / HIPAA 合规 | ❌（自管） | ✅（Logto Cloud） |
| 管理 REST API | ✅ | ✅ |
| 可嵌入 React 组件 | ✅ | ✅（预置 UI） |
| 登录页定制 | ✅（按租户品牌化） | ✅（完全自定义 UI） |
| Webhook / 事件 Outbox | ✅（Outbox，可选） | ✅ |

---

## 适合选择 rust-embedded-idp 的场景

- 宿主是 Rust 服务，希望身份编译进去，而不是通过 HTTP 调用。
- 需要资源实例级授权（`report::read::r001`），而不是 API Scope 级 RBAC。
- 产品涉及实体设备注册、密码学设备绑定、扫码访问控制或离线同步传输。
- 希望身份与业务授权和领域数据共享同一个事务边界。
- 在网络隔离或单一供应商环境下构建，需要对 schema 和进程有完全控制权。
- 现在就需要后量子（ML-DSA-44）签名支持（可选启用）。

## 适合选择 Logto 的场景

- 近期需要社交登录、Passkey、短信 OTP 或 MFA。
- 需要 SAML 或企业 SSO 联邦认证。
- 需要托管云选项（Logto Cloud）以及 SOC2/HIPAA 合规。
- 宿主不是 Rust，或倾向于语言无关的 HTTP 服务。
- 希望使用供应商维护的广泛 SDK 生态系统。
- API Scope 级 RBAC 已满足授权需求。

---

## 汇总对比表

| 维度 | rust-embedded-idp | Logto |
| --- | --- | --- |
| 集成模型 | Rust 库，进程内 | 独立 HTTP 服务 |
| 认证方式 | 邮箱/密码 | 邮箱、社交、Passkey、短信、MFA、SSO |
| 授权粒度 | 资源实例级 | API Scope 级 |
| 设备身份 | 完整生命周期 + PQ 证明 | 不支持 |
| 后量子密码学 | ML-DSA-44 可选启用 | 不支持 |
| 多租户 | ✅ 含治理控制 | ✅ |
| 托管云 | ❌ | ✅（Logto Cloud） |
| 语言/运行时 | Rust | TypeScript / Node.js |
| Schema 控制 | 显式，宿主所有 | Logto 管理 |
| 离线/网络隔离 | ✅ | 仅自托管 |

参考资料：[Logto 文档](https://docs.logto.io/introduction)、
[Logto GitHub](https://github.com/logto-io/logto)、
[Logto OSS vs Cloud](https://blog.logto.io/logto-oss-vs-cloud)。
