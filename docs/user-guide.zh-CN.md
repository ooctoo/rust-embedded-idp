# 用户手册（v4.0.0）

本手册介绍如何将 `rust-embedded-idp` 作为库嵌入 Rust 宿主、如何运行参考宿主进行开发、如何让独立或非 Rust 产品后端接入联合鉴权，以及如何集成 React 组件。建议先阅读 [README.zh-CN.md](../README.zh-CN.md)。

[English](user-guide.md) | [简体中文](user-guide.zh-CN.md)

---

## 目录

1. [核心概念](#1-核心概念)
2. [快速体验](#2-快速体验)
3. [本地开发环境搭建](#3-本地开发环境搭建)
4. [嵌入 Rust 宿主](#4-嵌入-rust-宿主)
5. [租户、治理与权限管理](#5-租户治理与权限管理)
6. [在产品后端接入授权](#6-在产品后端接入授权)
7. [React 集成](#7-react-集成)
8. [设备身份与扫码登录](#8-设备身份与扫码登录)
9. [后量子签名](#9-后量子签名)
10. [Schema 版本与升级](#10-schema-版本与升级)
11. [上线检查清单](#11-上线检查清单)

---

## 1. 核心概念

### 租户模式

模块在启动时固定为以下两种模式之一，并记录在 Schema 中：

- **`disabled`**（无租户）——单一业务域 `0`；不提供租户选择或租户治理界面，适合单产品部署。
- **`enabled`**（有租户）——真实业务租户；域 `0` 保留给平台管理。用户可显式加入多个租户，租户所有者管理各自工作空间。

模式在 Schema 初始化之前由配置确定，不能对已有 Schema 切换。

### 用户、个人账号与租户成员关系

一个用户拥有唯一的全局身份（账号 ID、邮箱、密码），同一用户可显式加入多个租户。

- 在 **V4（`tenant_v8`，`enabled` 模式）** 中，全局个人账号可在个人门户注册并验证邮箱，**允许零业务租户登录**；之后可自助创建租户（自动成为唯一所有者），或通过专属邀请链接、获准的固定入口加入已有租户。退出最后一个租户不影响个人门户登录与密码找回。
- 在 **`disabled` 模式**下，账号固定运行在业务域 `0`。

### 权限、角色与绑定

**权限**是按 `(租户, 业务)` 定义的 `(资源类型, 动作)` 对，例如 `report::read`、`invoice::create`。

**角色**在同一 `(租户, 业务)` 内对权限分组。为用户分配角色时支持三种范围：

- **类型范围**：`report::read` 覆盖该类型当前及未来的所有资源。
- **实例范围**：`report::read::r001` 仅覆盖 ID 为 `r001` 的资源。
- **`business_admin` 绑定**：每个 `(租户, 业务)` 一个，一步授予该业务所有已注册、已启用、未归档的权限（包含后续新增权限），但不授予 IdP 管理权限。

宿主通过 `AuthorizationService::check` / `check_many`（或 HTTP `POST /integration/v1/decisions`）检查授权。IdP 只计算有效授权；业务资源的真实存在性与租户归属由宿主负责核验。

### 业务范围隔离

不同租户（或同一租户内不同 `business_id`）下的同名权限是完全独立的记录。在租户 A 授予 `report::read` 不会影响租户 B。

### 四重身份与凭证隔离

`rust-embedded-idp` 将四类认证面严格拆分，用途、验证器与路由均不互通：

1. **个人门户会话**（V4 账号级自助与建租/入租）
2. **业务会话 / 令牌**（绑定具体租户的产品访问）
3. **管理会话 / 令牌**（平台与租户管理，模块路由根 `/admin`，参考宿主嵌套在 `/api/admin`）
4. **服务凭证**（产品后端调用 `/integration/v1/*` 与 `/integration/v2/*`）

任意一面的凭证都无法在另一面复用。

---

## 2. 快速体验

### 方式一：Docker 一键启动（管理后台）

只需 Docker 和 Compose v2，无需本机安装 Rust 或 Node 工具链：

```sh
./scripts/docker_quickstart.sh admin@example.test
```

脚本默认拉取预构建镜像，传入 `--build` 可从源码构建。按提示设置密码。脚本会启动隔离的 PostgreSQL、初始化 `tenant_v6` 并创建平台管理员。打开 [http://127.0.0.1:9200/](http://127.0.0.1:9200/) 进入管理后台（请使用 `127.0.0.1` 而非 `localhost`，浏览器会话校验完整来源）。

自定义端口、持久卷与日常启停见 [Docker 启动指南](docker-quickstart.zh-CN.md)。

### 方式二：完整 V4 本机体验

如需一并体验个人门户、租户治理、登录页品牌化、Mailpit 邮件验证和独立 HTTP 报告产品，准备一个名为 `pg` 且已映射本机端口的 PostgreSQL 18 测试容器后执行：

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
cargo build --locked -p embedded-idp-app
docker pull axllent/mailpit:v1.27.8
python3 -B scripts/run_v4_experience.py --pg-container pg
```

操作步骤及 `tenant_v7 -> tenant_v8` 存量升级演练见 [V4 本地体验指南](v4-local-experience.zh-CN.md)。

---

## 3. 本地开发环境搭建

### 前置要求

- Rust stable
- Node.js 22
- pnpm 10.30.1
- PostgreSQL（本机安装或 Docker 容器）

### 第一步：构建 Web 资源

`embedded-idp-app` 在编译时嵌入 `web/dist/management`，须先构建 Web 资源：

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
```

### 第二步：生成配置模板

```sh
./scripts/dev_env.sh disabled init
./scripts/dev_env.sh enabled init
```

生成 `.env`、`.env.disabled`、`.env.enabled`，不会覆盖已有文件。

### 第三步：配置数据库

编辑 `.env`，设置：

```sh
EMBEDDED_IDP_APP_PG_URI=postgres://user:pass@localhost:5432/mydb
```

### 第四步：生成签名密钥

```sh
./scripts/dev_env.sh disabled key-init
```

创建 `.local/idp-signing-key.der`（RSA-3072 PKCS#8 DER，`chmod 600`）。两种模式默认共用此密钥，已存在时不会覆盖。

### 第五步：初始化 Schema

对于默认 `dev_env.sh` 参考模式（默认 `tenant_v6`，设置 `EMBEDDED_IDP_APP_DEVICE_PROOF_ALGORITHM=ML-DSA-44` 时为 `tenant_v7`）：

```sh
./scripts/dev_env.sh disabled db-init
./scripts/dev_env.sh enabled  db-init
```

如需启用个人账号与租户治理，请另选一个**全新 Schema**，跳过上面的 `db-init`，使用自己的 JSON 宿主配置文件 `host.json` 初始化 `tenant_v8`。已有数据的环境请先查阅[兼容性说明](compatibility.zh-CN.md)。

```sh
cargo run --locked -p embedded-idp-app -- v4-schema init --config host.json
```

初始化会保留同一 PostgreSQL Schema 中与 IdP 无关的宿主业务表，并在出现对象名冲突时原子回滚。对已准备好的 Schema 再次执行只验证结构，不修改数据。

### 第六步：初始化平台管理员

下列管理员初始化和启动命令适用于 `dev_env.sh` 模式。使用 JSON 配置的 V4 宿主请参阅[完整 V4 体验](v4-local-experience.zh-CN.md)。

每种模式执行一次。密码只能通过标准输入传入，不能写入命令行参数或 `.env`：

```sh
read -rs ADMIN_PASSWORD && printf '\n'
printf '%s\n' "$ADMIN_PASSWORD" | \
  ./scripts/dev_env.sh disabled bootstrap-admin \
    --email admin@example.test --password-stdin
printf '%s\n' "$ADMIN_PASSWORD" | \
  ./scripts/dev_env.sh enabled bootstrap-admin \
    --email admin@example.test --password-stdin
unset ADMIN_PASSWORD
```

重复执行只核对已有管理员，不会重置密码。

### 第七步：启动参考宿主

```sh
./scripts/dev_env.sh disabled start   # http://127.0.0.1:9100/
./scripts/dev_env.sh enabled  start   # http://127.0.0.1:9200/
```

就绪检查在 `GET /readyz`。启动绝不自动执行迁移或修复数据。

---

## 4. 嵌入 Rust 宿主

Rust crate 可通过 Git 或本地路径引入。在本工作区之外的 Axum 应用中，将以下依赖加入 `Cargo.toml`。所有 IdP crate 使用同一个发布标签，并提交应用的 `Cargo.lock`，锁定实际解析的提交。

```toml
[dependencies]
axum = "0.7"
embedded-idp-core = { git = "https://github.com/ooctoo/rust-embedded-idp.git", tag = "v4.0.0" }
embedded-idp-axum = { git = "https://github.com/ooctoo/rust-embedded-idp.git", tag = "v4.0.0" }
embedded-idp-security = { git = "https://github.com/ooctoo/rust-embedded-idp.git", tag = "v4.0.0" }
embedded-idp-storage-postgres = { git = "https://github.com/ooctoo/rust-embedded-idp.git", tag = "v4.0.0" }
```

在新项目中先运行 `cargo generate-lockfile`，再运行 `cargo check --locked`。包含运行时和报告路由的完整宿主依赖见[示例清单](../examples/no-tenant-host/Cargo.toml)。

Core 服务与 PostgreSQL 存储构造函数均为**同步接口**，由宿主显式注入类型化配置。以下精简示例对应可运行的 [`examples/no-tenant-host/src/main.rs`](../examples/no-tenant-host/src/main.rs)：

```rust
use std::sync::Arc;
use axum::{routing::get, Router};
use embedded_idp_axum::{
    browser_session_router, tenant_auth_router, tenant_self_router,
    with_abuse_admission, with_anonymous_login_budget, AnonymousLoginBudget,
    BrowserSessionHttpConfig,
};
use embedded_idp_core::{access::*, *};
use embedded_idp_security::*;
use embedded_idp_storage_postgres::{PostgresAccessStore, PostgresStorageAdapter};

// 1. 构建 PostgreSQL 适配器与存储（同步调用；
//    启用 ML-DSA-44 设备证明时改用 new_with_device_pqc(..., true)）。
let adapter = PostgresStorageAdapter::new(pg_config)?;
let store = PostgresAccessStore::new(adapter, TenancyMode::Disabled)?;
let catalog = PermissionCatalog::new(vec![])?;
store.check_readiness(&catalog)?;

// 2. 加载签名密钥并构建 JWT 服务。
let key = JwtSigningKey::from_bytes(JwtSigningAlgorithm::Rs256, key_bytes)?;
let jwt = JwtService::from_signing_key(
    ProductionJwtConfig {
        issuer: issuer.clone(),
        audience: "my-business-api".into(),
        scope: "openid profile email".into(),
        access_token_ttl_secs: 900,
        refresh_token_ttl_secs: 86_400,
        clock_skew_secs: 0,
    },
    key,
    AccessTokenPurpose::Business,
)?;

// 3. 组合 Core 服务，并共享 Argon2id 密码计算预算。
let password_work = PasswordWorkBudget::default();
let auth = Arc::new(
    CoreTenantAuthenticationService::new(
        TenancyMode::Disabled,
        auth_config,
        TenantLoginEntry {
            client_id: client_id.clone(),
            login_entry: "business".into(),
            policy: LoginTenantPolicy::Fixed { tenant_id: "0".into() },
            require_device_proof: false,
        },
        store.clone(),
        jwt,
        SecureRefreshTokenGenerator,
        Sha256RefreshTokenDigester,
        SystemClock,
        UuidV7IdGenerator,
    )?
    .with_password_work_budget(password_work.clone()),
);
let access = Arc::new(CoreAccessService::new(
    TenancyMode::Disabled,
    catalog,
    store.clone(),
));

// 4. 在业务 Router 中挂载可组合的 IdP Axum 路由，
//    并叠加防滥用准入与匿名登录预算保护。
let router = Router::new()
    .merge(tenant_auth_router(auth.clone()))
    .merge(browser_session_router(
        auth.clone(),
        BrowserSessionHttpConfig::new(
            &browser_origin,
            "idp_business",
            "/auth/browser",
            AccessTokenPurpose::Business,
        )?,
    )?)
    .merge(tenant_self_router(auth.clone(), access.clone()))
    .route("/api/reports/:id", get(read_report))
    .with_state(app_state);

let abuse = Arc::new(InMemoryAbuseAdmission::new_random(AdmissionPolicy::default())?);
let app = with_abuse_admission(
    with_anonymous_login_budget(router, AnonymousLoginBudget::default()),
    abuse,
);
```

宿主负责注入数据库配置、签名密钥、邮件提供商（启用注册/恢复邮件时）、`/oidc/authorize` 的可信主体解析以及设备准入策略。完整契约见[宿主集成说明](host-integration-v1.md)，完整可运行工程见 [`examples/no-tenant-host`](../examples/no-tenant-host/README.zh-CN.md) 与 [`examples/tenant-host`](../examples/tenant-host/README.zh-CN.md)。

### 模块路由根路径

`embedded-idp-axum` 自有以下模块内路由前缀，外层前缀由宿主决定（例如 `embedded-idp-app` 将 `/admin` 嵌套在 `/api` 下，对外为 `/api/admin/*`）：

| 模块路由根 | 用途 |
| --- | --- |
| `/auth` | 登录、注册、刷新、本人角色、浏览器 Cookie 路由（`/auth/browser/*`）、托管登录（`/auth/hosted/authorize`） |
| `/devices` | 租户设备注册、密钥轮换、解绑、心跳与证明 |
| `/oidc` | OIDC 授权、令牌、userinfo、introspect、revoke |
| `/.well-known/openid-configuration` | OIDC Discovery |
| `/admin` | 管理认证与管理 API（可独立挂载、嵌套至 `/api/admin`，或省略） |
| `/integration/v1/decisions`、`/integration/v1/userinfo`、`/integration/v2/userinfo` | 服务凭证联合鉴权与用户信息查询（可选挂载） |

完整路径清单见[路由清单](api/route-inventory.md)与 [OpenAPI 3.1 合同索引](api/README.zh-CN.md)。SPA/BFF 托管登录及原生/桌面 OIDC 回调示例见 [`examples/hosted-login-product`](../examples/hosted-login-product/README.zh-CN.md) 与[原生与桌面登录回调登记](oidc-native-login-examples.zh-CN.md)。

---

## 5. 租户、治理与权限管理

### 进入管理后台

打开参考宿主根 URL（如 `http://127.0.0.1:9200/`），使用 bootstrap 初始化的平台管理员邮箱和密码登录。

- `enabled` 模式下，平台管理员操作域 `0`（**租户管理**、**账号安全**、**客户端管理**、**平台审计**）。
- 租户所有者与租户管理员登录租户管理台，租户选择器仅列出其具备管理资格的租户。

### 权限目录、角色与成员绑定

1. **创建权限定义**：进入**权限目录**，填写**业务 ID**（如 `reports`）、**资源类型**（如 `report`）、**动作**（如 `read`）和说明并保存。
2. **创建角色**：进入**角色与权限**，在同一 `(租户, 业务)` 下新建角色并关联权限目录中的权限。
3. **为用户绑定角色**：进入**成员管理**，选择目标成员并分配角色：
   - **类型范围**：资源 ID 留空，覆盖该类型当前及未来全部资源。
   - **实例范围**：填写具体资源 ID（如 `sample-report`）。
   - 或直接分配该业务的 **`business_admin`**，一步覆盖该业务所有已注册、已启用、未归档的权限。
4. **诊断与撤销**：在**权限诊断**可即时核验任意成员对指定资源的判定结果；在**成员管理**移除绑定后，下一次权限检查立即生效。

### V4 租户治理与品牌化

启用 V4（`tenant_v8`）治理能力后，租户管理台还会提供：

- **租户治理**：分别控制专属邀请链接与获准固定入口的注册开关、配置邮箱/用户名规则、控制普通成员是否在个人门户可见本租户、任免租户管理员、转移所有权（原所有者自动降为普通成员）以及为存量未认领租户指定首任所有者。
- **登录渠道**：从平台已核准的回调 URI 和浏览器来源中收窄本租户允许启用的子集。
- **登录页品牌**：编辑显示名称、说明、语言、主色和 PNG Logo，支持保存草稿、预览、发布与回滚到上一发布版本。
- **应用凭证**：为产品后端登记服务、绑定 `(business_id, token_profile)`、按需勾选 `userinfo` 读取授权，并执行凭证轮换与撤销。

---

## 6. 在产品后端接入授权

### 进程内检查（Rust 嵌入模式）

`AuthorizationService::check` 与 `check_many` 均为同步方法；在异步 Axum Handler 中应放入 `tokio::task::spawn_blocking` 执行（见 [`examples/no-tenant-host/src/reports.rs`](../examples/no-tenant-host/src/reports.rs)）：

```rust
use embedded_idp_core::access::{
    AccessDecision, AccessQuery, AuthorizationService, BatchAccessQuery,
};

// 单资源实例检查
let decision = authorization.check(AccessQuery {
    tenant_id: actor.tenant_id.clone(),
    business_id: "reports".into(),
    subject_id: actor.subject_id.clone(),
    resource_type: "report".into(),
    action: "read".into(),
    resource_id: Some("r001".into()),
})?;

if decision != AccessDecision::Allow {
    return Err(StatusCode::FORBIDDEN);
}

// 批量检查（1..=100 项，须同属一个 tenant_id / business_id / subject_id）
let decisions = authorization.check_many(BatchAccessQuery {
    queries: candidate_ids
        .iter()
        .map(|id| AccessQuery {
            tenant_id: actor.tenant_id.clone(),
            business_id: "reports".into(),
            subject_id: actor.subject_id.clone(),
            resource_type: "report".into(),
            action: "read".into(),
            resource_id: Some(id.clone()),
        })
        .collect(),
})?;
```

### HTTP 决策 API（独立部署或非 Rust 产品后端）

独立部署的产品后端在 `Authorization: Bearer <service_credential>` 中携带服务凭证（亦支持 OAuth 模式的 `client_secret_basic`、`private_key_jwt` 与 `tls_client_auth`），并将用户业务 access token 放在 JSON 请求体的 `subject_token` 字段中：

```http
POST /integration/v1/decisions HTTP/1.1
Authorization: Bearer <service_credential>
Content-Type: application/json
```

请求体（每次 1–100 项；未知字段会直接返回 `400`；`tenant_id` **不**由调用方传入，而是从校验通过的 `subject_token` 解析并与服务所属租户核对）：

```json
{
  "business_id": "reports",
  "token_profile": "reports-web",
  "subject_token": "<user-access-token>",
  "checks": [
    { "resource_type": "report", "action": "read", "resource_id": "r001" },
    { "resource_type": "report", "action": "read", "resource_id": "r002" }
  ]
}
```

响应（`200 OK`，附带 `Cache-Control: no-store` 与 `X-Request-Id: <uuid>`）：

```json
{
  "tenant_id": "tenant-a",
  "business_id": "reports",
  "results": [
    { "index": 0, "decision": "allow" },
    { "index": 1, "decision": "deny" }
  ]
}
```

如服务已显式获授 `read_user_info`（或 v2 细粒度 `userinfo.*` 权限），还可使用同一服务凭证调用 `POST /integration/v1/userinfo`（请求体为 `{ "business_id", "token_profile", "subject_token" }`），或调用 `POST /integration/v2/userinfo`（额外必填 `"fields"` 数组，从 `"profile"`、`"email"`、`"entitlements"` 中选 1–3 项），按授权范围获取当前用户资料与本业务带范围的角色列表。

服务凭证在租户管理台的**应用凭证**页面（或 `/admin/integration/services`）创建；明文密钥仅首次签发时展示一次，轮换支持最长 24 小时重叠窗口（`overlap_seconds`）以实现零停机切换。

详见[联合鉴权详细设计](integration-decisions-design.zh-CN.md)、[OpenAPI 3.1 合同](api/integration-decisions-openapi.json)与 Node.js 22 示例 [`examples/http-report-product`](../examples/http-report-product/README.zh-CN.md)。

---

## 7. React 集成

### 独立管理后台

`embedded-idp-app` 编译时已嵌入 `web/dist/management`，本地开发无需单独起前端服务。

### 可嵌入业务与自助组件（`@embedded-idp/react`）

运行 `pnpm add @embedded-idp/react` 从 npm 安装。如需验证本地改动，可在仓库执行 `pnpm --dir web build`，再从本地包目录或 tarball 安装。

主入口由宿主提供 React 19，**不依赖 Ant Design**、**不引入全局 CSS**，支持通过 `--embedded-idp-*` CSS 变量定制主题：

```tsx
import { EmbeddedAuth, EmbeddedIdentityClient } from "@embedded-idp/react";
import "@embedded-idp/react/style.css";

// 传入宿主业务路由前缀，本例的 /auth/... 挂载于根路径。
// 同源 HttpOnly Refresh Cookie 模式传入 { mode: "cookie" }。
const identity = new EmbeddedIdentityClient("/", undefined, {
  mode: "cookie",
});

export function LoginSection() {
  return (
    <EmbeddedAuth
      client={identity}
      businessId="reports"
      language="zh-CN"
    />
  );
}
```

主入口还导出设备自助组件（`DeviceSelfService`、`DeviceRegistration`、`DeviceKeyRotation`、`DeviceScanLogin`、`ScanSourceEntry`）与账号安全组件（`AccountSecurityPanel`、`PasswordRecovery`）。

### 可嵌入管理组件（`@embedded-idp/react/admin`）

`/admin` 子入口允许宿主控制台直接挂载权限目录与租户成员管理，而无需重复造轮子。它使用独立的 `ManagementClient`（仅接受管理会话，不接受业务令牌），需由宿主提供 React 19、Ant Design 5 与 `@ant-design/v5-patch-for-react-19`：

```tsx
import {
  ManagementClient,
  PermissionDirectory,
} from "@embedded-idp/react/admin";
import "@embedded-idp/react/admin/style.css";

const management = new ManagementClient("/api", { mode: "cookie" });

export function PermissionSettings({
  tenantId,
  businessId,
}: {
  tenantId: string;
  businessId: string;
}) {
  return (
    <PermissionDirectory
      key={`${tenantId}:${businessId}`}
      client={management}
      tenant={tenantId}
      business={businessId}
    />
  );
}
```

`@embedded-idp/react/admin` 同时导出 `TenantMemberDirectory` 与 `TenantMemberActions`，用于在宿主控制台中嵌入租户成员目录与成员操作。Cookie 恢复、跨标签页同步与 `beforeSessionChange` 钩子详见[React 集成说明](react-ui-integration-design.zh-CN.md)。

---

## 8. 设备身份与扫码登录

设备遵循严格的宿主管控生命周期：

| 阶段 | 行为 |
| --- | --- |
| 注册 | 宿主核准规范设备 UUID、稳定请求 UUID、固定公钥与可信准入范围（`x-embedded-idp-device-admission`） |
| 激活 | 宿主启用设备；不会复活旧会话、旧刷新令牌或旧挑战 |
| 密钥轮换 | 新旧密钥共同签署 `DEVICE-KEY-ROTATION-V2`，并对预期 key ID / 版本执行 CAS |
| 扫码登录（设备显码 `device_display`） | 目标已注册设备展示动态二维码（`D1.…`）；手机端已认证业务用户扫码并显式确认目标设备 |
| 扫码登录（手机显码 `phone_display`） | 手机端已认证用户出示一次性码（`P1.…`）；目标已注册设备扫描后，用户在手机端显式确认已关联的目标设备 |
| 交付确认 | 批准后生成唯一 Pending 会话；经宿主放行与设备 `receipt_nonce` 回执确认才激活；`close_origin` 可确定性终止未决的创建/认领操作 |
| 纯设备传输验签 | `verify_device_transport_request` 无需人员会话即可核验活跃设备、当前公钥、一次性挑战与原始请求体（`client_sync_transport`），适用于保护离线同步上传 |
| 解绑 / 停用 | 带版本保护的精确解绑，并返回作用域化的操作回执以支持响应丢失恢复 |

设备证明绑定 HTTP 方法、含外层前缀的外部路径、原始请求字节、租户、audience，扫码流程还额外绑定由服务端入口配置派生的 `scan-context-sha256`。

自助 React 组件与客户端（A04-A 至 A04-D）均由 `@embedded-idp/react` 导出：
[A04-A（列表/详情/解绑）](a04-a-integration.zh-CN.md)、
[A04-B（设备注册）](a04-b-integration.zh-CN.md)、
[A04-C（密钥轮换）](a04-c-integration.zh-CN.md)、
[A04-D（扫码登录）](a04-d-integration.zh-CN.md)。

---

## 9. 后量子签名

默认算法保持 RS256（JWT）与 Ed25519（设备证明），可分别为二者独立启用 ML-DSA-44（FIPS 204 / RFC 9964）：

**为 JWT 启用 ML-DSA-44：**

```sh
export EMBEDDED_IDP_APP_SIGNING_ALGORITHM=ML-DSA-44
export EMBEDDED_IDP_APP_SIGNING_KEY_FILE=.local/idp-mldsa-seed.bin
./scripts/dev_env.sh disabled key-init   # 仅在种子文件不存在时创建仅所有者可读的 32 字节种子
```

**为租户设备证明启用 ML-DSA-44：**

设备侧后量子证明需要 `tenant_v7` 或 `tenant_v8` Schema（不能运行在 `tenant_v6` 上）：

```sh
export EMBEDDED_IDP_APP_DEVICE_PROOF_ALGORITHM=ML-DSA-44
./scripts/dev_env.sh disabled db-init    # 初始化 tenant_v7（启用 V4 治理则用 v4-schema init 初始化 tenant_v8）
```

关键运维提示：

- 两种算法不会互相静默降级；切换算法需要重新签发 JWT 或重新登记匹配的设备密钥。
- ML-DSA-44 原始签名为 2,420 字节（Ed25519 为 64 字节）；JWT 中的 base64url 签名占 3,227 字符（比 RSA-3072 多 2,715 字符），启用前须核对反向代理请求头大小限制。
- 严格 ML-DSA-only 模式的 OIDC Discovery 刻意不声明 RS256 兼容。
- ML-DSA 只保障签名真实性，不加密 JWT 内容，也不自动提供后量子 TLS 密钥交换。

详见[密码算法说明](post-quantum-signatures.md)。

---

## 10. Schema 版本与升级

启动绝不自动执行迁移。对存量 Schema 升级须按对应路径离线执行：

| 来源 | 目标 | 升级方式 |
| --- | --- | --- |
| `tenant_v2` | `tenant_v3` | 离线显式映射脚本（`scripts/migrate_business_scope.sql`），见[业务授权设计](business-domain-authorization-design-v1.md) |
| `tenant_v3 / v4 / v5` | `tenant_v6` | 分步离线升级，见[扫码登录升级手册](device-scan-login-upgrade.zh-CN.md) |
| `tenant_v6` | `tenant_v7` | 不支持原地升级；启用 ML-DSA-44 设备证明须初始化全新 `tenant_v7` Schema |
| `tenant_v7` | `tenant_v8`（V4） | 保留设备 PQC 数据直接升级：依次执行 `embedded-idp-app v4-schema preflight` → `upgrade` → `check`（空库直接 `v4-schema init`），见 [V4 治理实施方案](platform-account-tenant-governance-plan.md) |

升级前务必全量备份、在维护窗口停止所有写入者，并先在与生产等量的副本上完成验证。

---

## 11. 上线检查清单

`embedded-idp-app` 仅供开发和集成验证。生产宿主必须自行承担：

- **TLS 终止**：覆盖全部对外及内部服务端点。
- **外部限流与防滥用**：配合内置的 `PasswordWorkBudget`、`AnonymousLoginBudget` 与 `InMemoryAbuseAdmission` 共同防护。
- **密钥管理与轮换**：签名私钥、交付加密密钥和服务凭证密钥存入 KMS / Vault，生产环境不放入明文环境文件。
- **设备准入策略**：由宿主定义业务侧谁有权审批设备注册及扫码目标展示资料。
- **PostgreSQL 连接池、备份与升级演练**：每次 Schema 升级前先在副本验证迁移和备份恢复。
- **审计日志留存**：按合规要求配置归档与留存周期。
- **OIDC 与代理兼容性**：若下游 OIDC 客户端强依赖 OIDC Discovery 1.0 RS256 兼容，保持默认 RS256；若启用 ML-DSA-44，核对网关请求头长度上限。

请核对实际开放功能的 [API 契约](api/README.zh-CN.md)。[v2 安全交付文档](rust-embedded-idp-production-security-delivery-v2.md)包含历史迁移步骤和 SUT 专用部署要求。
