# 用户手册

本手册介绍如何将 `rust-embedded-idp` 作为库嵌入 Rust 宿主、如何操作独立参考服务进行开发，以及如何集成 React 组件。建议先阅读 [README.zh-CN.md](../README.zh-CN.md)。

[English](user-guide-en.md) | [简体中文](user-guide-zh.md)

---

## 目录

1. [核心概念](#1-核心概念)
2. [Docker 快速体验](#2-docker-快速体验)
3. [本地开发环境搭建](#3-本地开发环境搭建)
4. [嵌入 Rust 宿主](#4-嵌入-rust-宿主)
5. [租户与权限管理](#5-租户与权限管理)
6. [在产品后端接入授权](#6-在产品后端接入授权)
7. [React 集成](#7-react-集成)
8. [设备身份](#8-设备身份)
9. [后量子签名](#9-后量子签名)
10. [Schema 升级](#10-schema-升级)
11. [上线检查清单](#11-上线检查清单)

---

## 1. 核心概念

### 租户模式

模块在启动时固定为以下两种模式之一：

- **`disabled`**（无租户）——单一业务域 `0`；没有租户选择或租户管理界面。适合单产品部署。
- **`enabled`**（有租户）——真实租户；域 `0` 保留给平台管理。用户登录后选择租户进入；平台管理员可创建租户、管理账号。

模式在 `db-init` 之前由配置决定，对已有 schema 不可更改。

### 用户、租户与成员关系

一个用户有一套身份（邮箱、密码、user ID）。同一用户可以是多个租户的成员，每份成员关系须显式建立。创建用户时必须同时关联至少一个租户。

### 权限、角色与绑定

**权限**是按 `(租户, 业务)` 定义的 `(资源类型, 动作)` 对。例如：`report::read`、`invoice::create`。

**角色**对权限分组。用户在特定范围获得角色：

- **类型范围**：`report::read` 适用于该类型的所有资源。
- **实例范围**：`report::read::r001` 只适用于 ID 为 `r001` 的资源。

**`business_admin`** 绑定一步授予该业务所有已注册、已启用、未归档的权限。

宿主通过调用 `AuthorizationService::check`（或批量版 `check_many`）来检查授权，参数为认证后的用户、租户、业务、资源类型、动作和资源 ID。IdP 只管理定义；宿主决定每个 `resource_type/action` 的业务含义和检查位置。

### 业务范围隔离

不同租户（或同一租户内不同业务 ID）下同名的权限是独立记录。在租户 A 授予 `report::read` 对租户 B 没有任何影响。

### 管理认证与业务认证隔离

管理会话（用于管理后台）使用独立的 JWT、独立的路由前缀（`/api/admin`）和独立的客户端。管理令牌不能调用业务路由，反之亦然。

---

## 2. Docker 快速体验

只需 Docker 和 Compose v2，无需本地 Rust 或 Node 工具链：

```sh
./scripts/docker_quickstart.sh admin@example.test
```

按提示输入密码，脚本从源码构建镜像并启动服务。打开 [http://127.0.0.1:9200/](http://127.0.0.1:9200/) 即可进入管理后台。

持久卷、自定义端口和重启方式见 [Docker 启动指南](docker-quickstart.md)。

---

## 3. 本地开发环境搭建

### 前置要求

- Rust stable
- Node.js 22
- pnpm 10.30.1
- PostgreSQL（本地安装或通过 Docker）

### 第一步：构建 Web 资源

Rust 参考服务在编译时嵌入管理 UI，必须先构建 Web 资源：

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
```

### 第二步：生成配置模板

```sh
./scripts/dev_env.sh disabled init
./scripts/dev_env.sh enabled init
```

从模板写入 `.env`、`.env.disabled`、`.env.enabled`，不覆盖已有文件。

### 第三步：配置数据库

编辑 `.env`，设置：

```
EMBEDDED_IDP_APP_PG_URI=postgres://user:pass@localhost:5432/mydb
```

### 第四步：生成签名密钥

```sh
./scripts/dev_env.sh disabled key-init
```

在 `.local/idp-signing-key.der` 创建 RSA 私钥（仅所有者可读）。两种模式默认共用同一密钥。已存在时跳过。

### 第五步：初始化 Schema

```sh
./scripts/dev_env.sh disabled db-init
./scripts/dev_env.sh enabled  db-init
```

`db-init` 在目标 schema 中创建 IdP 对象（默认 `tenant_v6`）。同 schema 下与 IdP 无关的宿主对象会保留，名称冲突会被拒绝。对已准备好的 schema 再次执行只验证结构，不修改数据。

### 第六步：初始化平台管理员

每种模式执行一次。密码只能通过标准输入传入，不能放进命令参数或环境变量：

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

重复执行只核对已有管理员，不重设密码。

### 第七步：启动参考服务

```sh
./scripts/dev_env.sh disabled start   # 管理后台：http://127.0.0.1:9100/
./scripts/dev_env.sh enabled  start   # 管理后台：http://127.0.0.1:9200/
```

就绪检查：`GET /readyz`。启动不执行迁移，也不修复数据。

---

## 4. 嵌入 Rust 宿主

模块设计为在进程内组合，而不是通过 HTTP 调用。无租户宿主的最小工作组合：

```rust
// 1. 构建安全适配器和邮件提供商。
let security = EmbeddedIdpSecurity::new(&signing_key)?;
let email    = YourEmailProvider::new(&email_config);

// 2. 构建 PostgreSQL 存储。
let store = PostgresAccessStore::new(adapter, TenancyMode::Disabled).await?;

// 3. 组合 Core 服务。
let core = CoreServices::new(store, security, email, config);

// 4. 在应用路由中挂载 IdP Axum 路由。
let app = Router::new()
    .merge(auth_router(core.clone()))
    .merge(oidc_router(core.clone()))
    .route("/api/reports/:id", get(report_handler))
    .with_state(AppState { core });
```

宿主需注入：
- **可信 Subject**：宿主如何从 JWT 解析业务主体。
- **Access Token 验证**：公钥和算法。
- **客户端密钥验证**：限定范围的服务凭证生命周期。
- **设备准入**：是否批准某次注册请求。

IdP 不硬编码宿主的令牌格式或密钥生命周期。完整契约见[宿主集成说明](host-integration-v1.md)，可运行的组合示例见[无租户示例](../examples/no-tenant-host/README.md)。

### 路由根路径

模块自有以下路由前缀，外层前缀由宿主决定：

| 前缀 | 用途 |
| --- | --- |
| `/auth` | 注册、登录、会话、浏览器 Cookie 路由 |
| `/devices` | 设备生命周期与扫码登录 |
| `/oidc` | OIDC 授权码流程 |
| `/.well-known/openid-configuration` | OIDC Discovery |
| `/api/admin` | 管理 API（可选挂载或不挂载） |

---

## 5. 租户与权限管理

### 进入管理后台

在参考服务根 URL（如 `http://127.0.0.1:9200/`）打开管理后台，用 bootstrap 时设置的平台管理员邮箱和密码登录。

在 `enabled` 模式中，平台管理员在平台控制台创建租户。租户管理员随后用自己的凭证登录租户管理台。

### 创建权限定义

1. 在管理后台选择目标租户。
2. 进入**权限目录**。
3. 填写**业务 ID**（如 `reports`）、**资源类型**（如 `report`）、**动作**（如 `read`），以及说明。
4. 保存。该权限即可在该租户/业务的角色分配中使用。

### 创建角色并分配权限

1. 进入**角色** → **创建角色**。
2. 从权限目录中添加一个或多个权限，须属于同一租户和业务。
3. 保存。

### 将角色绑定给用户

1. 进入**成员** → 选择用户 → **分配角色**。
2. 选择角色和范围：
   - **类型范围**：资源 ID 留空——覆盖该类型当前及未来的所有资源。
   - **实例范围**：填写具体资源 ID。
3. 保存，立即生效。

也可以为某业务的用户创建 `business_admin` 绑定，一步授予该业务当前及未来的所有权限。

### 撤销访问权限

在成员详情页删除角色绑定，下次权限检查时立即生效，不存在延迟过期。

---

## 6. 在产品后端接入授权

### 进程内检查（嵌入模式）

```rust
let result = core.authorization().check(
    &CheckRequest {
        tenant_id:     tenant.id,
        business_id:   "reports".into(),
        subject_id:    user.id,
        resource_type: "report".into(),
        action:        "read".into(),
        resource_id:   Some("r001".into()),
    }
).await?;

if !result.permitted {
    return Err(AppError::Forbidden);
}
```

### HTTP 决策 API（独立部署或跨服务）

与 IdP 分开部署的产品后端可以调用：

```
POST /integration/v1/decisions
Authorization: Bearer <service_credential>
X-Embedded-IdP-User-Token: <user_access_token>
```

请求体（单实例）：
```json
{ "tenant_id": "t1", "business_id": "reports",
  "resource_type": "report", "action": "read", "resource_id": "r001" }
```

请求体（批量——一次解析多个候选 ID）：
```json
{ "tenant_id": "t1", "business_id": "reports",
  "resource_type": "report", "action": "read",
  "candidate_ids": ["r001", "r002", "r003"] }
```

响应列出用户有权访问的 ID。完整 schema 和错误码见 [API 合同](api/integration-decisions-openapi.json)。

**服务凭证**在管理后台的**应用凭证**中创建：登记业务 ID（`reports`），配置令牌参数，密钥仅在首次创建时显示一次，请妥善保存。

---

## 7. React 集成

### 独立管理后台

参考服务在编译时嵌入 `web/dist/management`，开发阶段无需单独部署。

### 可嵌入的登录组件

从本地 tarball 安装：

```sh
pnpm add @embedded-idp/react@file:path/to/tarball
```

`main` 入口提供登录、选租户和本人角色组件，React 19 须由宿主提供：

```tsx
import { IdpProvider, LoginPage, TenantSelector } from '@embedded-idp/react';

<IdpProvider baseUrl="https://your-idp-host">
  <LoginPage />
</IdpProvider>
```

### 可嵌入的管理组件

`/admin` 入口提供权限目录和租户成员目录，可从宿主控制台使用：

```tsx
import { PermissionCatalog, MemberDirectory } from '@embedded-idp/react/admin';
```

管理组件使用独立的管理会话和管理 API，不使用业务登录令牌。会话处理和嵌入模式见 [React 集成说明](react-ui-integration-design.md)。

---

## 8. 设备身份

设备拥有由宿主管理的完整生命周期：

| 步骤 | 说明 |
| --- | --- |
| 注册 | 宿主审批设备 UUID、请求 UUID、固定公钥和可信准入范围 |
| 激活 | 宿主启用设备；旧会话不恢复 |
| 密钥轮换 | 用新旧密钥双签；宿主核验轮换结果 |
| 扫码登录（设备显码） | 已认证的业务用户在会话中确认目标已注册设备 |
| 扫码登录（手机显码） | 已注册设备展示二维码；已认证用户在手机上确认 |
| 交付确认 | 宿主释放待激活会话；设备回执确认 |
| 解绑 / 停用 | 显式解绑，携带操作回执以支持恢复 |

设备证明绑定挂载路径、原始请求字节、租户、入口和动作——宿主在调用 `verify_device_transport_request` 之前构造 `DeviceRequestBinding`。

自助组件（A04-A 至 A04-D）可从 `@embedded-idp/react` 获取。接入指南：
[A04-A](a04-a-integration.md)、[A04-B](a04-b-integration.md)、[A04-C](a04-c-integration.md)、[A04-D](a04-d-integration.md)。

---

## 9. 后量子签名

3.1.0 新增 ML-DSA-44 可选支持，用于 JWT 和设备证明。默认值（RS256、Ed25519）不变。

**为 JWT 启用 ML-DSA-44：**

```sh
export EMBEDDED_IDP_APP_SIGNING_ALGORITHM=ML-DSA-44
export EMBEDDED_IDP_APP_SIGNING_KEY_FILE=.local/idp-mldsa-seed.bin
./scripts/dev_env.sh disabled key-init   # 仅在种子文件不存在时创建
```

**为设备证明启用 ML-DSA-44：**

需要全新的 `tenant_v7` schema（无法从 v6 原地升级）：

```sh
export EMBEDDED_IDP_APP_DEVICE_PROOF_ALGORITHM=ML-DSA-44
./scripts/dev_env.sh disabled db-init   # 初始化 tenant_v7
```

两个设置相互独立。密钥配置、OIDC Discovery 注意事项和代理容量调整（ML-DSA-44 签名为 2,420 字节，Ed25519 为 64 字节）见[密码算法说明](post-quantum-signatures.md)。

---

## 10. Schema 升级

启动不执行迁移。在旧 schema 上启动新版本之前，须按对应手册显式升级：

| 来源 | 目标 | 升级手册 |
| --- | --- | --- |
| `tenant_v2` | `tenant_v3` | [业务授权迁移](business-domain-authorization-design-v1.md) |
| `tenant_v3/v4/v5` | `tenant_v6` | [扫码登录升级手册](device-scan-login-upgrade.md) |
| `tenant_v6` | `tenant_v7` | 不支持原地升级；需初始化全新 `tenant_v7` schema |

升级前务必备份。每个迁移脚本默认为试运行（dry-run），在独立事务中执行并验证结果后再重启服务。

---

## 11. 上线检查清单

参考服务（`embedded-idp-app`）仅供开发和集成验证。生产宿主必须自行负责以下内容：

- **所有公开端点的限流**。
- **签名密钥轮换**流程和计划。
- **设备准入策略**：谁批准注册请求，以何种方式批准。
- **TLS 终止**（模块不提供）。
- **密钥管理**：签名私钥和服务凭证密钥存入密钥管理系统或 Secrets Manager，生产环境不放入环境变量。
- **连接池**大小和生命周期配置（PostgreSQL 适配器）。
- **审计日志**留存策略符合合规要求。
- **Schema 升级**先在生产环境等量副本上测试。
- **OIDC 兼容性**：如果客户端要求 RS256，保持默认；ML-DSA-44 严格模式的 Discovery 不声明 RS256 兼容。

完整清单见[生产安全要求](rust-embedded-idp-production-security-delivery-v2.md)。
