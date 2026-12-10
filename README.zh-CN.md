# rust-embedded-idp

面向 Rust 宿主的可嵌入身份与访问控制模块（**v4.0.0**），提供账号、多租户治理、资源实例级权限、密码学设备证明、OAuth/OIDC 与跨语言联合鉴权 API。仓库同时包含 React 管理后台、轻量可嵌入 React 组件（`@embedded-idp/react`），以及用于开发与集成验证的参考宿主（`embedded-idp-app`）。参考宿主**不是**生产宿主。

[English](README.md) | [简体中文](README.zh-CN.md)

## 为什么要做这个项目

大多数身份平台是独立部署的服务，业务通过 HTTP 调用。`rust-embedded-idp` 从相反的形态出发：它是一组可组合进你宿主进程的 Rust crate，同时在独立服务或非 Rust 后端需要实时鉴权时，也提供严格的 HTTP 联合决策 API。

- **Rust 进程内嵌入 + 跨语言 HTTP 联合鉴权。** Rust 宿主可直接组合 Core、Axum 路由和 PostgreSQL 存储，在进程内零网络跳完成授权检查；独立的 Node/Go/Python 产品后端也可以通过 `POST /integration/v1/decisions`（单次往返最多 100 项实例级检查）和 `POST /integration/v1/userinfo` / `v2/userinfo` 接入，服务凭证支持 `client_secret_basic`、`private_key_jwt`、`tls_client_auth`（mTLS）以及无停机双证重叠轮换。
- **资源实例级授权。** 权限按 `(租户, 业务, 资源类型, 动作)` 注册，可按类型范围（`report::read`）、具体实例范围（`report::read::r001`）或每个业务一个 `business_admin` 授予。新增业务资源无需新增权限定义，撤销在下次检查立即生效。IdP 从不代宿主判断业务对象是否存在或归属某租户。
- **完整的多租户治理闭环（V4）。** `enabled` 模式下，全局个人账号邮箱验证后允许零租户登录、自助创建租户，或通过专属邀请链接与获准的固定入口加入租户。租户所有者可管理注册策略、邮箱/用户名规则、登录页品牌（草稿、预览、发布、回滚）、回调白名单和所有权转移；平台管理员保留账号冻结与代办恢复能力。
- **密码学设备身份与双向扫码登录。** 支持宿主审批的设备注册、新旧密钥双签轮换、设备显码与手机显码双向扫码登录、Pending 会话交付确认与 `close_origin` 恢复，以及无人员会话的纯设备请求验签（`client_sync_transport`）。设备证明绑定挂载路径、原始请求字节、租户、入口与动作。
- **后量子签名（可选启用）。** 可为 JWT 和租户设备证明分别独立启用 ML-DSA-44（FIPS 204 / RFC 9964），默认保留 RS256 与 Ed25519。
- **强安全边界与工程化运维。** 个人、业务、管理、服务凭证四重身份隔离；内置 Argon2id 计算预算（`PasswordWorkBudget`）与匿名登录准入限流；写操作幂等去重与响应丢失恢复回执；共享 Schema 时保留宿主业务表并原子拒绝对象名冲突；启动绝不静默执行迁移；6 份经 CI 持续校验的 OpenAPI 3.1 合同。

与 Logto 等独立 IAM 平台的详细差异见[对比说明](docs/comparison-logto.zh-CN.md)。

## 架构与接入形态

```mermaid
flowchart LR
    subgraph Browser["浏览器 / 原生客户端"]
        WebApp["宿主 Web 应用 (@embedded-idp/react)"]
        AdminUI["管理后台 (web/dist/management)"]
        Device["实体设备 / 扫码终端"]
    end

    subgraph RustHost["Rust 业务宿主（嵌入模式）"]
        Axum["embedded-idp-axum（模块路由）"]
        Core["embedded-idp-core（认证、RBAC、治理、设备证明）"]
        Biz["宿主业务接口（进程内 check / check_many）"]
    end

    subgraph ExtBackend["独立 / 非 Rust 产品后端"]
        Product["Node / Go / Python 服务"]
    end

    PG[("PostgreSQL（宿主控制的 Schema，tenant_v8）")]

    WebApp --> Axum
    AdminUI --> Axum
    Device --> Axum
    Axum --> Core
    Biz -->|"零网络跳 Rust 调用"| Core
    Product -->|"POST /integration/v1/decisions（最多 100 项）"| Axum
    Core --> PG
```

独立部署由一个 IdP 服务统一提供管理端与对外 API；嵌入部署将各 crate 编译进宿主，管理面可挂载在宿主内、作为独立进程共享同一 IdP Schema，或按需不对外暴露。

## 功能摘要

- **认证与会话**：邮箱验证注册、固定/选租户登录、同源 HttpOnly Refresh Cookie 与跨标签页同步、可选密码恢复（加密事务邮件 Outbox）、托管登录表单（`GET /auth/hosted/authorize`），以及 OIDC（授权码 + PKCE S256、Discovery、真实 JWKS、Introspection、Revocation）。
- **两种租户模式（启动时固定）**：`disabled`（单一业务域 `0`）和 `enabled`（真实租户，`0` 保留给平台管理）。同一用户可显式加入多个租户；V4 `enabled` 模式下个人账号允许零业务租户。
- **权限、角色与诊断**：按租户、按业务维护权限目录（创建、修改、启停、归档），管理角色与类型/实例/`business_admin` 绑定，提供管理侧权限诊断接口。
- **租户治理（V4 / `tenant_v8`）**：个人门户、自助建租户、专属邀请链接与固定入口双渠道开关、邮箱与用户名规则、所有权转移、账号冻结与恢复、租户登录页品牌发布与回滚、安全回调白名单收窄。
- **设备生命周期与双向扫码**：宿主准入注册、双签密钥轮换、设备显码/手机显码双向扫码登录、Pending 交付确认与 `close_origin` 终止、纯设备 `client_sync_transport` 请求验签。
- **跨语言联合鉴权 API**：`POST /integration/v1/decisions`（单次往返完成服务认证 + 实时用户会话校验 + 最多 100 项实例授权）与 `POST /integration/v1/userinfo` / `v2/userinfo`，支持 `client_secret_basic`、`private_key_jwt`、`tls_client_auth` 与重叠轮换。
- **可嵌入 React 组件**：`@embedded-idp/react` 主入口（无 Ant Design 依赖、无全局 CSS 污染，涵盖登录、选租户、本人角色、设备自助、扫码与账号安全）与 `/admin` 子入口（`PermissionDirectory`、`TenantMemberDirectory`、`TenantMemberActions`、`ManagementClient`），React 19 由宿主提供。

## Crate 结构

| Crate | 职责 |
| --- | --- |
| `embedded-idp-core` | 领域模型、服务规则、存储与安全契约、令牌策略、设备证明、租户治理（无 HTTP/DB 依赖） |
| `embedded-idp-security` | 生产密码学适配器（Argon2id、RS256、Ed25519、可选 ML-DSA-44） |
| `embedded-idp-email` | 提供商中立的邮件投递契约 |
| `embedded-idp-axum` | 可组合薄 Axum 路由、HTTP 适配器与可选 OpenAPI 3.1 导出 |
| `embedded-idp-storage-postgres` | 类型化 PostgreSQL 适配器、有界 r2d2 连接池、显式 Schema 初始化与升级 |
| `embedded-idp-app` | 参考宿主组合、环境/JSON 配置加载、`v4-schema` CLI、嵌入式管理 UI |

## 发布与引入方式

- **Rust crates**：当前工作区 crate 均设置了 `publish = false`（尚未发布到 crates.io），可通过 Git tag 或本地 workspace 路径引入（见[用户手册](docs/user-guide.zh-CN.md#4-嵌入-rust-宿主)）。
- **npm 包**：`@embedded-idp/react` 与 `@embedded-idp/redirect` 发布至 npm（`pnpm add @embedded-idp/react` / `pnpm add @embedded-idp/redirect`），也可在本地执行 `pnpm --dir web build` 后按路径引入。
- **容器镜像**：多架构（`linux/amd64`、`linux/arm64`）参考宿主预构建镜像发布至 `ghcr.io/ooctoo/rust-embedded-idp`，用于本机试用与集成测试。

## 快速体验

### 方式一：Docker 一键启动（多租户管理后台）

只需 Docker 和 Compose v2：

```sh
./scripts/docker_quickstart.sh admin@example.test
```

按提示设置平台管理员密码，再打开 [http://127.0.0.1:9200/](http://127.0.0.1:9200/)（请使用 `127.0.0.1` 而非 `localhost`，浏览器会话校验完整来源）。脚本默认拉取 `ghcr.io/ooctoo/rust-embedded-idp` 预构建镜像（传入 `--build` 可改为从源码构建），且仅监听回环地址。持久卷与重启方式见 [Docker 启动指南](docs/docker-quickstart.zh-CN.md)。

### 方式二：完整 V4 本机体验（个人门户、租户治理、品牌与报告产品）

准备好本机 PostgreSQL 18 容器（`pg`）、Docker、OpenSSL、Python、Rust、Node 22 与 pnpm 10.30.1 后，可一键拉起个人门户、租户管理台、平台管理台、Mailpit 邮箱和独立报告产品示例：

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
cargo build --locked -p embedded-idp-app
docker pull axllent/mailpit:v1.27.8
python3 -B scripts/run_v4_experience.py --pg-container pg
```

操作流程、存量 `tenant_v7 -> tenant_v8` 认领演练及浏览器验收命令见 [V4 本地体验指南](docs/v4-local-experience.zh-CN.md)。

## 本地开发

环境要求：Rust stable、Node.js 22、pnpm 10.30.1、PostgreSQL。

先构建 Web 资源；`embedded-idp-app` 在编译时嵌入 `web/dist/management`：

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
```

生成本地配置模板（不会覆盖已有文件）：

```sh
./scripts/dev_env.sh disabled init
./scripts/dev_env.sh enabled init
```

在共享 `.env` 中配置 `EMBEDDED_IDP_APP_PG_URI`，然后初始化签名密钥与基础 Schema：

```sh
./scripts/dev_env.sh disabled key-init   # 仅在密钥不存在时创建 .local/idp-signing-key.der
./scripts/dev_env.sh disabled db-init
./scripts/dev_env.sh enabled  db-init
```

启用 V4 个人账号与租户治理（`tenant_v8`）时，使用 `v4-schema` CLI 对空库初始化或从 `tenant_v7` 显式升级：

```sh
cargo run --locked -p embedded-idp-app -- v4-schema init --config <config.json>
# 或从 tenant_v7 存量升级：
cargo run --locked -p embedded-idp-app -- v4-schema preflight --config <config.json>
cargo run --locked -p embedded-idp-app -- v4-schema upgrade   --config <config.json>
cargo run --locked -p embedded-idp-app -- v4-schema check     --config <config.json>
```

各模式初始化一次平台管理员（密码只能通过标准输入传入，不写入参数或 `.env`）：

```sh
read -rs ADMIN_PASSWORD && printf '\n'
printf '%s\n' "$ADMIN_PASSWORD" | \
  ./scripts/dev_env.sh disabled bootstrap-admin --email admin@example.test --password-stdin
printf '%s\n' "$ADMIN_PASSWORD" | \
  ./scripts/dev_env.sh enabled  bootstrap-admin --email admin@example.test --password-stdin
unset ADMIN_PASSWORD
```

分别在各自终端启动：

```sh
./scripts/dev_env.sh disabled start   # http://127.0.0.1:9100/
./scripts/dev_env.sh enabled  start   # http://127.0.0.1:9200/
```

就绪检查在 `GET /readyz`。启动绝不自动执行迁移或修复数据。

## 跨语言权限接入示例

独立部署或非 Rust 产品后端以限定范围的服务凭证（`Authorization: Bearer <service_credential>`）调用 `POST /integration/v1/decisions`，在 JSON 请求体中传入用户业务令牌（`subject_token`），单次往返可批量裁决最多 100 项资源实例。IdP 统一校验服务凭证、已登记的 `(business_id, token_profile)` 范围、用户实时会话和有效授权；产品继续掌控业务数据与查询路径。

见[联合鉴权详细设计](docs/integration-decisions-design.zh-CN.md)、[OpenAPI 3.1 合同](docs/api/integration-decisions-openapi.json)与 [Node 22 报告产品示例](examples/http-report-product/README.zh-CN.md)。

## 后量子签名（可选）

默认保留 RS256（JWT）与 Ed25519（设备证明），可分别为二者独立启用 ML-DSA-44：

| 功能 | 参考宿主环境变量 | JSON `runtime` 字段 | 默认值 |
| --- | --- | --- | --- |
| JWT 签名 | `EMBEDDED_IDP_APP_SIGNING_ALGORITHM=ML-DSA-44` | `"signing_algorithm": "ML-DSA-44"` | RS256 |
| 设备证明 | `EMBEDDED_IDP_APP_DEVICE_PROOF_ALGORITHM=ML-DSA-44` | `"device_proof_crypto": "ML-DSA-44"` | Ed25519 |

ML-DSA-44 保护签名真实性，不加密 JWT 内容，也不等价于后量子 TLS 密钥交换。ML-DSA-44 JWT 签名占 3,227 个 base64url 字符（比 RSA-3072 多 2,715 字符），需相应核对反向代理请求头上限。详见[密码算法说明](docs/post-quantum-signatures.md)。

## 示例工程

| 示例 | 展示内容 |
| --- | --- |
| [`examples/no-tenant-host`](examples/no-tenant-host/README.zh-CN.md) | `disabled` 模式：Axum 业务宿主嵌入 IdP 路由、`@embedded-idp/react` 与进程内 `AuthorizationService::check` |
| [`examples/tenant-host`](examples/tenant-host/README.zh-CN.md) | `enabled` 模式：固定/选择租户双流程、租户数据隔离、授权过滤列表与 `@embedded-idp/react/admin` |
| [`examples/http-report-product`](examples/http-report-product/README.zh-CN.md) | 非 Rust（Node.js 22）产品后端通过 `POST /integration/v1/decisions` 与服务凭证鉴权，不连 IdP 数据库 |
| [`examples/hosted-login-product`](examples/hosted-login-product/README.zh-CN.md) | 托管登录（`GET /auth/hosted/authorize`）：`@embedded-idp/redirect`（SPA）与 `@embedded-idp/redirect/server`（BFF） |

## 边界与非目标

- **数据库**：仅支持 PostgreSQL。
- **认证方式**：内置邮箱/密码、OIDC 与密码学设备/扫码登录；不内置社交登录、MFA/TOTP、Passkey/WebAuthn 或 SAML。
- **界面语言**：内置管理后台当前为中文界面；`@embedded-idp/react` 组件支持 `language="zh-CN" | "en-US"`。
- **生产宿主职责**：TLS 终止、外部限流、签名密钥轮换与密钥托管、设备准入策略以及数据库备份与升级演练。见[生产安全要求](docs/rust-embedded-idp-production-security-delivery-v2.md)。

## 验证

```sh
node scripts/test_dev_env.mjs
node scripts/test_device_proof_vectors.mjs
pnpm --dir web test
pnpm --dir web build
pnpm --dir web test:embedded-bundle
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
bash scripts/check_api_contracts.sh
cargo test --workspace --locked
```

Live PostgreSQL 测试需要设置 `EMBEDDED_IDP_TEST_PG_CONNECTION_URI` 并使用独立测试库，见 [CI 质量通道](CONTRIBUTING.md#ci-quality-lanes)。

## 文档

- [用户手册（中文）](docs/user-guide.zh-CN.md) / [User guide (EN)](docs/user-guide.md)
- [与 Logto 的功能对比](docs/comparison-logto.zh-CN.md) / [Comparison with Logto](docs/comparison-logto.md)
- [Docker 启动指南](docs/docker-quickstart.zh-CN.md) · [V4 本地体验指南](docs/v4-local-experience.zh-CN.md) · [V4 平台账号与租户治理实施方案](docs/platform-account-tenant-governance-plan.md)
- [宿主集成说明](docs/host-integration-v1.md) · [参考宿主指南](docs/standalone-app-v1.md)
- [产品后端联合鉴权设计](docs/integration-decisions-design.zh-CN.md) · [React 管理与嵌入组件](docs/react-ui-integration-design.zh-CN.md)
- [原生与桌面登录回调登记](docs/oidc-native-login-examples.zh-CN.md) · [后量子签名](docs/post-quantum-signatures.md)
- [设备与扫码登录升级手册](docs/device-scan-login-upgrade.zh-CN.md) · [生产安全要求](docs/rust-embedded-idp-production-security-delivery-v2.md)
- [API 合同索引（OpenAPI 3.1）](docs/api/README.zh-CN.md)
- [租户、角色与权限设计](docs/tenant-role-permission-design-v1.md) · [扫码授权设备登录设计](docs/device-scan-login-design-v1.md)
- [贡献指南](CONTRIBUTING.md) | [安全政策](SECURITY.md) | [变更日志](CHANGELOG.md)

## 许可证

MIT — 见 [LICENSE](LICENSE)。
