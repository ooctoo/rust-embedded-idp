# rust-embedded-idp

可嵌入 Rust 宿主的身份与访问控制模块，提供账号、租户、角色、资源权限、设备证明和 OAuth/OIDC。仓库还包含 React 管理后台、可嵌入的 React 登录组件，以及用于开发和集成验证的独立参考服务。参考服务**不是**生产宿主。

[English](README.md) | [简体中文](README.zh-CN.md)

## 为什么要做这个项目

大多数身份平台是独立服务，你通过 HTTP 调用它。本项目取相反的形态：它是一组 Rust crate，你把它组合进自己的宿主，让身份、授权和业务规则在同一个你控制的进程边界内运行。

- **组合，而非部署。** Core 定义身份和授权规则；Axum 提供可组合路由；PostgreSQL 适配器接受注入的数据库配置。宿主决定外层路由前缀、业务资源归属和运行环境。
- **先认证，再按租户授权。** 业务会话绑定租户。宿主以认证后的用户、租户、资源类型、动作和资源 ID 调用权限检查。IdP 不判断业务资源是否存在或属于某租户。
- **资源实例级权限。** 权限按 `(租户, 业务, 资源类型, 动作)` 定义，可在类型范围（`report::read`）或实例范围（`report::read::r001`）授予。新增报告不需要新增权限定义。
- **带密码学证明的设备身份。** 设备拥有完整生命周期：宿主审批注册、密钥轮换、双向扫码登录、交付确认和恢复。设备证明绑定挂载路径、请求字节、租户、入口和动作。
- **后量子就绪（可选）。** ML-DSA-44 可用于 JWT 和租户设备证明，默认仍为 RS256 / Ed25519。

与 Logto 等独立 IAM 平台的功能差异见[对比说明](docs/comparison-logto.md)。

## 功能摘要

- 邮箱验证注册、选租户登录、会话/刷新，以及 OIDC（授权码流程、JWKS、Discovery）。
- 两种租户模式，启动时固定：`disabled`（单一业务域 `0`）和 `enabled`（真实租户，`0` 保留给平台管理）。
- 同一用户 ID 和凭证可加入多个租户；成员关系须显式建立。
- 按租户、按业务的权限目录：创建 / 修改 / 启停 / 归档，角色管理，通过管理后台或管理 API 完成用户绑定。
- 每个租户/业务一个 `business_admin` 角色，授予该业务所有已注册、已启用、未归档的权限。
- 租户治理：注册策略、邮箱规则、用户名规则、邀请、所有权转移、账号冻结与找回，以及登录页品牌化（发布/回滚）。
- 设备生命周期与双向扫码登录，含交付/恢复语义；设备自助组件（列表、详情、解绑、回执、注册、轮换、扫码确认）。
- 服务凭证与 `/integration/v1/decisions` API：产品后端用限定范围的服务凭证加用户 access token，解析单条或批量候选 ID 的授权结果。
- 管理认证与业务认证完全隔离：独立的 JWT、路由和客户端；真实 JWKS；无开发身份 Header。
- React 管理后台，以及可嵌入的 `@embedded-idp/react`：登录/选租户/本人角色（`main` 入口），权限目录、成员目录和成员操作（`/admin` 入口），React 19 由宿主提供。

## Crate 结构

| Crate | 职责 |
| --- | --- |
| `embedded-idp-core` | 领域模型、服务规则、存储契约、令牌策略、设备证明行为 |
| `embedded-idp-security` | 生产密码学适配器 |
| `embedded-idp-email` | 提供商中立的邮件契约 |
| `embedded-idp-axum` | 薄 Axum 路由与 HTTP 适配器 |
| `embedded-idp-storage-postgres` | 类型化 PostgreSQL 适配器、迁移、SQL |
| `embedded-idp-app` | 参考宿主组合、环境加载、离线命令、嵌入式管理 UI |

## Docker 快速启动

只需 Docker 和 Compose v2，即可体验多租户管理后台：

```sh
./scripts/docker_quickstart.sh admin@example.test
```

按提示设置管理员密码，再打开 [http://127.0.0.1:9200/](http://127.0.0.1:9200/)。从源码构建，默认仅监听本机。持久卷和重启方式见 [Docker 启动指南](docs/docker-quickstart.md)。

如需体验个人门户、租户管理台、平台管理台和示例报告产品，请参考 [V4 本地体验指南](docs/v4-local-experience.md)。

## 本地开发

环境要求：Rust stable、Node.js 22、pnpm 10.30.1、PostgreSQL。

先构建 Web 资源；Rust 参考服务在编译时嵌入 `web/dist/management`：

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
```

创建本地配置模板（不会覆盖已有文件）：

```sh
./scripts/dev_env.sh disabled init
./scripts/dev_env.sh enabled init
```

在共享 `.env` 中配置 `EMBEDDED_IDP_APP_PG_URI`，再准备各模式：

```sh
./scripts/dev_env.sh disabled key-init   # 仅在密钥不存在时创建 .local/idp-signing-key.der
./scripts/dev_env.sh disabled db-init
./scripts/dev_env.sh enabled  db-init
```

各模式分别初始化一次平台管理员（密码只能通过标准输入传入）：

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

就绪检查在 `/readyz`。启动不执行迁移；旧 schema 须按[升级手册](docs/device-scan-login-upgrade.md)显式升级后才能启动新版本。

## 权限接入示例

产品后端可以用限定范围的服务凭证加用户 access token 调用 `POST /integration/v1/decisions`，按具体报告实例或一批候选 ID 获取当前授权结果。IdP 校验服务范围、用户会话和有效授权；产品保留业务数据和读取接口。

见[参考宿主启用步骤](docs/standalone-app-v1.md#product-backend-decisions)、[接口合同](docs/api/integration-decisions-openapi.json)和[报告产品示例](examples/http-report-product/README.md)。

## 后量子签名（可选）

3.1.0 默认保留 RS256（JWT）与 Ed25519（设备证明）。可分别为二者独立启用 ML-DSA-44：

| 功能 | 环境变量 |
| --- | --- |
| JWT 签名 | `EMBEDDED_IDP_APP_SIGNING_ALGORITHM=ML-DSA-44` |
| 设备证明 | `EMBEDDED_IDP_APP_DEVICE_PROOF_ALGORITHM=ML-DSA-44` |

切换默认值计划在 4.0 完成。密钥配置和 OIDC Discovery 注意事项见[密码算法说明](docs/post-quantum-signatures.md)。

## 嵌入示例

| 示例 | 展示内容 |
| --- | --- |
| [`examples/no-tenant-host`](examples/no-tenant-host/README.md) | Disabled 模式：独立 Axum 业务进程，复用 IdP 业务路由和 React 登录组件，宿主侧检查 `report::read` |
| [`examples/tenant-host`](examples/tenant-host/README.md) | Enabled 模式：固定/选择租户双流程，租户间报告隔离，授权过滤列表，嵌入式管理组件 |

## 验证

```sh
node scripts/test_dev_env.mjs
node scripts/test_device_proof_vectors.mjs
pnpm --dir web test
pnpm --dir web build
pnpm --dir web test:embedded-bundle
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo test --workspace --locked
```

API 契约检查：`bash scripts/check_api_contracts.sh`。
Live PostgreSQL 测试需要 `EMBEDDED_IDP_TEST_PG_CONNECTION_URI` 和独立数据库，见 [CI 质量通道](CONTRIBUTING.md#ci-quality-lanes)。

## 文档

- [用户手册（中文）](docs/user-guide-zh.md) / [User guide (EN)](docs/user-guide-en.md)
- [与 Logto 的功能对比](docs/comparison-logto.md)
- [宿主集成说明](docs/host-integration-v1.md)
- [参考宿主指南](docs/standalone-app-v1.md)
- [租户、角色与权限设计](docs/tenant-role-permission-design-v1.md)
- [后量子签名](docs/post-quantum-signatures.md)
- [生产安全要求](docs/rust-embedded-idp-production-security-delivery-v2.md)
- [API 合同索引](docs/api/README.md)
- [贡献指南](CONTRIBUTING.md) | [安全政策](SECURITY.md) | [变更日志](CHANGELOG.md)

## 许可证

MIT — 见 [LICENSE](LICENSE)。
