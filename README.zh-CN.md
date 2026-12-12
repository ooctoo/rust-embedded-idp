# rust-embedded-idp

在 Rust 应用中嵌入身份认证、多租户授权和设备身份能力。独立业务后端也能通过 HTTP 查询权限，无需访问 IdP 数据库。

[![CI](https://github.com/ooctoo/rust-embedded-idp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ooctoo/rust-embedded-idp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ooctoo/rust-embedded-idp)](https://github.com/ooctoo/rust-embedded-idp/releases/latest)
[![MIT license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![React on npm](https://img.shields.io/npm/v/%40embedded-idp%2Freact?label=react)](https://www.npmjs.com/package/@embedded-idp/react)
[![Redirect on npm](https://img.shields.io/npm/v/%40embedded-idp%2Fredirect?label=redirect)](https://www.npmjs.com/package/@embedded-idp/redirect)
[![Reference image](https://img.shields.io/badge/GHCR-amd64%20%7C%20arm64-24292f)](https://github.com/ooctoo/rust-embedded-idp/pkgs/container/rust-embedded-idp)
[![Tenant console for the sample reports team, with links to member, role and security settings](docs/assets/screenshots/management-console.png)](docs/product-tour.md)

[English](README.md) · **简体中文**　|　[快速体验](#快速体验) · [产品预览](docs/product-tour.zh-CN.md) · [文档](docs/README.zh-CN.md) · [示例](examples/README.zh-CN.md) · [路线图](ROADMAP.zh-CN.md) · [参与贡献](CONTRIBUTING.md)

[![示例报告团队的租户工作台，可进入成员、角色与安全设置](docs/assets/screenshots/management-console.png)](docs/product-tour.zh-CN.md)

## 为什么选择 rust-embedded-idp

- **嵌入 Rust 宿主**。把 Axum 路由挂载到现有应用，在进程内完成授权检查。
- **只授权一份报告**。读者可以访问 `sample-report`，但无权查看 `other-report`。撤销绑定后，即使沿用同一登录会话，下次检查也会拒绝访问。
- **跨租户共享账号**。各租户独立管理成员、角色、注册规则和登录页品牌。
- **验证设备身份**。支持宿主审批注册、新旧密钥双签轮换和双向扫码登录。没有人员会话时，也能独立校验设备请求。

## 快速体验

两条路径都使用开发与集成验证用的参考宿主。内置管理后台目前为中文，可嵌入的 React 组件支持中文和英文。

| 体验方式 | 可体验的能力 | 本地依赖 |
| --- | --- | --- |
| [Docker 管理后台](docs/docker-quickstart.zh-CN.md) · `tenant_v6` | 创建租户、管理成员、授予角色 | Docker、支持 `up --wait` 的 Compose v2 |
| [完整 V4 体验](docs/v4-local-experience.zh-CN.md) · `tenant_v8` | 通过本地邮箱注册、创建团队、定制托管登录页、验证报告访问权限 | Docker、本地 PostgreSQL 18 容器、OpenSSL、Python、Rust、Node 22、pnpm 10.30.1 |

从已发布版本启动 **Docker 管理后台**：

```sh
git clone --branch v4.0.0 https://github.com/ooctoo/rust-embedded-idp.git
cd rust-embedded-idp
./scripts/docker_quickstart.sh admin@example.test
```

按提示设置管理员密码，使用原样地址 [http://127.0.0.1:9200/](http://127.0.0.1:9200/) 登录。脚本默认拉取 GHCR 多架构镜像。在邮箱参数前加 `--build` 可从当前源码构建。使用 `docker compose down` 停止服务会保留数据库和签名密钥。

要亲手验证**同一份报告从拒绝、允许到再次拒绝**，请看 [V4 产品预览](docs/product-tour.zh-CN.md)。两种体验使用不同的数据库结构，复用已有数据库前先核对[版本兼容与升级路径](docs/compatibility.zh-CN.md)。

## 选择接入方式

| 目标 | 从这里开始 |
| --- | --- |
| 在 Rust 服务中嵌入登录 | [Git 依赖与宿主装配](docs/user-guide.zh-CN.md#4-嵌入-rust-宿主) · [无租户示例](examples/no-tenant-host/README.zh-CN.md) |
| 在进程内检查权限 | [`AuthorizationService::check` 与 `check_many`](docs/user-guide.zh-CN.md#6-在产品后端接入授权) · [多租户示例](examples/tenant-host/README.zh-CN.md) |
| 为独立后端接入授权 | [HTTP 报告产品](examples/http-report-product/README.zh-CN.md) · [联合鉴权与用户信息](docs/integration-decisions-design.zh-CN.md) |
| 跳转到统一登录页 | [SPA 与服务端登录（BFF）](examples/hosted-login-product/README.zh-CN.md) · [原生客户端回调](docs/oidc-native-login-examples.zh-CN.md) |
| 嵌入登录、账号安全或管理组件 | [React 接入](docs/react-ui-integration-design.zh-CN.md) · [`@embedded-idp/react`](web/embedded/README.md) |
| 登记设备或实现扫码登录 | [设备身份与扫码登录](docs/user-guide.zh-CN.md#8-设备身份与扫码登录) · [协议示例](docs/examples/device-scan-login/) |

### 嵌入 Rust 宿主

```mermaid
flowchart LR
    Browser["浏览器"] --> Routes
    subgraph Host["Rust 应用"]
        Routes["Axum 路由"] --> Core["IdP 服务"]
        Business["业务接口"] --> Core
    end
    Core --> PG[("PostgreSQL")]
```

宿主选择路由前缀、装配安全组件，决定管理界面的挂载方式。Rust crate 当前通过 Git tag 或本地路径引入，尚未发布到 crates.io。

### 独立业务后端

```mermaid
flowchart LR
    Browser["浏览器"] --> Product["业务后端"]
    Browser -->|OIDC| IDP["IdP 宿主"]
    Product -->|HTTP 联合鉴权| IDP
    Product --> Data[("业务数据库")]
    IDP --> Auth[("IdP PostgreSQL")]
```

业务后端使用限定范围的服务凭证认证，在 `subject_token` 中传入用户访问令牌。`POST /integration/v1/decisions` 校验当前会话，每次最多判断 100 个资源实例的访问权限。返回数据前，业务系统负责核实资源是否存在及其租户归属。

## 功能与边界

| 领域 | 已支持 |
| --- | --- |
| 认证 | 邮箱密码、邮件验证、可选密码恢复、浏览器会话、OAuth/OIDC 授权码与 PKCE S256、发现、JWKS、令牌检查和撤销 |
| 授权 | 租户与业务域隔离、角色、类型或实例级授权、业务管理员、权限诊断 |
| V4 治理 | 无租户个人账号、自助建租户、邀请与固定入口注册、所有权转移、账号冻结与恢复 |
| 服务接入 | 限定范围的凭证、重叠轮换，以及 `client_secret_basic`、`private_key_jwt`、`tls_client_auth` 三种 OAuth 客户端认证方式 |
| 签名 | JWT 默认 RS256，设备证明默认 Ed25519，可分别[启用 ML-DSA-44](docs/post-quantum-signatures.md) |

存储适配器仅支持 PostgreSQL。未内置社交登录、MFA/TOTP、Passkeys/WebAuthn 或 SAML。有关部署方式和接入成本，见[与 Logto 的对比](docs/comparison-logto.zh-CN.md)。

<details>
<summary>查看成员管理、资源权限诊断和托管登录截图</summary>

![报告团队成员列表](docs/assets/screenshots/tenant-members.png)
![针对一份具体报告的权限诊断结果](docs/assets/screenshots/resource-authorization.png)
![报告团队发布品牌后的托管登录页](docs/assets/screenshots/hosted-login.png)

</details>

## Crate 结构

| Crate | 职责 |
| --- | --- |
| [`embedded-idp-core`](crates/embedded-idp-core/) | 领域规则、服务与存储契约、令牌策略和设备证明 |
| [`embedded-idp-axum`](crates/embedded-idp-axum/) | 可组合 HTTP 路由及可选的 OpenAPI 3.1 导出 |
| [`embedded-idp-storage-postgres`](crates/embedded-idp-storage-postgres/) | PostgreSQL 适配器、连接池、显式初始化与升级 |
| [`embedded-idp-security`](crates/embedded-idp-security/) | 密码学适配器与防滥用控制 |
| [`embedded-idp-email`](crates/embedded-idp-email/) | 邮件投递契约 |
| [`embedded-idp-app`](crates/embedded-idp-app/) | 参考宿主、配置、数据库命令行工具和管理后台 |

## 生产与安全

生产宿主负责 TLS、外部限流、密钥托管与轮换、设备准入、数据库备份与升级演练。启动时不会自动迁移数据库。请核对[上线检查清单](docs/user-guide.zh-CN.md#11-上线检查清单)和 [API 契约](docs/api/README.zh-CN.md)，通过[私密渠道报告安全漏洞](SECURITY.md)。

## 验证

本地开发请从[环境搭建](docs/user-guide.zh-CN.md#3-本地开发环境搭建)开始。离线测试、隔离 PostgreSQL 和浏览器验收命令见[构建与测试](CONTRIBUTING.md#build-and-test)及 [CI 验证](CONTRIBUTING.md#ci-quality-lanes)。

## 社区

[获取帮助](SUPPORT.md) · [参与贡献](CONTRIBUTING.md) · [行为准则](CODE_OF_CONDUCT.md) · [路线图](ROADMAP.zh-CN.md) · [变更记录](CHANGELOG.md)

## 许可证

[MIT](LICENSE)
