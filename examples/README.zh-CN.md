# 接入示例

[English](README.md) | [简体中文](README.zh-CN.md) · [文档导航](../docs/README.zh-CN.md)

先决定在哪里执行身份校验。Rust 宿主直接嵌入 IdP crate，连接 IdP 的数据库 Schema。独立产品通过 HTTP 接入，自行维护业务数据。在仓库根目录执行各示例的命令，使用合成账号，初始化和写入样例数据时使用可销毁的测试库。

| 目标 | 启动指南 | 可以验证什么 |
| --- | --- | --- |
| 在 Rust 应用内校验单个资源的权限 | [单业务域 Axum 宿主](no-tenant-host/README.zh-CN.md) | 给用户授予报告 `r001` 的读取权限，成功读取后撤销绑定，再次读取返回 `403`。 |
| 隔离同一账号在两个租户的数据 | [多租户 Axum 宿主](tenant-host/README.zh-CN.md) | 从选择租户入口登录，对比两个租户中 `r001` 的内容，查看按授权过滤的报告列表。 |
| 从独立业务后端查询权限 | [HTTP 报告产品](http-report-product/README.zh-CN.md) | 用用户令牌请求 Node.js 服务。服务调用 `POST /integration/v1/decisions` 时分别提交自身凭证和用户令牌。 |
| 将用户引导至托管登录页 | [SPA 与服务端登录](hosted-login-product/README.zh-CN.md) | 用同一账号分别体验浏览器回调和服务端（BFF）回调。BFF 将令牌保存在服务端。 |

## 运行条件

- **Rust 宿主**使用本地工作区 crate、Node.js 22、pnpm 10.30.1 和 PostgreSQL。两个宿主各自配置并初始化。独立 Rust 项目可参考 [Git 依赖配置](../docs/user-guide.zh-CN.md#4-嵌入-rust-宿主)。
- **HTTP 报告产品**需要 Node.js 22、运行中的 IdP 和已登记的服务凭证。产品进程无需 Rust，也无需连接 IdP 数据库。仅验证协议处理时，运行 `node --test examples/http-report-product/client.test.mjs` 即可，无需启动 IdP。
- **托管登录**分别登记公开客户端和机密客户端。[V4 本地体验](../docs/v4-local-experience.zh-CN.md)使用仓库工具链准备两个客户端、本地 IdP、测试收件箱和报告产品。产品本身通过 HTTP 与 IdP 通信。

## React 包验证

[react-package-host](react-package-host/consumer.tsx) 是独立的消费方测试项目。构建 Web 资源后，运行 `bash scripts/build_react_package_host.sh /absolute/path/to/new-output`，将参数替换为尚不存在的输出目录绝对路径。脚本打包本地 React SDK，在工作区之外安装归档，检查类型、两个入口及样式，并构建租户成员演示页。此流程只验证包的集成，连接数据库的浏览器检查见[多租户接入验收](../docs/multi-tenant-management-acceptance.md#github-actions)。
