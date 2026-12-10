# 独立 HTTP 报告产品示例

[English](README.md) | [简体中文](README.zh-CN.md)

服务使用 Node.js 22 标准库。报告数据来自本产品的 `reports.json`，其中租户 A、B 都有 `sample-report`。每个租户的示例列表是一个不超过 100 项的固定页。产品通过 HTTP 使用 IDP 的联合决策，不需要 Rust 库、IDP 数据库连接或管理凭证。

用有权管理员为目标租户登记服务及 `(reports, reports-web)` 绑定，将一次性凭证通过服务器秘密存储提供到仅服务账号可读的文件。用环境变量 `REPORT_CREDENTIAL_FILE` 指向此文件，`REPORT_TENANT` 设为 `tenant-a`，`REPORT_BUSINESS` 设为 `reports`，`REPORT_TOKEN_PROFILE` 设为 `reports-web`；`REPORT_DECISIONS_URL` 为完整的 HTTPS 决策端点（本地测试允许回环 HTTP）。从仓库根运行：

```sh
node examples/http-report-product/server.mjs
```

服务默认监听 `127.0.0.1:4080`，可通过 `REPORT_PORT` 调整。客户端在 `GET /api/reports/sample-report` 或 `GET /api/reports` 上发送其业务 Bearer token。服务凭证只用于后端访问 IDP。换密时使用新凭证启动实例，再从管理端提前退役旧证。

运行 `node --test examples/http-report-product/client.test.mjs` 验证产品 HTTP 响应和协议故障处理。详细契约见[联合鉴权设计](../../docs/integration-decisions-design.zh-CN.md)，上游跨进程验收说明与用例见[实施计划](../../docs/integration-decisions-implementation-plan.md)。

## 上游端到端验证

具备 Node 22、OpenSSL、Docker 和仓库 Rust 工具链后，从仓库根执行以下命令。验收使用一次性 PostgreSQL 18、独立进程的参考宿主、真实 OIDC 授权码流程和独立报告容器。输出目录必须尚不存在。

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
cargo build --locked -p embedded-idp-app --bin embedded-idp-app
cargo build --locked -p embedded-idp-storage-postgres --example bootstrap_local_postgres
docker pull postgres:18.6-bookworm
docker pull node:22-bookworm-slim
python3 -B scripts/run_integration_decisions_e2e.py \
  --image postgres:18.6-bookworm --output /tmp/idp-decisions-e2e-001
```

脚本支持 `CARGO_TARGET_DIR`。报告容器使用 Docker 的 `none` 网络，测试夹具经标准输入/输出仅中转固定决策路径；产品进程在容器内通过真实 TCP HTTP 访问该路径。产品没有数据库地址、IDP 源码或管理凭证。执行摘要 `execution.json` 只保存用例、状态、隔离检查和版本证据。真实产品需使用其自身的构建和报告入口另行签收。
