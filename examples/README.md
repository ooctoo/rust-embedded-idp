# Integration examples

[English](README.md) | [简体中文](README.zh-CN.md) · [Documentation](../docs/README.md)

Choose where identity checks run. The Rust hosts embed IdP crates and connect
to the IdP schema. The standalone products use HTTP and keep their business
data separate. Run the linked instructions from the repository root with
synthetic accounts and a disposable database for any setup or seeding.

| Goal | Start here | What to try |
| --- | --- | --- |
| Check one resource inside a Rust application | [Single-domain Axum host](no-tenant-host/README.md) | Grant access to report `r001`, read it, then revoke the binding. The next read returns `403`. |
| Isolate data for a user who belongs to two tenants | [Multi-tenant Axum host](tenant-host/README.md) | Sign in through the tenant chooser. Compare the contents of `r001` in the two tenants and try a permission-filtered list. |
| Authorize requests from a separate backend | [HTTP report product](http-report-product/README.md) | Call the Node.js service with a user token. The service sends its own credential and the user token separately to `POST /integration/v1/decisions`. |
| Redirect users to hosted login | [SPA and server-side login](hosted-login-product/README.md) | Follow the same user through a browser callback and a backend-for-frontend (BFF) callback. The BFF keeps tokens on the server. |

## What you need

- **Rust hosts** use local workspace crates, Node.js 22, pnpm 10.30.1 and
  PostgreSQL. Each host has its own configuration and initialization steps.
  For a separate Rust project, use the [Git dependencies](../docs/user-guide.md#4-embedding-the-module-in-a-rust-host).
- **HTTP report product** needs Node.js 22, a running IdP and a registered
  service credential. The product process has no Rust or IdP database
  dependency. To try its protocol tests without a server, run
  `node --test examples/http-report-product/client.test.mjs`.
- **Hosted login** uses separate public and confidential clients. The
  [V4 walkthrough](../docs/v4-local-experience.md) prepares both clients, the
  local IdP, a test inbox and the report product using the repository toolchain.
  The product itself communicates with the IdP over HTTP.

## React package verification

[react-package-host](react-package-host/consumer.tsx) is an independent
consumer fixture. After building Web assets, run
`bash scripts/build_react_package_host.sh /absolute/path/to/new-output` with
a new output directory. The script packs the local React SDK, installs the
archive outside this workspace, type-checks the consumer, checks both package
entries and styles, and builds the tenant member demo. This verifies package
integration only. For the database-backed browser checks, see
[multi-tenant acceptance](../docs/multi-tenant-management-acceptance.md#github-actions).
