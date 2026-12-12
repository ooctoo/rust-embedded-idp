# Multi-Tenant (`Enabled`) Embedded Host Example

[English](README.md) | [简体中文](README.zh-CN.md)

This standalone Axum host directly consumes the public `embedded-idp-core`,
`embedded-idp-axum`, `embedded-idp-security`, and
`embedded-idp-storage-postgres` crates with `TenancyMode::Enabled`. It does
not depend on `embedded-idp-app` internals and leaves the
[no-tenant example](../no-tenant-host/README.md) unchanged. It binds loopback
only and connects to local PostgreSQL with `NoTls`; it is **not** a production
configuration template.

## Routes and trust boundaries

| Entry | Trusted policy | Cookie path | Session purpose |
| --- | --- | --- | --- |
| `/fixed` | Fixed `tenant-a` | `/fixed/auth/browser` | Business (`client=tenant-host-fixed`) |
| `/choose` | Choose active member tenant after login | `/choose/auth/browser` | Business (`client=tenant-host-choose`) |
| `/management` UI, `/control` API | Platform domain `0` | `/control/admin/auth/browser` | Management (separate client/audience) |

Cookies are used only for login, refresh, and restore; report and permission
directory APIs require the corresponding in-memory Bearer token. Business
tokens cannot call management routes, and `/fixed` and `/choose` tokens cannot
be swapped. Tenant selection requires an active membership; sharing an account
password never grants access to another tenant. The embedded management page
targets fixed sample tenants (`tenant-a`, `tenant-b`), while the server
enforces real management authorization on every directory call.

Each business entry exposes own roles plus `GET /api/reports/:id` and
`GET /api/reports`:
- Detail reads verify live identity and exact business authorization before
  fetching `(tenant_id, report_id)` from the host store; unauthorized objects
  (existing or missing) return `403`, and only authorized missing IDs return
  `404`.
- Lists filter candidates per item via authorization (scanning up to 40,
  returning up to 20 per page; empty pages may still carry a continuation
  cursor, with no total count). Cursors bind user, session, tenant, entry,
  business, filter, and limit, are HMAC-authenticated with a 15-minute TTL,
  and invalidate on restart. See [api-contract.json](api-contract.json).

Identity/authorization and business reads are separate database operations;
revocation applies to subsequent requests and does not linearize against
already-authorized in-flight reads.

## Local setup and run

Requires Rust, Node.js 22, pnpm 10.30.1, and local PostgreSQL. Scripts load
only `examples/tenant-host/.env`. All example schemas must start with `a05_`,
with separate IdP and business schemas on a dedicated database/role.

```sh
pnpm --dir web install --frozen-lockfile
./examples/tenant-host/run.sh init
# Edit examples/tenant-host/.env with a dedicated local PostgreSQL URI
./examples/tenant-host/run.sh key-init
./examples/tenant-host/run.sh db-init
./examples/tenant-host/run.sh bootstrap-admin admin@example.test < /path/to/private/admin-password
./examples/tenant-host/run.sh prepare-clients
./examples/tenant-host/run.sh seed-fixtures admin@example.test < /path/to/private/fixture-passwords.json
./examples/tenant-host/run.sh serve
```

`bootstrap-admin` reads one password line on stdin. `seed-fixtures` reads
strict JSON with two string fields, `admin_password` and `fixture_password`
(12–128 chars, used for `both@example.test` and `only-a@example.test`). Keep
password files `chmod 600` and untracked.

Open [http://127.0.0.1:9400/](http://127.0.0.1:9400/). `both@example.test`
belongs to `tenant-a` and `tenant-b`; `only-a@example.test` belongs to
`tenant-a` only. Both tenants have distinct `r001` contents; users are granted
instance read access on `r001` and a non-existent `missing` ID. Reports
`r000`–`r050` exercise list filtering (`absent` returns `403`, authorized
`missing` returns `404`).

Key flags & behavior:
- Set `TENANT_HOST_MANAGEMENT=false` to disable the embedded management UI/API.
- `TENANT_HOST_ACCESS_TOKEN_TTL_SECS` configures access-token TTL (default
  `900`, allowed `1`–`86399`; refresh TTL `86400`, session TTL `604800`).
- `serve` only checks readiness and never migrates or seeds data. Never invoke
  fixture commands on a production host.

## React and headless integration

The UI uses local React 19 with `@embedded-idp/react` and
`@embedded-idp/react/admin` (`./examples/tenant-host/run.sh build-web` builds
the local packages first). External applications can install the
[React package from npm](https://www.npmjs.com/package/@embedded-idp/react). `EmbeddedAuth`
supports `beforeSessionChange?: () => boolean | Promise<boolean>` to confirm
unsaved host drafts before switching tenants or logging out (it never blocks
server-side revocation or invalidation from another tab).

Headless Rust hosts can reuse the router composition in `src/main.rs` and the
authorization check patterns in `src/reports.rs`.

## Local verification

```sh
cargo test --locked --offline -p embedded-idp-tenant-host
./examples/tenant-host/run.sh build-web
node scripts/check_tenant_host_contract.mjs
cargo build --locked --offline -p embedded-idp-tenant-host
# Requires local postgres:18.6-bookworm and Playwright installed in scripts/n2-ci
node examples/tenant-host/tests/live.mjs --browser
```

The live script launches an isolated Docker PostgreSQL container, random local
ports, and ephemeral keys, and cleans up after the run (screenshots saved to
`/private/tmp/idp-a05-ui`).

Related Chinese design records:
[technical design](../../docs/a05-technical-design.md) /
[implementation plan](../../docs/a05-implementation-plan.md) /
[implementation result](../../docs/a05-implementation-result.md).
