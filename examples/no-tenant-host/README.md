# No-Tenant Embedded Host Example

[English](README.md) | [简体中文](README.zh-CN.md)

This standalone Axum business application demonstrates `TenancyMode::Disabled`
(single business domain `0`). It composes `embedded-idp-core`,
`embedded-idp-axum`, `embedded-idp-security`, and
`embedded-idp-storage-postgres` directly. Management uses the repository's
reference management app launched via this example's own config and script;
both processes connect to the **same IdP PostgreSQL schema**. Sample reports
default to a separate business schema in the same database, or can share the
IdP schema (`NO_TENANT_HOST_BUSINESS_SCHEMA`) or live in a separate database
(`NO_TENANT_HOST_BUSINESS_PG_URI`).

The host serves a same-origin React page, IdP business login / refresh /
logout / own-roles routes, and `GET /api/reports/:id`. The report endpoint
accepts business Bearer tokens only: it authenticates the live user through
the IdP authentication service, checks `report::read::<id>` authorization, and
reads the host-owned report. Domain `0` is fixed internally; no tenant
management or switching UI is shown, and no management APIs or tokens are
mounted in the host process.

## Running

The Rust server, React page, build config, and launch scripts live under
`examples/no-tenant-host` and reuse the toolchain and IdP React package built
under `web`. It does not read the repository root `.env` or
`scripts/dev_env.sh`.

```sh
pnpm --dir web install --frozen-lockfile
./examples/no-tenant-host/run.sh init
# Edit EMBEDDED_IDP_APP_PG_URI in examples/no-tenant-host/.env
./examples/no-tenant-host/run.sh key-init
./examples/no-tenant-host/run.sh db-init
./examples/no-tenant-host/run.sh bootstrap-admin \
  --email admin@example.test --password-stdin < /path/to/private/admin-password
```

In one terminal, start the management console (which seeds the missing public
client `desktop-app` for the host login page):

```sh
./examples/no-tenant-host/run.sh management
```

In another terminal, seed a report and start the host:

```sh
./examples/no-tenant-host/run.sh seed-report r001 'Sample Report'
./examples/no-tenant-host/run.sh serve
```

Open the [host page](http://127.0.0.1:9300/); the management console runs at
[http://127.0.0.1:9500/](http://127.0.0.1:9500/). For multi-tenant embedding,
see [`examples/tenant-host`](../tenant-host/README.md).

In the management console, create business permission `report::read` under
business `reports`, attach it to a role, and bind that role to a test user at
type scope (`report`) or instance scope (`r001`). Sign in on the host page and
read `r001`. Revoking the binding or disabling the permission immediately
returns `403` on the next read. Authorized reads for a missing report return
`404`; unauthenticated or expired sessions return `401`.

Operational notes:
- `init` copies `.env.example` without overwriting an existing `.env`.
- `db-init` idempotently prepares IdP and business tables without creating or
  resetting administrators. In shared-schema mode, existing business tables
  are preserved and IdP name conflicts roll back the IdP initialization
  transaction atomically.
- `bootstrap-admin` reads the password from stdin only.
- `serve` checks schema readiness and never runs migrations or repairs data.
- Default business DB connections use local plaintext PostgreSQL (`NoTls`);
  production hosts must configure TLS, pool sizing, rate limits, and device
  admission.

## Verification boundary

`cargo test -p embedded-idp-no-tenant-host` verifies that host authorization
queries bind the authenticated user and exact report ID.
`./examples/no-tenant-host/run.sh build-web` builds `examples/no-tenant-host/dist`
(run automatically by `serve`). This example covers read authorization and
revocation; it does not include listing, write APIs, full OIDC authorization
code flows, device registration UI, or multi-tenant embedding.

## Browser session restoration

The login widget uses Cookie mode (`mode: "cookie"`), restoring sessions via
`/auth/browser/restore` on reload while keeping access tokens in memory only.
`NO_TENANT_HOST_BROWSER_ORIGIN` defaults to
`http://<NO_TENANT_HOST_BIND_ADDR>`; set the exact external origin behind a
reverse proxy (HTTPS required outside loopback). Cookie name is
`idp_<bind-port>_business`, isolated from the management console. See the
[browser session design (Chinese)](../../docs/browser-session-design.md).

## Business scope and schema notes

`NO_TENANT_HOST_BUSINESS_ID` is required (template default: `reports`). Use
the same business ID when creating permissions, roles, or `business_admin`
bindings in the management console; the host constructs queries from server
config and rejects client-supplied business overrides.

Default initialization prepares `tenant_v6` (or `tenant_v7` when ML-DSA-44
device proofs are enabled). Older schemas must be upgraded offline first using
the [upgrade guide](../../docs/device-scan-login-upgrade.md) (or the
[v2 → v3 migration guide (Chinese)](../../docs/business-domain-authorization-design-v1.md)).
