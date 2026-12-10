# Standalone HTTP Report Product Example

[English](README.md) | [简体中文](README.zh-CN.md)

This product service uses only the Node.js 22 standard library. Report data
comes from its own `reports.json` (both `tenant-a` and `tenant-b` contain
`sample-report`, with fixed pages of up to 100 items per tenant). It calls the
IdP's `POST /integration/v1/decisions` endpoint over HTTP — requiring **no
Rust crates, no IdP database connection, and no management credentials**.

## Running

Have an authorized administrator register a service and `(reports, reports-web)`
binding for the target tenant, and place the one-time credential secret into a
service-account-only file. Set:

- `REPORT_CREDENTIAL_FILE` — path to the credential file
- `REPORT_TENANT` — target tenant (e.g. `tenant-a`)
- `REPORT_BUSINESS` — business ID (e.g. `reports`)
- `REPORT_TOKEN_PROFILE` — registered token profile (e.g. `reports-web`)
- `REPORT_DECISIONS_URL` — full HTTPS decisions URL (loopback HTTP allowed
  for local testing)

Start from the repository root:

```sh
node examples/http-report-product/server.mjs
```

The server listens on `127.0.0.1:4080` by default (override with
`REPORT_PORT`). Clients send their business Bearer token to
`GET /api/reports/sample-report` or `GET /api/reports`; the service credential
is used exclusively on the backend-to-IdP call. For zero-downtime key rotation,
start instances with the new credential, then retire the overlapping old
credential in the management console.

Run unit tests for HTTP responses and protocol failure handling:

```sh
node --test examples/http-report-product/client.test.mjs
```

## Upstream end-to-end verification

Requires Node.js 22, OpenSSL, Docker, and the repository Rust toolchain. Runs
an ephemeral PostgreSQL 18 container, a separate reference host process, a real
OIDC authorization-code flow, and an isolated report container (the output
directory must not already exist):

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

The report container runs with `--network none`; the test harness relays only
the fixed decisions path over stdin/stdout so the product process has zero
access to the database, IdP source, or management credentials. See the
[integration decisions design](../../docs/integration-decisions-design.md) and
[implementation plan (Chinese)](../../docs/integration-decisions-implementation-plan.md).
