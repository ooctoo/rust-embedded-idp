# rust-embedded-idp

An embeddable identity and access control module (**v4.0.0**) for Rust hosts —
providing accounts, multi-tenant governance, resource-instance authorization,
cryptographic device proofs, OAuth/OIDC, and cross-language backend decision
APIs. The repository also ships a React management console, lightweight
embeddable React components (`@embedded-idp/react`), and a reference host
(`embedded-idp-app`) for development and integration testing. The reference
host is **not** a production host.

[English](README.md) | [简体中文](README.zh-CN.md)

## Why this project

Most identity platforms are standalone services you deploy separately and call
over HTTP. `rust-embedded-idp` starts from the opposite premise: it is a set of
composable Rust crates that run inside your host process — while also exposing
a strict HTTP decision API when separate or non-Rust services need real-time
authorization.

- **In-process Rust library + cross-language HTTP decisions.** Embed Core,
  Axum routers, and the PostgreSQL store directly in your Rust service for
  zero-hop authorization, or let separate Node/Go/Python product backends call
  `POST /integration/v1/decisions` (up to 100 instance checks in one round trip)
  and `POST /integration/v1/userinfo` / `v2/userinfo` with scoped service
  credentials (`client_secret_basic`, `private_key_jwt`, or `tls_client_auth`)
  and zero-downtime overlap rotation.
- **Resource-instance authorization.** Permissions are registered per
  `(tenant, business, resource_type, action)` and granted at type scope
  (`report::read`), concrete instance scope (`report::read::r001`), or via one
  `business_admin` binding per business. New resources need no new permission
  definitions; revocations apply on the next check. The IdP never decides
  whether a business object exists or belongs to a tenant.
- **Complete multi-tenant governance (V4).** In `enabled` mode, global personal
  accounts can register and verify with zero tenants, create tenants
  self-service, or join via exclusive invite links or approved fixed entries.
  Tenant owners configure registration policies, email/username rules, login
  page branding (draft, preview, publish, rollback), and callback allowlists,
  and can transfer ownership; platform admins retain account freeze and
  recovery controls.
- **Cryptographic device identity and two-way scan login.** Host-approved
  registration, dual-signed key rotation, device-display and phone-display scan
  login, pending-session delivery confirmation and `close_origin` recovery, and
  device-only request verification (`client_sync_transport`) without a person
  session. Proofs bind the mounted path, raw request bytes, tenant, entry, and
  action.
- **Opt-in post-quantum signatures.** ML-DSA-44 (FIPS 204 / RFC 9964) can be
  enabled independently for JWTs and tenant-device proofs alongside the RS256 /
  Ed25519 defaults.
- **Built for strict security and operations boundaries.** Four isolated
  credential surfaces (personal, business, management, service), built-in
  Argon2id CPU work budgets (`PasswordWorkBudget`) and anonymous login
  admission controls, idempotent write receipts for response-loss recovery,
  shared-schema conflict detection that preserves host tables, zero silent
  startup migrations, and six machine-verified OpenAPI 3.1 contracts.

See [the comparison with Logto](docs/comparison-logto.md) for how this differs
from a standalone IAM platform.

## Architecture at a glance

```mermaid
flowchart LR
    subgraph Browser["Browser / Native Clients"]
        WebApp["Host Web App (@embedded-idp/react)"]
        AdminUI["Management Console (web/dist/management)"]
        Device["Physical Device / Scanner"]
    end

    subgraph RustHost["Your Rust Host (Embedded Mode)"]
        Axum["embedded-idp-axum (module routes)"]
        Core["embedded-idp-core (auth, RBAC, governance, device proofs)"]
        Biz["Your Business Handlers (in-process check / check_many)"]
    end

    subgraph ExtBackend["Separate / Non-Rust Product Backend"]
        Product["Node / Go / Python Service"]
    end

    PG[("PostgreSQL (host-owned schema, tenant_v8)")]

    WebApp --> Axum
    AdminUI --> Axum
    Device --> Axum
    Axum --> Core
    Biz -->|"zero-hop Rust call"| Core
    Product -->|"POST /integration/v1/decisions (up to 100 checks)"| Axum
    Core --> PG
```

An independent deployment runs one IdP service (management + public APIs)
against PostgreSQL. An embedded deployment compiles the crates into your host;
the management surface can be mounted on the host, run as a separate process
sharing the same IdP schema, or omitted.

## Feature summary

- **Authentication & sessions**: email verification, login with fixed or
  choose-tenant policy, same-origin HttpOnly refresh cookie sessions with
  cross-tab coordination, opt-in password recovery (backed by an encrypted
  transactional email outbox), hosted login (`GET /auth/hosted/authorize`), and
  OIDC (authorization code + PKCE S256, discovery, real JWKS, introspection,
  revocation).
- **Two tenancy modes (fixed at startup)**: `disabled` (single business domain
  `0`) and `enabled` (real tenants, `0` reserved for platform administration).
  One user identity can join multiple tenants with explicit membership; in V4
  `enabled` mode, personal accounts may hold zero tenants.
- **Permissions, roles & diagnostics**: per-tenant, per-business permission
  catalogs (create, update, enable/disable, archive), role management, type /
  instance / `business_admin` bindings, and an admin permission diagnostic
  endpoint.
- **Tenant governance (V4 / `tenant_v8`)**: personal portal, self-service
  tenant creation, invite links and fixed-entry registration toggles, email and
  username rules, ownership transfer, account freeze/unfreeze and recovery,
  tenant login-page branding (publish & rollback), and callback allowlist
  narrowing.
- **Device lifecycle & scan login**: host-approved provisioning, dual-signed
  key rotation, device-display and phone-display scan login, pending delivery
  acknowledgement, `close_origin` closure, and device-only `client_sync_transport`
  proofs.
- **Cross-language integration API**: `POST /integration/v1/decisions`
  (single-round-trip service auth + live user-session verification + up to 100
  instance decisions) and `POST /integration/v1/userinfo` / `v2/userinfo`, with
  `client_secret_basic`, `private_key_jwt`, and `tls_client_auth` support and
  overlap credential rotation.
- **Embeddable React UI**: `@embedded-idp/react` main entry (zero Ant Design,
  zero global CSS; login, tenant selection, own roles, device self-service,
  scan login, account security) and `/admin` entry (`PermissionDirectory`,
  `TenantMemberDirectory`, `TenantMemberActions`, `ManagementClient`), with
  React 19 provided by the host.

## Crates

| Crate | Responsibility |
| --- | --- |
| `embedded-idp-core` | Domain models, service rules, store & security contracts, token policy, device proofs, governance (no HTTP or DB deps) |
| `embedded-idp-security` | Production cryptographic adapters (Argon2id, RS256, Ed25519, opt-in ML-DSA-44) |
| `embedded-idp-email` | Provider-neutral email delivery contracts |
| `embedded-idp-axum` | Thin composable Axum routers, HTTP adapters, opt-in OpenAPI 3.1 export |
| `embedded-idp-storage-postgres` | Typed PostgreSQL adapter, bounded r2d2 pool, explicit schema init & upgrades |
| `embedded-idp-app` | Reference host composition, environment/JSON config, `v4-schema` CLI, embedded management UI |

## Packaging & distribution

- **Rust crates**: Workspace crates currently set `publish = false` (not published on crates.io). Consume them via Git tag or workspace path dependencies (see the [user guide](docs/user-guide.md#4-embedding-the-module-in-a-rust-host)).
- **npm packages**: `@embedded-idp/react` and `@embedded-idp/redirect` are published to npm (`pnpm add @embedded-idp/react` / `pnpm add @embedded-idp/redirect`), or can be built locally with `pnpm --dir web build`.
- **Container image**: Prebuilt multi-arch (`linux/amd64`, `linux/arm64`) reference-host images are published to `ghcr.io/ooctoo/rust-embedded-idp` for local trial and integration testing.

## Quick start

### Option 1: Docker quick start (management console)

Requires only Docker and Compose v2:

```sh
./scripts/docker_quickstart.sh admin@example.test
```

Enter the platform administrator password when prompted, then open
[http://127.0.0.1:9200/](http://127.0.0.1:9200/) (use `127.0.0.1`, not
`localhost`, because browser sessions validate exact origin). The script pulls
the prebuilt `ghcr.io/ooctoo/rust-embedded-idp` image by default (pass `--build`
to build from source) and binds loopback only. See the
[Docker quickstart guide](docs/docker-quickstart.md) for persistent volumes and
restart commands.

### Option 2: Full V4 local experience (personal portal, governance, branding & report product)

With a local PostgreSQL 18 container (`pg`), Docker, OpenSSL, Python, Rust,
Node 22, and pnpm 10.30.1, run the complete V4 walkthrough — personal portal,
tenant console, platform console, Mailpit inbox, and an independent HTTP report
product:

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
cargo build --locked -p embedded-idp-app
docker pull axllent/mailpit:v1.27.8
python3 -B scripts/run_v4_experience.py --pg-container pg
```

See the [V4 local experience guide](docs/v4-local-experience.md) for
walkthrough scenarios, legacy `tenant_v7 -> tenant_v8` claim testing, and
browser verification.

## Local development

Requirements: Rust stable, Node.js 22, pnpm 10.30.1, PostgreSQL.

Build Web assets first; `embedded-idp-app` embeds `web/dist/management` at
compile time:

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
```

Create local environment templates (existing files are never overwritten):

```sh
./scripts/dev_env.sh disabled init
./scripts/dev_env.sh enabled init
```

Set `EMBEDDED_IDP_APP_PG_URI` in the shared `.env`, then generate the signing
key and prepare the schemas:

```sh
./scripts/dev_env.sh disabled key-init   # creates .local/idp-signing-key.der if absent
./scripts/dev_env.sh disabled db-init
./scripts/dev_env.sh enabled  db-init
```

For V4 (`tenant_v8`, required for personal accounts and tenant governance),
initialize an empty schema or upgrade an existing `tenant_v7` schema explicitly
with the `v4-schema` CLI:

```sh
cargo run --locked -p embedded-idp-app -- v4-schema init --config <config.json>
# Or upgrade from tenant_v7:
cargo run --locked -p embedded-idp-app -- v4-schema preflight --config <config.json>
cargo run --locked -p embedded-idp-app -- v4-schema upgrade   --config <config.json>
cargo run --locked -p embedded-idp-app -- v4-schema check     --config <config.json>
```

Bootstrap a platform administrator once per mode (password via stdin only —
never in arguments or `.env`):

```sh
read -rs ADMIN_PASSWORD && printf '\n'
printf '%s\n' "$ADMIN_PASSWORD" | \
  ./scripts/dev_env.sh disabled bootstrap-admin --email admin@example.test --password-stdin
printf '%s\n' "$ADMIN_PASSWORD" | \
  ./scripts/dev_env.sh enabled  bootstrap-admin --email admin@example.test --password-stdin
unset ADMIN_PASSWORD
```

Start each mode in its own terminal:

```sh
./scripts/dev_env.sh disabled start   # http://127.0.0.1:9100/
./scripts/dev_env.sh enabled  start   # http://127.0.0.1:9200/
```

Readiness checks live at `GET /readyz`. Startup never runs migrations or repairs
data.

## Cross-language authorization example

Separate or non-Rust product backends authenticate with a scoped service
credential (`Authorization: Bearer <service_credential>`) and pass the user's
access token in the JSON body (`subject_token`) to
`POST /integration/v1/decisions` for up to 100 resource checks in one round
trip. The IdP verifies the service credential, registered `(business_id,
token_profile)` scope, live user session, and active permissions; the product
keeps ownership of its business data and queries.

See the [integration decisions design](docs/integration-decisions-design.md),
the [OpenAPI 3.1 contract](docs/api/integration-decisions-openapi.json), and the
[Node 22 HTTP report example](examples/http-report-product/README.md).

## Post-quantum signatures (opt-in)

RS256 (JWTs) and Ed25519 (device proofs) remain the defaults. ML-DSA-44 can be
enabled independently for each:

| Feature | Reference environment variable | JSON `runtime` field | Default |
| --- | --- | --- | --- |
| JWT signing | `EMBEDDED_IDP_APP_SIGNING_ALGORITHM=ML-DSA-44` | `"signing_algorithm": "ML-DSA-44"` | RS256 |
| Device proof | `EMBEDDED_IDP_APP_DEVICE_PROOF_ALGORITHM=ML-DSA-44` | `"device_proof_crypto": "ML-DSA-44"` | Ed25519 |

ML-DSA-44 protects signature authenticity, not claim confidentiality or TLS key
exchange. ML-DSA-44 JWT signatures occupy 3,227 base64url characters (2,715
more than RSA-3072); size reverse-proxy header limits accordingly. See the
[post-quantum signature policy](docs/post-quantum-signatures.md).

## Examples

| Example | What it shows |
| --- | --- |
| [`examples/no-tenant-host`](examples/no-tenant-host/README.md) | `disabled` mode: Axum business host embedding IdP routes, `@embedded-idp/react`, and in-process `AuthorizationService::check` |
| [`examples/tenant-host`](examples/tenant-host/README.md) | `enabled` mode: fixed & choose-tenant flows, per-tenant report isolation, authorization-filtered listing, and `@embedded-idp/react/admin` |
| [`examples/http-report-product`](examples/http-report-product/README.md) | Non-Rust (Node.js 22) backend calling `POST /integration/v1/decisions` with scoped service credentials, zero IdP DB access |
| [`examples/hosted-login-product`](examples/hosted-login-product/README.md) | Hosted login (`GET /auth/hosted/authorize`) via `@embedded-idp/redirect` (SPA) and `@embedded-idp/redirect/server` (BFF) |

## Scope and boundaries

- **Storage**: PostgreSQL only.
- **Auth methods**: email/password, OIDC, and cryptographic device/scan login.
  Social login, MFA/TOTP, Passkeys/WebAuthn, and SAML are not built in.
- **Management UI language**: the bundled management console UI is currently in
  Chinese; `@embedded-idp/react` components accept `language="zh-CN" | "en-US"`.
- **Host responsibilities in production**: TLS termination, external rate
  limiting, signing-key rotation and secret storage, device admission policy,
  and database backup/upgrade procedures. See
  [production security requirements](docs/rust-embedded-idp-production-security-delivery-v2.md).

## Validation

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

Live PostgreSQL tests require an explicit `EMBEDDED_IDP_TEST_PG_CONNECTION_URI`
against a disposable database; see [CI quality lanes](CONTRIBUTING.md#ci-quality-lanes).

## Documentation

- [User guide (EN)](docs/user-guide.md) / [用户手册 (中文)](docs/user-guide.zh-CN.md)
- [Comparison with Logto](docs/comparison-logto.md) / [与 Logto 的功能对比](docs/comparison-logto.zh-CN.md)
- [Docker quickstart](docs/docker-quickstart.md) & [V4 local experience](docs/v4-local-experience.md)
- [Host integration guide](docs/host-integration-v1.md) & [Standalone reference host](docs/standalone-app-v1.md)
- [Integration decisions design](docs/integration-decisions-design.md) & [React UI integration](docs/react-ui-integration-design.md)
- [Native & desktop OIDC callbacks](docs/oidc-native-login-examples.md) & [Post-quantum signatures](docs/post-quantum-signatures.md)
- [Device & scan-login upgrade guide](docs/device-scan-login-upgrade.md) & [Production security requirements](docs/rust-embedded-idp-production-security-delivery-v2.md)
- [API contract index (OpenAPI 3.1)](docs/api/README.md)
- Deep-dive design specs (Chinese): [V4 platform account & tenant governance plan](docs/platform-account-tenant-governance-plan.md), [Tenant, role, and permission design](docs/tenant-role-permission-design-v1.md), [Device scan login design](docs/device-scan-login-design-v1.md)
- [Contributing](CONTRIBUTING.md) | [Security](SECURITY.md) | [Changelog](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE).
