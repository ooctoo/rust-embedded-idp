# rust-embedded-idp

An embeddable identity and access control module for Rust hosts, providing
accounts, tenants, roles, resource-scoped permissions, device proofs, and
OAuth/OIDC. The repository also ships a React management console, an
embeddable React login component, and a standalone reference host for
development. The reference host is **not** a production host.

[English](README.md) | [简体中文](README.zh-CN.md)

## Why this project

Most identity platforms are standalone services you call over HTTP. This
project takes the opposite shape: it is a set of Rust crates you compose into
your own host, so identity, authorization, and your business rules run in one
process boundary you control.

- **Compose, don't deploy.** Core defines identity and authorization rules;
  Axum provides composable routes; the PostgreSQL adapter takes an injected
  database configuration. The host decides the outer route prefix, business
  resource ownership, and the runtime environment.
- **Authenticate first, authorize per tenant.** Business sessions bind to a
  tenant. Hosts call the permission check with an authenticated user, tenant,
  resource type, action, and resource ID. The IdP never decides whether a
  business resource exists or belongs to a tenant.
- **Resource-instance permissions.** Permissions are defined per
  `(tenant, business, resource_type, action)` and can be granted at type scope
  (`report::read`) or instance scope (`report::read::r001`). New reports need
  no new permission definitions.
- **Device identity with cryptographic proofs.** Devices have a full
  lifecycle: host-approved registration, key rotation, bidirectional scan
  login, delivery confirmation, and recovery. Device proofs bind the mounted
  path, request bytes, tenant, entry, and action.
- **Post-quantum ready (opt-in).** ML-DSA-44 is available for both JWTs and
  tenant-device proofs alongside the RS256 / Ed25519 defaults.

See [the comparison with Logto](docs/comparison-logto.md) for how this
differs from a standalone IAM platform.

## Feature summary

- Registration with email verification, login with tenant selection,
  session/refresh, and OIDC (authorization code flow, JWKS, discovery).
- Two tenancy modes, fixed at startup: `disabled` (single business domain `0`)
  and `enabled` (real tenants, `0` reserved for platform administration).
- Same user ID and credentials across multiple tenants; membership is
  explicit.
- Per-tenant, per-business permission catalogs with create/update/enable/
  archive, role management, and user bindings via the management console or
  management APIs.
- One `business_admin` role per tenant/business granting all registered,
  enabled, unarchived permissions of that business.
- Tenant governance: registration policy, email rules, username rules,
  invitations, ownership transfer, account freeze and recovery, login-page
  branding with publish and rollback.
- Device lifecycle and two-way scan login with delivery/recovery semantics;
  self-service device components (list, detail, unbind, receipts,
  registration, rotation, scan confirmation).
- Service credentials and the `/integration/v1/decisions` API: product
  backends resolve authorization for a user (single instance or a batch of
  candidate IDs) using a scoped service credential plus the user's access
  token.
- Management authentication separate from business authentication: separate
  JWTs, routes, and clients; real JWKS; no development identity headers.
- React management console plus embeddable `@embedded-idp/react` entries:
  login/tenant selection/own roles (`main`), permission catalog, member
  directory, and member operations (`/admin`), with React 19 provided by the
  host.

## Crates

| Crate | Responsibility |
| --- | --- |
| `embedded-idp-core` | Domain models, service rules, store contracts, token policy, device-proof behavior |
| `embedded-idp-security` | Production cryptographic adapters |
| `embedded-idp-email` | Provider-neutral email contracts |
| `embedded-idp-axum` | Thin Axum routes and HTTP adapters |
| `embedded-idp-storage-postgres` | Typed PostgreSQL adapter, migrations, SQL |
| `embedded-idp-app` | Reference-host composition, environment loading, offline commands, embedded management UI |

## Docker quick start

Try the multi-tenant management console in one command — requires only
Docker and Compose v2:

```sh
./scripts/docker_quickstart.sh admin@example.test
```

Enter the admin password when prompted, then open
[http://127.0.0.1:9200/](http://127.0.0.1:9200/). The script builds from
source, listens on loopback only. See the
[Docker quickstart guide](docs/docker-quickstart.md) for persistent volumes
and restart options.

For a fuller local trial — personal portal, tenant console, platform console,
and report product — follow the [V4 local experience guide](docs/v4-local-experience.md).

## Local development

Requirements: Rust stable, Node.js 22, pnpm 10.30.1, PostgreSQL.

Build Web assets first; the Rust reference host embeds `web/dist/management`
at compile time:

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
```

Create local configuration templates (does not overwrite existing files):

```sh
./scripts/dev_env.sh disabled init
./scripts/dev_env.sh enabled init
```

Set `EMBEDDED_IDP_APP_PG_URI` in the shared `.env`. Then prepare each mode:

```sh
./scripts/dev_env.sh disabled key-init   # creates .local/idp-signing-key.der if absent
./scripts/dev_env.sh disabled db-init
./scripts/dev_env.sh enabled  db-init
```

Bootstrap a platform administrator for each mode (password via stdin only —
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

Ready checks are at `/readyz`. Startup never runs migrations; existing schemas
must be upgraded explicitly using the
[upgrade procedure](docs/device-scan-login-upgrade.md) before starting a
newer version.

## Permission integration example

A product backend can call `POST /integration/v1/decisions` with a scoped
service credential and the user's access token to resolve authorization for a
specific report instance or a batch of candidate IDs. The IdP verifies the
service scope, user session, and active permissions; the product owns the
business data and read path.

See the [standalone reference guide](docs/standalone-app-v1.md#product-backend-decisions),
the [API contract](docs/api/integration-decisions-openapi.json), and the
[HTTP report example](examples/http-report-product/README.md).

## Post-quantum signatures (opt-in)

3.1.0 keeps RS256 (JWTs) and Ed25519 (device proofs) as defaults.
ML-DSA-44 can be enabled independently for each:

| Feature | Environment variable |
| --- | --- |
| JWT signing | `EMBEDDED_IDP_APP_SIGNING_ALGORITHM=ML-DSA-44` |
| Device proof | `EMBEDDED_IDP_APP_DEVICE_PROOF_ALGORITHM=ML-DSA-44` |

Switching the defaults is planned for 4.0. See the
[post-quantum signature policy](docs/post-quantum-signatures.md) for key
setup and OIDC discovery notes.

## Embedding examples

| Example | What it shows |
| --- | --- |
| [`examples/no-tenant-host`](examples/no-tenant-host/README.md) | Disabled mode: Axum business process, IdP business routes, React login component, host-side `report::read` check |
| [`examples/tenant-host`](examples/tenant-host/README.md) | Enabled mode: fixed and choose-tenant flows, per-tenant report isolation, authorization-filtered list, embedded management components |

## Validation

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

For API contract checks: `bash scripts/check_api_contracts.sh`.
Live PostgreSQL tests require `EMBEDDED_IDP_TEST_PG_CONNECTION_URI` and a
disposable database; see [CI quality lanes](CONTRIBUTING.md#ci-quality-lanes).

## Documentation

- [User guide (EN)](docs/user-guide-en.md) / [用户手册 (中文)](docs/user-guide-zh.md)
- [Comparison with Logto](docs/comparison-logto.md)
- [Host integration guide](docs/host-integration-v1.md)
- [Standalone reference host](docs/standalone-app-v1.md)
- [Tenant, role, and permission design](docs/tenant-role-permission-design-v1.md)
- [Post-quantum signatures](docs/post-quantum-signatures.md)
- [Production security requirements](docs/rust-embedded-idp-production-security-delivery-v2.md)
- [API contract index](docs/api/README.md)
- [Contributing](CONTRIBUTING.md) | [Security](SECURITY.md) | [Changelog](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE).
