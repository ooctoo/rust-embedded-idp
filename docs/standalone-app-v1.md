# Standalone reference host

`embedded-idp-app` is a runnable reference host for local development and
integration checks. It is not a production identity platform. A production host
must own rate limits, signing-key rotation, device-admission policy, deployment
operations, and its other security controls.

For a local container-based trial without a host Rust or Node toolchain, use
the [Docker Compose quickstart](docker-quickstart.md). It provides an isolated
Enabled-mode database and console on `tenant_v6`. The [V4 walkthrough](v4-local-experience.md)
uses a temporary `tenant_v8` database for personal accounts and tenant governance.
Check [schema compatibility](compatibility.md) before changing an existing installation.

## Prepare a local mode

The reference host has two independent local modes, `disabled` and `enabled`.
Both default to `tenant_v6` and require an offline administrator bootstrap
before they can serve traffic. Opting into ML-DSA-44 device proofs before
initialization selects `tenant_v7`. `init` copies templates only; it never
rewrites an existing `.env` or `.env.<mode>` file.
An existing `tenant_v3`, `tenant_v4` or `tenant_v5` schema must be backed up and
upgraded with the explicit [device lifecycle upgrade procedure](device-identity-lifecycle-upgrade.md)
and [scan-login upgrade procedure](device-scan-login-upgrade.md) to reach
`tenant_v6`. The `db-init` command does not upgrade existing schemas. Existing `tenant_v2` data
must first follow the business authorization migration described in the
[business authorization design](business-domain-authorization-design-v1.md).

```bash
pnpm --dir web install --frozen-lockfile
./scripts/dev_env.sh disabled init
# Set EMBEDDED_IDP_APP_PG_URI in the shared .env before continuing.
./scripts/dev_env.sh disabled key-init
./scripts/dev_env.sh disabled db-init
./scripts/dev_env.sh disabled bootstrap-admin \
  --email admin@example.test --password-stdin < /path/to/private/admin-password
./scripts/dev_env.sh disabled start
```

Use `enabled` for the tenant-enabled schema; skip `key-init` when reusing the
already generated shared key. The scripts
load `.env` and then `.env.<mode>`; the mode file overrides shared settings.
They require an explicit mode so the mode and schema cannot be selected by an
incoming request.

`db-init` creates fresh Access objects in its selected schema, or validates an
already prepared matching layout without changing its data. Unrelated host
objects may remain; conflicting IdP names and legacy or incompatible IdP
layouts are rejected. `bootstrap-admin` creates the first
platform administrator in the prepared schema. It does not listen, migrate,
seed clients, or create a session. A repeat only verifies the existing
effective administrator; it is not a repair or password-reset command.

`bootstrap-admin` accepts the password only from non-terminal standard input.
Use a pipe or a private input file; never put a password in a command argument
or environment variable. A bare terminal is rejected to avoid echoed input.

To run both modes on one machine, initialize the other schema and its
administrator, then keep each server in its own terminal:

```bash
./scripts/dev_env.sh enabled init
./scripts/dev_env.sh enabled db-init
./scripts/dev_env.sh enabled bootstrap-admin \
  --email admin@example.test --password-stdin < /path/to/private/admin-password
# Terminal 1
./scripts/dev_env.sh disabled start
# Terminal 2
./scripts/dev_env.sh enabled start
```

Do not repeat `init` for an existing `.env.<mode>`, or `key-init` for an existing
key. The default consoles are `http://127.0.0.1:9100/` (Disabled) and
`http://127.0.0.1:9200/` (Enabled). Their health checks are `/healthz` and
`/readyz`. In Enabled mode, the default management login is fixed to platform
`0`: sign in with the bootstrapped platform administrator, then create a tenant
and its first administrator. To use the same console as a tenant administrator,
stop the Enabled server, set `EMBEDDED_IDP_APP_MANAGEMENT_LOGIN_POLICY=choose`
and remove `EMBEDDED_IDP_APP_MANAGEMENT_TENANT_ID` from `.env.enabled`, then
restart and sign in with the new tenant account. `choose` excludes platform `0`;
restore the fixed platform settings to return to platform management. Disabled
mode has one domain (`0`) and no tenant-management UI. The local profiles share
the PostgreSQL connection from `.env` but use separate schemas and ports.

## Initialize an administrator-provisioned schema

A database administrator may create the schema under their own role and grant
`USAGE, CREATE` on that schema to the initialization role. The latter needs
database connection access and the existing trusted PL/pgSQL language; it does
not need database-level `CREATE`, database ownership or schema ownership.
`initialize_access_schema` skips `CREATE SCHEMA` when the schema exists. For an
absent schema it retains the existing creation path and its database privilege
requirement. Names beginning with `pg_` are rejected before connecting.

The local `dev_env.sh` loader continues to require
`embedded_idp_disabled_v2` / `embedded_idp_enabled_v2`. An arbitrary custom name
uses the direct initialization entry or the embedding host's typed configuration:

```sh
# Supply EMBEDDED_IDP_APP_PG_URI and TLS settings through trusted private configuration.
EMBEDDED_IDP_APP_PG_SCHEMA=idp_identity \
EMBEDDED_IDP_APP_TENANCY_MODE=enabled \
cargo run --locked -p embedded-idp-storage-postgres \
  --example bootstrap_local_postgres -- --access-schema
```

This direct entry reads the process environment; it does not load `.env` files.
Use the same database, schema and mode for the subsequent direct
`embedded-idp-app bootstrap-admin` command and online process. Do not use
`--schema-only` or the legacy migration entry to initialize current Access tables.
The host examples also prepare business tables and own fixture markers; their
complete `db-init` commands do not inherit this restricted-role guarantee.

Default initialization creates the `tenant_v6` objects, system domain and
trusted permission catalog in one transaction, validates the layout before
commit, and leaves administrator bootstrap incomplete. Existing host objects,
owners and ACLs are preserved. A conflict or detected layout failure rolls back
the new objects; no existing object is replaced. Repeated initialization checks
the existing structure and mode without rewriting data, and needs existing-object
read permissions but no schema `CREATE`. The checks are the existing layout
checks, not an exhaustive schema or permission audit.

Objects belong to the effective initialization role. A separate online role needs
explicit access to the required IdP objects; schema `USAGE` alone is insufficient.
Avoid blanket grants on all tables in a shared schema. Defaults for new objects
come from their creating role, and the module does not alter default ACLs or grant
permissions. Revoking schema `CREATE` does not remove ownership rights over
objects the same role already owns. Keep the schema owner, schema creators and
search path trusted, and avoid concurrent administrative DDL during initialization.

If a connection fails during commit or the success acknowledgement is lost, the
result may already have committed. Restore connectivity and explicitly retry the
identical database/schema/mode/catalog operation; it will validate committed
state or initialize after rollback. Do not delete/recreate the schema or assume
a nonzero exit means rollback. Administrator provisioning, grants and later
bootstrap/business-table preparation are separate transactions. See the
[design and recovery boundaries](precreated-schema-initialization-design.md).

## Signing key

The reference host defaults to RS256 with an RSA-3072+ PKCS#8 DER key
(`.local/idp-signing-key.der` by default). `key-init` creates a key only if
the target does not exist. To try ML-DSA-44, explicitly set
`EMBEDDED_IDP_APP_SIGNING_ALGORITHM=ML-DSA-44` and a distinct
`EMBEDDED_IDP_APP_SIGNING_KEY_FILE` before running `key-init`.
See [post-quantum signatures](post-quantum-signatures.md).

## Online startup and readiness

`start` builds the React management distribution and starts the host. Online
startup only validates the prepared database state before binding a listener:
the Access layout, schema version and selected mode, bootstrap marker, trusted
permission catalog, and an effective platform/system administrator must all be
present. It never creates schema, runs migrations, bootstraps accounts, or
repairs access state.

The host seeds `desktop-app` and `idp-management` only when they are missing.
An optional confidential client is handled the same way. Existing client
settings, redirect URIs, and secrets are never overwritten by
startup configuration.

- `GET /healthz` reports that the process is live.
- `GET /readyz` reruns the read-only database readiness check and returns `503`
  when it fails.

## UI, APIs, and tokens

The built React management application is embedded from `web/dist/management`.
It is served at `EMBEDDED_IDP_APP_ADMIN_UI_BASE_PATH` (default `/`), with assets
at `<base>/assets/*`.

Management APIs are rooted at `/api/admin`. They use management JWT bearer
authentication, not an API key or development header:

- `/api/admin/auth/capabilities`
- `/api/admin/auth/login`
- `/api/admin/auth/refresh`
- `/api/admin/auth/logout`
- `/api/admin/auth/session` and the enabled-mode tenant-selection routes

Protected management APIs use the same bearer session. Business authentication,
device, and OIDC routes retain their module roots: `/auth`, `/devices`, and
`/oidc`. Discovery is at `/.well-known/openid-configuration`; `/oidc/jwks`
publishes the configured public key set (RSA by default, AKP with ML-DSA-44 opt-in). The previous development subject-header,
development-key, plaintext-token, and empty-JWKS conventions are not used by
this reference runtime.

`GET /auth/me/roles` lists only the authenticated business user's roles in the
current tenant, with cursor pagination. The endpoint derives tenant and user
from the access session; management credentials cannot select another subject.

Device proofs default to Ed25519; ML-DSA-44 requires explicit configuration. Device provisioning is denied by
default. `EMBEDDED_IDP_APP_ALLOW_DEVICE_PROVISIONING=true` enables the reference
host admission only; a production host must inject its own admission policy.

## Login selection

Business login uses `EMBEDDED_IDP_APP_LOGIN_POLICY=fixed|choose`.

- In Disabled mode, its default is `fixed`, and the default tenant is `0`.
- In Enabled mode, its default is `choose`.
- Enabled `fixed` requires `EMBEDDED_IDP_APP_LOGIN_TENANT_ID` to name a real
  tenant. `choose` requires that variable to be unset.
- Platform access is only fixed tenant `0`; tenant choice excludes `0`.

Management login uses `EMBEDDED_IDP_APP_MANAGEMENT_LOGIN_POLICY`, defaulting to
`fixed`, and `EMBEDDED_IDP_APP_MANAGEMENT_TENANT_ID`, defaulting to `0`.

## Configuration and scope

The local templates document the complete environment-variable set:
[`.env.example`](../.env.example),
[disabled mode](../.env.disabled.example), and
[enabled mode](../.env.enabled.example). Keep local configuration and
keys untracked and owner-readable only.

The current management UI covers login, tenants, roles, permissions, members,
account security, devices, sessions, clients, audit, and diagnostics.
The [React package](react-ui-integration-design.md) provides embeddable login,
device self-service and directory components. See the [host examples](../examples/README.md)
for business-resource authorization and the [API index](api/README.md) for HTTP contracts.

## Browser sessions

The management page now uses the optional same-origin [browser session adapter](browser-session-design.md). The reference host also mounts business browser routes. Set `EMBEDDED_IDP_APP_BROWSER_ORIGIN` to the exact externally visible origin (scheme, host, optional port; no trailing slash) when it differs from the default `http://<bind_addr>`. The default transport policy requires HTTPS for non-loopback origins. A host may explicitly select the feature-gated, debug-only [private-network HTTP development mode](development-private-http.md) for an RFC1918 IPv4 origin; the policy is never inferred from request headers or the token issuer.

Cookies are host-only and named `idp_<bind-port>_business` and `idp_<bind-port>_management`, scoped to `/auth/browser` and `/api/admin/auth/browser`. The port suffix separates the local profiles because cookies themselves are not port-scoped. Production embedding hosts choose their own unique names and external paths. Serving the UI under another base path does not move these API paths. A Vite development reverse proxy must use the page's origin in this configuration.

The original explicit-token login/refresh/logout and device-proof routes remain available. Browser cookies never authenticate ordinary business or management APIs; those still require the appropriate Bearer token. In private-network HTTP development mode, browser sessions use the restricted `development_login` contract: the server limits the session to 900 seconds by default (60–3600 seconds allowed), and restore/refresh are disabled. The server-provided Web mode and stable error codes are defined in the [private-network HTTP development contract](development-private-http.md).

## Business authorization upgrade

Access v3 requires an explicit business identifier for permissions, roles and authorization checks. Existing v2 data requires a stopped-service mapping migration; see [the business authorization design](business-domain-authorization-design-v1.md). Schema directory names do not determine the Access version. Do not rerun bootstrap or silently recreate an existing database.

The historical tenant_v6 upgrade path, including the scan-login schema and explicit
recovery closure migration, is documented in the [scan-login upgrade
procedure](device-scan-login-upgrade.md). Device sessions and recovery windows
are not shortened by the browser-only private-network HTTP mode.

## Product backend decisions

### V4 database preparation

In a maintenance window, run the V4 CLI against the reference host configuration
for the intended schema. Preflight reports the current layout, tenant and
account counts, and historical callback classifications. Save a verified backup
of the v7 source before running the upgrade.

```sh
embedded-idp-app v4-schema preflight --config host.json
embedded-idp-app v4-schema upgrade --config host.json
embedded-idp-app v4-schema check --config host.json
```

For an empty installation, use `v4-schema init --config host.json` and then run
administrator bootstrap. The access layout is `tenant_v8`. The separate
`integration-decisions-init` command prepares the product backend capability.
The [report acceptance checkpoint](design/integration-decisions/e2e-v4-v7-checkpoint.json)
records a v7 backup restore, rejection by the prior host after upgrade, and all eleven report cases.

In explicit JSON configuration version 2, select the real business login entries
whose bearer access tokens a product may present. Both surfaces are opt-in.
This runtime fragment selects an existing business entry named `reports-web`.

```json
"integration_decisions": {
  "admin_enabled": true,
  "decisions_enabled": true,
  "token_profiles": ["reports-web"]
}
```

After preparing the base Access schema, initialize the optional extension with
the migration account. Runtime startup checks the prepared extension.

```sh
embedded-idp-app integration-decisions-init --config /path/to/idp.json
embedded-idp-app --config /path/to/idp.json
```

Management operations use the authenticated management mount, for example
`/api/admin/integration/services` when the management prefix is `/api`. A
product calls `POST /integration/v1/decisions` on the reference host with its
service credential and the original user's business access token. Each profile
uses the selected entry's client, the configured issuer, the reference host's
`embedded-idp-business` audience and live session validation. Device-proof
entries cannot be selected. Operators can expose either surface independently
using the same credential database and profile definitions. To narrow an existing
management administrator's operations, set `admin_action_limits` in this
fragment to a map from verified account IDs to `read_only` or `rotate_only`.
The latter allows reads, rotation and early retirement of a retiring key.
Domain administrator checks still apply to every operation. Store the issued
credential in the product backend's secret store before closing the initial
response. See the [decision and lifecycle contract](integration-decisions-design.md)
and the [independent report example](../examples/http-report-product/).
