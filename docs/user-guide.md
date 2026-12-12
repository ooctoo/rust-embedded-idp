# User Guide (v4.0.1)

This guide covers using `rust-embedded-idp` as an embedded Rust library,
running the reference host for local development, integrating cross-language
product backends, and mounting the React components. It assumes you have read
the [README](../README.md).

[English](user-guide.md) | [简体中文](user-guide.zh-CN.md)

---

## Table of contents

1. [Concepts](#1-concepts)
2. [Quick start](#2-quick-start)
3. [Local development setup](#3-local-development-setup)
4. [Embedding the module in a Rust host](#4-embedding-the-module-in-a-rust-host)
5. [Managing tenants, governance, and permissions](#5-managing-tenants-governance-and-permissions)
6. [Integrating authorization in your product backend](#6-integrating-authorization-in-your-product-backend)
7. [React integration](#7-react-integration)
8. [Device identity and scan login](#8-device-identity-and-scan-login)
9. [Post-quantum signatures](#9-post-quantum-signatures)
10. [Schema versions and upgrades](#10-schema-versions-and-upgrades)
11. [Production checklist](#11-production-checklist)

---

## 1. Concepts

### Tenancy modes

The module runs in one of two modes, fixed at startup and recorded in the
schema:

- **`disabled`** — single business domain `0`; no tenant selection or tenant
  governance UI. Built for single-product deployments.
- **`enabled`** — real business tenants; domain `0` is reserved for platform
  administration. Users can join multiple tenants explicitly, and tenant owners
  govern their own workspace.

Tenancy mode is set before schema initialization and cannot be flipped on an
existing schema.

### Users, personal accounts, and tenant membership

A user has one global identity (account ID, email, password). The same user can
belong to multiple tenants; each membership is explicit.

- In **V4 (`tenant_v8`, `enabled` mode)**, global personal accounts can
  register on the personal portal and verify their email with **zero** business
  tenants. From there they can create a tenant (becoming its sole owner) or
  join an existing tenant via an invite link or approved fixed signup entry.
  Leaving their last tenant does not break personal login or password recovery.
- In **`disabled` mode** (and legacy single-tenant provisioning), accounts
  operate in domain `0`.

### Permissions, roles, and bindings

A **permission** is a `(resource_type, action)` pair registered per
`(tenant, business)`, for example `report::read` or `invoice::create`.

A **role** groups permissions within one `(tenant, business)`. A user receives
a role binding at one of three scopes:

- **Type scope**: `report::read` covers all current and future resources of
  type `report`.
- **Instance scope**: `report::read::r001` covers only resource ID `r001`.
- **`business_admin` binding**: one per `(tenant, business)`, granting all
  currently registered, enabled, unarchived permissions of that business
  (including future ones) without granting IdP management access.

The host checks authorization via `AuthorizationService::check` or
`check_many` (or `POST /integration/v1/decisions` over HTTP). The IdP evaluates
active permission records; the host owns what each `resource_type/action` means
and verifies business resource existence and tenant ownership.

### Business scope isolation

Same-named permissions in different tenants (or different `business_id` values
within one tenant) are independent records. Granting `report::read` in tenant A
has no effect in tenant B.

### Four-way credential isolation

`rust-embedded-idp` separates four authentication surfaces with distinct
purposes, validators, and routes:

1. **Personal portal sessions** (V4 account-level self-service and tenant
   onboarding)
2. **Business sessions / tokens** (tenant-bound product access)
3. **Management sessions / tokens** (platform and tenant administration under
   `/admin`; mounted at `/api/admin` by the reference host)
4. **Scoped service credentials** (backend-to-IdP calls to
   `/integration/v1/*` and `/integration/v2/*`)

Credentials from one surface cannot be replayed on another.

---

## 2. Quick start

### Option A: Docker quick start (management console)

Requires Docker and Compose v2; no local Rust or Node toolchain needed:

```sh
./scripts/docker_quickstart.sh admin@example.test
```

The script pulls a prebuilt image by default (pass `--build` to build from
source). Enter a password when prompted. It starts an isolated PostgreSQL
instance, initializes `tenant_v6`, bootstraps the platform
administrator, and serves the management console at
[http://127.0.0.1:9200/](http://127.0.0.1:9200/). Always open `127.0.0.1`
rather than `localhost`, because browser sessions validate exact origin.

See [Docker quickstart guide](docker-quickstart.md) for custom ports,
persistent volumes, and restart commands.

### Option B: Full V4 local experience

To try the personal portal, tenant governance, login-page branding, Mailpit
email verification, and an independent HTTP report product together, start a
local PostgreSQL 18 test container named `pg` with a published port and run:

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
cargo build --locked -p embedded-idp-app
docker pull axllent/mailpit:v1.27.8
python3 -B scripts/run_v4_experience.py --pg-container pg
```

See [V4 local experience guide](v4-local-experience.md) for walkthrough steps
and legacy `tenant_v7 -> tenant_v8` upgrade testing.

---

## 3. Local development setup

### Prerequisites

- Rust stable
- Node.js 22
- pnpm 10.30.1
- PostgreSQL (local or Docker)

### Step 1: build Web assets

`embedded-idp-app` embeds `web/dist/management` at compile time, so build Web
assets first:

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
```

### Step 2: create configuration templates

```sh
./scripts/dev_env.sh disabled init
./scripts/dev_env.sh enabled init
```

This creates `.env`, `.env.disabled`, and `.env.enabled` without overwriting
existing files.

### Step 3: configure PostgreSQL

Edit `.env` and set:

```sh
EMBEDDED_IDP_APP_PG_URI=postgres://user:pass@localhost:5432/mydb
```

### Step 4: generate a signing key

```sh
./scripts/dev_env.sh disabled key-init
```

Creates `.local/idp-signing-key.der` (RSA-3072 PKCS#8 DER, `chmod 600`). Both
modes share this key by default; existing keys are never overwritten.

### Step 5: initialize the schema

For the standard `dev_env.sh` reference modes (`tenant_v6` by default, or
`tenant_v7` when `EMBEDDED_IDP_APP_DEVICE_PROOF_ALGORITHM=ML-DSA-44`):

```sh
./scripts/dev_env.sh disabled db-init
./scripts/dev_env.sh enabled  db-init
```

For personal accounts and tenant governance, use a **separate fresh schema**
instead of running `db-init` above. With your JSON host configuration in
`host.json`, initialize `tenant_v8` using the following command. See
[compatibility](compatibility.md) before working with existing data.

```sh
cargo run --locked -p embedded-idp-app -- v4-schema init --config host.json
```

Initialization preserves unrelated host tables in the same PostgreSQL schema
and atomically rejects conflicting IdP object names. Re-running on an already
initialized schema validates the layout without altering data.

### Step 6: bootstrap a platform administrator

The following bootstrap and start commands apply to the `dev_env.sh` modes.
For a complete JSON-configured V4 host, use the [V4 walkthrough](v4-local-experience.md).

Run once per mode. Passwords are accepted via stdin only — never in CLI
arguments or `.env`:

```sh
read -rs ADMIN_PASSWORD && printf '\n'
printf '%s\n' "$ADMIN_PASSWORD" | \
  ./scripts/dev_env.sh disabled bootstrap-admin \
    --email admin@example.test --password-stdin
printf '%s\n' "$ADMIN_PASSWORD" | \
  ./scripts/dev_env.sh enabled bootstrap-admin \
    --email admin@example.test --password-stdin
unset ADMIN_PASSWORD
```

Repeating bootstrap only verifies the existing administrator; it does not reset
the password.

### Step 7: start the reference host

```sh
./scripts/dev_env.sh disabled start   # http://127.0.0.1:9100/
./scripts/dev_env.sh enabled  start   # http://127.0.0.1:9200/
```

Readiness probe: `GET /readyz`. Startup never runs migrations or mutates
schema state.

---

## 4. Embedding the module in a Rust host

The Rust crates are available through Git or local paths. For an Axum
application outside this workspace, add these entries to `Cargo.toml`.
Keep all IdP crates on the same release tag and commit the application's
`Cargo.lock` to pin the resolved revision.

```toml
[dependencies]
axum = "0.7"
embedded-idp-core = { git = "https://github.com/ooctoo/rust-embedded-idp.git", tag = "v4.0.1" }
embedded-idp-axum = { git = "https://github.com/ooctoo/rust-embedded-idp.git", tag = "v4.0.1" }
embedded-idp-security = { git = "https://github.com/ooctoo/rust-embedded-idp.git", tag = "v4.0.1" }
embedded-idp-storage-postgres = { git = "https://github.com/ooctoo/rust-embedded-idp.git", tag = "v4.0.1" }
```

In a new project, run `cargo generate-lockfile` and then `cargo check --locked`.
For a complete host with a runtime and report routes, see the
[example manifest](../examples/no-tenant-host/Cargo.toml).

Core services and PostgreSQL store constructors are **synchronous** and take
typed configuration injected by the host. The excerpt below follows the real
composition in
[`examples/no-tenant-host/src/main.rs`](../examples/no-tenant-host/src/main.rs):

```rust
use std::sync::Arc;
use axum::{routing::get, Router};
use embedded_idp_axum::{
    browser_session_router, tenant_auth_router, tenant_self_router,
    with_abuse_admission, with_anonymous_login_budget, AnonymousLoginBudget,
    BrowserSessionHttpConfig,
};
use embedded_idp_core::{access::*, *};
use embedded_idp_security::*;
use embedded_idp_storage_postgres::{PostgresAccessStore, PostgresStorageAdapter};

// 1. Build the PostgreSQL adapter & store (synchronous; use
//    new_with_device_pqc(..., true) when ML-DSA-44 device proofs are enabled).
let adapter = PostgresStorageAdapter::new(pg_config)?;
let store = PostgresAccessStore::new(adapter, TenancyMode::Disabled)?;
let catalog = PermissionCatalog::new(vec![])?;
store.check_readiness(&catalog)?;

// 2. Load the signing key and build the JWT service.
let key = JwtSigningKey::from_bytes(JwtSigningAlgorithm::Rs256, key_bytes)?;
let jwt = JwtService::from_signing_key(
    ProductionJwtConfig {
        issuer: issuer.clone(),
        audience: "my-business-api".into(),
        scope: "openid profile email".into(),
        access_token_ttl_secs: 900,
        refresh_token_ttl_secs: 86_400,
        clock_skew_secs: 0,
    },
    key,
    AccessTokenPurpose::Business,
)?;

// 3. Compose Core services with a shared Argon2id CPU work budget.
let password_work = PasswordWorkBudget::default();
let auth = Arc::new(
    CoreTenantAuthenticationService::new(
        TenancyMode::Disabled,
        auth_config,
        TenantLoginEntry {
            client_id: client_id.clone(),
            login_entry: "business".into(),
            policy: LoginTenantPolicy::Fixed { tenant_id: "0".into() },
            require_device_proof: false,
        },
        store.clone(),
        jwt,
        SecureRefreshTokenGenerator,
        Sha256RefreshTokenDigester,
        SystemClock,
        UuidV7IdGenerator,
    )?
    .with_password_work_budget(password_work.clone()),
);
let access = Arc::new(CoreAccessService::new(
    TenancyMode::Disabled,
    catalog,
    store.clone(),
));

// 4. Mount composable Axum routers alongside your business routes,
//    wrapped with abuse admission and anonymous login budgets.
let router = Router::new()
    .merge(tenant_auth_router(auth.clone()))
    .merge(browser_session_router(
        auth.clone(),
        BrowserSessionHttpConfig::new(
            &browser_origin,
            "idp_business",
            "/auth/browser",
            AccessTokenPurpose::Business,
        )?,
    )?)
    .merge(tenant_self_router(auth.clone(), access.clone()))
    .route("/api/reports/:id", get(read_report))
    .with_state(app_state);

let abuse = Arc::new(InMemoryAbuseAdmission::new_random(AdmissionPolicy::default())?);
let app = with_abuse_admission(
    with_anonymous_login_budget(router, AnonymousLoginBudget::default()),
    abuse,
);
```

The host injects typed database config, signing keys, email provider (when
registration/recovery email is mounted), trusted subject resolution for
`/oidc/authorize`, and device admission policies. See the
[host integration guide](host-integration-v1.md) and both runnable Rust
examples: [`examples/no-tenant-host`](../examples/no-tenant-host/README.md) and
[`examples/tenant-host`](../examples/tenant-host/README.md).

### Module route roots

`embedded-idp-axum` owns these module-local roots; the host owns any outer
prefix (for example, `embedded-idp-app` nests `/admin` under `/api`, exposing
`/api/admin/*`):

| Module root | Purpose |
| --- | --- |
| `/auth` | Login, registration, refresh, self roles, browser cookie routes (`/auth/browser/*`), hosted login (`/auth/hosted/authorize`) |
| `/devices` | Tenant device provisioning, key rotation, unbind, heartbeat, proofs |
| `/oidc` | OIDC authorize, token, userinfo, introspect, revoke |
| `/.well-known/openid-configuration` | OIDC Discovery |
| `/admin` | Management auth & admin APIs (mount separately, nest under `/api/admin`, or omit) |
| `/integration/v1/decisions`, `/integration/v1/userinfo`, `/integration/v2/userinfo` | Scoped service-credential authorization decisions & userinfo (opt-in) |

See the full [route inventory (Chinese)](api/route-inventory.md) and
[OpenAPI 3.1 contract index](api/README.md). For SPA/BFF hosted login and
native/desktop OIDC callbacks, see
[`examples/hosted-login-product`](../examples/hosted-login-product/README.md)
and [native login callback examples](oidc-native-login-examples.md).

---

## 5. Managing tenants, governance, and permissions

> **UI language note:** The bundled management console UI (`web/management`) is
> currently in Chinese. The actual Chinese navigation labels are shown in
> parentheses below so you can locate each page directly.

### Accessing the management console

Open the reference host root URL (e.g. `http://127.0.0.1:9200/`) and sign in
with the platform administrator credentials from bootstrap.

- In `enabled` mode, platform administrators operate in domain `0`
  (**Tenants (`租户管理`)**, **Account security (`账号安全`)**,
  **Clients (`客户端管理`)**, **Platform audit (`平台审计`)**).
- Tenant owners and tenant admins sign into their tenant console, where the
  tenant selector lists only tenants they are authorized to administer.

### Permission catalog, roles, and member bindings

1. **Create a permission definition**: open **Permission catalog (`权限目录`)**,
   enter the **business ID** (e.g. `reports`), **resource type** (e.g.
   `report`), **action** (e.g. `read`), and description, then save.
2. **Create a role**: open **Roles & permissions (`角色与权限`)**, create a role
   for the same `(tenant, business)`, and attach permissions from the catalog.
3. **Bind a role to a member**: open **Members (`成员管理`)**, select a member,
   and assign the role at:
   - **Type scope**: leave resource ID empty (covers all resources of that
     type).
   - **Instance scope**: enter an exact resource ID (e.g. `sample-report`).
   - Or assign the **`business_admin`** role for that business to cover all
     registered, enabled, unarchived permissions in one binding.
4. **Diagnose & revoke**: use **Permission diagnostic (`权限诊断`)** to test an
   effective decision for any member/resource, or remove the binding from
   **Members (`成员管理`)** — revocation applies on the very next check.

### V4 tenant governance & branding

When V4 (`tenant_v8`) governance is enabled, tenant consoles also expose:

- **Tenant governance (`租户治理`)**: toggle exclusive invite links and approved
  fixed signup entries independently, configure email/username rules, control
  whether ordinary members see the tenant in the personal portal, appoint or
  remove tenant admins, transfer ownership (the previous owner becomes an
  ordinary member), or claim an unclaimed legacy tenant.
- **Login profiles (`登录渠道`)**: narrow which platform-approved redirect URIs
  and browser origins are active for the tenant.
- **Login branding (`登录页品牌`)**: edit display name, description, language,
  primary color, and PNG logo; save drafts, preview, publish, and roll back to
  the previous published revision.
- **Application credentials (`应用凭证`)**: register product backend services,
  bind `(business_id, token_profile)`, optionally grant `userinfo` read scopes,
  and rotate or revoke credentials.

---

## 6. Integrating authorization in your product backend

### In-process check (Rust embedded host)

`AuthorizationService::check` and `check_many` are synchronous methods. Inside
async Axum handlers, run authentication and authorization inside
`tokio::task::spawn_blocking` (as in
[`examples/no-tenant-host/src/reports.rs`](../examples/no-tenant-host/src/reports.rs)):

```rust
use embedded_idp_core::access::{
    AccessDecision, AccessQuery, AuthorizationService, BatchAccessQuery,
};

// Single resource instance check
let decision = authorization.check(AccessQuery {
    tenant_id: actor.tenant_id.clone(),
    business_id: "reports".into(),
    subject_id: actor.subject_id.clone(),
    resource_type: "report".into(),
    action: "read".into(),
    resource_id: Some("r001".into()),
})?;

if decision != AccessDecision::Allow {
    return Err(StatusCode::FORBIDDEN);
}

// Batch check (1..=100 items, same tenant_id / business_id / subject_id)
let decisions = authorization.check_many(BatchAccessQuery {
    queries: candidate_ids
        .iter()
        .map(|id| AccessQuery {
            tenant_id: actor.tenant_id.clone(),
            business_id: "reports".into(),
            subject_id: actor.subject_id.clone(),
            resource_type: "report".into(),
            action: "read".into(),
            resource_id: Some(id.clone()),
        })
        .collect(),
})?;
```

### HTTP decisions API (separate or non-Rust product backend)

A product backend running outside the IdP process authenticates with its scoped
service credential (`Authorization: Bearer <service_credential>`, or an OAuth
token obtained via `client_secret_basic`, `private_key_jwt`, or
`tls_client_auth`) and sends the user's business access token in the JSON body
as `subject_token`:

```http
POST /integration/v1/decisions HTTP/1.1
Authorization: Bearer <service_credential>
Content-Type: application/json
```

Request body (1 to 100 checks; unknown fields are rejected with `400`;
`tenant_id` is **never** passed by the caller — it is derived from the verified
`subject_token` and matched against the service's registered tenant):

```json
{
  "business_id": "reports",
  "token_profile": "reports-web",
  "subject_token": "<user-access-token>",
  "checks": [
    { "resource_type": "report", "action": "read", "resource_id": "r001" },
    { "resource_type": "report", "action": "read", "resource_id": "r002" }
  ]
}
```

Response (`200 OK`, `Cache-Control: no-store`, `X-Request-Id: <uuid>`):

```json
{
  "tenant_id": "tenant-a",
  "business_id": "reports",
  "results": [
    { "index": 0, "decision": "allow" },
    { "index": 1, "decision": "deny" }
  ]
}
```

When a service is also granted `read_user_info` (or granular `userinfo.*`
scopes in v2), the same service credential can call
`POST /integration/v1/userinfo` with
`{ "business_id", "token_profile", "subject_token" }`, or
`POST /integration/v2/userinfo` with an additional `"fields"` array (1 to 3
values from `"profile"`, `"email"`, `"entitlements"`) to retrieve only the
authorized user profile and business-scoped roles.

Service credentials are created in the tenant console under **Application
credentials (`应用凭证`)** (or via `/admin/integration/services`). The secret
is displayed once on issuance; rotate credentials with an overlap window
(`overlap_seconds`, up to 24 hours) for zero-downtime rollover.

See the [integration decisions design](integration-decisions-design.md),
[OpenAPI 3.1 contract](api/integration-decisions-openapi.json), and runnable
Node.js 22 example in
[`examples/http-report-product`](../examples/http-report-product/README.md).

---

## 7. React integration

### Standalone management console

`embedded-idp-app` embeds `web/dist/management` at compile time — no separate
frontend server is needed for local development.

### Embeddable business & self-service components (`@embedded-idp/react`)

Install from npm with `pnpm add @embedded-idp/react`. To test local changes,
run `pnpm --dir web build` in the repository and install from the package
directory or a packed tarball.

The main entry requires React 19 from the host, has **no Ant Design dependency**,
imports **no global CSS**, and supports theming via `--embedded-idp-*` CSS
variables:

```tsx
import { EmbeddedAuth, EmbeddedIdentityClient } from "@embedded-idp/react";
import "@embedded-idp/react/style.css";

// Use the host business route prefix. Here /auth/... is mounted at the root.
// Pass { mode: "cookie" } for same-origin HttpOnly refresh cookie sessions.
const identity = new EmbeddedIdentityClient("/", undefined, {
  mode: "cookie",
});

export function LoginSection() {
  return (
    <EmbeddedAuth
      client={identity}
      businessId="reports"
      language="en-US"
    />
  );
}
```

Additional exports from `@embedded-idp/react` cover self-service device
management (`DeviceSelfService`, `DeviceRegistration`, `DeviceKeyRotation`,
`DeviceScanLogin`, `ScanSourceEntry`) and account security
(`AccountSecurityPanel`, `PasswordRecovery`).

### Embeddable admin components (`@embedded-idp/react/admin`)

The `/admin` entry lets a host console embed the IdP's permission directory and
tenant member management without building duplicate screens. It uses a separate
`ManagementClient` (management session only — never a business token) and
requires React 19, Ant Design 5, and `@ant-design/v5-patch-for-react-19`:

```tsx
import {
  ManagementClient,
  PermissionDirectory,
} from "@embedded-idp/react/admin";
import "@embedded-idp/react/admin/style.css";

const management = new ManagementClient("/api", { mode: "cookie" });

export function PermissionSettings({
  tenantId,
  businessId,
}: {
  tenantId: string;
  businessId: string;
}) {
  return (
    <PermissionDirectory
      key={`${tenantId}:${businessId}`}
      client={management}
      tenant={tenantId}
      business={businessId}
    />
  );
}
```

`@embedded-idp/react/admin` also exports `TenantMemberDirectory` and
`TenantMemberActions` for embedding tenant member listings and member
operations. See [React UI integration design](react-ui-integration-design.md)
for cookie restoration, cross-tab synchronization, and `beforeSessionChange`
hooks.

---

## 8. Device identity and scan login

Devices follow a strict host-governed lifecycle:

| Step | Behavior |
| --- | --- |
| Registration | Host approves a canonical device UUID, stable request UUID, pinned public key, and trusted admission scope (`x-embedded-idp-device-admission`) |
| Activation | Host enables the device; old sessions, refresh tokens, and challenges are never resurrected |
| Key rotation | Old and new keys dual-sign `DEVICE-KEY-ROTATION-V2` with CAS on expected key ID/version |
| Scan login (`device_display`) | Target registered device displays a dynamic QR code (`D1.…`); authenticated user scans on phone and explicitly confirms the target device |
| Scan login (`phone_display`) | Authenticated user's phone displays a one-time code (`P1.…`); target registered device scans it; user explicitly confirms the linked target device on phone |
| Delivery confirmation | Successful approval creates one Pending session; host release and device ACK (`receipt_nonce`) activate it; `close_origin` conclusively terminates uncertain create/claim operations |
| Device-only transport | `verify_device_transport_request` verifies active device + key + single-use challenge + raw request body (`client_sync_transport`) without a person session, suitable for protecting offline sync uploads |
| Unbind / deactivate | Version-guarded exact unbind returning a scoped operation receipt for response-loss recovery |

Device proofs bind the HTTP method, mounted external path, raw request bytes,
tenant, audience, and (for scan login) `scan-context-sha256` derived from
server-configured target client and entry ID.

Self-service React components and clients (A04-A through A04-D) are exported
from `@embedded-idp/react`:
[A04-A (list/detail/unbind)](a04-a-integration.md),
[A04-B (registration)](a04-b-integration.md),
[A04-C (key rotation)](a04-c-integration.md),
[A04-D (scan login)](a04-d-integration.md).

---

## 9. Post-quantum signatures

RS256 (JWTs) and Ed25519 (device proofs) remain the defaults. ML-DSA-44
(FIPS 204 / RFC 9964) can be opted into independently for each:

**Enable ML-DSA-44 for JWTs:**

```sh
export EMBEDDED_IDP_APP_SIGNING_ALGORITHM=ML-DSA-44
export EMBEDDED_IDP_APP_SIGNING_KEY_FILE=.local/idp-mldsa-seed.bin
./scripts/dev_env.sh disabled key-init   # creates owner-only 32-byte seed if absent
```

**Enable ML-DSA-44 for tenant-device proofs:**

Device PQ requires a `tenant_v7` or `tenant_v8` schema (not `tenant_v6`):

```sh
export EMBEDDED_IDP_APP_DEVICE_PROOF_ALGORITHM=ML-DSA-44
./scripts/dev_env.sh disabled db-init    # initializes tenant_v7 (or use v4-schema init for tenant_v8)
```

Key operational notes:

- Algorithms never silently fall back to each other; switching requires
  reissuing JWTs or enrolling matching device keys.
- An ML-DSA-44 raw signature is 2,420 bytes (vs. 64 bytes for Ed25519); a
  base64url JWT signature is 3,227 characters (2,715 more than RSA-3072). Check
  reverse-proxy header size limits before enabling.
- Strict ML-DSA-only OIDC Discovery deliberately omits RS256 compatibility.
- ML-DSA protects signature authenticity only — it does not encrypt JWT claims
  or add post-quantum TLS key exchange.

See [post-quantum signature policy](post-quantum-signatures.md).

---

## 10. Schema versions and upgrades

Startup never runs migrations. Upgrade existing schemas offline using the
explicit procedure for your path:

| From | To | Procedure |
| --- | --- | --- |
| `tenant_v2` | `tenant_v3` | Explicit offline mapping (`scripts/migrate_business_scope.sql`); see [business authorization design (Chinese)](business-domain-authorization-design-v1.md) |
| `tenant_v3 / v4 / v5` | `tenant_v6` | Stepwise offline upgrade; see [device scan-login upgrade](device-scan-login-upgrade.md) |
| `tenant_v6` | `tenant_v7` | No in-place upgrade; initialize a fresh `tenant_v7` schema for ML-DSA-44 device proofs |
| `tenant_v7` | `tenant_v8` (V4) | Direct upgrade preserving device PQC data via `embedded-idp-app v4-schema preflight` → `upgrade` → `check` (or `v4-schema init` on an empty database); see [V4 governance plan (Chinese)](platform-account-tenant-governance-plan.md) |

Always back up before upgrading, stop all writers during maintenance windows,
and verify on a production-like copy before cutover.

---

## 11. Production checklist

`embedded-idp-app` is for development and integration checks only. A production
host must own:

- **TLS termination** on all public and internal service endpoints.
- **External rate limiting & abuse controls** in addition to the built-in
  `PasswordWorkBudget`, `AnonymousLoginBudget`, and `InMemoryAbuseAdmission`.
- **Secret management & key rotation**: store signing keys, symmetric delivery
  keys, and service-credential secrets in a vault/KMS, never in plain
  environment files.
- **Device admission policy**: define who approves device registration and
  scan-login target presentation in your domain.
- **PostgreSQL pool sizing, backups & schema upgrades**: test every upgrade
  against a production-like copy with verified restore.
- **Audit log retention** aligned with your compliance requirements.
- **OIDC & proxy compatibility**: keep RS256 if downstream OIDC clients require
  OIDC Discovery 1.0 RS256 support; size proxy headers for ML-DSA-44 if opted
  in.

Consult the [API contracts](api/README.md) for the features you expose.
The [v2 security delivery document](rust-embedded-idp-production-security-delivery-v2.md)
includes historical migration steps and SUT-specific deployment requirements.
