# User Guide

This guide explains how to use `rust-embedded-idp` as a library in your Rust
host, how to operate the standalone reference host for development, and how to
integrate the React components. It assumes you have read the
[README](../README.md).

[English](user-guide-en.md) | [简体中文](user-guide-zh.md)

---

## Table of contents

1. [Concepts](#1-concepts)
2. [Quick start with Docker](#2-quick-start-with-docker)
3. [Local development setup](#3-local-development-setup)
4. [Embedding the module in a Rust host](#4-embedding-the-module-in-a-rust-host)
5. [Managing tenants and permissions](#5-managing-tenants-and-permissions)
6. [Integrating authorization in your product backend](#6-integrating-authorization-in-your-product-backend)
7. [React integration](#7-react-integration)
8. [Device identity](#8-device-identity)
9. [Post-quantum signatures](#9-post-quantum-signatures)
10. [Schema upgrades](#10-schema-upgrades)
11. [Production checklist](#11-production-checklist)

---

## 1. Concepts

### Tenancy modes

The module starts in one of two modes, fixed at startup:

- **`disabled`** — a single business domain `0`; no tenant selection or
  management UI for tenants. Good for single-product deployments.
- **`enabled`** — real tenants; domain `0` is reserved for platform
  administration. Users log in and select a tenant; the platform administrator
  can create tenants and manage accounts.

The mode is set by configuration before `db-init` and cannot be changed for an
existing schema.

### Users, tenants, and membership

A user has one identity (email, password, user ID). The same user can be a
member of multiple tenants; each tenant membership is explicit. Creating a user
requires associating them with at least one tenant at the same time.

### Permissions, roles, and bindings

A **permission** is a `(resource_type, action)` pair defined per
`(tenant, business)`. Examples: `report::read`, `invoice::create`.

A **role** groups permissions. A user gets a role at a specific scope:

- **Type scope**: `report::read` applies to all resources of type `report`.
- **Instance scope**: `report::read::r001` applies only to the resource with
  ID `r001`.

A **`business_admin`** binding grants all currently registered, enabled, and
unarchived permissions of a business in one step.

The host checks authorization by calling `AuthorizationService::check` (or
`check_many` for batch) with the authenticated user, tenant, business, resource
type, action, and resource ID. The IdP only manages the definitions; the host
decides what each `resource_type/action` means and where to enforce it.

### Business scope isolation

Same-named permissions in different tenants (or different business IDs within
the same tenant) are independent records. Granting `report::read` in tenant A
has no effect on tenant B.

### Management vs. business authentication

Management sessions (for the admin console) use separate JWTs, a separate
route prefix (`/api/admin`), and separate clients. A management token cannot
call business routes and vice versa.

---

## 2. Quick start with Docker

Requires Docker and Compose v2. No local Rust or Node toolchain needed.

```sh
./scripts/docker_quickstart.sh admin@example.test
```

Enter a password when prompted. The script builds the image from source and
starts the service. Open [http://127.0.0.1:9200/](http://127.0.0.1:9200/) for
the management console.

For more options (persistent volume, custom port, restart), see the
[Docker quickstart guide](docker-quickstart.md).

---

## 3. Local development setup

### Prerequisites

- Rust stable
- Node.js 22
- pnpm 10.30.1
- PostgreSQL (local or via Docker)

### Step 1: build Web assets

The Rust reference host embeds the management UI at compile time, so Web assets
must be built first:

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
```

### Step 2: create configuration templates

```sh
./scripts/dev_env.sh disabled init
./scripts/dev_env.sh enabled init
```

This writes `.env`, `.env.disabled`, and `.env.enabled` from templates without
overwriting existing files.

### Step 3: configure the database

Edit `.env` and set:

```
EMBEDDED_IDP_APP_PG_URI=postgres://user:pass@localhost:5432/mydb
```

### Step 4: generate a signing key

```sh
./scripts/dev_env.sh disabled key-init
```

This creates `.local/idp-signing-key.der` (RSA, owner-only permissions). Both
modes share the same key by default. Skip if the key already exists.

### Step 5: initialise the schema

```sh
./scripts/dev_env.sh disabled db-init
./scripts/dev_env.sh enabled  db-init
```

`db-init` creates IdP objects in the target schema (`tenant_v6` by default).
Unrelated host objects in the same schema are preserved. Conflicting IdP names
are rejected. Running `db-init` again on an already-prepared schema validates
the layout without changing data.

### Step 6: bootstrap a platform administrator

Do this once per mode. The password must come from stdin, never from a command
argument or environment variable:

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
./scripts/dev_env.sh disabled start   # management console: http://127.0.0.1:9100/
./scripts/dev_env.sh enabled  start   # management console: http://127.0.0.1:9200/
```

Ready check: `GET /readyz`. Startup never runs migrations or repairs data.

---

## 4. Embedding the module in a Rust host

The module is designed to be composed, not called over HTTP. Minimum working
composition for a no-tenant host:

```rust
// 1. Build the security adapter and email provider.
let security = EmbeddedIdpSecurity::new(&signing_key)?;
let email    = YourEmailProvider::new(&email_config);

// 2. Build the PostgreSQL store.
let store = PostgresAccessStore::new(adapter, TenancyMode::Disabled).await?;

// 3. Compose Core services.
let core = CoreServices::new(store, security, email, config);

// 4. Mount IdP Axum routers in your application router.
let app = Router::new()
    .merge(auth_router(core.clone()))
    .merge(oidc_router(core.clone()))
    .route("/api/reports/:id", get(report_handler))
    .with_state(AppState { core });
```

The host injects:
- **Trusted subject**: how the host resolves a business subject from a JWT.
- **Access-token validation**: the public key and algorithm.
- **Client-secret verification**: scoped service-credential lifecycle.
- **Device admission**: whether a registration request should be approved.

The IdP never hard-codes a host token format or secret lifecycle. See the
[host integration guide](host-integration-v1.md) for the full contract and the
[no-tenant example](../examples/no-tenant-host/README.md) for a runnable
composition.

### Route roots

The module owns these route prefixes; the host owns any outer prefix:

| Prefix | Purpose |
| --- | --- |
| `/auth` | Registration, login, session, browser cookie routes |
| `/devices` | Device lifecycle and scan login |
| `/oidc` | OIDC authorization code flow |
| `/.well-known/openid-configuration` | OIDC discovery |
| `/api/admin` | Management API (mount separately or omit) |

---

## 5. Managing tenants and permissions

### Accessing the management console

Open the console at the root URL of the reference host (e.g.,
`http://127.0.0.1:9200/`). Log in with the platform administrator email and
password you set during bootstrap.

In `enabled` mode the platform administrator creates tenants from the platform
console. Tenant administrators then log into the tenant management console
using their own credentials.

### Creating a permission definition

1. In the management console, select the target tenant.
2. Go to **Permission catalog**.
3. Set the **business ID** (e.g., `reports`), **resource type** (e.g.,
   `report`), and **action** (e.g., `read`). Add a description.
4. Save. The permission is now available for role assignment in that
   tenant/business.

### Creating a role and assigning permissions

1. Go to **Roles** → **Create role**.
2. Add one or more permissions from the catalog. All must belong to the same
   tenant and business.
3. Save.

### Binding a role to a user

1. Go to **Members** → select a user → **Assign role**.
2. Choose the role and the scope:
   - **Type scope**: leave resource ID empty — covers all resources of that
     type now and in the future.
   - **Instance scope**: enter a specific resource ID.
3. Save. The binding is active immediately.

Alternatively, create a `business_admin` binding for a user in a business to
grant all current and future permissions of that business in one step.

### Revoking access

Remove the role binding from the member detail page. The change takes effect
on the next authorization check; there is no delayed expiry.

---

## 6. Integrating authorization in your product backend

### In-process check (embedded mode)

```rust
let result = core.authorization().check(
    &CheckRequest {
        tenant_id:     tenant.id,
        business_id:   "reports".into(),
        subject_id:    user.id,
        resource_type: "report".into(),
        action:        "read".into(),
        resource_id:   Some("r001".into()),
    }
).await?;

if !result.permitted {
    return Err(AppError::Forbidden);
}
```

### HTTP decisions API (standalone or separate service)

A product backend that runs separately from the IdP can call:

```
POST /integration/v1/decisions
Authorization: Bearer <service_credential>
X-Embedded-IdP-User-Token: <user_access_token>
```

Request body (single instance):
```json
{ "tenant_id": "t1", "business_id": "reports",
  "resource_type": "report", "action": "read", "resource_id": "r001" }
```

Request body (batch — resolve a list of candidate IDs at once):
```json
{ "tenant_id": "t1", "business_id": "reports",
  "resource_type": "report", "action": "read",
  "candidate_ids": ["r001", "r002", "r003"] }
```

The response lists which IDs the user may access. See the
[API contract](api/integration-decisions-openapi.json) for the full schema and
error codes.

**Service credentials** are created in the management console under
**Application credentials**. Register the business ID (`reports`), set
token configuration, and copy the secret on first display (shown once only).

---

## 7. React integration

### Management console (standalone)

The reference host serves the full management console from
`web/dist/management`, embedded at compile time. No separate deployment needed
for development.

### Embeddable login component

Install from the local tarball:

```sh
pnpm add @embedded-idp/react@file:path/to/tarball
```

The `main` entry provides login, tenant selection, and own-roles components.
React 19 must be provided by the host application:

```tsx
import { IdpProvider, LoginPage, TenantSelector } from '@embedded-idp/react';

<IdpProvider baseUrl="https://your-idp-host">
  <LoginPage />
</IdpProvider>
```

### Embeddable admin components

The `/admin` entry provides the permission catalog and tenant-member directory,
usable from a host console:

```tsx
import { PermissionCatalog, MemberDirectory } from '@embedded-idp/react/admin';
```

Admin components use a separate management session and management API; they do
not use a business login token. See the
[React integration design](react-ui-integration-design.md) for session
handling and embedding patterns.

---

## 8. Device identity

Devices have a full lifecycle managed through the host:

| Step | Description |
| --- | --- |
| Registration | Host approves a canonical device UUID, stable request UUID, pinned public key, and trusted admission scope |
| Activation | Host enables the device; old sessions are not restored |
| Key rotation | Dual-sign with old and new key; host verifies the rotation |
| Scan login (device-display) | Authenticated user on a business session confirms the target registered device |
| Scan login (phone-display) | Registered device presents a code; authenticated user on phone confirms |
| Delivery confirmation | Host releases a pending session; device acknowledges |
| Unbind / deactivate | Explicit unbind with an operation receipt for recovery |

Device proofs bind the mounted path, raw request bytes, tenant, entry, and
action — the host supplies a `DeviceRequestBinding` before calling
`verify_device_transport_request`.

Self-service components (A04-A through A04-D) are available from the
`@embedded-idp/react` package. See the integration guides:
[A04-A](a04-a-integration.md), [A04-B](a04-b-integration.md),
[A04-C](a04-c-integration.md), [A04-D](a04-d-integration.md).

---

## 9. Post-quantum signatures

3.1.0 adds opt-in ML-DSA-44 for JWTs and device proofs. The defaults (RS256,
Ed25519) remain unchanged.

**To enable ML-DSA-44 for JWTs:**

```sh
export EMBEDDED_IDP_APP_SIGNING_ALGORITHM=ML-DSA-44
export EMBEDDED_IDP_APP_SIGNING_KEY_FILE=.local/idp-mldsa-seed.bin
./scripts/dev_env.sh disabled key-init   # creates the seed file if absent
```

**To enable ML-DSA-44 for device proofs:**

This requires a fresh `tenant_v7` schema (not an upgrade from v6):

```sh
export EMBEDDED_IDP_APP_DEVICE_PROOF_ALGORITHM=ML-DSA-44
./scripts/dev_env.sh disabled db-init   # initialises tenant_v7
```

The two settings are independent. See the full
[post-quantum signature policy](post-quantum-signatures.md) for key setup,
OIDC Discovery notes, and proxy sizing (ML-DSA-44 signatures are 2,420 bytes,
versus 64 bytes for Ed25519).

---

## 10. Schema upgrades

Startup never runs migrations. Before starting a newer version against an
older schema, run the explicit upgrade procedure:

| From | To | Guide |
| --- | --- | --- |
| `tenant_v2` | `tenant_v3` | [Business authorization migration](business-domain-authorization-design-v1.md) |
| `tenant_v3/v4/v5` | `tenant_v6` | [Device scan-login upgrade](device-scan-login-upgrade.md) |
| `tenant_v6` | `tenant_v7` | Not an in-place upgrade; initialize a fresh `tenant_v7` schema |

Always back up before upgrading. Each migration script defaults to dry-run.
Apply in a separate transaction and verify the result before restarting the
service.

---

## 11. Production checklist

The reference host (`embedded-idp-app`) is for development and integration
checks. A production host must own these:

- **Rate limiting** on all public endpoints.
- **Signing-key rotation** procedure and schedule.
- **Device admission policy**: who approves registration requests and how.
- **TLS** termination (not provided by the module).
- **Secret management**: signing keys and service-credential secrets in a
  vault or secrets manager, never in environment variables in production.
- **Connection pool** sizing and lifecycle for the PostgreSQL adapter.
- **Audit log** retention aligned with your compliance requirements.
- **Schema upgrade** tested against a production-like copy before each
  deployment.
- **OIDC compatibility**: if clients require RS256, keep the default; ML-DSA-44
  strict discovery does not claim RS256 compatibility.

See the
[production security requirements](rust-embedded-idp-production-security-delivery-v2.md)
for the complete list.
