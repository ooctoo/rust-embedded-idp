# Comparison with Logto

This document compares `rust-embedded-idp` (**v4.0.0**) with
[Logto](https://logto.io/) to help you choose the right tool for your
architecture. Neither project is strictly better — they optimize for different
deployment models and security boundaries.

[English](comparison-logto.md) | [简体中文](comparison-logto.zh-CN.md)

---

## The core difference

**Logto** is a standalone identity platform (TypeScript / Node.js). You run it
as a separate service — or use Logto Cloud — and integrate over HTTP and OIDC.
Logto owns its database, sign-in experience (SIE), management console, social
connectors, MFA, and enterprise SSO federation.

**rust-embedded-idp** is a composable set of Rust crates (`embedded-idp-core`,
`embedded-idp-axum`, `embedded-idp-security`, `embedded-idp-storage-postgres`)
that compile directly into your Rust host, **plus** a strict cross-language
HTTP decision API (`POST /integration/v1/decisions`) when separate or non-Rust
services need real-time authorization. Identity, authorization, and your Rust
domain logic run inside one process boundary and can share one PostgreSQL
instance or schema (with atomic conflict checks preserving host tables) — no
mandatory extra network hop.

The practical trade-off: Logto gets you up and running faster for consumer or
B2B web apps that need social login, MFA, passkeys, SAML, or a managed cloud.
`rust-embedded-idp` is stronger when you want identity embedded in a Rust
service, object/instance-level authorization, physical device identity and
two-way scan login, strict host-controlled schema/operations, or opt-in
post-quantum signatures.

---

## Feature comparison

### Authentication

| Feature | rust-embedded-idp (v4.0.0) | Logto |
| --- | --- | --- |
| Email + password sign-in | ✅ | ✅ |
| Email verification on registration | ✅ | ✅ |
| Password reset / recovery | ✅ (opt-in; requires `account_security` + `recovery_email`) | ✅ |
| Social sign-in (Google, GitHub, …) | ❌ | ✅ |
| Passkeys / WebAuthn | ❌ | ✅ |
| SMS / phone OTP | ❌ | ✅ |
| MFA (TOTP, backup codes) | ❌ | ✅ |
| Enterprise SSO (SAML, OIDC IdP) | ❌ | ✅ |
| Magic-link login | ❌ | ✅ |
| Same-origin HttpOnly cookie session | ✅ (with cross-tab sync) | ✅ |
| Hosted login form (`GET /auth/hosted/authorize`) | ✅ | ✅ (Sign-in Experience) |
| Session refresh and revocation | ✅ | ✅ |
| Built-in Argon2id CPU budget & anonymous login admission | ✅ (`PasswordWorkBudget`, `AnonymousLoginBudget`) | N/A (external service scaling) |

Logto offers a far broader authentication-method catalog (social, passkeys,
MFA, SAML). `rust-embedded-idp` focuses on email/password, OIDC, and
cryptographic device/scan login, with explicit CPU-work budgets so anonymous
auth traffic cannot starve your host process.

### Authorization

| Feature | rust-embedded-idp (v4.0.0) | Logto |
| --- | --- | --- |
| Role-based access control (RBAC) | ✅ | ✅ (global + organization template roles) |
| Resource-instance scope (`report::read::r001`) | ✅ | ❌ (API-resource / scope level, not per object) |
| Per-tenant, per-business permission catalog | ✅ | ✅ (organization templates & API scopes) |
| `business_admin` shortcut binding | ✅ | ❌ |
| Batch instance authorization (up to 100 checks / call) | ✅ (`check_many` & `POST /integration/v1/decisions`) | ❌ |
| In-process zero-hop authorization calls | ✅ (`AuthorizationService::check` / `check_many`) | ❌ (always HTTP / JWT) |
| Cross-language backend decision & userinfo API | ✅ (`/integration/v1/decisions`, `v1/v2/userinfo`) | ✅ (OIDC token + Management API) |
| Machine-to-machine auth methods | ✅ (`client_secret_basic`, `private_key_jwt`, `tls_client_auth` + overlap rotation) | ✅ (M2M OAuth apps) |
| Permission lifecycle states (enable / disable / archive) | ✅ | ❌ |

The main authorization difference is **granularity and immediacy**. Logto's
RBAC operates at the API-resource and OAuth scope level. `rust-embedded-idp`
models permissions at `(tenant, business, resource_type, action)` and grants
roles at type scope (`report::read`), concrete instance scope
(`report::read::r001`), or `business_admin` scope — evaluated synchronously in
process or up to 100 items per HTTP call, with immediate effect on revocation.

### Multi-tenancy & governance

| Feature | rust-embedded-idp (v4.0.0) | Logto |
| --- | --- | --- |
| Multi-tenant organizations / workspaces | ✅ (`enabled` mode) | ✅ (Organizations) |
| Single-tenant deployment | ✅ (explicit startup-enforced `disabled` mode) | ✅ (optional — omit Organizations) |
| Same user across multiple tenants | ✅ | ✅ |
| Global personal portal (zero-tenant onboarding, self-service tenant creation) | ✅ (V4 `tenant_v8`) | Build with Management API / custom portal |
| Per-tenant login-page branding | ✅ (draft, preview, publish, rollback) | ✅ (per-org branding / BYUI) |
| Tenant registration & email rules | ✅ (independent fixed-entry + exclusive invite-link toggles, email & username rules) | ✅ (org invitations & JIT email-domain provisioning) |
| Callback / origin allowlist narrowing per tenant | ✅ | App-level configuration |
| Ownership transfer & platform freeze / recovery | ✅ | Build with Management API |
| Platform admin console (cross-tenant) | ✅ | ✅ |

Both support multi-tenant workspaces and single-tenant apps. Logto treats
Organizations as an optional layer on top of a unified instance;
`rust-embedded-idp` enforces `disabled` vs `enabled` mode at the schema and
startup boundary and ships turnkey V4 tenant-governance workflows (dual-channel
registration controls, ownership transfer, branding publish/rollback, and
platform freeze/recovery).

### Device identity

| Feature | rust-embedded-idp (v4.0.0) | Logto |
| --- | --- | --- |
| Cryptographic request-bound device proofs | ✅ | ❌ |
| Host-approved device registration with admission grants | ✅ | ❌ |
| Dual-signed key rotation with CAS | ✅ | ❌ |
| Bidirectional scan login (`device_display` & `phone_display`) | ✅ | ❌ |
| Pending-session delivery ACK & `close_origin` recovery | ✅ | ❌ |
| Device-only request verification (`client_sync_transport` for offline sync uploads) | ✅ | ❌ |
| Embeddable device self-service React components | ✅ (A04-A..D components & clients; host supplies native signer/scanner) | ❌ |

Physical device identity, request-byte proof binding, and two-way scan login
are core capabilities of `rust-embedded-idp` with no Logto equivalent. If your
product involves industrial terminals, factory enrollment, kiosk/workstation
scan login, or device-authenticated offline sync uploads, this is a decisive
differentiator.

### Cryptography and security

| Feature | rust-embedded-idp (v4.0.0) | Logto |
| --- | --- | --- |
| RS256 JWTs | ✅ (default) | ✅ |
| Ed25519 device proofs | ✅ (default) | ❌ |
| ML-DSA-44 post-quantum signatures (FIPS 204 / RFC 9964) | ✅ (opt-in, JWT & device proofs independently) | ❌ |
| Four-way credential isolation (personal / business / management / service) | ✅ | Separate user vs M2M tokens |
| Idempotent write receipts for response-loss recovery | ✅ (devices, scan, service credentials, account security) | Standard REST |
| Standard JWKS & OIDC Discovery | ✅ | ✅ |

### Protocols and interoperability

| Feature | rust-embedded-idp (v4.0.0) | Logto |
| --- | --- | --- |
| OIDC (authorization code + PKCE S256) | ✅ | ✅ |
| OAuth 2.1 | ✅ (partial) | ✅ |
| SAML (SP or IdP) | ❌ | ✅ |
| LDAP | ❌ | ❌ |
| Machine-verified OpenAPI 3.1 contracts | ✅ (6 modular specs verified in CI) | ✅ (Management API OpenAPI) |

### Developer experience, UI, and operations

| Feature | rust-embedded-idp (v4.0.0) | Logto |
| --- | --- | --- |
| Implementation language | Rust crates | TypeScript / Node.js service |
| Deployment model | Embedded in Rust host (or standalone via HTTP decisions) | Standalone HTTP service |
| Database | PostgreSQL (host-injected; can share schema safely with host tables) | PostgreSQL (Logto-owned) |
| Schema migrations | Explicit offline CLI (`db-init`, `v4-schema`), never auto-migrated on startup | Managed by Logto |
| Hosted SaaS / SOC2 / HIPAA | ❌ (self-hosted / host-owned) | ✅ (Logto Cloud) |
| Embeddable UI components | ✅ (`@embedded-idp/react` zero-AntD business/device UI + `/admin` permission/member components) | Hosted Sign-in Experience (SIE) / BYUI upload + React auth hooks |
| Event webhooks | ❌ (internal encrypted email outbox only; no external event webhooks) | ✅ (Webhooks + Actions) |
| Multi-language client SDK ecosystem | Rust crates + React/TS SDK + OpenAPI 3.1 HTTP | Official SDKs for 20+ web/mobile/backend frameworks |
| Distribution status | Git / workspace path & local npm tarball (`publish = false`, `private: true`) | Published Docker images, npm, Logto Cloud |

---

## When to choose rust-embedded-idp

- You are building a Rust service (or a Rust platform core serving polyglot
  product backends via `/integration/v1/decisions`) and want identity compiled
  into your host boundary.
- You need resource-instance authorization (`report::read::r001`), batch
  candidate filtering (up to 100 checks), and instant revocation without
  creating an API resource per object.
- Your product involves physical device enrollment, cryptographic device
  proofs, two-way scan login, or device-only sync upload verification.
- You want embeddable React components for login, device self-service,
  permission catalogs, and tenant member directories inside your own console.
- You operate in air-gapped, on-premise, or regulated environments requiring
  explicit offline schema control, zero silent startup migrations, and opt-in
  ML-DSA-44 post-quantum signatures today.

## When to choose Logto

- You need social sign-in, passkeys, SMS OTP, or MFA out of the box.
- You need SAML or enterprise SSO federation.
- You want a managed SaaS option (Logto Cloud) with SOC2/HIPAA compliance.
- You need asynchronous outbound Webhooks / Actions and vendor-maintained SDKs
  across many non-Rust frameworks.
- API-scope-level RBAC covers your authorization requirements.

---

## Summary table

| Dimension | rust-embedded-idp (v4.0.0) | Logto |
| --- | --- | --- |
| Integration model | In-process Rust library + HTTP `/integration/v1/decisions` | Standalone HTTP service |
| Auth methods | Email/password, OIDC, cryptographic device & scan login | Email, social, passkey, SMS, MFA, SAML/SSO |
| Authorization granularity | Resource-instance (`report::read::r001`) + batch 100 | API-resource / OAuth scope |
| Device identity | Full lifecycle, two-way scan login, PQ proofs | Not supported |
| Post-quantum cryptography | ML-DSA-44 opt-in (JWT & device proofs) | Not supported |
| Multi-tenancy | Startup-fixed `disabled`/`enabled` + V4 tenant governance | Optional Organizations |
| Embeddable React UI | Zero-AntD business/device UI + `/admin` console components | Hosted SIE / BYUI + auth SDK hooks |
| Event webhooks | Not supported (internal email outbox only) | Webhooks + Actions |
| Managed cloud | ❌ | ✅ (Logto Cloud) |
| Schema control | Explicit offline CLI, host-owned PostgreSQL | Logto-managed PostgreSQL |

Sources: [Logto documentation](https://docs.logto.io/introduction),
[Logto GitHub](https://github.com/logto-io/logto),
[Logto OSS vs Cloud](https://blog.logto.io/logto-oss-vs-cloud).
