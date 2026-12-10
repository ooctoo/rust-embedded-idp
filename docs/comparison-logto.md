# Comparison with Logto

This document compares `rust-embedded-idp` with
[Logto](https://logto.io/) to help you decide which fits your situation.
Neither project is strictly better — they solve different problems.

[English](comparison-logto.md) | [简体中文](comparison-logto.zh-CN.md)

---

## The core difference

**Logto** is a standalone identity platform. You run it as a separate service
and call its APIs over HTTP. Your application trusts JWTs it issues and calls
its management API to control users, roles, and organizations. Logto handles
its own database, its own UI for sign-in and admin, and its own scaling.

**rust-embedded-idp** is a library. You add it to a Rust workspace, inject a
database connection and security adapter, mount its routes into your Axum
router, and your host process becomes the identity service. Identity, business
authorization, and your domain logic share one process boundary and one
PostgreSQL database — or separate schemas if you prefer.

The practical consequence: Logto is faster to get working for a standalone web
app. `rust-embedded-idp` is the right fit when you want identity rules to be
part of your compiled service with no extra process hop, or when your
authorization model couples tightly to your business domain.

---

## Feature comparison

### Authentication

| Feature | rust-embedded-idp | Logto |
| --- | --- | --- |
| Email + password sign-in | ✅ | ✅ |
| Email verification on registration | ✅ | ✅ |
| Password reset / recovery | ✅ | ✅ |
| Social sign-in (Google, GitHub, …) | ❌ | ✅ |
| Passkeys / WebAuthn | ❌ | ✅ |
| SMS / phone OTP | ❌ | ✅ |
| MFA (TOTP, backup codes) | ❌ | ✅ |
| Enterprise SSO (SAML, OIDC IdP) | ❌ | ✅ |
| Magic-link login | ❌ | ✅ |
| Browser HttpOnly Cookie session | ✅ | ✅ |
| Session refresh and revocation | ✅ | ✅ |

Logto offers a much wider authentication method surface. `rust-embedded-idp`
focuses on email/password with a solid session model and leaves additional
authentication methods to the host or future extensions.

### Authorization

| Feature | rust-embedded-idp | Logto |
| --- | --- | --- |
| Role-based access control (RBAC) | ✅ | ✅ |
| Resource-instance scope (`report::read::r001`) | ✅ | ❌ (scope is per API resource, not per object) |
| Per-tenant, per-business permission catalog | ✅ | ✅ (per organization) |
| `business_admin` shortcut binding | ✅ | ❌ |
| Batch authorization check (candidate ID list) | ✅ | ❌ |
| In-process `check` / `check_many` calls | ✅ | ❌ (always HTTP) |
| Machine-to-machine service credentials | ✅ | ✅ |
| Fine-grained permission state (enable/archive) | ✅ | ❌ |

The main authorization difference is granularity. Logto's RBAC works at the
API-resource-and-scope level, typical for OAuth scopes. `rust-embedded-idp`
defines permissions at `(resource_type, action, resource_id)`, which lets you
grant `report::read::r001` without granting `report::read::r002` — without
managing an API resource per report.

### Multi-tenancy

| Feature | rust-embedded-idp | Logto |
| --- | --- | --- |
| Multi-tenant organizations | ✅ | ✅ |
| Same user across multiple tenants | ✅ | ✅ |
| Per-tenant login-page branding | ✅ | ✅ |
| Tenant-fixed login flow | ✅ | ✅ |
| Tenant-select after authentication | ✅ | ✅ (organization picker) |
| Tenant registration policy and email rules | ✅ | ❌ |
| Ownership transfer | ✅ | ❌ |
| Platform admin console (cross-tenant) | ✅ | ✅ |
| Single-tenant (disabled) mode | ✅ | ❌ (always multi-tenant) |

### Device identity

| Feature | rust-embedded-idp | Logto |
| --- | --- | --- |
| Cryptographic device proofs | ✅ | ❌ |
| Host-approved device registration | ✅ | ❌ |
| Key rotation with dual-sign | ✅ | ❌ |
| Bidirectional scan login | ✅ | ❌ |
| Delivery confirmation and recovery | ✅ | ❌ |
| Device self-service UI components | ✅ (partial) | ❌ |
| Offline device sync transport | ✅ | ❌ |

Device identity and cryptographic binding to request bytes is a core feature
of `rust-embedded-idp` with no Logto equivalent. If your product involves
physical devices, factory enrollment, or scan-based access control this is a
primary differentiator.

### Cryptography and security

| Feature | rust-embedded-idp | Logto |
| --- | --- | --- |
| RS256 JWTs | ✅ | ✅ |
| Ed25519 device proofs | ✅ | ❌ |
| ML-DSA-44 (post-quantum, opt-in) | ✅ | ❌ |
| Real JWKS endpoint | ✅ | ✅ |
| OIDC Discovery | ✅ | ✅ |
| No development-token shortcuts in production | ✅ | ✅ |

### Protocols and interoperability

| Feature | rust-embedded-idp | Logto |
| --- | --- | --- |
| OIDC (authorization code flow) | ✅ | ✅ |
| OAuth 2.1 | ✅ (partial) | ✅ |
| SAML (SP or IdP) | ❌ | ✅ |
| LDAP | ❌ | ❌ |
| Standard JWKS and discovery | ✅ | ✅ |

Logto has broader protocol support, particularly SAML for enterprise
integration. `rust-embedded-idp` covers OIDC and OAuth for typical web and
mobile clients.

### Developer experience and operations

| Feature | rust-embedded-idp | Logto |
| --- | --- | --- |
| Language | Rust library | TypeScript service |
| Deployment model | Embedded in host process | Standalone HTTP service |
| Database | PostgreSQL (injected) | PostgreSQL (owned) |
| Schema ownership | Host-controlled, explicit init | Logto-managed |
| Docker quick start | ✅ | ✅ |
| Hosted SaaS option | ❌ | ✅ (Logto Cloud) |
| SOC2 / HIPAA compliance | ❌ (self-managed) | ✅ (Logto Cloud) |
| Management REST API | ✅ | ✅ |
| Embeddable React components | ✅ | ✅ (pre-built UI) |
| Login-page customization | ✅ (branding per tenant) | ✅ (full custom UI) |
| Webhook / event outbox | ✅ (outbox, opt-in) | ✅ |

---

## When to choose rust-embedded-idp

- Your host is a Rust service and you want identity compiled in, not called
  over HTTP.
- You need resource-instance-level authorization (`report::read::r001`) rather
  than API-scope-level RBAC.
- Your product involves physical device enrollment, cryptographic device
  binding, scan-based access, or offline sync transport.
- You want identity and business authorization to share a transaction boundary
  with your domain data.
- You are building for an air-gapped or single-vendor environment and need full
  schema and process control.
- You need post-quantum (ML-DSA-44) signatures today, as an opt-in.

## When to choose Logto

- You need social sign-in, passkeys, SMS OTP, or MFA in the near term.
- You need SAML or enterprise SSO federation.
- You want a managed cloud option (Logto Cloud) with SOC2/HIPAA.
- Your host is not Rust, or you prefer a language-independent HTTP service.
- You want a broad ecosystem of SDK integrations maintained by the vendor.
- API-scope-level RBAC covers your authorization needs.

---

## Summary table

| Dimension | rust-embedded-idp | Logto |
| --- | --- | --- |
| Integration model | Rust library, in-process | Standalone HTTP service |
| Auth methods | Email/password | Email, social, passkey, SMS, MFA, SSO |
| Authorization granularity | Resource-instance level | API-scope level |
| Device identity | Full lifecycle + PQ proofs | Not supported |
| Post-quantum cryptography | ML-DSA-44 opt-in | Not supported |
| Multi-tenancy | ✅ with governance controls | ✅ |
| Managed cloud | ❌ | ✅ (Logto Cloud) |
| Language / runtime | Rust | TypeScript / Node.js |
| Schema control | Explicit, host-owned | Logto-managed |
| Offline / air-gapped | ✅ | Self-hosted only |

Sources: [Logto documentation](https://docs.logto.io/introduction),
[Logto GitHub](https://github.com/logto-io/logto),
[Logto OSS vs Cloud](https://blog.logto.io/logto-oss-vs-cloud).
