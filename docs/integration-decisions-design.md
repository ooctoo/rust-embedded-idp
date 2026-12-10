# Product Backend Authorization Decisions & Service Credentials Design

[English](integration-decisions-design.md) | [简体中文](integration-decisions-design.zh-CN.md)

This document defines the contract for separate or non-Rust product backends
calling the IdP for real-time resource-instance authorization decisions and
scoped user info. See the
[OpenAPI 3.1 contract](api/integration-decisions-openapi.json), the
[Node.js 22 example](../examples/http-report-product/README.md), and the
[implementation plan (Chinese)](integration-decisions-implementation-plan.md).

## 1. Goal and boundaries

Products obtain a user's business access token via hosted login or OIDC. When
serving a business request (such as reading a report), the product backend
calls the IdP with its own scoped service credential plus that user's token. A
single HTTP round trip performs four checks:

1. Service identity & credential validity
2. Live user session & token validation
3. Registered service query scope `(tenant, business_id, token_profile)`
4. Active resource-instance authorization (`AuthorizationService::check_many`)

The product retains ownership of business data, tenant isolation, and final
HTTP responses; management continues using standard member, role, and binding
workflows.

## 2. Service registration, token profiles, and admin permissions

Each registered service has a stable `service_id`, display name, one target
tenant, and an explicit list of `(business_id, token_profile)` bindings
matched pair-by-pair (never cross-multiplied). In `disabled` mode the target
tenant is `0`; in `enabled` mode services bind to real business tenants (never
platform domain `0` to probe across tenants). The reserved `idp` business
namespace is excluded.

A `token_profile` is a stable name assembled by the host from a real business
entry, pinning one client, issuer, expected audience, and live session
validator. If the host changes that entry's definition, old bindings mismatch
and fail closed until re-registered.

Service credentials default to decision checks only; reading user info
requires explicit opt-in (`read_user_info` or v2 granular `userinfo.*`
scopes). Service credentials cannot log into management, exchange tokens on a
user's behalf, specify arbitrary subjects, or mutate permissions.

## 3. Decisions HTTP contract

`POST /integration/v1/decisions` is mounted once with a host-chosen outer
prefix (HTTPS in production). `Authorization: Bearer <service_credential>`
(or OAuth token via `client_secret_basic`, `private_key_jwt`, or
`tls_client_auth`) carries only the service identity; `subject_token` in the
JSON body carries only the user's business access token. Query strings,
cookies, and caller-supplied tenant/subject override headers are rejected. All
responses return `Cache-Control: no-store` and `X-Request-Id`.

```json
{
  "business_id": "reports",
  "token_profile": "reports-web",
  "subject_token": "<user-access-token>",
  "checks": [
    {"resource_type": "report", "action": "read", "resource_id": "sample-report"},
    {"resource_type": "report", "action": "read", "resource_id": "other-report"}
  ]
}
```

A valid request returns `200`. `tenant_id` is derived from the verified user
session and matched against the service tenant. `results` has the exact length
and order of `checks` (`index` from `0..N-1`):

```json
{
  "tenant_id": "tenant-a",
  "business_id": "reports",
  "results": [
    {"index": 0, "decision": "allow"},
    {"index": 1, "decision": "deny"}
  ]
}
```

Constraints: 1–100 checks per call, non-empty `resource_id`, 128 KiB JSON body
limit (`413`), 16 KiB `subject_token` limit (`400`), unknown fields rejected
(`400`), errors never echo secrets.

| HTTP / error code | Cause | Product handling |
| --- | --- | --- |
| `200` / `deny` | Valid query; user lacks active permission on that instance | Detail `403`; omit from list |
| `401 invalid_service_credential` | Missing, unknown, expired, revoked, retired credential, or disabled service | Backend integration fault: return `503` and alert ops; do not force user re-login |
| `403 service_scope_denied` | Valid service, but `(business_id, token_profile)` not bound or user tenant mismatches service tenant | Return `403`, log scope misconfiguration without leaking scope details |
| `401 invalid_subject_token` | User token invalid/expired, wrong purpose/client/audience, or session revoked | Return `401`, trigger normal user login |
| `400 invalid_request` / `413 request_too_large` | Malformed request, batch size, or payload size | Fix backend request; never treat protocol errors as allow/deny |
| `503 decision_unavailable` | Store/auth/authorization outage or incomplete decision set | Fail closed with `503` |

### Querying current user info

When granted `read_user_info` (v1) or granular `userinfo.*` scopes (v2), the
backend may call:

- `POST /integration/v1/userinfo` with
  `{ "business_id", "token_profile", "subject_token" }`
- `POST /integration/v2/userinfo` with
  `{ "business_id", "token_profile", "subject_token", "fields": ["profile", "email", "entitlements"] }`
  (1–3 requested fields)

Responses return the verified user's profile and business-scoped roles (with
each binding's `scope_kind` and resource scope). Backends must still call
`/integration/v1/decisions` before performing resource operations.

## 4. Consistency and immediate revocation

Revocations of services, credentials, sessions, and role bindings take effect
immediately for every request starting after commit. Backends must re-check on
every read (no cross-request allow caching, no stale replicas, no shared
caching of user-specific responses).

## 5. Management API and credential lifecycle

Mounted under `/admin/integration/services` (reference host:
`/api/admin/integration/services`). Every write carries a caller-generated
UUID `request_id` for idempotency within the target tenant.

| Method & path | Purpose | Notes |
| --- | --- | --- |
| `POST /` | Register service, bindings, and initial credential (`201`) | Atomic with audit; secret shown once |
| `GET /`, `GET /{id}` | List / inspect services (`200`) | Metadata only; never returns secrets or hashes |
| `POST /{id}/credentials` | Issue replacement credential (`201`) | Only when active service has no usable credential |
| `POST /{id}/credentials/{old}/rotate` | Rotate with `overlap_seconds` (`201`) | Default TTL 30d (max 90d); overlap default 1h (max 24h, `0` for immediate switch) |
| `POST /{id}/credentials/{kid}/revoke` | Revoke credential (`200`) | `manage` revokes any; `rotate` may retire an overlapping old credential early |
| `POST /{id}/disable` | Permanently disable service (`200`) | Immediately invalidates all credentials |

Replaying an already-completed issuance returns `409 secret_already_issued`
with the public `credential_id` (never re-emitting the secret). Changing
parameters under the same `request_id` returns `409 request_conflict`.

## 6. Storage and mounting

The PostgreSQL capability layout version is `integration_decisions_v2`
(explicitly prepared offline via `integration-decisions-init`, or validated
during V4 `tenant_v8` upgrade). Both the management and decision routers are
opt-in and disabled by default; startup fails closed if enabled without a
prepared schema.
