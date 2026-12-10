# Local V4 Experience Guide

[English](v4-local-experience.md) | [简体中文](v4-local-experience.zh-CN.md)

Run the following commands from the repository root. Requirements: a local
PostgreSQL 18 container named `pg` with a published host port, Docker,
OpenSSL, Python, Rust, Node.js 22, and pnpm 10.30.1. The script provisions an
isolated database and login role inside `pg`, and starts a local Mailpit
container for email verification.

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
cargo build --locked -p embedded-idp-app
docker pull axllent/mailpit:v1.27.8
python3 -B scripts/run_v4_experience.py --pg-container pg
```

When ready, the terminal prints the local URLs for each entry point. Two
pre-seeded accounts are created — `admin@example.test` and
`reports-owner@example.test` — with generated passwords saved to the printed
`password_file`. The sample report product uses temporary local HTTPS
certificates. Press `Ctrl+C` to stop; the script cleans up the temporary
database, Mailpit, and services.

| Entry point | What you can try |
| --- | --- |
| `personal` (Personal portal) | Register with a new email, open the verification message in `inbox`, and complete verification. First sign-in shows an empty tenant list. After creating a tenant, sign in to the tenant console with the same account. |
| `management` (Tenant console) | Sign in as the new tenant owner; under **Tenant governance (`租户治理`)**, configure signup channels, email rules, and tenant username rules, and generate an invite link. Join from a separate browser window with another account. Back in the console, search the new member, appoint an admin, or transfer ownership. |
| `platform` (Platform console) | Sign in with the platform admin to create tenants, manage account security, and handle tenant ownership recovery. Inspect governance state and settings in tenant context. |
| `product` (Report product) | Sign in with `reports-owner@example.test` using both browser SPA and server BFF flows. Both collect credentials on the IdP hosted page; server login can read `sample-report` and `other-report` once authorized. |

## Trying legacy-tenant first-owner claim

Standard fixtures already have an owner at creation time. To test claiming a
first owner on a migrated legacy tenant, first build the `tenant_v7`
initializer in the same Cargo target directory as `embedded-idp-app`, then pass
`--legacy-example`:

```sh
cargo build --locked -p embedded-idp-storage-postgres --example bootstrap_local_postgres
python3 -B scripts/run_v4_experience.py --pg-container pg --legacy-example
```

This mode initializes the isolated database at `tenant_v7`, creates a
`legacy-claim` tenant and its admin through the platform management API, and
then runs the official V4 schema upgrade to `tenant_v8`. Before starting, it
verifies that the tenant migrated to `legacy_unclaimed` with no owner — without
disabling triggers or rewriting governance state directly. The standard
`reports` fixtures are still created.

Sign in to `management` with `legacy-owner@example.test` (password from
`password_file`), select `legacy-claim`, and assign the first owner under
**Tenant governance (`租户治理`)**. Passing both `--legacy-example` and
`--browser-check` verifies legacy email verification, tenant directories, and
first-owner claiming in the isolated database.

To try fixed-entry product signup, sign in as the `reports` tenant owner,
enable registration under **Tenant governance (`租户治理`)**, check the fixed
product entry `report-spa`, choose email/username rules, and save. Click the
signup link from the product home page, fill in details on the IdP page, and
verify the email. Closing that entry causes subsequent attempts to show
registration as closed.

## Everyday management and login branding

- **Multi-tenant switching**: create a second tenant in the personal portal,
  then sign in to the tenant console with the same email. The switcher lists
  only tenants you can administer. Users joining via invite link become
  ordinary members; once the tenant enables **Allow ordinary members to view
  this tenant in the account center (`允许普通成员在账号中心查看本租户`)** under
  `租户治理`, they see the tenant and allowed self-service actions in the
  personal portal.
- **Standalone tenant creation**: after registering and verifying through a
  fixed product entry, visit `/personal/#create` with the same account to
  create a new tenant as its owner. The original tenant's ordinary-member
  visibility toggle affects only that tenant.
- **Application credentials**: open **Application credentials (`应用凭证`)** in
  the `reports` tenant console, register business `reports` with token profile
  `report-bff`, and pass the one-time secret to the product backend. Check the
  userinfo read grant if the backend needs the current user's profile and
  scoped roles. See [integration decisions design](integration-decisions-design.md).
- **Ownership transfer**: invite a second account into the tenant, then select
  that member under `租户治理` and confirm transfer. Signing in as the new
  owner in another window shows owner status; the former owner remains a
  member.
- **Branding publish & rollback**: edit the tenant login display name,
  description, language, primary color, and PNG logo. Save a draft to preview,
  publish to apply on new product logins, publish another revision, and test
  rolling back to the previous revision.
- **Safe callbacks**: inspect the `reports` login profiles in the platform
  console (`report-spa`), then enable or narrow approved redirect URIs and
  browser origins in the tenant console. Removing an in-use callback rejects
  new product logins until restored.
- **Account freeze & recovery**: freeze an account with a reason in platform
  account security; refreshing the existing personal portal window confirms
  immediate session invalidation. After unfreezing, the user must sign in
  again. Ordinary users who leave their last tenant can still recover their
  password by email in the personal portal.

## Verifying report authorization and revocation

1. In the report product, pick **Server login (BFF)** and click to read
   `sample-report`; the first read is denied.
2. In the management console, enter tenant `reports` and business `reports`.
   Bind the report-reader role to `reports-owner@example.test` with resource
   type `report` and instance `sample-report`.
3. Back in the signed-in product window, reading `sample-report` now succeeds
   while `other-report` stays denied. After revoking the binding, the next read
   of `sample-report` is denied immediately.

The report service calls the IdP per request using its own scoped service
credential. A standalone E2E script also verifies credential rotation,
revocation, service disablement, and fail-closed behavior during IdP outage;
see [`examples/http-report-product/README.md`](../examples/http-report-product/README.md).

## Re-running browser acceptance

```sh
pnpm --dir scripts/n2-ci install --frozen-lockfile
pnpm --dir scripts/n2-ci exec playwright install --no-shell chromium
python3 -B scripts/run_v4_experience.py --pg-container pg \
  --browser-check scripts/n2-ci/node_modules/playwright/index.mjs --result /tmp/idp-v4-browser.json
```

This creates isolated test data in `pg` for account governance and branding
flows and cleans up each run. The result JSON records the reference host build
digest and passed scenario names. For legacy `tenant_v7 -> tenant_v8` upgrade
and backup-restore drills, see the
[V4 governance plan (Chinese)](platform-account-tenant-governance-plan.md).
