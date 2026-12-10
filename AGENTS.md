# rust-embedded-idp Repository Guide

## Authority and scope

Use [README.md](README.md) for product scope and read the contracts relevant
to the affected behavior. For security and device-proof work, start with
[the API contract index](docs/api/README.md), [signature policy](docs/post-quantum-signatures.md),
and the applicable production-security document. Earlier v1 material is
historical unless a current contract explicitly references it.

This repository is an embeddable identity module plus a development/reference
host. `embedded-idp-app` is not a production host. Historical development
subject headers, empty JWKS and local security adapters are not current
reference-host behavior or production defaults.

## Crate boundaries

- `embedded-idp-core` owns domain models, service rules, store traits, token
  policy, and device-proof behavior. It does not depend on HTTP or databases.
- `embedded-idp-email` owns provider-neutral email contracts.
- `embedded-idp-security` owns production cryptographic adapters.
- `embedded-idp-axum` owns thin Axum routes and HTTP adapters; keep business
  rules and persistence out of handlers.
- `embedded-idp-storage-postgres` is a Postgres infrastructure adapter with
  typed configuration, migrations, and SQL. It is not another domain layer.
- `embedded-idp-app` owns reference-host composition, environment loading,
  migration bootstrap, and route assembly.

Add or change a core service contract before exposing new endpoint behavior.
Hosts must inject trusted subject, access-token validation, client-secret
verification, and other security-boundary dependencies; the module must not
hard-code a host token format or secret lifecycle.

Keep provider configuration nested and typed. Hosts parse environment values
and pass configuration into modules; process-global environment access is not
the primary module boundary.

## Routing and Web assets

Preserve module-local route roots: `/auth`, `/devices`, `/admin`, `/oidc`, and
`/.well-known/openid-configuration`. The embedding host owns any outer prefix.

`embedded-idp-app` embeds `web/dist/management` at Rust compile time. Build the
Web app before compiling the Rust reference host, and never commit generated
`web/dist`, `web/embedded/dist` or dependency directories.

## Security and secrets

Keep local `.env` files untracked and permission-restricted. Never place real
credentials, signing keys, access tokens, or production secrets in examples,
tests, logs, or commits. Report vulnerabilities through the private process in
`SECURITY.md`.

## Validation

Start with the narrowest relevant check; broaden for cross-crate or Web/Rust
changes. Commands live in [CONTRIBUTING.md](CONTRIBUTING.md#build-and-test) and
[CI](.github/workflows/ci.yml); use `--locked` for Cargo.

For API changes, run `bash scripts/check_api_contracts.sh` (generated schemas
and opt-in OpenAPI tests). Live PG requires an explicit
`EMBEDDED_IDP_TEST_PG_CONNECTION_URI` and disposable database; privileges and
isolated CI entries are in [CI quality lanes](CONTRIBUTING.md#ci-quality-lanes).
Offline tests must not require a live database. Default-feature tests do not
prove opt-in, live-database, browser or production acceptance.
