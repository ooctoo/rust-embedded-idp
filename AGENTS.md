# rust-embedded-idp

Use the [crate map](README.md#crates) and [API contract index](docs/api/README.md)
as needed. Check affected behavior against current contracts, code, and tests.
Plans, handoffs, reviews, and acceptance reports describe a specific task and
revision. Carry their workflow restrictions forward only when the current task
explicitly calls for them.

## Module boundaries

- Domain rules belong in `embedded-idp-core`. Axum handlers adapt HTTP requests
  and responses. The embedding host chooses the outer route prefix.
- The host loads typed configuration and wires trusted-subject resolution,
  access-token validation, and client-secret verification. It can reuse
  existing adapters or supply its own implementations.
- `embedded-idp-app` is a development and integration reference host. For
  production integrations, consult the [production checklist](docs/user-guide.md#11-production-checklist)
  and the security contracts for the features in use.
- Use synthetic credentials in examples and tests. Keep local secrets private
  and untracked. Report vulnerabilities through [SECURITY.md](SECURITY.md).

## Verification

- `embedded-idp-app` embeds the management and scan-code bundles at compile
  time. Run `pnpm --dir web build` before compiling it if either bundle is
  missing or stale.
- Use `--locked` for Cargo builds and tests. For API contract changes, run
  `bash scripts/check_api_contracts.sh`.
- Keep offline tests independent of PostgreSQL. Use a disposable database for
  live checks. See [CONTRIBUTING.md](CONTRIBUTING.md#ci-quality-lanes) for
  integration and browser test commands.
