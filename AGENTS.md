# rust-embedded-idp

Use the [crate map](README.md#crates) to locate the implementation and the
[API contract index](docs/api/README.md) for public HTTP behavior.

## Module boundaries

- Domain rules belong in `embedded-idp-core`. Axum handlers adapt HTTP requests
  and responses. The embedding host chooses the outer route prefix.
- The host supplies trusted-subject resolution, access-token validation and
  client-secret verification. It loads provider settings and passes typed
  configuration into the module.
- `embedded-idp-app` is a development and integration reference host. For
  production integrations, follow the [security requirements](docs/rust-embedded-idp-production-security-delivery-v2.md).
  Use synthetic credentials in examples and tests. Keep local secrets private
  and untracked. Report vulnerabilities through [SECURITY.md](SECURITY.md).

## Verification

- Build Web assets with `pnpm --dir web build` before compiling
  `embedded-idp-app`. It embeds the management and scan-code bundles.
- Use `--locked` for Cargo builds and tests. For API contract changes, run
  `bash scripts/check_api_contracts.sh`.
- Keep offline tests independent of PostgreSQL. Use a disposable database for
  live checks. See [CONTRIBUTING.md](CONTRIBUTING.md#ci-quality-lanes) for
  integration and browser test commands.
