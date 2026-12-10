# @embedded-idp/redirect

OIDC authorization code + PKCE (S256) redirect helpers for [rust-embedded-idp](https://github.com/ooctoo/rust-embedded-idp) hosted login (`GET /auth/hosted/authorize`).

## Entry points

- `@embedded-idp/redirect` — Browser SPA helpers (`beginLogin`, `completeLogin`) with `sessionStorage` transaction tracking and ID token verification.
- `@embedded-idp/redirect/server` — Confidential BFF / server helpers (`beginServerLogin`, `completeServerLogin`) using client credentials.

## Install

```sh
pnpm add @embedded-idp/redirect
```

## Documentation

See the [Hosted Login Product Example](https://github.com/ooctoo/rust-embedded-idp/blob/main/examples/hosted-login-product/README.md) and the [User Guide](https://github.com/ooctoo/rust-embedded-idp/blob/main/docs/user-guide.md).

## License

MIT
