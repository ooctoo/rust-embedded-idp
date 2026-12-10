# Hosted Login Product Example (SPA & BFF)

[English](README.md) | [简体中文](README.zh-CN.md)

This example pairs an HTTPS product site with two separately registered OIDC
clients. Users navigate from the product site to the IdP's hosted login form
(`GET /auth/hosted/authorize`), enter credentials on the IdP origin, and
return to the registered product callback. See the
[local V4 experience guide](../../docs/v4-local-experience.md) for startup and
walkthrough steps.

| Mode | SDK entry | How the product handles callbacks |
| --- | --- | --- |
| Browser SPA | `@embedded-idp/redirect` | Call `beginLogin(config)` when the user clicks sign in. On the fixed callback route in the same tab, call `completeLogin(config)` and use the returned business identity. Access tokens remain in memory only. |
| Server BFF | `@embedded-idp/redirect/server` | On the server, call `beginServerLogin(config)`, store the returned `transaction`, and redirect the browser to `target`. On callback, read and delete the transaction once via the browser's HttpOnly cookie, then call `completeServerLogin(config, transaction, callbackUrl, clientSecret)`. Business tokens stay server-side. |

The product supplies `config` with `issuer`, `clientId`, `tenantId`,
`redirectUri`, and `idTokenAlgorithm`. A product supporting both SPA and BFF
registers two separate client IDs. The platform registers exact callbacks and
SPA browser origins; tenants can further narrow the active subset. When
verifying ID tokens, the SDK fetches public keys from the preconfigured issuer
and validates audience, tenant, and transaction nonce.

In this example, the BFF uses its server-side access token to call the
[standalone HTTP report product](../http-report-product/README.md), which in
turn calls `POST /integration/v1/decisions` with its own scoped service
credential. The browser holds only the product's own session cookie.

## Build and verify the redirect SDK

```sh
pnpm --dir web build
node --test web/redirect/packed.test.mjs
```

The test packs `@embedded-idp/redirect` in a temporary directory, installs it
with an isolated lockfile, and verifies signature, tenant, nonce, state,
expiration, and callback replay protection. For native mobile and desktop
callback registration, see
[native and desktop login callback examples](../../docs/oidc-native-login-examples.md).
