# @embedded-idp/redirect

Sign users in through the hosted login page of
[rust-embedded-idp](https://github.com/ooctoo/rust-embedded-idp) using the
OIDC authorization code flow with PKCE (S256). The user enters credentials
on the IdP origin.

```sh
pnpm add @embedded-idp/redirect
```

Register an exact callback URL for each client. A browser SPA needs a public
client and a registered browser origin. A backend-for-frontend (BFF) needs a
separate confidential client. Configure the issuer, tenant, callback and
signing algorithm from trusted deployment settings. Never derive them from
the callback request.

## Browser SPA

Replace the example values with your registration. Call `signIn` from a
button and `finishSignIn` once on the callback route in the same tab.

```ts
import { beginLogin, completeLogin, type LoginConfig } from "@embedded-idp/redirect";

const config: LoginConfig = {
  issuer: "https://id.example.test",
  clientId: "reports-spa",
  tenantId: "tenant-a",
  redirectUri: "https://reports.example.test/spa/callback",
  idTokenAlgorithm: "RS256",
};

export const signIn = () => beginLogin(config);

export async function finishSignIn() {
  const { subject, tenantId } = await completeLogin(config);
  return { subject, tenantId };
}
```

Use a top-level page with no opener. The SDK tracks the pending transaction in
`sessionStorage`, exchanges the code once, and verifies the ID token against
the configured issuer's keys. Keep any access token in memory. If the flow
fails or expires, offer a fresh sign-in.

## Server BFF

Import the server entry only in backend code. Use the BFF's own client ID
and callback URL in its `LoginConfig`.

```ts
import {
  beginServerLogin, completeServerLogin, type LoginConfig, type Transaction,
} from "@embedded-idp/redirect/server";

export const start = (config: LoginConfig) => beginServerLogin(config);

export function finish(
  config: LoginConfig, pending: Transaction, callbackUrl: string, clientSecret: string,
) {
  return completeServerLogin(config, pending, callbackUrl, clientSecret);
}
```

1. Save the `transaction` returned by `start` on the server, bound to the
   initiating browser through an opaque, secure HttpOnly cookie. Redirect
   that browser to `target.href`.
2. On callback, atomically take and delete the browser's transaction before
   calling `finish` with the full callback URL and server-held client secret.
3. Keep tokens on the server and issue your own product session cookie.
   Never send the client secret, transaction or token response to the browser.

See the [SPA and BFF implementation](https://github.com/ooctoo/rust-embedded-idp/tree/v4.0.0/examples/hosted-login-product)
and [local walkthrough](https://github.com/ooctoo/rust-embedded-idp/blob/v4.0.0/docs/v4-local-experience.md).

[MIT license](https://github.com/ooctoo/rust-embedded-idp/blob/v4.0.0/LICENSE)
