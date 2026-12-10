# A04-A Host Integration: Device List, Detail & Unbind

[English](a04-a-integration.md) | [简体中文](a04-a-integration.zh-CN.md)

The local `@embedded-idp/react` package is not published on npm. Reuse your
existing business identity client on the same entry:

```tsx
import {
  EmbeddedIdentityClient,
  EmbeddedDeviceClient,
  EmbeddedAuth,
  DeviceSelfService,
} from "@embedded-idp/react";
import "@embedded-idp/react/style.css";

// Create stable instances outside render or inside useMemo.
const identity = new EmbeddedIdentityClient("/identity");
const devices = new EmbeddedDeviceClient(identity);

// Cookie mode follows existing browserConfig; components never read cookies or persist tokens.
export function AccountDevices() {
  return (
    <>
      <EmbeddedAuth client={identity} />
      <DeviceSelfService client={devices} />
    </>
  );
}
```

## Integration boundaries

- Mount `tenant_device_router` on the corresponding business entry. Self-service
  device calls use the in-memory business Bearer token and current server-side
  identity only — never a management token.
- `DeviceSelfService` accepts `client`, `language` (`"zh-CN"` / `"en-US"`),
  `className`, and `style`. It themes via `--embedded-idp-*` CSS variables and
  imports no Ant Design or global CSS.
- List, detail, and `keyMetadata` expose only the current user's bound device
  metadata. Unbinding removes the user's binding and revokes related device
  sessions; it does not delete or revoke the device itself.
- Persist the same `UnbindIntent` before submitting; on uncertain responses,
  query `operationResult` for that original operation ID instead of issuing a
  new command. If unbinding invalidates the current device session, sign in
  again to the same tenant/account/client before reading the receipt.
- For device registration, key rotation, and scan login, see
  [A04-B](a04-b-integration.md), [A04-C](a04-c-integration.md), and
  [A04-D](a04-d-integration.md).

## Local fixtures and verification

Run `pnpm --dir web exec vite --host 127.0.0.1 --port 4187` and open
`/embedded/device-demo.html` to test synthetic interactive flows (the first
unbind simulates a lost response). Run `node web/embedded/device-browser-check.mjs`
for browser checks. Real-host integration is covered by
`a04a_device_self_client_reads_and_recovers_unbind_against_reference_host`
(requires Web build and isolated PostgreSQL URI).
