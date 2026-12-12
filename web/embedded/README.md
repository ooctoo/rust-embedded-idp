# @embedded-idp/react

Add sign-in, tenant selection and account self-service to a React application
that connects to [rust-embedded-idp](https://github.com/ooctoo/rust-embedded-idp).
The host supplies `react` and `react-dom` (both `^19.1.0`).

```sh
pnpm add @embedded-idp/react
```

## Sign in on your own page

This browser example uses the same-origin entry at `/choose` in the
[multi-tenant host](https://github.com/ooctoo/rust-embedded-idp/blob/v4.0.1/examples/tenant-host/README.md).
Replace it with the prefix where your host mounts business authentication and
browser session routes. Keep one client per entry across renders.

```tsx
import { EmbeddedAuth, EmbeddedIdentityClient } from "@embedded-idp/react";
import "@embedded-idp/react/style.css";

const identity = new EmbeddedIdentityClient("/choose", undefined, { mode: "cookie" });

export function SignIn() {
  return <EmbeddedAuth client={identity} language="en-US" businessId="reports" />;
}
```

The widget loads the entry's sign-in policy and offers tenant selection when
required. Set `language` to `"zh-CN"` for Chinese. Omit `businessId` to hide
the user's role list. Cookie mode uses an HttpOnly refresh cookie and keeps
access tokens in memory. Serve the page over HTTPS or on loopback with Web
Locks and local storage available.

The main entry uses scoped styles and has no Ant Design dependency. It also
exports device registration, key rotation, scan login, account security and
password recovery components. Their corresponding routes must be enabled by
the host.

## Add management components

Install the additional peers only for `@embedded-idp/react/admin`.

```sh
pnpm add antd@^5.29.3 @ant-design/v5-patch-for-react-19@^1.0.3
```

```tsx
import { ManagementClient, TenantMemberDirectory } from "@embedded-idp/react/admin";
import "@embedded-idp/react/admin/style.css";

export const management = new ManagementClient("/control", { mode: "cookie" });

export function Members() {
  return <TenantMemberDirectory client={management} tenant="tenant-a" />;
}
```

Use your host's management prefix and tenant ID. Authenticate the management
client separately before displaying member data. The server checks management
permissions on each request. The admin entry also exports
`TenantMemberActions` and `PermissionDirectory`.

[React integration guide](https://github.com/ooctoo/rust-embedded-idp/blob/v4.0.1/docs/react-ui-integration-design.md)
· [Independent package consumer](https://github.com/ooctoo/rust-embedded-idp/blob/v4.0.1/examples/react-package-host/consumer.tsx)
· [MIT license](https://github.com/ooctoo/rust-embedded-idp/blob/v4.0.1/LICENSE)
