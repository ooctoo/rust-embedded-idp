# React Management Console and Embeddable Components

[English](react-ui-integration-design.md) | [简体中文](react-ui-integration-design.zh-CN.md)

The reference host embeds the management console. For a separate React
application, install the component package from npm with
`pnpm add @embedded-idp/react`. The main and admin entries share one package.

| Surface / entry | Contents | Peer / runtime dependencies |
| --- | --- | --- |
| `web/management` | Standalone management console (login, tenant switcher, tenants, members, roles, permissions, accounts, devices, sessions, clients, audit, diagnostics, V4 governance & branding) | React 19, Ant Design 5 |
| `@embedded-idp/react` | Business login, fixed/choose tenant, current identity, own roles, device self-service (A04-A..D), account security | Host React 19; scoped CSS (`--embedded-idp-*`), **no Ant Design** |
| `@embedded-idp/react/admin` | Embeddable `PermissionDirectory`, `TenantMemberDirectory`, `TenantMemberActions`, and `ManagementClient` | Host React 19, Ant Design 5, `@ant-design/v5-patch-for-react-19` |

## Identity and security boundaries

- Management UI reads `/admin/auth/capabilities` (mounted at `/api/admin/...`
  by `embedded-idp-app`) and uses management JWTs; business components call
  only public `/auth` and self-service routes. Tokens cannot be swapped across
  surfaces.
- `ManagementClient` accepts same-origin absolute API prefixes only. In default
  token mode, tokens and selection tickets stay in client memory. In optional
  Cookie mode, access tokens remain in memory while refresh credentials live in
  an HttpOnly cookie; `localStorage` holds only cross-tab coordination markers,
  never credentials.
- In `disabled` mode, domain `0` is fixed and tenant switching is hidden. In
  `enabled` mode, business login follows server Fixed/Choose policy; UI
  visibility is a convenience hint only — Core re-verifies live authorization
  on every write.
- Uncertain management writes never auto-replay; reload and reconcile server
  state before retrying. Device registration and signing stay in the host's
  trusted admission and native/platform signer — React components never hold
  private keys.

## Build and local usage

`pnpm --dir web build` generates `web/dist/management`,
`web/embedded/dist/embedded-idp.*`, and `web/embedded/dist/admin.*`. Build Web
assets before compiling `embedded-idp-app`.

### Business login component (`@embedded-idp/react`)

Pass the host's business route prefix. The [single-domain example](../examples/no-tenant-host/README.md)
uses `/` for `/auth/...`. A host serving `/api/auth/...` would use `/api`.

```tsx
import { EmbeddedAuth, EmbeddedIdentityClient } from "@embedded-idp/react";
import "@embedded-idp/react/style.css";

const identity = new EmbeddedIdentityClient("/");
export function Login() {
  return <EmbeddedAuth client={identity} language="en-US" />;
}
```

Pass optional `businessId="reports"` to display the user's roles for that
business, and optional `beforeSessionChange?: () => boolean | Promise<boolean>`
to confirm unsaved host drafts before switching tenants or signing out (this
never blocks server-side revocation or invalidation from another tab).

### Cookie mode

Pass `{ mode: "cookie" }` to `new EmbeddedIdentityClient("/idp", undefined, { mode: "cookie" })`
or `new ManagementClient("/api", { mode: "cookie" })`. Cookie mode connects to
same-origin endpoints only. In full Cookie mode, `EmbeddedAuth` and the
management console call `restore()` once after `loadCapabilities()`. In
private-network HTTP `development_login` mode (driven by server `client_config`,
never query params or `localStorage`), `restore()` and `refresh()` are disabled
and the client handles `browser_session_expired` / `browser_session_changed` by
clearing page state and prompting re-login.

### Embeddable permission directory (`@embedded-idp/react/admin`)

```tsx
import {
  PermissionDirectory,
  type PermissionDirectoryClient,
} from "@embedded-idp/react/admin";
import "@embedded-idp/react/admin/style.css";

export function PermissionSettings({
  client,
  tenantId,
  businessId,
}: {
  client: PermissionDirectoryClient;
  tenantId: string;
  businessId: string;
}) {
  return (
    <PermissionDirectory
      key={`${tenantId}:${businessId}`}
      client={client}
      tenant={tenantId}
      business={businessId}
    />
  );
}
```

`ManagementClient` implements `PermissionDirectoryClient`. Call
`loadCapabilities()` and complete management sign-in first — the component
never performs management login and never accepts a business access token.

### Embeddable tenant member directory & optional member actions

```tsx
import { useState } from "react";
import {
  TenantMemberActions,
  TenantMemberDirectory,
  type ManagementClient,
} from "@embedded-idp/react/admin";
import "@embedded-idp/react/admin/style.css";

export function TenantAdminMembers({
  client,
  tenant,
}: {
  client: ManagementClient;
  tenant: string;
}) {
  const [refreshKey, setRefreshKey] = useState(0);
  return (
    <TenantMemberDirectory
      client={client}
      tenant={tenant}
      refreshKey={refreshKey}
      renderMemberActions={(member) => (
        <TenantMemberActions
          client={client}
          tenant={tenant}
          member={member}
          status
          roles
          onStatusChanged={() => setRefreshKey((key) => key + 1)}
        />
      )}
    />
  );
}
```

- `TenantMemberDirectory` is read-only by default (email filter, cursor
  pagination, account and membership status) and reads only for a matching
  non-`0` tenant management session. Switching tenants or sessions resets
  filters and discards stale responses.
- `TenantMemberActions` shows no write controls unless explicitly opted in:
  `status` enables suspend/restore and `roles` enables business role
  grant/revoke. Removing members, appointing admins, and global account actions
  remain outside this component.
- To verify a packed local tarball outside the repository (no npm publish
  required):

```sh
pnpm --dir web build
scripts/build_react_package_host.sh /tmp/idp-embedded-members-demo
```

## Verification

- `pnpm --dir web test` — unit tests for management, business, device, scan,
  and account-security clients
- `pnpm --dir web build` — TypeScript checks and production bundles
- `pnpm --dir web test:embedded-bundle` — public entry points, style isolation,
  and host React reuse checks
