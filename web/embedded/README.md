# @embedded-idp/react

Embeddable React 19 UI components and typed clients for [rust-embedded-idp](https://github.com/ooctoo/rust-embedded-idp).

## Entry points

- `@embedded-idp/react` & `@embedded-idp/react/style.css` — Zero Ant Design, zero global CSS. Provides `EmbeddedAuth`, `EmbeddedIdentityClient`, `DeviceSelfService`, `DeviceRegistration`, `DeviceKeyRotation`, `DeviceScanLogin`, `ScanSourceEntry`, `AccountSecurityPanel`, `PasswordRecovery`, and their typed clients.
- `@embedded-idp/react/admin` & `@embedded-idp/react/admin/style.css` — Optional management components (`PermissionDirectory`, `TenantMemberDirectory`, `TenantMemberActions`, `ManagementClient`). Requires `antd` and `@ant-design/v5-patch-for-react-19` as peer dependencies.

## Install

```sh
pnpm add @embedded-idp/react
```

React 19 (`react` and `react-dom`) is provided by the host application. Components accept `language="zh-CN" | "en-US"`.

## Documentation

See [React UI Integration Design](https://github.com/ooctoo/rust-embedded-idp/blob/main/docs/react-ui-integration-design.md) and the [User Guide](https://github.com/ooctoo/rust-embedded-idp/blob/main/docs/user-guide.md).

## License

MIT
