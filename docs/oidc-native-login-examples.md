# Native and Desktop Login Callback Registration Examples

[English](oidc-native-login-examples.md) | [简体中文](oidc-native-login-examples.zh-CN.md)

Register a separate `profile_public` client for each native or desktop target,
approved by the platform for a channel bound to a fixed business tenant, host
login entry, and issuer. Apps open hosted login in the system browser with a
fresh PKCE S256 challenge, `state`, and `nonce`, verify `state` on callback,
and exchange the code using the exact same `redirect_uri` and verifier. All
domains, bundle IDs, and fingerprints below are synthetic examples.

| Channel | Client ID | Callback | Platform-approved app identity |
| --- | --- | --- | --- |
| `ios_https` | `reports-ios` | `https://login.reports.example/oauth/callback` | `ABCD123456.org.example.reports` |
| `android_https` | `reports-android` | `https://login.reports.example/oauth/callback` | `org.example.reports@000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| `native_private` | `reports-private` | `org.example.reports:/oauth/callback` | `org.example.reports` |
| `desktop_loopback` | `reports-desktop` | `http://127.0.0.1/oauth/callback` | _(empty)_ |

Register the base callbacks with PKCE enabled under platform **Clients
(`客户端管理`)**, then select the client ID and channel under the tenant's
**Login profiles (`登录渠道`)**. Browser origins stay empty for native and
desktop channels; tenant admins can revoke callbacks or disable the client
within the platform-approved scope.

## iOS Universal Links

Serve `/.well-known/apple-app-site-association` directly over HTTPS on the
callback domain and configure the Associated Domains entitlement with
`applinks:login.reports.example`. Replace `ABCD123456` with your actual
Application Identifier Prefix. See
[Apple Associated Domains](https://developer.apple.com/documentation/xcode/supporting-associated-domains).

```json
{
  "applinks": {
    "details": [{
      "appIDs": ["ABCD123456.org.example.reports"],
      "components": [{"/": "/oauth/callback"}]
    }]
  }
}
```

## Android App Links

Serve `/.well-known/assetlinks.json` on the same domain with the signing
certificate SHA-256 fingerprint of the distributed build (from Play Console
when using Play App Signing). The IdP registers continuous hex bytes while
`assetlinks.json` uses colon-separated uppercase hex. See
[Android App Links](https://developer.android.com/training/app-links/configure-assetlinks).

```json
[{
  "relation": ["delegate_permission/common.handle_all_urls"],
  "target": {
    "namespace": "android_app",
    "package_name": "org.example.reports",
    "sha256_cert_fingerprints": ["00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F"]
  }
}]
```

Declare the exact HTTPS host and path in the callback `Activity`:

```xml
<intent-filter android:autoVerify="true">
    <action android:name="android.intent.action.VIEW" />
    <category android:name="android.intent.category.DEFAULT" />
    <category android:name="android.intent.category.BROWSABLE" />
    <data android:scheme="https" android:host="login.reports.example"
          android:path="/oauth/callback" />
</intent-filter>
```

## Private-use URI schemes and desktop loopback

Use a reverse-DNS scheme under your controlled domain (for example
`org.example.reports:/oauth/callback`, keeping a single slash after the colon).
Because other apps can claim a private scheme, always validate PKCE and
`state`.

Desktop apps bind an ephemeral port on `127.0.0.1` before opening the browser.
When the platform registers a portless callback, send the exact bound URL
(e.g. `http://127.0.0.1:49271/oauth/callback`) on both authorize and token
exchange; when a fixed port is registered, only that port is accepted. Register
`http://[::1]/oauth/callback` separately for IPv6 loopback, and close the local
listener immediately after receiving the callback.

Production releases must perform end-to-end verification on real iOS, Android,
and desktop devices against production domains and real signing certificates.
