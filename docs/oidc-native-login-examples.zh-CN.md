# 原生与桌面应用的登录回调登记

[English](oidc-native-login-examples.md) | [简体中文](oidc-native-login-examples.zh-CN.md)

每个终端单独登记一个 `profile_public` 客户端，由平台核准一个渠道，绑定固定业务租户、宿主登录入口和签发方。应用使用系统浏览器打开托管登录，生成新的 PKCE S256、state 和 nonce，校验回调 state 后用同一 redirect_uri 和 verifier 换码。以下域名、身份与证书指纹均为合成示例。

| 渠道 | 客户端 ID | 回调 | 平台核准的应用身份 |
| --- | --- | --- | --- |
| `ios_https` | reports-ios | `https://login.reports.example/oauth/callback` | `ABCD123456.org.example.reports` |
| `android_https` | reports-android | `https://login.reports.example/oauth/callback` | `org.example.reports@000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| `native_private` | reports-private | `org.example.reports:/oauth/callback` | `org.example.reports` |
| `desktop_loopback` | reports-desktop | `http://127.0.0.1/oauth/callback` | 留空 |

在平台「客户端」中登记表内的基础回调，开启 PKCE。进入业务租户的「登录渠道」，输入客户端 ID，选择表内渠道并核对生效回调。原生和桌面渠道的浏览器 Origin 列表均为空。租户治理管理员可以在已核准范围里撤销回调或停用客户端。

## iOS Universal Links

在回调域名通过有效证书直接提供 `/.well-known/apple-app-site-association`。将签名应用的 Associated Domains entitlement 设置为 `applinks:login.reports.example`。示例使用的 Application Identifier Prefix 为 `ABCD123456`，实际值应从应用签名核对。[Apple Associated Domains](https://developer.apple.com/documentation/xcode/supporting-associated-domains)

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

在同域 `/.well-known/assetlinks.json` 提供以下声明。核对用户实际安装版本的签名证书。使用 Play App Signing 时，从 Play Console 取应用签名证书指纹。IDP 登记使用连续的十六进制字节，发布文件使用冒号分隔表示同一份 SHA-256 指纹。[Android 网站关联配置](https://developer.android.com/training/app-links/configure-assetlinks)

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

在负责登录回调的 Activity 中声明 HTTPS host 和精确路径。

```xml
<intent-filter android:autoVerify="true">
    <action android:name="android.intent.action.VIEW" />
    <category android:name="android.intent.category.DEFAULT" />
    <category android:name="android.intent.category.BROWSABLE" />
    <data android:scheme="https" android:host="login.reports.example"
          android:path="/oauth/callback" />
</intent-filter>
```

## 私有 scheme 和桌面回环

私有 scheme 按应用控制的域名反写，例如 `org.example.reports`。在平台和操作系统中登记 `org.example.reports:/oauth/callback`，保留冒号后的单斜线。平台核准前应核对应用身份及域名控制权。私有 scheme 可能被其他应用声明，产品需要验证 PKCE 和本次登录的 state。

桌面应用先在 `127.0.0.1` 绑定临时端口，再打开浏览器。例如平台登记不含端口的回调，应用本次传入 `http://127.0.0.1:49271/oauth/callback`，换码时原样提交。明确登记端口时只能使用该端口。IPv6 回环使用单独登记的 `http://[::1]/oauth/callback`。应用收到回调后关闭监听。

正式产品单独在 iOS、Android、桌面真机和产品域名上验收。验证签名包唤起、返回原应用、取消和重放、未声明的路径、域名或错误签名。关联文件的系统缓存和实际数字签名需在目标环境核对。
