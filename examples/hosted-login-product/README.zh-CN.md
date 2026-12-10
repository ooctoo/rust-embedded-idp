# 用自己的产品页面发起托管登录

[English](README.md) | [简体中文](README.zh-CN.md)

本示例包含一个 HTTPS 产品站点和两个分别登记的客户端。用户从产品站点跳转到 IDP，在 IDP 输入账号密码，完成后回到已登记的产品回调地址。[本地启动和试用步骤](../../docs/v4-local-experience.zh-CN.md)

| 模式 | SDK 入口 | 产品如何处理回调 |
| --- | --- | --- |
| 浏览器 SPA | `@embedded-idp/redirect` | 用户点击登录时调用 `beginLogin(config)`。在当前标签页的固定回调路径调用 `completeLogin(config)`，验证通过后使用返回的业务身份。访问令牌放在内存中。 |
| 服务端 BFF | `@embedded-idp/redirect/server` | 服务端调用 `beginServerLogin(config)`，保存返回的 `transaction`，并将浏览器重定向到 `target`。收到回调时，用本次浏览器的 HttpOnly Cookie 取出并一次性删除事务，调用 `completeServerLogin(config, transaction, callbackUrl, clientSecret)`。业务令牌留在服务端。 |

`config` 由产品提供，包含 `issuer`、`clientId`、`tenantId`、`redirectUri` 和 `idTokenAlgorithm`。同一产品使用 SPA 和 BFF 时需要两个 client ID。平台登记精确回调和 SPA 的浏览器 Origin，租户可进一步收窄。验证 ID token 时，SDK 从预配置的 issuer 读取公钥，并检查受众、租户和本次事务的 nonce。

示例中的 BFF 用当前服务端会话持有的 access token 读取[独立报告服务](../http-report-product/README.zh-CN.md)。报告服务带自己的凭证向 IDP 查询实例权限，允许后才读取对应的报告。BFF 浏览器只持有产品的会话 Cookie。

构建和验证独立包：

```sh
pnpm --dir web build
node --test web/redirect/packed.test.mjs
```

运行测试会在临时目录打包 SDK，用独立锁文件重新安装，再实际验证签名、租户、nonce、state、过期以及回调重放。集成示例使用该本地产物。Web 协议以外的系统关联与签名配置见[原生登录示例](../../docs/oidc-native-login-examples.zh-CN.md)。
