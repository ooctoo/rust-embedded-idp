# 路线图

[English](ROADMAP.md) · **简体中文** · [版本记录](CHANGELOG.md)

路线图说明优先级，后续事项尚未承诺发布日期。部署前请查阅[正式发布说明](https://github.com/ooctoo/rust-embedded-idp/releases)和[数据库兼容说明](docs/compatibility.zh-CN.md)。

## 4.0 已提供

- 在 Rust 服务中嵌入身份认证和资源实例授权，或从独立业务后端调用联合鉴权 API。
- 管理共享账号、租户内角色、个人注册和租户所有权。[完整 V4 体验](docs/v4-local-experience.zh-CN.md)在 `tenant_v8` 上演示租户治理。
- 使用 OIDC 托管登录或[可嵌入的 React 组件](web/embedded/README.md)。
- 登记设备、轮换签名密钥，支持手机显码和设备显码两种登录方式。

## 当前重点

让开发者更容易评估正式版本、选择[接入示例](examples/README.zh-CN.md)、了解生产宿主的职责，并[提交第一份贡献](CONTRIBUTING.md)。

## 下一阶段优先方向

| 使用需求 | 拟开展的工作 |
| --- | --- |
| 无需在本机安装整套构建工具即可体验租户治理 | 提供仅依赖 Docker、使用隔离示例数据的 V4 演示环境 |
| 在新 Rust 项目中接入 | 将库发布至 crates.io，提供 API 文档及最小独立宿主 |
| 使用英文管理后台 | 为管理流程和错误提示提供英文界面 |
| 升级已有部署 | 设计并验证从默认 `tenant_v6` 保留数据升级至 V4 治理的路径 |

## 评估中

MFA/TOTP、通行密钥、社交登录、企业身份联邦、更多语言的客户端及可复现的性能基准。欢迎[分享使用场景](SUPPORT.md)，说明部署方式、想完成的任务以及遇到的限制。
