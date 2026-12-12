# 文档导航

[English](README.md) · [简体中文](README.zh-CN.md) · [项目首页](../README.zh-CN.md)

## 本机体验

可先看[产品预览](product-tour.zh-CN.md)，再按目标选择启动方式。两种方式都运行供开发和集成验证的参考宿主，管理后台目前使用中文。

| 目标 | 指南 | 环境要求 |
| --- | --- | --- |
| 登录平台管理后台并创建租户 | [Docker 快速启动](docker-quickstart.zh-CN.md) · `tenant_v6` | Docker 和 Compose v2 |
| 注册个人账号、管理租户、授予和撤销报告访问权限 | [完整 V4 体验](v4-local-experience.zh-CN.md) · `tenant_v8` | 本机 PostgreSQL 18 测试容器、Docker、Rust、Node.js、pnpm、Python 和 OpenSSL |

## 应用接入

先了解[账号、租户、权限和凭证](user-guide.zh-CN.md#1-核心概念)，再选择[可运行的示例](../examples/README.zh-CN.md)或对应的接入指南。

| 任务 | 入口 |
| --- | --- |
| 嵌入 Rust 服务 | [宿主装配](user-guide.zh-CN.md#4-嵌入-rust-宿主) · [进程内授权](user-guide.zh-CN.md#6-在产品后端接入授权) |
| 独立业务后端通过 HTTP 鉴权，无需访问 IdP 数据库 | [联合鉴权、服务凭证和错误处理](integration-decisions-design.zh-CN.md) |
| 在浏览器或前端专用后端（BFF）中使用托管登录 | [托管登录示例](../examples/hosted-login-product/README.zh-CN.md) · [原生与桌面客户端回调](oidc-native-login-examples.zh-CN.md) |
| 在 React 应用中嵌入登录、账号安全或成员管理组件 | [React 集成](react-ui-integration-design.zh-CN.md) |
| 注册设备和实现扫码登录 | [设备身份](user-guide.zh-CN.md#8-设备身份与扫码登录) · [扫码协议示例](examples/device-scan-login/README.md) |
| 查询接口请求、响应及认证要求 | [API 契约索引与 OpenAPI 文件](api/README.zh-CN.md) |

## 管理与维护

- [管理租户、成员和权限](user-guide.zh-CN.md#5-租户治理与权限管理)。
- [配置参考宿主（英文）](standalone-app-v1.md)，改动已有环境前先[核对数据库兼容性](compatibility.zh-CN.md)。
- 阅读[上线检查清单](user-guide.zh-CN.md#11-上线检查清单)、[签名算法选项（英文）](post-quantum-signatures.md)和[漏洞私密报告流程（英文）](../SECURITY.md)。
- [构建与测试（英文）](../CONTRIBUTING.md) · [版本记录](../CHANGELOG.md) · [路线图](../ROADMAP.zh-CN.md)。

## 架构与历史资料

[Crate 结构](../README.md#crates)和[宿主装配说明](host-integration-v1.md#current-reference-host-composition)介绍模块分工。需要深入了解时，可参阅[租户治理设计](platform-account-tenant-governance-design.md)和 [CI 覆盖范围](ci-quality-coverage.md)。设计提案、实施计划和验收报告均有各自的适用版本。核对已交付行为时，请查阅版本记录和当前 API 契约。
