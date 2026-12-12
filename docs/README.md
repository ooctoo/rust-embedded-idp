# Documentation

[English](README.md) · [简体中文](README.zh-CN.md) · [Project home](../README.md)

## Try it locally

[Preview the product](product-tour.md) or choose a starting point. Both run
the development reference host. The management console currently uses Chinese.

| Goal | Guide | What you need |
| --- | --- | --- |
| Sign in as a platform administrator and create a tenant | [Docker quickstart](docker-quickstart.md) · `tenant_v6` | Docker and Compose v2 |
| Register a personal account, manage a tenant and grant or revoke access to a report | [Full V4 walkthrough](v4-local-experience.md) · `tenant_v8` | A local PostgreSQL 18 test container, Docker, Rust, Node.js, pnpm, Python and OpenSSL |

## Integrate an application

Start with [accounts, tenants, permissions and credentials](user-guide.md#1-concepts).
Choose an [example](../examples/README.md) or follow the guide for your application.

| Task | Where to start |
| --- | --- |
| Embed the module in a Rust service | [Host setup](user-guide.md#4-embedding-the-module-in-a-rust-host) · [In-process authorization](user-guide.md#6-integrating-authorization-in-your-product-backend) |
| Check permissions from a separate backend without access to the IdP database | [HTTP decisions, service credentials and errors](integration-decisions-design.md) |
| Use hosted login in a browser or backend for frontend (BFF) | [Hosted login example](../examples/hosted-login-product/README.md) · [Native and desktop callbacks](oidc-native-login-examples.md) |
| Add login, account security or member management to a React app | [React integration](react-ui-integration-design.md) |
| Register devices and implement scan login | [Device identity](user-guide.md#8-device-identity-and-scan-login) · [Scan protocol examples](examples/device-scan-login/README.md) |
| Check a request, response or authentication requirement | [API contract index and OpenAPI files](api/README.md) |

## Operate and maintain

- [Manage tenants, members and permissions](user-guide.md#5-managing-tenants-governance-and-permissions).
- [Configure the reference host](standalone-app-v1.md) and [check schema compatibility](compatibility.md) before changing an existing installation.
- Review the [production checklist](user-guide.md#11-production-checklist), [signature options](post-quantum-signatures.md) and [private vulnerability reporting process](../SECURITY.md).
- [Build and test](../CONTRIBUTING.md) · [Release history](../CHANGELOG.md) · [Roadmap](../ROADMAP.md).

## Architecture and history

The [crate map](../README.md#crates) and [host composition](host-integration-v1.md#current-reference-host-composition)
describe how the pieces fit together. The [tenant governance design](platform-account-tenant-governance-design.md)
and [CI coverage map](ci-quality-coverage.md) provide deeper context in Chinese.
Design proposals, implementation plans and acceptance reports describe their
own revisions. Check the release history and current API contracts for shipped behavior.
