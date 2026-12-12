# rust-embedded-idp

Embed authentication, multi-tenant access control, and device identity in a Rust application.
Separate backends can check permissions over HTTP without accessing the IdP database.

[![CI](https://github.com/ooctoo/rust-embedded-idp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ooctoo/rust-embedded-idp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ooctoo/rust-embedded-idp)](https://github.com/ooctoo/rust-embedded-idp/releases/latest)
[![MIT license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![React on npm](https://img.shields.io/npm/v/%40embedded-idp%2Freact?label=react)](https://www.npmjs.com/package/@embedded-idp/react)
[![Redirect on npm](https://img.shields.io/npm/v/%40embedded-idp%2Fredirect?label=redirect)](https://www.npmjs.com/package/@embedded-idp/redirect)
[![Reference image](https://img.shields.io/badge/GHCR-amd64%20%7C%20arm64-24292f)](https://github.com/ooctoo/rust-embedded-idp/pkgs/container/rust-embedded-idp)

**English** · [简体中文](README.zh-CN.md)　|　[Quick start](#quick-start) · [Product tour](docs/product-tour.md) · [Docs](docs/README.md) · [Examples](examples/README.md) · [Roadmap](ROADMAP.md) · [Contribute](CONTRIBUTING.md)

[![Tenant console for the sample reports team, with links to member, role and security settings](docs/assets/screenshots/management-console.png)](docs/product-tour.md)

## Why use it?

- **Embed in Rust.** Mount Axum routes beside your own endpoints and check access in process.
- **Grant access to one resource.** A reader can open `sample-report` while `other-report` stays private. Revoking the binding takes effect on the next check, even in the same session.
- **Share accounts across tenants.** Each tenant controls its own memberships, roles, registration rules and login branding.
- **Authenticate devices.** Register devices with host approval, rotate keys with both signatures, and support scan login in either direction. Device-only proofs can verify a request without a user session.

## Quick start

Choose a local trial. The reference host is for development and integration testing.
The management console is currently in Chinese. Embedded React components support English and Simplified Chinese.

| Trial | What you can try | Requirements |
| --- | --- | --- |
| [Docker console](docs/docker-quickstart.md) · `tenant_v6` | Create a tenant, manage members and grant roles | Docker and Compose v2 with `up --wait` |
| [Full V4 experience](docs/v4-local-experience.md) · `tenant_v8` | Register via a local inbox, create a tenant, customize hosted login and test report access | Docker, a local PostgreSQL 18 container, OpenSSL, Python, Rust, Node 22 and pnpm 10.30.1 |

To start the **Docker console** from the released source:

```sh
git clone --branch v4.0.0 https://github.com/ooctoo/rust-embedded-idp.git
cd rust-embedded-idp
./scripts/docker_quickstart.sh admin@example.test
```

Choose an administrator password at the prompt. Open [http://127.0.0.1:9200/](http://127.0.0.1:9200/) with that exact hostname and sign in. The script pulls the multi-arch GHCR image by default. Use `--build` before the email to build your checkout instead. Stop with `docker compose down` to keep the database and signing key.

To see **one report change from denied to allowed and back**, follow the [V4 walkthrough](docs/product-tour.md).
The two trials use different schemas. Read [compatibility and upgrades](docs/compatibility.md) before reusing a database.

## Choose your integration

| Goal | Start here |
| --- | --- |
| Add login to a Rust service | [Git dependencies and host composition](docs/user-guide.md#4-embedding-the-module-in-a-rust-host) · [Single-domain example](examples/no-tenant-host/README.md) |
| Check permissions in process | [`AuthorizationService::check` and `check_many`](docs/user-guide.md#6-integrating-authorization-in-your-product-backend) · [Tenant host](examples/tenant-host/README.md) |
| Authorize a separate backend | [HTTP report product](examples/http-report-product/README.md) · [Decisions and user information](docs/integration-decisions-design.md) |
| Redirect a browser to hosted login | [SPA and backend-for-frontend (BFF)](examples/hosted-login-product/README.md) · [Native callbacks](docs/oidc-native-login-examples.md) |
| Embed login, account security or administration | [React integration](docs/react-ui-integration-design.md) · [`@embedded-idp/react`](web/embedded/README.md) |
| Enroll a device or implement scan login | [Device identity and scan login](docs/user-guide.md#8-device-identity-and-scan-login) · [Protocol examples](docs/examples/device-scan-login/) |

### Embedded Rust host

```mermaid
flowchart LR
    Browser --> Routes
    subgraph Host["Rust application"]
        Routes["Axum routes"] --> Core["IdP services"]
        Business["Business handlers"] --> Core
    end
    Core --> PG[("PostgreSQL")]
```

The host chooses the route prefix, configures security providers and decides where to mount the management UI. Rust crates are available via Git tag or local path. They are not yet published on crates.io.

### Separate product backend

```mermaid
flowchart LR
    Browser --> Product["Product backend"]
    Browser -->|OIDC| IDP["IdP host"]
    Product -->|HTTP decisions| IDP
    Product --> Data[("Product data")]
    IDP --> Auth[("IdP PostgreSQL")]
```

The backend authenticates with a scoped service credential and sends the user's access token as `subject_token`.
`POST /integration/v1/decisions` checks the live session and up to 100 resource instances per request.
The product checks that the resource exists and belongs to the tenant before returning data.

## Capabilities and limits

| Area | Supported |
| --- | --- |
| Authentication | Email and password, verification, optional recovery, browser sessions, OAuth/OIDC authorization code with PKCE S256, discovery, JWKS, introspection and revocation |
| Authorization | Tenant and business isolation, roles, type-wide or instance grants, business administrators and permission diagnostics |
| V4 governance | Personal accounts with zero tenants, self-service creation, invitations, fixed-entry registration, ownership transfer, account freeze and recovery |
| Service access | Scoped credentials, overlap rotation, OAuth client authentication via `client_secret_basic`, `private_key_jwt` or `tls_client_auth` |
| Signatures | RS256 for JWTs and Ed25519 for device proofs by default, with independent [ML-DSA-44 options](docs/post-quantum-signatures.md) |

PostgreSQL is the only storage adapter. Social login, MFA/TOTP, Passkeys/WebAuthn and SAML are not built in.
See the [comparison with Logto](docs/comparison-logto.md) for deployment and integration trade-offs.

<details>
<summary>See members, resource checks and hosted login</summary>

![Member list for the reports tenant](docs/assets/screenshots/tenant-members.png)
![Permission diagnostic for a specific report](docs/assets/screenshots/resource-authorization.png)
![Hosted sign-in page using the report team's published branding](docs/assets/screenshots/hosted-login.png)

</details>

## Crates

| Crate | Responsibility |
| --- | --- |
| [`embedded-idp-core`](crates/embedded-idp-core/) | Domain rules, service and store contracts, token policy and device proofs |
| [`embedded-idp-axum`](crates/embedded-idp-axum/) | Composable HTTP routers and optional OpenAPI 3.1 export |
| [`embedded-idp-storage-postgres`](crates/embedded-idp-storage-postgres/) | PostgreSQL adapter, connection pool and explicit schema initialization and upgrades |
| [`embedded-idp-security`](crates/embedded-idp-security/) | Cryptographic adapters and abuse controls |
| [`embedded-idp-email`](crates/embedded-idp-email/) | Provider-neutral delivery contracts |
| [`embedded-idp-app`](crates/embedded-idp-app/) | Reference host, configuration, schema CLI and console |

## Production and security

The production host owns TLS, external rate limits, secret storage and rotation, device admission, backups and upgrade rehearsals. Startup never migrates the database.
Review the [production checklist](docs/user-guide.md#11-production-checklist) and [API contracts](docs/api/README.md).
[Report vulnerabilities privately](SECURITY.md).

## Validation

For local development, start with the [setup guide](docs/user-guide.md#3-local-development-setup).
See [build and test](CONTRIBUTING.md#build-and-test) and [CI quality lanes](CONTRIBUTING.md#ci-quality-lanes) for offline, disposable PostgreSQL and browser checks.

## Community

[Get help](SUPPORT.md) · [Contribute](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md)

## License

[MIT](LICENSE)
