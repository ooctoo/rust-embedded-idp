# Roadmap

**English** · [简体中文](ROADMAP.zh-CN.md) · [Release history](CHANGELOG.md)

This roadmap describes priorities. For a deployment decision, check the
[release notes](https://github.com/ooctoo/rust-embedded-idp/releases) and
[schema compatibility](docs/compatibility.md). Future items have no committed release dates.

## Available in 4.0

- Embed identity and resource-level authorization in a Rust service, or call the decisions API from a separate backend.
- Manage shared accounts, tenant-specific roles, personal registration and tenant ownership. The [V4 trial](docs/v4-local-experience.md) covers governance on `tenant_v8`.
- Use hosted OIDC login or [embedded React components](web/embedded/README.md).
- Enroll devices, rotate signing keys and support phone or device display for scan login.

## Current focus

Make it easier to evaluate a release, choose an [integration example](examples/README.md),
understand the production host's responsibilities and [contribute a first change](CONTRIBUTING.md).

## Next priorities

| User need | Proposed work |
| --- | --- |
| Evaluate tenant governance without a local build toolchain | Provide a Docker-only V4 demo with isolated sample data |
| Start a new Rust integration | Publish library crates to crates.io with API docs and a minimal standalone host |
| Run the console in English | Localize management workflows and error messages |
| Upgrade an existing deployment | Design and test a data-preserving path from the default `tenant_v6` schema to V4 governance |

## Under consideration

MFA/TOTP, passkeys, social login, enterprise federation, more language clients
and reproducible performance benchmarks. [Share a use case](SUPPORT.md) with
your deployment model, the task you need to complete and the limitation you encounter.
