# Security policy

## Report a vulnerability privately

Use [GitHub's private vulnerability report](https://github.com/ooctoo/rust-embedded-idp/security/advisories/new)
or choose **Security → Report a vulnerability** on the repository. Keep the
details out of public issues, pull requests and comments.

The following details help maintainers assess a report.

- Affected release, commit, crate, package or image, and the relevant host
  configuration, tenancy mode and schema version.
- Expected behavior, observed behavior, prerequisites and potential impact.
- Minimal reproduction steps with synthetic accounts and resources in an
  isolated environment you control.
- Any mitigations or workarounds you have found.

Remove real credentials, personal data, private keys and production
connection details even from private reports. Use the private advisory to
coordinate investigation, fixes and disclosure with the maintainers.

## Versions and advisories

Check the [latest release](https://github.com/ooctoo/rust-embedded-idp/releases/latest)
and [published advisories](https://github.com/ooctoo/rust-embedded-idp/security/advisories)
for available fixes and affected versions. If you observe an issue on an
older release, identify that version in the report. The project has no
published long-term support or backport schedule.

## Deployment responsibilities

`embedded-idp-app` is a reference host for development and integration
testing. Production hosts configure trusted identity providers, TLS,
external rate limiting, secret storage, key rotation, device admission,
audit retention, backups and upgrades. Product services must verify that
a resource exists and belongs to the authenticated tenant before serving it.
See the [production checklist](docs/user-guide.md#11-production-checklist)
and the [HTTP contract index](docs/api/README.md).

For general setup questions, see [Getting help](SUPPORT.md).
