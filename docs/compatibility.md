# Application and database compatibility

[English](compatibility.md) · [简体中文](compatibility.zh-CN.md) · [Documentation](README.md)

The **4.0.x application version** and the **PostgreSQL Access schema version**
are independent. Updating the binary or image leaves the database layout
unchanged. Startup checks the layout and tenancy mode without migrating them.

## Choose a new installation

| Goal | Access layout | Preparation |
| --- | --- | --- |
| Use the standard management console | `tenant_v6` | [Docker quickstart](docker-quickstart.md) or default `dev_env.sh` initialization |
| Use ML-DSA-44 device proofs without V4 governance | `tenant_v7` | Set the [device proof algorithm](post-quantum-signatures.md) before running `db-init` on a fresh schema |
| Enable personal accounts and tenant governance | `tenant_v8` | Use `enabled` tenancy, run `embedded-idp-app v4-schema init --config host.json` on a fresh schema, bootstrap the administrator and configure the relevant features. The [V4 walkthrough](v4-local-experience.md) automates this in a temporary database. |

The defaults are RS256 for JWTs and Ed25519 for device proofs. JWT-only
ML-DSA-44 works on `tenant_v6`. Device ML-DSA-44 requires `tenant_v7` or
`tenant_v8` and explicit configuration. A compatible layout alone does not
enable optional routes or change signing algorithms.

## Check an existing installation

Read the stored mode and version in the **target IdP schema**. Replace
`your_schema` with its actual name.

```sql
SELECT tenancy_mode, module_version FROM your_schema.access_state;
```

- **`tenant_v6`** can continue serving the default profile. There is no
  supported in-place path from v6 to v7 or v8. Try V4 in a separate database
  and keep existing data intact.
- **`tenant_v7`** can upgrade directly to v8. Rehearse on a copy and verify
  backup restoration. Stop all writers, take a verified backup and run
  [preflight, upgrade and check](standalone-app-v1.md#v4-database-preparation)
  with the same host configuration before bringing writers back online.
- **`tenant_v8`** can be verified with
  `embedded-idp-app v4-schema check --config host.json`. This checks the
  Access layout. Verify the configured features and host readiness separately.
- **Earlier layouts** have [version-specific upgrade steps](device-scan-login-upgrade.md#choose-your-upgrade-path).
  Reaching v6 does not provide a further migration to v8.

If the row is missing, the mode differs or the layout is unknown, investigate
the target database and configuration before making changes. Never edit the
version marker or run initialization to repair existing data.
