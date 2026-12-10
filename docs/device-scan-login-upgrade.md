# Device Lifecycle & Scan Login Upgrade Guide

[English](device-scan-login-upgrade.md) | [简体中文](device-scan-login-upgrade.zh-CN.md)

This guide covers offline schema upgrades for device lifecycle, two-way scan
login, response-loss recovery, and private-network HTTP development mode up to
`tenant_v6`, plus notes on `tenant_v7` (post-quantum device proofs) and V4
`tenant_v8`. Software version, PostgreSQL schema name, schema layout version,
and proof protocol version are distinct concepts and are never interchangeable.

> **3.1.0 & 4.0.0 notes:** Hosts already on `tenant_v6` with default RS256 and
> Ed25519 need no schema migration for JWT-only ML-DSA-44 opt-in. Enabling
> ML-DSA-44 for device proofs requires initializing a fresh `tenant_v7` schema
> (see [post-quantum signatures](post-quantum-signatures.md)). Upgrading an
> existing `tenant_v7` schema to V4 `tenant_v8` (personal accounts & tenant
> governance, preserving device PQC data) uses
> `embedded-idp-app v4-schema preflight` → `upgrade` → `check` (see the
> [V4 governance plan (Chinese)](platform-account-tenant-governance-plan.md)).

## Choose your upgrade path

Inspect `access_state.tenancy_mode` and `module_version` on the target schema
first. Keep the existing schema name; never rename or re-initialize an existing
database.

| Current state | Upgrade path |
| --- | --- |
| Fresh empty schema (no IdP objects) | Initialize `tenant_v6` (or `tenant_v7` for PQ device proofs, or `v4-schema init` for `tenant_v8`), then bootstrap the admin offline; do not run historical migrations |
| Released 2.0.0 / `tenant_v3` | `migrate_device_lifecycle` (`v3 → v4`) → `migrate_scan_login` (`v4 → v5`) → `migrate_scan_login_origin_closures` (`v5 → v6`) |
| `tenant_v4` | `v4 → v5 → v6` |
| `tenant_v5` | `v5 → v6` |
| `tenant_v6` | No v3–v6 structural migration needed; verify readiness, host contracts, proof purposes, and matching Web artifacts |
| `tenant_v7` → `tenant_v8` (V4) | Run `embedded-idp-app v4-schema preflight`, `upgrade`, and `check` |
| `tenant_v2` | Complete the [v2 → v3 business-scope migration (Chinese)](business-domain-authorization-design-v1.md#10-tenant_v2--tenant_v3-显式迁移) first, then follow this guide |
| Other versions / missing row / incompatible layout | Stop and investigate; never edit `access_state` manually or overwrite with `db-init` |

`v3 → v6` runs as three separate transactions. If any step fails, keep all
writers stopped, inspect the committed version, fix the cause, and resume from
the failing step rather than replaying from `v3`.

## Preparation and maintenance window

1. Pin the release commit, matching Web artifacts, and SHA-256 digests. Scan
   login is disabled by default; upgrading the schema does not turn it on.
2. Stop every IdP instance, embedded host, and cleanup job writing to the
   target schema until the migration chain and startup checks complete.
3. Review registered devices, active keys, bindings, and pending deliveries.
   Upgrading from `v3` requires an active platform administrator UUID; review
   [device lifecycle revocation rules (Chinese)](device-identity-lifecycle-upgrade.md).
4. Take and verify a backup before applying any changes. Pass database
   credentials through protected libpq environment variables or `PGPASSFILE`
   (migration wrappers do not read `EMBEDDED_IDP_APP_PG_URI`).

```sh
schema=embedded_idp_disabled_v2
actor_id='<effective-platform-admin-uuid>' # required for v3 -> v4 only
backup_dir='<private-backup-directory>'

psql -X -v ON_ERROR_STOP=1 -c "select tenancy_mode,module_version from ${schema}.access_state"
pg_dump -Fc -n "$schema" -f "$backup_dir/$schema.dump"
pg_restore -l "$backup_dir/$schema.dump" > "$backup_dir/$schema.toc"
pg_restore -f /dev/null "$backup_dir/$schema.dump"
shasum -a 256 "$backup_dir/$schema.dump" > "$backup_dir/$schema.dump.sha256"
```

## Apply and verify

Run only the steps needed for your current version. Omitting `--apply` runs a
dry-run and rolls back without modifying the database.

```sh
# From tenant_v3 only: review dry-run revocation output first
./scripts/migrate_device_lifecycle.sh "$schema" "$actor_id" "device-v4-dry-$schema"
./scripts/migrate_device_lifecycle.sh "$schema" "$actor_id" "device-v4-apply-$schema" --apply
psql -X -v ON_ERROR_STOP=1 -c "select module_version from ${schema}.access_state"
# Must be tenant_v4

# From tenant_v4
./scripts/migrate_scan_login.sh "$schema"
./scripts/migrate_scan_login.sh "$schema" --apply
psql -X -v ON_ERROR_STOP=1 -c "select module_version from ${schema}.access_state"
# Must be tenant_v5

# From tenant_v5
./scripts/migrate_scan_login_origin_closures.sh "$schema"
./scripts/migrate_scan_login_origin_closures.sh "$schema" --apply
psql -X -v ON_ERROR_STOP=1 -c "select module_version from ${schema}.access_state"
# Must be tenant_v6
```

Cutover checklist:
1. Verify `module_version=tenant_v6`, migration audit rows, intact
   accounts/permissions/devices/sessions, and preserved closure records.
2. Deploy matching Rust binaries, native clients, and Web assets; verify
   `/readyz`, password login, refresh, strict device-session auth, and
   allow/deny authorization checks.
3. Before enabling scan login, configure scan entries, explicit source-client
   allowlists, trusted host context, `ScanLoginAdmission`, all 10 scan proof
   purposes, encrypted-result keyring, and bounded cleanup.
4. Keep old encrypted-result keys available until all protected display codes
   and recoverable pending results have expired and been cleaned up.

## Rollback and recovery notes

- Never downgrade `access_state` back to `tenant_v4` / `tenant_v5`, drop scan
  tables, or delete `scan_login_origin_closures` (its tombstones permanently
  reject late submissions for closed operation IDs; cleanup never deletes it).
- On uncertain create/claim responses, retry `lookup` with the original
  `origin_action`, `operation_id`, and `delivery_secret` (`scan_not_found` is
  non-terminal). To conclusively abandon an uncertain origin operation, call
  `close-origin` with a fresh challenge and the same original fields; never
  reuse a closed operation ID.
- On `already_acknowledged` / `already_activated`, preserve the active session
  credentials and use ordinary logout if termination is desired.

See [CHANGELOG](../CHANGELOG.md),
[scan validation (Chinese)](device-scan-login-validation.md), and
[private HTTP development validation (Chinese)](development-private-http-validation.md).
