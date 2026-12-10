use crate::composition_config::AppConfig;
use embedded_idp_core::access::{LoginTenantPolicy, PermissionCatalog};
use embedded_idp_storage_postgres::{PostgresStorageAdapter, ACCESS_V4_SCHEMA_VERSION};
use std::path::Path;

pub const USAGE: &str = "usage: v4-schema <init|preflight|upgrade|check> --config <path> | v4-schema register-fixed-signup --config <path> --entry <configured-login-entry>";

pub fn run(args: Vec<String>) -> Result<(), String> {
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    if let [operation, flag, path, entry_flag, entry_id] = args.as_slice() {
        if operation != "register-fixed-signup" || flag != "--config" || entry_flag != "--entry" {
            return Err(USAGE.into());
        }
        let config = AppConfig::for_preparation(Path::new(path))?;
        let entry = config
            .business_entries
            .iter()
            .find(|entry| entry.registration_enabled && entry.login_entry == *entry_id)
            .ok_or("expected a configured business registration entry")?;
        let LoginTenantPolicy::Fixed { tenant_id } = &entry.policy else {
            return Err("expected a fixed business registration entry".into());
        };
        let adapter = PostgresStorageAdapter::new(config.postgres)
            .map_err(|_| "invalid postgres configuration")?;
        adapter.register_fixed_signup_entry(config.tenancy_mode, tenant_id, entry_id)
            .map_err(|_| "fixed registration entry could not be bound; check V4 schema, active tenant and existing target")?;
        println!("registered fixed signup entry {entry_id:?} for tenant {tenant_id:?}");
        return Ok(());
    }
    let [operation, flag, path] = args.as_slice() else {
        return Err(USAGE.into());
    };
    if flag != "--config"
        || path.is_empty()
        || !matches!(
            operation.as_str(),
            "init" | "preflight" | "upgrade" | "check"
        )
    {
        return Err(USAGE.into());
    }
    let config = AppConfig::for_preparation(Path::new(path))?;
    let mode = config.tenancy_mode;
    let adapter = PostgresStorageAdapter::new(config.postgres)
        .map_err(|_| "invalid postgres configuration")?;
    let facts = match operation.as_str() {
        "init" => {
            let catalog = PermissionCatalog::new(vec![]).map_err(|_| "invalid host catalog")?;
            adapter.initialize_access_schema_v4(mode, &catalog)
        }
        "preflight" => {
            let preview = adapter.preflight_access_schema_v4(mode)
                .map_err(|_| "V4 preflight failed; check the tenant_v7 source layout, tenancy mode and access grants")?;
            println!(
                "source={} target={} tenants={} accounts={} platform_only={} mixed_platform_accounts={} legacy_unclaimed={}",
                preview.version, ACCESS_V4_SCHEMA_VERSION, preview.tenants, preview.accounts,
                preview.platform_only, preview.mixed_platform_accounts, preview.legacy_unclaimed
            );
            println!("active_tenants={} suspended_tenants={} archived_tenants={} tenant_admins={}",
                preview.active_tenants, preview.suspended_tenants, preview.archived_tenants, preview.tenant_admins);
            for (client_id, index, classification) in preview.legacy_callbacks {
                println!("legacy_client={client_id:?} callback_index={index} classification={classification}");
            }
            return Ok(());
        }
        "upgrade" => adapter.upgrade_access_schema_v4(mode),
        _ => adapter.inspect_access_schema(mode),
    }
    .map_err(|_| format!("V4 schema {operation} failed; check the schema state, tenancy mode and database permissions"))?;
    if facts.version != ACCESS_V4_SCHEMA_VERSION {
        return Err(format!(
            "V4 requires {ACCESS_V4_SCHEMA_VERSION}; found {}",
            facts.version
        ));
    }
    println!(
        "{}; administrator bootstrap complete: {}",
        facts.version, facts.bootstrap_completed
    );
    Ok(())
}
