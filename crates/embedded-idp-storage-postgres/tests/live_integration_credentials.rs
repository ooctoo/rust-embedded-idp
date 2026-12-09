//! Explicit migration tests, each with a randomly named disposable schema.
use embedded_idp_core::access::{PermissionCatalog, TenancyMode};
use embedded_idp_storage_postgres::*;
use uuid::Uuid;

struct Schema(PostgresStorageAdapter);
impl Schema {
    fn new() -> Self {
        Self(
            PostgresStorageAdapter::new(PgStorageConfig {
                connection: PgConnectionConfig {
                    connection_uri: std::env::var("EMBEDDED_IDP_TEST_PG_CONNECTION_URI")
                        .expect("explicit test connection required"),
                    schema_name: format!("idp_integration_credentials_{}", Uuid::now_v7().simple()),
                    tls_mode: PgTlsMode::Disable,
                    tls_ca_cert_path: None,
                },
                pool: DbPoolConfig {
                    application_name: "idp-credential-schema-test".into(),
                    max_connections: 3,
                    connect_timeout_secs: 3,
                },
            })
            .unwrap(),
        )
    }
}
impl Drop for Schema {
    fn drop(&mut self) {
        let s = self.0.schema_name();
        assert!(s.starts_with("idp_integration_credentials_"));
        self.0
            .connect()
            .unwrap()
            .batch_execute(&format!("drop schema if exists {s} cascade"))
            .unwrap();
    }
}
#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn integration_credentials_schema_requires_explicit_preparation_and_rechecks_both_profiles() {
    for pqc in [false, true] {
        let guard = Schema::new();
        let adapter = &guard.0;
        let mode = TenancyMode::Enabled;
        let catalog = PermissionCatalog::new(vec![]).unwrap();
        if pqc {
            adapter
                .initialize_access_schema_with_device_pqc(mode, &catalog)
                .unwrap();
        } else {
            adapter.initialize_access_schema(mode, &catalog).unwrap();
        }
        let s = adapter.schema_name();
        let mut db = adapter.connect().unwrap();
        assert!(adapter.inspect_integration_decisions(mode).is_err());
        db.batch_execute(&format!(
            "create table {s}.integration_credentials(unrelated text)"
        ))
        .unwrap();
        assert!(adapter.prepare_integration_decisions(mode).is_err());
        let state = format!("{s}.integration_decision_state");
        assert!(db
            .query_one("select to_regclass($1) is null", &[&state])
            .unwrap()
            .get::<_, bool>(0));
        db.batch_execute(&format!("drop table {s}.integration_credentials"))
            .unwrap();
        adapter.prepare_integration_decisions(mode).unwrap();
        adapter.prepare_integration_decisions(mode).unwrap();
        adapter.inspect_integration_decisions(mode).unwrap();
        let count: i64 = db
            .query_one(&format!("select count(*) from {s}.access_tenants"), &[])
            .unwrap()
            .get(0);
        assert_eq!(count, 1);
        db.batch_execute(&format!("alter table {s}.integration_credentials drop constraint integration_credentials_pkey cascade")).unwrap();
        assert!(adapter.inspect_integration_decisions(mode).is_err());
        assert!(adapter.prepare_integration_decisions(mode).is_err());
    }
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn integration_credentials_prepare_ignores_concurrent_catalog_changes_in_other_schema() {
    let target = Schema::new();
    let mode = TenancyMode::Disabled;
    target
        .0
        .initialize_access_schema(mode, &PermissionCatalog::new(vec![]).unwrap())
        .unwrap();
    target.0.prepare_integration_decisions(mode).unwrap();
    let other = Schema::new();
    let s = other.0.schema_name();
    let mut ddl = other.0.connect().unwrap();
    ddl.batch_execute(&format!("create schema {s}")).unwrap();
    let gate = std::sync::Barrier::new(2);
    std::thread::scope(|threads| {
        threads.spawn(|| {
            gate.wait();
            for _ in 0..16 {
                ddl.batch_execute(&format!(
                    "create table {s}.integration_credentials (
                    id bigint primary key, number bigint default 1 check (number>0))"
                ))
                .unwrap();
                ddl.batch_execute(&format!("drop table {s}.integration_credentials"))
                    .unwrap();
            }
        });
        gate.wait();
        for _ in 0..16 {
            target.0.inspect_integration_decisions(mode).unwrap();
            target.0.prepare_integration_decisions(mode).unwrap();
        }
    });
}
