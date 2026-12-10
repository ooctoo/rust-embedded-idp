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
                    schema_name: format!("idp_v4_governance_{}", Uuid::now_v7().simple()),
                    tls_mode: PgTlsMode::Disable,
                    tls_ca_cert_path: None,
                },
                pool: DbPoolConfig {
                    application_name: "idp-governance-schema-test".into(),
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
        assert!(s.starts_with("idp_v4_governance_"));
        self.0
            .connect()
            .unwrap()
            .batch_execute(&format!("drop schema if exists {s} cascade"))
            .unwrap();
    }
}
fn catalog() -> PermissionCatalog {
    PermissionCatalog::new(vec![]).unwrap()
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn previous_v4_layout_upgrades_self_service_without_changing_existing_memberships() {
    let fixture = Schema::new();
    let db = &fixture.0;
    let s = db.schema_name();
    let mode = TenancyMode::Enabled;
    db.initialize_access_schema_with_device_pqc(mode, &catalog())
        .unwrap();
    let member = Uuid::now_v7();
    let mut client = db.connect().unwrap();
    client.batch_execute(&format!("insert into {s}.access_tenants(id,kind,name,status,created_at_epoch)
        values('reports','tenant','Reports','active',1);
        insert into {s}.accounts(id,registration_tenant_id,email,password_hash,status,created_at_epoch)
        values('{member}','reports','member@example.test','fixture','active',1);
        insert into {s}.access_memberships(account_id,tenant_id,status,joined_at_epoch)
        values('{member}','reports','active',1)")).unwrap();
    db.upgrade_access_schema_v4(mode).unwrap();

    // Reproduce the previous V4 release's recorded catalog fingerprint. Its
    // object lists intentionally exclude the new personal visibility function.
    client
        .batch_execute(&format!(
            "set search_path=pg_catalog;
        drop function {s}.access_visible_personal_tenant(uuid,text);
        alter table {s}.tenant_registration_policies drop column member_self_service,
            drop column self_service_revision"
        ))
        .unwrap();
    let tables = "tenant_branding tenant_branding_assets tenant_registration_policies
        tenant_fixed_signup_entries tenant_member_aliases hosted_login_transactions tenant_join_intents
        tenant_join_receipts tenant_join_link_events tenant_registration_policy_events tenant_pending_signups
        oidc_login_profile_events oidc_login_profiles tenant_governance personal_sessions personal_challenges
        personal_email_outbox tenant_join_links personal_audit_events governance_request_receipts";
    let account_cols = "account_kind credentials_version authentication_frozen email_verified_at_epoch email_verification_source";
    let functions = "access_initialize_tenant_branding access_guard_tenant_branding
        access_initialize_registration_policy access_clear_left_membership access_registration_switch
        access_guard_profile_identity access_guard_account_kind access_guard_platform_member
        access_guard_governance access_require_initial_owner";
    let old_layout: String = client
        .query_one(
            include_str!("../src/sql/tenant_v8_layout.sql"),
            &[
                &s,
                &tables.split_whitespace().collect::<Vec<_>>(),
                &account_cols.split_whitespace().collect::<Vec<_>>(),
                &functions.split_whitespace().collect::<Vec<_>>(),
            ],
        )
        .unwrap()
        .get(0);
    client
        .execute(
            &format!("update {s}.access_state set governance_layout=$1 where singleton"),
            &[&old_layout],
        )
        .unwrap();
    assert!(db.inspect_access_schema(mode).is_err());
    assert_eq!(db.preflight_access_schema_v4(mode).unwrap().accounts, 1);
    for _ in 0..2 {
        db.upgrade_access_schema_v4(mode).unwrap();
        db.inspect_access_schema(mode).unwrap();
        let row = client
            .query_one(
                &format!(
                    "select m.status,p.member_self_service,p.self_service_revision
            from {s}.access_memberships m join {s}.tenant_registration_policies p using(tenant_id)
            where m.account_id=$1 and m.tenant_id='reports'"
                ),
                &[&member],
            )
            .unwrap();
        assert_eq!(row.get::<_, &str>(0), "active");
        assert!(!row.get::<_, bool>(1));
        assert_eq!(row.get::<_, i64>(2), 0);
    }
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn migration_preserves_history_pqc_and_claims_across_concurrent_reentry() {
    let fixture = Schema::new();
    let db = &fixture.0;
    let mode = TenancyMode::Enabled;
    db.initialize_access_schema_with_device_pqc(mode, &catalog())
        .unwrap();
    let s = db.schema_name();
    let mut conn = db.connect().unwrap();
    let shared = Uuid::now_v7();
    let public = Uuid::now_v7();
    let device = Uuid::now_v7();
    conn.batch_execute(&format!(
        "insert into {s}.access_tenants(id,kind,name,status,created_at_epoch)
         values ('a','tenant','A','active',1), ('b','tenant','B','suspended',1),
                ('c','tenant','C','archived',1);
         insert into {s}.accounts(id,registration_tenant_id,email,password_hash,status,created_at_epoch)
         values ('{shared}','a','shared@example.test','fixture','active',1),
                ('{public}','a','public@example.test','fixture','active',1);
         insert into {s}.access_memberships(tenant_id,account_id,status,joined_at_epoch,removed_at_epoch)
         values ('a','{shared}','active',1,null),('0','{shared}','removed',1,2),
                ('a','{public}','active',1,null),('b','{public}','active',1,null);
         insert into {s}.oidc_clients(client_id,client_name,redirect_uris_json,client_type,pkce_required,created_at_epoch)
         values ('device','device','[]','public_desktop',true,1);
         insert into {s}.devices(tenant_id,id,client_id,device_name,status,registered_at_epoch)
         values ('a','{device}','device','device','pending',1);
         insert into {s}.device_proof_keys(tenant_id,key_id,device_id,algorithm,public_jwk,version,status,registered_at_epoch)
         values ('a',repeat('p',43),'{device}','ml-dsa-44','fixture',1,'active',1);
         create table {s}.host_data(id int primary key);
         insert into {s}.host_data values(23);"
    )).unwrap();
    let before = db.preflight_access_schema_v4(mode).unwrap();
    assert_eq!(
        (
            before.tenants,
            before.accounts,
            before.platform_only,
            before.mixed_platform_accounts
        ),
        (3, 2, 1, 1)
    );
    assert_eq!(
        (
            before.active_tenants,
            before.suspended_tenants,
            before.archived_tenants
        ),
        (1, 1, 1)
    );
    assert!(db.initialize_access_schema_v4(mode, &catalog()).is_err());
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let other = scope.spawn(|| {
            barrier.wait();
            db.upgrade_access_schema_v4(mode)
        });
        barrier.wait();
        assert_eq!(
            db.upgrade_access_schema_v4(mode).unwrap().version,
            ACCESS_V4_SCHEMA_VERSION
        );
        assert_eq!(
            other.join().unwrap().unwrap().version,
            ACCESS_V4_SCHEMA_VERSION
        );
    });
    assert_eq!(
        db.preflight_access_schema_v4(mode)
            .unwrap()
            .legacy_unclaimed,
        3
    );
    let data = conn
        .query_one(
            &format!(
                "select (select count(*) from {s}.access_memberships),
        (select count(*) from {s}.device_proof_keys where algorithm='ml-dsa-44'),
        (select account_kind from {s}.accounts where id=$1),
        (select account_kind from {s}.accounts where id=$2),
        (select id from {s}.host_data)"
            ),
            &[&shared, &public],
        )
        .unwrap();
    assert_eq!((data.get::<_, i64>(0), data.get::<_, i64>(1)), (4, 1));
    assert_eq!(data.get::<_, String>(2), "platform_only");
    assert_eq!(data.get::<_, String>(3), "personal");
    assert_eq!(data.get::<_, i32>(4), 23);
    conn.execute(&format!("update {s}.tenant_governance set state='owned',owner_account_id=$1,version=2 where tenant_id='a'"),&[&public]).unwrap();
    db.upgrade_access_schema_v4(mode).unwrap();
    assert_eq!(
        db.preflight_access_schema_v4(mode)
            .unwrap()
            .legacy_unclaimed,
        2
    );
    assert!(conn.batch_execute(&format!("update {s}.tenant_governance set state='legacy_unclaimed',owner_account_id=null where tenant_id='a'")).is_err());
    assert!(conn
        .execute(
            &format!("update {s}.accounts set account_kind='personal' where id=$1"),
            &[&shared]
        )
        .is_err());
    assert!(conn.batch_execute(&format!("insert into {s}.access_tenants(id,kind,name,status,created_at_epoch) values ('z','tenant','Z','active',1)")).is_err());
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn migration_fresh_v4_enforces_mode_and_detects_layout_drift() {
    for mode in [TenancyMode::Enabled, TenancyMode::Disabled] {
        let fixture = Schema::new();
        let db = &fixture.0;
        let facts = db.initialize_access_schema_v4(mode, &catalog()).unwrap();
        assert_eq!(facts.version, ACCESS_V4_SCHEMA_VERSION);
        db.initialize_access_schema_v4(mode, &catalog()).unwrap();
        let mut conn = db.connect().unwrap();
        let s = db.schema_name();
        let insert = format!(
            "insert into {s}.accounts(id,email,password_hash,status,created_at_epoch) values($1,'personal@example.test','fixture','pending_verification',1)"
        );
        let written = conn.execute(&insert, &[&Uuid::now_v7()]);
        assert_eq!(written.is_ok(), mode == TenancyMode::Enabled);
        assert_eq!(
            db.preflight_access_schema_v4(mode)
                .unwrap()
                .legacy_unclaimed,
            0
        );
        let drift = match mode {
            TenancyMode::Enabled => format!(
                "alter table {s}.tenant_branding disable trigger tenant_branding_identity_guard"
            ),
            TenancyMode::Disabled => format!(
                "alter table {s}.tenant_governance disable trigger governance_identity_guard"
            ),
        };
        conn.batch_execute(&drift).unwrap();
        assert!(db.inspect_access_schema(mode).is_err());
        assert!(db.upgrade_access_schema_v4(mode).is_err());
    }
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn migration_conflict_rolls_back_and_requires_tenant_v7_source() {
    let fixture = Schema::new();
    let db = &fixture.0;
    let mode = TenancyMode::Enabled;
    db.initialize_access_schema_with_device_pqc(mode, &catalog())
        .unwrap();
    let s = db.schema_name();
    let mut conn = db.connect().unwrap();
    // Report reserved object collisions during read-only preflight.
    conn.batch_execute(&format!("create function {s}.fixture_guard() returns trigger language plpgsql as $$ begin return NEW; end $$;
        create trigger account_kind_guard before update on {s}.accounts for each row execute function {s}.fixture_guard()")).unwrap();
    assert!(db.preflight_access_schema_v4(mode).is_err());
    assert!(db.upgrade_access_schema_v4(mode).is_err());
    conn.batch_execute(&format!("drop trigger account_kind_guard on {s}.accounts"))
        .unwrap();
    // Inject a failure at the final version write, after all other DDL and backfill.
    conn.batch_execute(&format!(
        "alter table {s}.access_state add constraint host_old_version check(module_version='tenant_v7')"
    )).unwrap();
    assert!(db.upgrade_access_schema_v4(mode).is_err());
    assert_eq!(
        db.inspect_access_schema(mode).unwrap().version,
        ACCESS_PQC_SCHEMA_VERSION
    );
    let columns = "select count(*) from information_schema.columns
        where table_schema=$1 and table_name='accounts' and column_name='account_kind'";
    let count: i64 = conn.query_one(columns, &[&s]).unwrap().get(0);
    assert_eq!(count, 0);
    conn.batch_execute(&format!(
        "alter table {s}.access_state drop constraint host_old_version"
    ))
    .unwrap();
    db.upgrade_access_schema_v4(mode).unwrap();
    let legacy = Schema::new();
    legacy.0.initialize_access_schema(mode, &catalog()).unwrap();
    assert!(legacy.0.preflight_access_schema_v4(mode).is_err());
    assert!(legacy.0.upgrade_access_schema_v4(mode).is_err());
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn migration_preserves_optional_security_capabilities() {
    let fixture = Schema::new();
    let db = &fixture.0;
    let mode = TenancyMode::Enabled;
    db.initialize_access_schema_with_device_pqc(mode, &catalog())
        .unwrap();
    let s = db.schema_name();
    db.connect()
        .unwrap()
        .execute(
            &format!("update {s}.access_state set bootstrap_completed_at_epoch=1 where singleton"),
            &[],
        )
        .unwrap();
    let foundation = db.plan_security_foundation(mode, "migration-test").unwrap();
    db.apply_security_foundation(&foundation).unwrap();
    let runtime = db.plan_security_runtime(mode, "migration-test").unwrap();
    db.apply_security_runtime(&runtime).unwrap();
    db.upgrade_access_schema_v4(mode).unwrap();
    db.check_security_foundation(mode, "migration-test")
        .unwrap();
    db.check_security_runtime(mode, "migration-test").unwrap();
    assert!(
        PostgresAccessStore::new_with_device_pqc(db.clone(), mode, true)
            .unwrap()
            .has_v4_governance()
    );
}

#[path = "platform_account_governance/login_channel.rs"]
mod login_channel;
#[path = "platform_account_governance/personal_identity.rs"]
mod personal_identity;

#[path = "platform_account_governance/registration_policy.rs"]
mod registration_policy;
#[path = "platform_account_governance/tenant_governance_summary.rs"]
mod tenant_governance_summary;
