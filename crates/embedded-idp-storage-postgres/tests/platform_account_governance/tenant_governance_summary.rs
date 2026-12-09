use embedded_idp_core::access::*;
use embedded_idp_core::{Clock, IdGenerator};
use embedded_idp_storage_postgres::*;
use std::{
    env,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const NOW: u64 = 10_000;

#[derive(Clone, Copy)]
struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(NOW)
    }
}
#[derive(Clone, Copy)]
struct UuidIds;
impl IdGenerator for UuidIds {
    fn next_id(&self, _: &str) -> String {
        static N: AtomicU64 = AtomicU64::new(1);
        Uuid::from_u128(N.fetch_add(1, Ordering::Relaxed) as u128).to_string()
    }
}

struct Fixture {
    adapter: PostgresStorageAdapter,
    actor: Uuid,
    owner_b: Uuid,
    platform_actor: Uuid,
    recovery_target: Uuid,
    session: Uuid,
    owner_b_session: Uuid,
    platform_session: Uuid,
    personal_session: Uuid,
}
impl Fixture {
    fn new() -> Self {
        let adapter = PostgresStorageAdapter::new(PgStorageConfig {
            connection: PgConnectionConfig {
                connection_uri: env::var("EMBEDDED_IDP_TEST_PG_CONNECTION_URI")
                    .expect("explicit test connection required"),
                schema_name: format!("idp_governance_summary_{}", Uuid::now_v7().simple()),
                tls_mode: PgTlsMode::Disable,
                tls_ca_cert_path: None,
            },
            pool: DbPoolConfig {
                application_name: "idp-governance-summary-test".into(),
                max_connections: 4,
                connect_timeout_secs: 3,
            },
        })
        .unwrap();
        let catalog = PermissionCatalog::new(vec![]).unwrap();
        adapter
            .initialize_access_schema_with_device_pqc(TenancyMode::Enabled, &catalog)
            .unwrap();
        let s = adapter.schema_name();
        adapter
            .connect()
            .unwrap()
            .execute(
                &format!(
                    "update {s}.access_state set bootstrap_completed_at_epoch=1 where singleton"
                ),
                &[],
            )
            .unwrap();
        let foundation = adapter
            .plan_security_foundation(TenancyMode::Enabled, "governance-summary-test")
            .unwrap();
        adapter.apply_security_foundation(&foundation).unwrap();
        let runtime = adapter
            .plan_security_runtime(TenancyMode::Enabled, "governance-summary-test")
            .unwrap();
        adapter.apply_security_runtime(&runtime).unwrap();
        adapter
            .upgrade_access_schema_v4(TenancyMode::Enabled)
            .unwrap();
        let fixture = Self {
            adapter,
            actor: Uuid::now_v7(),
            owner_b: Uuid::now_v7(),
            platform_actor: Uuid::now_v7(),
            recovery_target: Uuid::now_v7(),
            session: Uuid::now_v7(),
            owner_b_session: Uuid::now_v7(),
            platform_session: Uuid::now_v7(),
            personal_session: Uuid::now_v7(),
        };
        fixture.seed(&catalog);
        fixture
    }

    fn seed(&self, catalog: &PermissionCatalog) {
        let s = self.adapter.schema_name();
        let actor = self.actor;
        let owner_b = self.owner_b;
        let platform_actor = self.platform_actor;
        let recovery_target = self.recovery_target;
        let session = self.session;
        let owner_b_session = self.owner_b_session;
        let platform_session = self.platform_session;
        let personal_session = self.personal_session;
        let role_a = Uuid::now_v7();
        let role_b = Uuid::now_v7();
        let mut client = self.adapter.connect().unwrap();
        let mut tx = client.transaction().unwrap();
        for (tenant, name) in [("tenant-a", "Tenant A"), ("tenant-b", "Tenant B")] {
            tx.execute(&format!("insert into {s}.access_tenants(id,kind,name,status,allow_registration,created_at_epoch) values($1,'tenant',$2,'active',false,$3)"), &[&tenant,&name,&(NOW as i64)]).unwrap();
        }
        for (id, email) in [
            (actor, "tenant-a@example.test"),
            (owner_b, "tenant-b@example.test"),
            (recovery_target, "recovery-target@example.test"),
        ] {
            tx.execute(&format!("insert into {s}.accounts(id,registration_tenant_id,account_kind,email,password_hash,status,created_at_epoch,credentials_version,email_verified_at_epoch,email_verification_source) values($1,null,'personal',$2,'fixture','active',$3,1,$3,'test')"), &[&id,&email,&(NOW as i64)]).unwrap();
        }
        tx.execute(&format!("insert into {s}.accounts(id,registration_tenant_id,account_kind,email,password_hash,status,created_at_epoch,credentials_version,email_verified_at_epoch,email_verification_source) values($1,'0','platform_only','platform@example.test','fixture','active',$2,1,$2,'test')"), &[&platform_actor,&(NOW as i64)]).unwrap();
        for (tenant, account) in [
            ("tenant-a", actor),
            ("tenant-b", actor),
            ("tenant-b", owner_b),
        ] {
            tx.execute(&format!("insert into {s}.access_memberships(tenant_id,account_id,status,version,joined_at_epoch) values($1,$2,'active',1,$3)"), &[&tenant,&account,&(NOW as i64)]).unwrap();
        }
        for tenant in ["tenant-a", "tenant-b"] {
            for definition in catalog
                .definitions()
                .filter(|p| p.category != PermissionCategory::Platform)
            {
                tx.execute(&format!("insert into {s}.access_permissions(tenant_id,business_id,resource_type,action,category,description,enabled,archived,version,created_at_epoch) values($1,$2,$3,$4,$5,$6,true,false,1,$7)"), &[&tenant,&definition.key.business_id,&definition.key.resource_type,&definition.key.action,&match definition.category { PermissionCategory::Tenant=>"tenant",PermissionCategory::Business=>"business",PermissionCategory::Platform=>unreachable!() },&definition.description,&(NOW as i64)]).unwrap();
            }
        }
        for action in ["access.manage", "tenants.manage", "users.bind"] {
            tx.execute(&format!("insert into {s}.access_permissions(tenant_id,business_id,resource_type,action,category,description,enabled,archived,version,created_at_epoch) values('0','idp','idp.platform',$1,'platform',$1,true,false,1,$2) on conflict do nothing"), &[&action,&(NOW as i64)]).unwrap();
        }
        let platform_role = Uuid::now_v7();
        tx.execute(&format!("insert into {s}.access_roles(tenant_id,business_id,id,key,name,status,kind,version,created_at_epoch) values('0','idp',$1,'idp_system_admin','Platform administrator','active','system_admin',1,$2) on conflict do nothing"), &[&platform_role,&(NOW as i64)]).unwrap();
        let platform_role: Uuid = tx.query_one(&format!("select id from {s}.access_roles where tenant_id='0' and business_id='idp' and kind='system_admin'"), &[]).unwrap().get(0);
        tx.execute(&format!("insert into {s}.access_role_permissions(tenant_id,business_id,role_id,resource_type,action) values('0','idp',$1,'idp.platform','access.manage'),('0','idp',$1,'idp.platform','tenants.manage'),('0','idp',$1,'idp.platform','users.bind') on conflict do nothing"), &[&platform_role]).unwrap();
        tx.execute(&format!("insert into {s}.access_memberships(tenant_id,account_id,status,version,joined_at_epoch) values('0',$1,'active',1,$2)"), &[&platform_actor,&(NOW as i64)]).unwrap();
        tx.execute(&format!("insert into {s}.access_role_bindings(id,tenant_id,business_id,account_id,role_id,scope_kind,resource_type,created_at_epoch,created_by) values($1,'0','idp',$2,$3,'type','idp.platform',$4,$2)"), &[&Uuid::now_v7(),&platform_actor,&platform_role,&(NOW as i64)]).unwrap();
        for (tenant, role) in [("tenant-a", role_a), ("tenant-b", role_b)] {
            tx.execute(&format!("insert into {s}.access_roles(tenant_id,business_id,id,key,name,status,kind,version,created_at_epoch) values($1,'idp',$2,'idp_tenant_security_admin','Tenant admin','active','tenant_security_admin',1,$3)"), &[&tenant,&role,&(NOW as i64)]).unwrap();
            tx.execute(&format!("insert into {s}.access_role_permissions(tenant_id,business_id,role_id,resource_type,action) select $1,'idp',$2,resource_type,action from {s}.access_permissions where tenant_id=$1 and business_id='idp' and category='tenant'"), &[&tenant,&role]).unwrap();
        }
        for (role, account) in [(role_a, actor), (role_b, actor), (role_b, owner_b)] {
            let tenant = if role == role_a {
                "tenant-a"
            } else {
                "tenant-b"
            };
            tx.execute(&format!("insert into {s}.access_role_bindings(id,tenant_id,business_id,account_id,role_id,scope_kind,resource_type,created_at_epoch,created_by) values($1,$2,'idp',$3,$4,'type','idp.tenant',$5,$3)"), &[&Uuid::now_v7(),&tenant,&account,&role,&(NOW as i64)]).unwrap();
        }
        tx.execute(&format!("insert into {s}.tenant_governance(tenant_id,state,owner_account_id,version) values('tenant-a','owned',$1,1),('tenant-b','owned',$2,1)"), &[&actor,&owner_b]).unwrap();
        tx.execute(&format!("insert into {s}.oidc_clients(client_id,client_name,redirect_uris_json,client_type,pkce_required,created_at_epoch) values('governance-test','Governance test','[]','public_desktop',true,$1)"), &[&(NOW as i64)]).unwrap();
        tx.execute(&format!("insert into {s}.auth_sessions(purpose,tenant_id,id,account_id,client_id,status,created_at_epoch,expires_at_epoch,refresh_token_version,authenticated_at_epoch) values('management','tenant-b',$1,$2,'governance-test','active',$3,$4,1,$3)"), &[&session,&actor,&(NOW as i64),&((NOW+5000) as i64)]).unwrap();
        tx.execute(&format!("insert into {s}.auth_sessions(purpose,tenant_id,id,account_id,client_id,status,created_at_epoch,expires_at_epoch,refresh_token_version,authenticated_at_epoch) values('management','tenant-b',$1,$2,'governance-test','active',$3,$4,1,$3),('management','0',$5,$6,'governance-test','active',$3,$4,1,$3)"), &[&owner_b_session,&owner_b,&(NOW as i64),&((NOW+5000) as i64),&platform_session,&platform_actor]).unwrap();
        tx.execute(&format!("insert into {s}.personal_sessions(id,account_id,entry_id,token_key_id,token_digest,credentials_version,created_at_epoch,expires_at_epoch) values($1,$2,'personal','fixture-key',$3,1,$4,$5)"), &[&personal_session,&actor,&vec![0x31u8;32],&(NOW as i64),&((NOW+5000) as i64)]).unwrap();
        tx.commit().unwrap();
    }

    fn schema(&self) -> &str {
        self.adapter.schema_name()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let schema = self.schema();
        assert!(schema.starts_with("idp_governance_summary_"));
        let _ = self
            .adapter
            .connect()
            .unwrap()
            .batch_execute(&format!("drop schema if exists {schema} cascade"));
    }
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn tenant_member_admin_can_read_self_governance_summary_after_chooser_session() {
    let fixture = Fixture::new();
    let actor = fixture.actor;
    let session = fixture.session;
    let catalog = PermissionCatalog::new(vec![]).unwrap();
    let store = PostgresAccessStore::new(fixture.adapter.clone(), TenancyMode::Enabled).unwrap();
    let service =
        CoreAccessAdminService::new(TenancyMode::Enabled, catalog, store, FixedClock, UuidIds);
    let summary = service
        .tenant_governance_summary(
            AccessAdminContext {
                actor: AccessActor {
                    tenant_id: "tenant-b".into(),
                    subject_id: actor.to_string(),
                    session_id: session.to_string(),
                },
                authentication_source: "chooser".into(),
                request_id: Uuid::now_v7().to_string(),
            },
            "tenant-b".into(),
        )
        .unwrap();
    assert!(summary.is_tenant_admin);
    assert!(!summary.is_owner);
    assert!(!summary.can_manage_admins);
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn v4_nonzero_tenant_missing_governance_fails_closed() {
    let fixture = Fixture::new();
    let store = PostgresAccessStore::new(fixture.adapter.clone(), TenancyMode::Enabled).unwrap();
    let s = fixture.schema();
    let mut client = fixture.adapter.connect().unwrap();
    let mut tx = client.transaction().unwrap();
    tx.batch_execute(&format!(
        "alter table {s}.tenant_governance disable trigger governance_identity_guard"
    ))
    .unwrap();
    for (table, constraint) in [
        (
            "hosted_login_transactions",
            "hosted_login_transactions_tenant_id_fkey",
        ),
        ("oidc_login_profiles", "oidc_login_profiles_tenant_id_fkey"),
        ("tenant_branding", "tenant_branding_tenant_id_fkey"),
        (
            "tenant_registration_policies",
            "tenant_registration_policies_tenant_id_fkey",
        ),
        (
            "tenant_registration_policy_events",
            "tenant_registration_policy_events_tenant_id_fkey",
        ),
        ("tenant_join_links", "tenant_join_links_tenant_id_fkey"),
    ] {
        tx.batch_execute(&format!(
            "alter table {s}.{table} drop constraint if exists {constraint}"
        ))
        .unwrap();
    }
    let deleted = tx.execute(
        &format!("delete from {s}.tenant_governance where tenant_id='tenant-b'"),
        &[],
    );
    assert_eq!(
        deleted.as_ref().copied().ok(),
        Some(1),
        "delete tenant governance failed; SQLSTATE={:?}",
        deleted
            .as_ref()
            .err()
            .and_then(|error| error.code().map(|code| code.code()))
    );
    let platform_actor = Uuid::now_v7();
    let account_insert = tx.execute(
        &format!("insert into {s}.accounts(id,registration_tenant_id,account_kind,email,password_hash,status,created_at_epoch,credentials_version) values($1,'0','platform_only','platform-admin@example.test','fixture','active',$2,1)"),
        &[&platform_actor, &(NOW as i64)],
    );
    assert!(
        account_insert.is_ok(),
        "insert platform test account failed; SQLSTATE={:?}",
        account_insert
            .as_ref()
            .err()
            .and_then(|error| error.code().map(|code| code.code()))
    );
    tx.execute(
        &format!("insert into {s}.access_memberships(tenant_id,account_id,status,version,joined_at_epoch) values('0',$1,'active',1,$2)"),
        &[&platform_actor, &(NOW as i64)],
    )
    .unwrap();
    tx.execute(
        &format!("insert into {s}.access_role_bindings(id,tenant_id,business_id,account_id,role_id,scope_kind,resource_type,created_at_epoch,created_by) select $1,'0','idp',$2,r.id,'type','idp.platform',$3,$2 from {s}.access_roles r where r.tenant_id='0' and r.business_id='idp' and r.kind='system_admin' and r.status='active' limit 1"),
        &[&Uuid::now_v7(), &platform_actor, &(NOW as i64)],
    )
    .unwrap();
    let platform_session = Uuid::now_v7();
    tx.execute(
        &format!("insert into {s}.auth_sessions(purpose,tenant_id,id,account_id,client_id,status,created_at_epoch,expires_at_epoch,refresh_token_version,authenticated_at_epoch) values('management','0',$1,$2,'governance-test','active',$3,$4,1,$3)"),
        &[&platform_session, &platform_actor, &(NOW as i64), &((NOW + 5000) as i64)],
    )
    .unwrap();
    tx.commit().unwrap();

    let service = CoreAccessAdminService::new(
        TenancyMode::Enabled,
        PermissionCatalog::new(vec![]).unwrap(),
        store,
        FixedClock,
        UuidIds,
    );
    let write = service.execute(
        AccessAdminContext {
            actor: AccessActor {
                tenant_id: "0".into(),
                subject_id: platform_actor.to_string(),
                session_id: platform_session.to_string(),
            },
            authentication_source: "platform_admin".into(),
            request_id: Uuid::now_v7().to_string(),
        },
        AccessAdminCommand {
            tenant_id: "tenant-b".into(),
            mutation: AccessAdminMutation::SetMemberStatus {
                subject_id: fixture.actor.to_string(),
                status: MembershipStatus::Suspended,
                expected_version: 1,
            },
        },
    );
    assert!(write.is_err());
    let member_status: String = client
        .query_one(
            &format!("select status from {s}.access_memberships where tenant_id='tenant-b' and account_id=$1"),
            &[&fixture.actor],
        )
        .unwrap()
        .get(0);
    assert_eq!(member_status, "active");

    let result = service.tenant_governance_summary(
        AccessAdminContext {
            actor: AccessActor {
                tenant_id: "tenant-b".into(),
                subject_id: fixture.actor.to_string(),
                session_id: fixture.session.to_string(),
            },
            authentication_source: "chooser".into(),
            request_id: Uuid::now_v7().to_string(),
        },
        "tenant-b".into(),
    );
    assert!(result.is_err());
}

#[derive(Default)]
struct AllowOneTenantCreation(AtomicU64);
impl PersonalTenantCreationBudget for AllowOneTenantCreation {
    fn admit(&self, _: &PersonalActor, _: SystemTime) -> Result<(), AccessError> {
        if self.0.fetch_add(1, Ordering::Relaxed) == 0 {
            Ok(())
        } else {
            Err(AccessError::Conflict("personal_tenant_creation_quota"))
        }
    }
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn personal_tenant_creation_and_voluntary_leave_preserve_owner_and_tombstone_rules() {
    let fixture = Fixture::new();
    let catalog = PermissionCatalog::new(vec![]).unwrap();
    let store = PostgresAccessStore::new(fixture.adapter.clone(), TenancyMode::Enabled).unwrap();
    let service = CorePersonalTenantOnboardingService::new(
        TenancyMode::Enabled,
        catalog,
        store,
        FixedClock,
        UuidIds,
        AllowOneTenantCreation::default(),
    );
    let actor = PersonalActor {
        account_id: fixture.actor.to_string(),
        session_id: fixture.personal_session.to_string(),
        entry_id: "personal".into(),
    };
    let request = Uuid::now_v7().to_string();
    let barrier = std::sync::Barrier::new(2);
    let (first, second) = std::thread::scope(|scope| {
        let other = scope.spawn(|| {
            barrier.wait();
            service.create_tenant(&actor, "  Self service tenant ".into(), request.clone())
        });
        barrier.wait();
        let first = service
            .create_tenant(&actor, "Self service tenant".into(), request.clone())
            .unwrap();
        (first, other.join().unwrap().unwrap())
    });
    assert_ne!(first.replayed, second.replayed);
    assert_eq!(first.tenant, second.tenant);
    assert_eq!(first.audit_id, second.audit_id);
    let created = first;
    assert_eq!(
        service.create_tenant(&actor, "Another tenant".into(), request.clone()),
        Err(AccessError::Conflict("governance.request_conflict"))
    );
    assert_eq!(
        created.governance.owner_subject_id.as_deref(),
        Some(actor.account_id.as_str())
    );
    assert_eq!(created.membership.status, MembershipStatus::Active);
    assert_eq!(created.tenant.tenant.allow_registration, false);
    assert_eq!(
        service.leave_tenant(&actor, created.tenant.tenant.id.clone()),
        Err(AccessError::Conflict("tenant_owner_transfer_required"))
    );

    let guest = Uuid::now_v7();
    let guest_session = Uuid::now_v7();
    let s = fixture.schema();
    let mut client = fixture.adapter.connect().unwrap();
    let mut tx = client.transaction().unwrap();
    tx.execute(&format!("insert into {s}.accounts(id,registration_tenant_id,account_kind,email,password_hash,status,created_at_epoch,credentials_version,email_verified_at_epoch,email_verification_source) values($1,null,'personal','guest@example.test','fixture','active',$2,1,$2,'test')"), &[&guest,&(NOW as i64)]).unwrap();
    tx.execute(&format!("insert into {s}.access_memberships(tenant_id,account_id,status,version,joined_at_epoch) values($1,$2,'active',1,$3)"), &[&created.tenant.tenant.id,&guest,&(NOW as i64)]).unwrap();
    tx.execute(&format!("insert into {s}.personal_sessions(id,account_id,entry_id,token_key_id,token_digest,credentials_version,created_at_epoch,expires_at_epoch) values($1,$2,'personal','fixture-key',$3,1,$4,$5)"), &[&guest_session,&guest,&vec![0x52u8;32],&(NOW as i64),&((NOW+5000) as i64)]).unwrap();
    tx.commit().unwrap();
    let guest_actor = PersonalActor {
        account_id: guest.to_string(),
        session_id: guest_session.to_string(),
        entry_id: "personal".into(),
    };
    assert_eq!(
        service.leave_tenant(&guest_actor, created.tenant.tenant.id.clone()),
        Err(AccessError::NotFound("tenant"))
    );
    fixture
        .adapter
        .connect()
        .unwrap()
        .execute(
            &format!(
                "update {s}.tenant_registration_policies
        set member_self_service=true where tenant_id=$1"
            ),
            &[&created.tenant.tenant.id],
        )
        .unwrap();
    service
        .leave_tenant(&guest_actor, created.tenant.tenant.id.clone())
        .unwrap();
    assert_eq!(
        service.leave_tenant(&guest_actor, created.tenant.tenant.id.clone()),
        Err(AccessError::NotFound("tenant"))
    );
    let row = fixture.adapter.connect().unwrap().query_one(&format!("select status,voluntary_leave from {s}.access_memberships where tenant_id=$1 and account_id=$2"), &[&created.tenant.tenant.id,&guest]).unwrap();
    assert_eq!(row.get::<_, &str>(0), "removed");
    assert!(row.get::<_, bool>(1));
    let bindings: i64 = fixture
        .adapter
        .connect()
        .unwrap()
        .query_one(
            &format!(
                "select count(*) from {s}.access_role_bindings where tenant_id=$1 and account_id=$2"
            ),
            &[&created.tenant.tenant.id, &guest],
        )
        .unwrap()
        .get(0);
    assert_eq!(bindings, 0);
    client
        .execute(
            &format!("update {s}.access_tenants set status='archived' where id=$1"),
            &[&created.tenant.tenant.id],
        )
        .unwrap();
    assert_eq!(
        service.create_tenant(&actor, "Self service tenant".into(), request),
        Err(AccessError::Forbidden)
    );
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn account_authentication_freeze_advances_generation_and_never_restores_retired_sessions() {
    let fixture = Fixture::new();
    let store = PostgresAccessStore::new(fixture.adapter.clone(), TenancyMode::Enabled).unwrap();
    let account = fixture.actor.to_string();
    let actor = AccessActor {
        tenant_id: "tenant-b".into(),
        subject_id: account.clone(),
        session_id: fixture.session.to_string(),
    };
    let refresh = Uuid::now_v7();
    fixture.adapter.connect().unwrap().execute(
        &format!("insert into {}.refresh_tokens(tenant_id,id,session_id,token_digest,token_version,issued_at_epoch,expires_at_epoch) values('tenant-b',$1,$2,$3,1,$4,$5)", fixture.schema()),
        &[&refresh, &fixture.session, &vec![0x77u8; 32], &(NOW as i64), &((NOW + 5000) as i64)],
    ).unwrap();
    let scope = AccessWriteScope {
        mode: TenancyMode::Enabled,
        exclusive_state: true,
        tenant_ids: vec!["0".into()],
        subject_ids: vec![account.clone()],
    };
    let frozen_version = store
        .admin_transaction(|tx| {
            tx.lock_scope(&scope)?;
            let now = UNIX_EPOCH + Duration::from_secs(NOW);
            assert!(tx.actor_is_active(&actor, now)?);
            assert!(tx.actor_is_recently_authenticated(
                &actor,
                UNIX_EPOCH + Duration::from_secs(NOW + 299),
                300,
            )?);
            assert!(!tx.actor_is_recently_authenticated(
                &actor,
                UNIX_EPOCH + Duration::from_secs(NOW + 301),
                300,
            )?);
            let before = tx.account_authentication_state(&account)?.unwrap();
            assert_eq!((before.frozen, before.credentials_version), (false, 1));
            tx.set_account_authentication_frozen(
                &account,
                1,
                true,
                UNIX_EPOCH + Duration::from_secs(NOW),
            )
            .map_err(AccessError::from)
        })
        .unwrap();
    assert_eq!(frozen_version, 2);
    let s = fixture.schema();
    let mut client = fixture.adapter.connect().unwrap();
    let row = client.query_one(
        &format!("select a.authentication_frozen,a.credentials_version,p.revoked_at_epoch is not null,x.status,r.revoked_at_epoch is not null from {s}.accounts a join {s}.personal_sessions p on p.account_id=a.id join {s}.auth_sessions x on x.account_id=a.id join {s}.refresh_tokens r on r.session_id=x.id where a.id=$1 and p.id=$2 and x.id=$3 and r.id=$4"),
        &[&fixture.actor, &fixture.personal_session, &fixture.session, &refresh],
    ).unwrap();
    assert!(row.get::<_, bool>(0));
    assert_eq!(row.get::<_, i64>(1), 2);
    assert!(row.get::<_, bool>(2));
    assert_eq!(row.get::<_, &str>(3), "revoked");
    assert!(row.get::<_, bool>(4));

    let unfrozen_version = store
        .admin_transaction(|tx| {
            tx.lock_scope(&scope)?;
            tx.set_account_authentication_frozen(
                &account,
                2,
                false,
                UNIX_EPOCH + Duration::from_secs(NOW + 1),
            )
            .map_err(AccessError::from)
        })
        .unwrap();
    assert_eq!(unfrozen_version, 3);
    let row = client.query_one(
        &format!("select a.authentication_frozen,a.credentials_version,p.revoked_at_epoch is not null,x.status,r.revoked_at_epoch is not null from {s}.accounts a join {s}.personal_sessions p on p.account_id=a.id join {s}.auth_sessions x on x.account_id=a.id join {s}.refresh_tokens r on r.session_id=x.id where a.id=$1 and p.id=$2 and x.id=$3 and r.id=$4"),
        &[&fixture.actor, &fixture.personal_session, &fixture.session, &refresh],
    ).unwrap();
    assert!(!row.get::<_, bool>(0));
    assert_eq!(row.get::<_, i64>(1), 3);
    assert!(row.get::<_, bool>(2));
    assert_eq!(row.get::<_, &str>(3), "revoked");
    assert!(row.get::<_, bool>(4));
}

fn context(tenant: &str, account: Uuid, session: Uuid) -> AccessAdminContext {
    AccessAdminContext {
        actor: AccessActor {
            tenant_id: tenant.into(),
            subject_id: account.to_string(),
            session_id: session.to_string(),
        },
        authentication_source: "password".into(),
        request_id: Uuid::now_v7().to_string(),
    }
}

fn service(fixture: &Fixture) -> CoreAccessAdminService<PostgresAccessStore, FixedClock, UuidIds> {
    CoreAccessAdminService::new(
        TenancyMode::Enabled,
        PermissionCatalog::new(vec![]).unwrap(),
        PostgresAccessStore::new(fixture.adapter.clone(), TenancyMode::Enabled).unwrap(),
        FixedClock,
        UuidIds,
    )
}

fn mark_legacy_unclaimed(fixture: &Fixture, tenant_status: &str, remove_members: bool) {
    let s = fixture.schema();
    let mut c = fixture.adapter.connect().unwrap();
    let mut tx = c.transaction().unwrap();
    tx.batch_execute(&format!(
        "alter table {s}.tenant_governance disable trigger governance_identity_guard"
    ))
    .unwrap();
    tx.execute(&format!("update {s}.tenant_governance set state='legacy_unclaimed',owner_account_id=null where tenant_id='tenant-b'"),&[]).unwrap();
    tx.execute(
        &format!("update {s}.access_tenants set status=$1 where id='tenant-b'"),
        &[&tenant_status],
    )
    .unwrap();
    if remove_members {
        tx.execute(&format!("update {s}.access_memberships set status='removed',removed_at_epoch=$1 where tenant_id='tenant-b'"),&[&(NOW as i64)]).unwrap();
    }
    tx.batch_execute(&format!(
        "alter table {s}.tenant_governance enable trigger governance_identity_guard"
    ))
    .unwrap();
    tx.commit().unwrap();
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn concurrent_legacy_owner_claim_is_exactly_once_in_postgres() {
    let fixture = Fixture::new();
    mark_legacy_unclaimed(&fixture, "active", false);
    let barrier = std::sync::Barrier::new(2);
    let a = fixture.actor;
    let b = fixture.owner_b;
    let sa = fixture.session;
    let sb = fixture.owner_b_session;
    let results = std::thread::scope(|scope| {
        let one = scope.spawn(|| {
            barrier.wait();
            service(&fixture).execute(
                context("tenant-b", a, sa),
                AccessAdminCommand {
                    tenant_id: "tenant-b".into(),
                    mutation: AccessAdminMutation::ClaimTenantOwner {
                        subject_id: a.to_string(),
                        expected_version: 1,
                        request_id: Uuid::now_v7().to_string(),
                    },
                },
            )
        });
        let two = scope.spawn(|| {
            barrier.wait();
            service(&fixture).execute(
                context("tenant-b", b, sb),
                AccessAdminCommand {
                    tenant_id: "tenant-b".into(),
                    mutation: AccessAdminMutation::ClaimTenantOwner {
                        subject_id: b.to_string(),
                        expected_version: 1,
                        request_id: Uuid::now_v7().to_string(),
                    },
                },
            )
        });
        (one.join().unwrap(), two.join().unwrap())
    });
    assert_eq!(
        usize::from(results.0.is_ok()) + usize::from(results.1.is_ok()),
        1
    );
    assert!(results.0.is_err() || results.1.is_err());
    let s = fixture.schema();
    let row=fixture.adapter.connect().unwrap().query_one(&format!("select state,owner_account_id,version from {s}.tenant_governance where tenant_id='tenant-b'"),&[]).unwrap();
    assert_eq!(row.get::<_, String>(0), "owned");
    assert!(row.get::<_, Option<Uuid>>(1).is_some());
    assert_eq!(row.get::<_, i64>(2), 2);
    assert_eq!(fixture.adapter.connect().unwrap().query_one(&format!("select count(*) from {s}.access_audit_events where target_domain='tenant-b' and operation='tenant.owner.claim'"),&[]).unwrap().get::<_,i64>(0),1);
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn concurrent_owner_transfer_has_one_winner_and_revokes_old_owner() {
    let fixture = Fixture::new();
    let barrier = std::sync::Barrier::new(2);
    let old_owner = fixture.owner_b;
    let target = fixture.actor;
    let session = fixture.owner_b_session;
    let results = std::thread::scope(|scope| {
        let one = scope.spawn(|| {
            barrier.wait();
            service(&fixture).execute(
                context("tenant-b", old_owner, session),
                AccessAdminCommand {
                    tenant_id: "tenant-b".into(),
                    mutation: AccessAdminMutation::TransferTenantOwner {
                        subject_id: target.to_string(),
                        expected_version: 1,
                        request_id: Uuid::now_v7().to_string(),
                    },
                },
            )
        });
        let two = scope.spawn(|| {
            barrier.wait();
            service(&fixture).execute(
                context("tenant-b", old_owner, session),
                AccessAdminCommand {
                    tenant_id: "tenant-b".into(),
                    mutation: AccessAdminMutation::TransferTenantOwner {
                        subject_id: target.to_string(),
                        expected_version: 1,
                        request_id: Uuid::now_v7().to_string(),
                    },
                },
            )
        });
        (one.join().unwrap(), two.join().unwrap())
    });
    assert_eq!(
        usize::from(results.0.is_ok()) + usize::from(results.1.is_ok()),
        1
    );
    let s = fixture.schema();
    let row=fixture.adapter.connect().unwrap().query_one(&format!("select owner_account_id,version from {s}.tenant_governance where tenant_id='tenant-b'"),&[]).unwrap();
    assert_eq!(row.get::<_, Uuid>(0), target);
    assert_eq!(row.get::<_, i64>(1), 2);
    let binding=fixture.adapter.connect().unwrap().query_opt(&format!("select 1 from {s}.access_role_bindings where tenant_id='tenant-b' and account_id=$1"),&[&old_owner]).unwrap();
    assert!(binding.is_none());
    assert_eq!(fixture.adapter.connect().unwrap().query_one(&format!("select count(*) from {s}.access_audit_events where target_domain='tenant-b' and operation='tenant.owner.transfer'"),&[]).unwrap().get::<_,i64>(0),1);
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn platform_recovers_archived_ownerless_tenant_without_existing_members() {
    let fixture = Fixture::new();
    mark_legacy_unclaimed(&fixture, "archived", true);
    let service = service(&fixture);
    let result = service
        .execute(
            context("0", fixture.platform_actor, fixture.platform_session),
            AccessAdminCommand {
                tenant_id: "tenant-b".into(),
                mutation: AccessAdminMutation::RecoverTenantOwner {
                    subject_id: fixture.recovery_target.to_string(),
                    expected_version: 1,
                    request_id: Uuid::now_v7().to_string(),
                    reason: "restore tenant governance after owner loss".into(),
                    prepare_membership: true,
                },
            },
        )
        .unwrap();
    assert_eq!(result.operation, "tenant.owner.recover");
    let s = fixture.schema();
    let mut c = fixture.adapter.connect().unwrap();
    let row=c.query_one(&format!("select g.state,g.owner_account_id,g.version,t.status from {s}.tenant_governance g join {s}.access_tenants t on t.id=g.tenant_id where g.tenant_id='tenant-b'"),&[]).unwrap();
    assert_eq!(row.get::<_, String>(0), "owned");
    assert_eq!(row.get::<_, Uuid>(1), fixture.recovery_target);
    assert_eq!(row.get::<_, i64>(2), 2);
    assert_eq!(row.get::<_, String>(3), "archived");
    let member=c.query_one(&format!("select status,version from {s}.access_memberships where tenant_id='tenant-b' and account_id=$1"),&[&fixture.recovery_target]).unwrap();
    assert_eq!(member.get::<_, String>(0), "active");
    assert_eq!(member.get::<_, i64>(1), 1);
    assert!(c.query_opt(&format!("select 1 from {s}.access_role_bindings where tenant_id='tenant-b' and account_id=$1 and scope_kind='type' and resource_type='idp.tenant'"),&[&fixture.recovery_target]).unwrap().is_some());
    let audit_json: String = c.query_one(&format!("select change_json::text from {s}.access_audit_events where target_domain='tenant-b' and operation='tenant.owner.recover'"),&[]).unwrap().get(0);
    let audit: serde_json::Value = serde_json::from_str(&audit_json).unwrap();
    assert_eq!(
        audit["reason"],
        "restore tenant governance after owner loss"
    );
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn platform_owner_recovery_prepare_rejects_existing_eligible_members() {
    let fixture = Fixture::new();
    mark_legacy_unclaimed(&fixture, "archived", false);
    let result = service(&fixture).execute(
        context("0", fixture.platform_actor, fixture.platform_session),
        AccessAdminCommand {
            tenant_id: "tenant-b".into(),
            mutation: AccessAdminMutation::RecoverTenantOwner {
                subject_id: fixture.recovery_target.to_string(),
                expected_version: 1,
                request_id: Uuid::now_v7().to_string(),
                reason: "recover without adding a member when eligible members exist".into(),
                prepare_membership: true,
            },
        },
    );
    assert!(result.is_err());
    let s = fixture.schema();
    let mut c = fixture.adapter.connect().unwrap();
    assert!(c
        .query_opt(
            &format!(
                "select 1 from {s}.access_memberships where tenant_id='tenant-b' and account_id=$1"
            ),
            &[&fixture.recovery_target]
        )
        .unwrap()
        .is_none());
    assert_eq!(
        c.query_one(
            &format!("select state from {s}.tenant_governance where tenant_id='tenant-b'"),
            &[]
        )
        .unwrap()
        .get::<_, String>(0),
        "legacy_unclaimed"
    );
}
