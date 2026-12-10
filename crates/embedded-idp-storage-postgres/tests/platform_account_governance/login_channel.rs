use super::{catalog, Schema};
use embedded_idp_core::{
    access::*, Account, AccountStatus, Clock, OidcLoginChannel, OidcLoginProfile, UuidV7IdGenerator,
};
use embedded_idp_storage_postgres::PostgresAccessStore;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Copy, Clone)]
struct TestClock;
impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(10)
    }
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn login_channel_platform_approval_and_tenant_narrowing_are_versioned_and_audited() {
    let fixture = Schema::new();
    let db = &fixture.0;
    let mode = TenancyMode::Enabled;
    db.initialize_access_schema_v4(mode, &catalog()).unwrap();
    let platform = Uuid::now_v7();
    CoreAccessBootstrapService::new(mode, db.clone(), TestClock, UuidV7IdGenerator)
        .initialize(
            Account {
                id: platform.to_string(),
                email: "platform@example.test".into(),
                display_name: None,
                password_hash: "fixture".into(),
                status: AccountStatus::Active,
                created_at: TestClock.now(),
            },
            "channel-test".into(),
        )
        .unwrap();
    let s = db.schema_name();
    let owner = Uuid::now_v7();
    let platform_session = Uuid::now_v7();
    let owner_session = Uuid::now_v7();
    let mut cx = db.connect().unwrap();
    cx.batch_execute(&format!(r#"insert into {s}.accounts(id,email,status,password_hash,created_at_epoch)
        values('{owner}','owner@example.test','active','fixture',1);
        insert into {s}.oidc_clients(client_id,client_name,redirect_uris_json,client_type,pkce_required,created_at_epoch)
        values ('reports','Reports','["https://reports.test/cb","https://reports.test/alt"]','profile_public',true,1);
        insert into {s}.auth_sessions(purpose,tenant_id,id,account_id,client_id,status,created_at_epoch,expires_at_epoch,refresh_token_version,authenticated_at_epoch)
        values ('management','0','{platform_session}','{platform}','reports','active',1,100,1,1)"#)).unwrap();
    let ctx = |tenant: &str, account: Uuid, session: Uuid| AccessAdminContext {
        actor: AccessActor {
            tenant_id: tenant.into(),
            subject_id: account.to_string(),
            session_id: session.to_string(),
        },
        authentication_source: "channel-test".into(),
        request_id: Uuid::now_v7().to_string(),
    };
    let platform_ctx = || ctx("0", platform, platform_session);
    let tenant_ctx = || ctx("reports-tenant", owner, owner_session);
    let admin = CoreAccessAdminService::new(
        mode,
        catalog(),
        PostgresAccessStore::new(db.clone(), mode).unwrap(),
        TestClock,
        UuidV7IdGenerator,
    );
    admin
        .execute(
            platform_ctx(),
            AccessAdminCommand {
                tenant_id: "reports-tenant".into(),
                mutation: AccessAdminMutation::CreateTenant {
                    name: "Reports".into(),
                    allow_registration: false,
                    administrator_subject_id: owner.to_string(),
                },
            },
        )
        .unwrap();
    cx.execute(&format!("insert into {s}.auth_sessions(purpose,tenant_id,id,account_id,client_id,status,created_at_epoch,expires_at_epoch,refresh_token_version,authenticated_at_epoch)
        values ('management','reports-tenant',$1,$2,'reports','active',1,100,1,1)"),&[&owner_session,&owner]).unwrap();
    let approved = vec![
        "https://reports.test/cb".to_owned(),
        "https://reports.test/alt".to_owned(),
    ];
    let p = OidcLoginProfile {
        tenant_id: "reports-tenant".into(),
        client_id: "reports".into(),
        login_entry: "reports".into(),
        issuer: "https://idp.example.test".into(),
        channel: OidcLoginChannel::WebSpa,
        application_identity: None,
        approved_redirect_uris: approved.clone(),
        approved_browser_origins: vec!["https://reports.test".into()],
        redirect_uris: approved.clone(),
        browser_origins: vec!["https://reports.test".into()],
        enabled: true,
        version: 1,
    };
    assert!(admin.approve_profile(tenant_ctx(), p.clone(), 0).is_err());
    assert!(admin
        .platform_profile(tenant_ctx(), "reports".into())
        .is_err());
    assert_eq!(
        admin
            .platform_profile(platform_ctx(), "reports".into())
            .unwrap(),
        None
    );
    let registered = admin.approve_profile(platform_ctx(), p.clone(), 0).unwrap();
    assert_eq!(registered.version, 1);
    assert_eq!(
        admin
            .platform_profile(platform_ctx(), "reports".into())
            .unwrap()
            .as_ref(),
        Some(&registered)
    );
    assert!(admin.approve_profile(platform_ctx(), p, 0).is_err());
    assert_eq!(
        admin
            .tenant_profile(tenant_ctx(), "reports".into())
            .unwrap(),
        registered
    );
    let settings = |uri: &str, v| DelegatedLoginSettings {
        enabled: true,
        expected_version: v,
        redirect_uris: vec![uri.into()],
        browser_origins: vec!["https://reports.test".into()],
    };
    assert!(admin
        .narrow_profile(
            tenant_ctx(),
            "reports".into(),
            settings("https://other.test/cb", 1)
        )
        .is_err());
    assert_eq!(
        admin
            .narrow_profile(tenant_ctx(), "reports".into(), settings(&approved[0], 1))
            .unwrap()
            .version,
        2
    );
    assert!(admin
        .narrow_profile(tenant_ctx(), "reports".into(), settings(&approved[1], 1))
        .is_err());
    let count: i64 = cx
        .query_one(
            &format!("select count(*) from {s}.oidc_login_profile_events"),
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(count, 2);
}
