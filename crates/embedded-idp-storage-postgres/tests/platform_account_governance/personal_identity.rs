use super::{catalog, Schema};
use embedded_idp_core::{
    access::{
        AccessAdminStore, AccessAdminTransaction, AccessPageRequest, AdminAuditFilter,
        CoreAccessBootstrapService, CorePersonalAccountService, CorePersonalEmailOutboxService,
        CorePersonalTenantOnboardingService, PersonalAccountError, PersonalAccountService,
        PersonalAccountStore, PersonalEmailOutboxService, PersonalMailOutcome, PersonalMailPurpose,
        PersonalRegistrationCommand, PersonalTenantCreationBudget, PersonalTenantOnboardingService,
        RecoveryStartStore, RecoveryStartTransaction, TenancyMode,
    },
    Account, AccountStatus, AuthConfig, Clock, SecretString, UuidV7IdGenerator,
};
use embedded_idp_security::{AccountSecurityKeySet, RingAccountSecurityCrypto};
use embedded_idp_storage_postgres::PostgresAccessStore;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub(super) struct AllowTenantCreation;
impl PersonalTenantCreationBudget for AllowTenantCreation {
    fn admit(
        &self,
        _actor: &embedded_idp_core::access::PersonalActor,
        _now: SystemTime,
    ) -> Result<(), embedded_idp_core::access::AccessError> {
        Ok(())
    }
}

#[derive(Copy, Clone)]
struct TestClock;
impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(100)
    }
}

fn personal_auth() -> AuthConfig {
    AuthConfig {
        allow_local_registration: true,
        access_token_ttl_secs: 300,
        refresh_token_ttl_secs: 3_600,
        session_ttl_secs: 86_400,
        verification_code_ttl_secs: 900,
        password_min_length: 12,
        password_max_length: 128,
    }
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn personal_account_has_no_origin_or_domain_zero_membership_and_uses_account_session() {
    let fixture = Schema::new();
    let db = &fixture.0;
    let mode = TenancyMode::Enabled;
    db.initialize_access_schema_v4(mode, &catalog()).unwrap();
    let bootstrap_id = Uuid::now_v7();
    CoreAccessBootstrapService::new(mode, db.clone(), TestClock, UuidV7IdGenerator)
        .initialize(
            Account {
                id: bootstrap_id.to_string(),
                email: "platform@example.test".into(),
                display_name: None,
                password_hash: "fixture".into(),
                status: AccountStatus::Active,
                created_at: TestClock.now(),
            },
            "personal-test-bootstrap".into(),
        )
        .unwrap();

    let store = PostgresAccessStore::new(db.clone(), mode).unwrap();
    let created_at = UNIX_EPOCH + Duration::from_secs(100);
    let previous_keys =
        AccountSecurityKeySet::new("test-key".into(), [2; 32], [3; 32], [4; 32], [5; 32]);
    let crypto = RingAccountSecurityCrypto::new(
        "personal-test".into(),
        [1; 32],
        previous_keys.clone(),
        None,
    )
    .unwrap();
    let rotated_crypto = RingAccountSecurityCrypto::new(
        "personal-test".into(),
        [1; 32],
        AccountSecurityKeySet::new("next-key".into(), [12; 32], [13; 32], [14; 32], [15; 32]),
        Some(previous_keys),
    )
    .unwrap();
    let auth = personal_auth();
    let service = CorePersonalAccountService::new(
        mode,
        store.clone(),
        TestClock,
        crypto.clone(),
        UuidV7IdGenerator,
        auth.clone(),
    )
    .unwrap();
    service
        .register(PersonalRegistrationCommand {
            email: "new@example.test".into(),
            password: SecretString::new("StrongPassword123!"),
            display_name: Some("New member".into()),
        })
        .unwrap();
    assert!(service
        .login("new@example.test", SecretString::new("StrongPassword123!"))
        .is_err());
    let outbox: CorePersonalEmailOutboxService<_, _, _, _> = CorePersonalEmailOutboxService::new(
        store.clone(),
        TestClock,
        rotated_crypto.clone(),
        UuidV7IdGenerator,
    );
    let claim_result = outbox.claim();
    if claim_result.is_err() {
        let outbox_state: String = db.connect().unwrap().query_one(
            &format!("select state from {}.personal_email_outbox order by created_at_epoch desc limit 1", db.schema_name()),
            &[],
        ).unwrap().get(0);
        assert!(
            claim_result.is_ok(),
            "personal email claim failed with outbox state={outbox_state}"
        );
    }
    let claim = claim_result.unwrap().unwrap();
    assert_eq!(claim.purpose, PersonalMailPurpose::RegistrationVerification);
    let challenge_id = claim.challenge_id;
    let code = claim.code.clone();
    assert!(outbox.finish(claim, PersonalMailOutcome::Accepted).unwrap());
    let rotated_service = CorePersonalAccountService::new(
        mode,
        store.clone(),
        TestClock,
        rotated_crypto,
        UuidV7IdGenerator,
        auth.clone(),
    )
    .unwrap();
    rotated_service
        .verify_email("new@example.test", challenge_id, code.expose_secret())
        .unwrap();
    let cookie = service
        .login("new@example.test", SecretString::new("StrongPassword123!"))
        .unwrap();
    let (actor, profile) = rotated_service.authenticate(&cookie).unwrap();
    let forged_cookie = SecretString::new(format!(
        "{}.{}",
        cookie.expose_secret().split_once('.').unwrap().0,
        "A".repeat(43)
    ));
    assert!(rotated_service.authenticate(&forged_cookie).is_err());
    assert!(rotated_service.logout(&forged_cookie).is_err());
    assert!(rotated_service.authenticate(&cookie).is_ok());
    let account_id = Uuid::parse_str(&profile.account_id).unwrap();
    let s = db.schema_name();
    let mut conn = db.connect().unwrap();
    let row = conn.query_one(&format!("select registration_tenant_id,account_kind,(select count(*) from {s}.access_memberships where account_id=$1) from {s}.accounts where id=$1"), &[&account_id]).unwrap();
    assert_eq!(row.get::<_, Option<String>>(0), None);
    assert_eq!(row.get::<_, String>(1), "personal");
    assert_eq!(row.get::<_, i64>(2), 0);

    assert_eq!(profile.account_id, account_id.to_string());
    assert_eq!(actor.entry_id, "personal");
    assert!(store
        .list_personal_tenants(
            &actor,
            &AccessPageRequest::default(),
            created_at + Duration::from_secs(2)
        )
        .unwrap()
        .is_empty());
    let onboarding = CorePersonalTenantOnboardingService::new(
        mode,
        catalog(),
        store.clone(),
        TestClock,
        UuidV7IdGenerator,
        AllowTenantCreation,
    );
    let created = onboarding
        .create_tenant(&actor, "Personal tenant".into(), Uuid::now_v7().to_string())
        .unwrap();
    store
        .admin_transaction(|tx| {
            let tenant = &created.tenant.tenant.id;
            let events = tx.admin_audit_events(
                tenant,
                &AdminAuditFilter::default(),
                &AccessPageRequest::default(),
            )?;
            let [event] = events.as_slice() else {
                panic!("expected one tenant creation audit event")
            };
            assert_eq!(event.id, created.audit_id);
            assert_eq!(event.actor_id, account_id.to_string());
            assert_eq!(event.actor_domain, None);
            assert_eq!(event.authentication_source, "personal_session");
            let detail = tx.admin_audit_event(tenant, &event.id)?.unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&detail.change_json).unwrap(),
                serde_json::json!({"kind":"tenant.create","outcome":"created"})
            );
            assert!(tx.admin_audit_event("0", &event.id)?.is_none());
            Ok(())
        })
        .unwrap();
    let summaries = service
        .list_tenants(&actor, AccessPageRequest::default())
        .unwrap();
    assert_eq!(summaries.len(), 1);
    assert!(!summaries[0].can_set_username);
    assert!(!summaries[0].can_leave);
    conn.execute(
        &format!("update {s}.tenant_registration_policies set username_mode='optional' where tenant_id=$1"),
        &[&created.tenant.tenant.id],
    )
    .unwrap();
    assert!(
        service
            .list_tenants(&actor, AccessPageRequest::default())
            .unwrap()[0]
            .can_set_username
    );
    conn.execute(
        &format!("insert into {s}.tenant_member_aliases(tenant_id,normalized_username,account_id,active) values($1,'owner',$2,true)"),
        &[&created.tenant.tenant.id, &account_id],
    )
    .unwrap();
    assert!(
        !service
            .list_tenants(&actor, AccessPageRequest::default())
            .unwrap()[0]
            .can_set_username
    );
    rotated_service.logout(&cookie).unwrap();
    assert!(rotated_service.authenticate(&cookie).is_err());
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn migrated_personal_account_reverifies_after_original_password() {
    let fixture = Schema::new();
    let db = &fixture.0;
    let mode = TenancyMode::Enabled;
    db.initialize_access_schema_with_device_pqc(mode, &catalog())
        .unwrap();
    let schema = db.schema_name();
    let mut conn = db.connect().unwrap();
    let account = Uuid::now_v7();
    let email = "legacy-personal@example.test";
    let password = "LegacyPassword123!";
    // Argon2id hash of the synthetic test password above.
    let hash = "$argon2id$v=19$m=19456,t=2,p=1$bGVnYWN5LXRlc3Qtc2FsdA$v/tfirkb+TrBpsxVTU4BtiynFoTxEOrk00MD0K+0RT0";
    let mut tx = conn.transaction().unwrap();
    tx.execute(
        &format!(
            "insert into {schema}.access_tenants(id,kind,name,status,created_at_epoch)
        values('legacy','tenant','Legacy','active',1),('other','tenant','Other','active',1)"
        ),
        &[],
    )
    .unwrap();
    tx.execute(&format!("insert into {schema}.accounts(id,registration_tenant_id,email,password_hash,status,created_at_epoch)
        values($1,'legacy',$2,$3,'active',1)"), &[&account,&email,&hash]).unwrap();
    tx.execute(
        &format!(
            "insert into {schema}.access_memberships(tenant_id,account_id,status,joined_at_epoch)
        values('legacy',$1,'active',1),('other',$1,'active',1)"
        ),
        &[&account],
    )
    .unwrap();
    tx.commit().unwrap();
    db.upgrade_access_schema_v4(mode).unwrap();
    conn.execute(
        &format!("update {schema}.access_state set bootstrap_completed_at_epoch=1 where singleton"),
        &[],
    )
    .unwrap();
    let foundation = db.plan_security_foundation(mode, "personal-test").unwrap();
    db.apply_security_foundation(&foundation).unwrap();
    let runtime = db.plan_security_runtime(mode, "personal-test").unwrap();
    db.apply_security_runtime(&runtime).unwrap();
    let store = PostgresAccessStore::new(db.clone(), mode).unwrap();
    let recovery_eligible = || {
        store
            .recovery_start_transaction(mode, "personal-test", |tx| {
                let account = tx.lock_start_context(email, &[0; 32])?.account.unwrap();
                assert!(account.has_active_membership);
                Ok(account.permits_password_recovery())
            })
            .unwrap()
    };
    assert!(!recovery_eligible());
    let crypto = RingAccountSecurityCrypto::new(
        "personal-test".into(),
        [1; 32],
        AccountSecurityKeySet::new("test".into(), [2; 32], [3; 32], [4; 32], [5; 32]),
        None,
    )
    .unwrap();
    let service = CorePersonalAccountService::new(
        mode,
        store.clone(),
        TestClock,
        crypto.clone(),
        UuidV7IdGenerator,
        personal_auth(),
    )
    .unwrap();
    let outbox =
        CorePersonalEmailOutboxService::new(store.clone(), TestClock, crypto, UuidV7IdGenerator);
    assert_eq!(
        service
            .login(email, SecretString::new("wrong-password"))
            .unwrap_err(),
        PersonalAccountError::InvalidCredentials
    );
    service.resend_verification(email).unwrap();
    assert!(outbox.claim().unwrap().is_none());
    assert_eq!(
        service
            .login(email, SecretString::new(password))
            .unwrap_err(),
        PersonalAccountError::VerificationRequired
    );
    let claim = outbox.claim().unwrap().unwrap();
    assert_eq!(claim.purpose, PersonalMailPurpose::EmailReverification);
    assert!(conn
        .query_one(
            &format!(
                "select not exists(select 1 from {schema}.personal_sessions where account_id=$1)"
            ),
            &[&account]
        )
        .unwrap()
        .get::<_, bool>(0));
    conn.execute(
        &format!(
            "update {schema}.accounts set credentials_version=credentials_version+1 where id=$1"
        ),
        &[&account],
    )
    .unwrap();
    assert_eq!(
        service
            .verify_email(email, claim.challenge_id, claim.code.expose_secret())
            .unwrap_err(),
        PersonalAccountError::VerificationInvalid
    );
    outbox.finish(claim, PersonalMailOutcome::Accepted).unwrap();
    assert_eq!(
        service
            .login(email, SecretString::new(password))
            .unwrap_err(),
        PersonalAccountError::VerificationRequired
    );
    let claim = outbox.claim().unwrap().unwrap();
    let verified = service
        .verify_email(email, claim.challenge_id, claim.code.expose_secret())
        .unwrap();
    assert_eq!(verified.account_id, account.to_string());
    assert_eq!(
        service
            .verify_email(email, claim.challenge_id, claim.code.expose_secret())
            .unwrap_err(),
        PersonalAccountError::VerificationInvalid
    );
    let cookie = service.login(email, SecretString::new(password)).unwrap();
    assert_eq!(service.authenticate(&cookie).unwrap().1, verified);
    let source: String = conn
        .query_one(
            &format!("select email_verification_source from {schema}.accounts where id=$1"),
            &[&account],
        )
        .unwrap()
        .get(0);
    assert_eq!(source, "authenticated_reverification");
    assert!(recovery_eligible());
    let mut tx = conn.transaction().unwrap();
    tx.execute(
        &format!(
            "update {schema}.tenant_governance set state='owned',owner_account_id=$1,version=2
                  where tenant_id='legacy'"
        ),
        &[&account],
    )
    .unwrap();
    tx.execute(
        &format!("update {schema}.access_tenants set status='archived' where id='legacy'"),
        &[],
    )
    .unwrap();
    tx.commit().unwrap();
    assert!(!recovery_eligible());
}
