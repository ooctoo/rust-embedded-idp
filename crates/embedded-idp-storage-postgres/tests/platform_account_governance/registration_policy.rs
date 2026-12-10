//! Check out fixture connections per SQL operation; their ten-second deadline
//! includes the time spent waiting for other operations or hashing passwords.
use super::{catalog, personal_identity::AllowTenantCreation, Schema};
use embedded_idp_core::{
    access::*, Account, AccountSecurityCrypto, AccountStatus, AuthConfig, Clock,
    NumericVerificationCodeGenerator, SecretString, SecurityCryptoContext, SecurityEnvelope,
    SecurityEnvelopePurpose, UuidV7IdGenerator,
};
use embedded_idp_security::{AccountSecurityKeySet, RingAccountSecurityCrypto};
use embedded_idp_storage_postgres::PostgresAccessStore;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
#[derive(Clone, Copy)]
struct TestClock;
impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(100)
    }
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn registration_policy_links_challenges_aliases_and_fixed_signup_recheck_in_postgres() {
    let fixture = Schema::new();
    let db = &fixture.0;
    let s = db.schema_name();
    let mode = TenancyMode::Enabled;
    let tenant = "reports";
    db.initialize_access_schema_v4(mode, &catalog()).unwrap();
    let platform = Uuid::now_v7();
    CoreAccessBootstrapService::new(mode, db.clone(), TestClock, UuidV7IdGenerator)
        .initialize(
            Account {
                id: platform.to_string(),
                email: "platform@example.test".into(),
                password_hash: "fixture".into(),
                display_name: None,
                created_at: TestClock.now(),
                status: AccountStatus::Active,
            },
            "policy-fixture".into(),
        )
        .unwrap();
    let owner = Uuid::now_v7();
    let platform_sid = Uuid::now_v7();
    let owner_sid = Uuid::now_v7();
    db.connect().unwrap().batch_execute(&format!("insert into {s}.accounts(id,email,status,password_hash,created_at_epoch) values('{owner}','owner@example.test','active','fixture',1);
        insert into {s}.oidc_clients(client_id,client_name,redirect_uris_json,client_type,pkce_required,created_at_epoch) values ('reports','Reports','[]','public_desktop',true,1);
        insert into {s}.auth_sessions(purpose,tenant_id,id,account_id,client_id,status,created_at_epoch,expires_at_epoch,refresh_token_version,authenticated_at_epoch)
        values ('management','0','{platform_sid}','{platform}','reports','active',1,2000,1,1)")).unwrap();
    let ctx = |domain: &str, aid: Uuid, sid: Uuid| AccessAdminContext {
        actor: AccessActor {
            tenant_id: domain.into(),
            subject_id: aid.to_string(),
            session_id: sid.to_string(),
        },
        authentication_source: "test".into(),
        request_id: Uuid::now_v7().to_string(),
    };
    let system = || ctx("0", platform, platform_sid);
    let owner_ctx = || ctx(tenant, owner, owner_sid);
    let store = PostgresAccessStore::new(db.clone(), mode).unwrap();
    let admin =
        CoreAccessAdminService::new(mode, catalog(), store.clone(), TestClock, UuidV7IdGenerator);
    admin
        .execute(
            system(),
            AccessAdminCommand {
                tenant_id: tenant.into(),
                mutation: AccessAdminMutation::CreateTenant {
                    name: "Reports".into(),
                    allow_registration: false,
                    administrator_subject_id: owner.to_string(),
                },
            },
        )
        .unwrap();
    db.connect().unwrap().execute(&format!("insert into {s}.auth_sessions(purpose,tenant_id,id,account_id,client_id,status,created_at_epoch,expires_at_epoch,refresh_token_version,authenticated_at_epoch)
        values ('management',$1,$2,$3,'reports','active',1,2000,1,1)"),&[&tenant,&owner_sid,&owner]).unwrap();
    let crypto = Arc::new(
        RingAccountSecurityCrypto::new(
            "test".into(),
            [1; 32],
            AccountSecurityKeySet::new("key".into(), [2; 32], [3; 32], [4; 32], [5; 32]),
            None,
        )
        .unwrap(),
    );
    let manage =
        CoreRegistrationPolicyAdmin::new(admin, crypto.clone(), Duration::from_secs(500)).unwrap();
    let join =
        CoreTenantJoinService::new(store.clone(), crypto.clone(), TestClock, UuidV7IdGenerator);
    db.register_fixed_signup_entry(mode, tenant, "reports-web")
        .unwrap();
    let base = manage.settings(system(), tenant.into()).unwrap();
    assert_eq!(base.allowed_fixed_entries, ["reports-web"]);
    let mut p = base.policy;
    assert_eq!(p.member_self_service, Some(false));
    p.member_self_service = Some(true);
    p.allow_registration = true;
    p.username_mode = UsernameMode::Required;
    p.email_proof = JoinEmailProof::FreshChallenge;
    p.email_domains = vec![EmailDomainRule {
        domain: "campus.example".into(),
        include_subdomains: false,
    }];
    let updated = manage
        .update_settings(owner_ctx(), tenant.into(), base.version, p)
        .unwrap();
    let key = Uuid::now_v7();
    let link = manage
        .rotate_link(system(), tenant.into(), updated.version, key)
        .unwrap()
        .link
        .unwrap();
    assert!(manage
        .rotate_link(system(), tenant.into(), updated.version, key)
        .unwrap()
        .link
        .is_none());
    let updated = manage.settings(owner_ctx(), tenant.into()).unwrap();
    let patched = manage
        .patch_settings(
            owner_ctx(),
            tenant.into(),
            updated.version,
            RegistrationPolicyPatch {
                member_self_service: Some(false),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(patched.version, updated.version + 1);
    assert_eq!(patched.admission_version, updated.admission_version);
    assert_eq!(patched.policy.member_self_service, Some(false));
    let mut expected = updated.policy.clone();
    expected.member_self_service = Some(false);
    assert_eq!(patched.policy, expected);
    assert_eq!(
        manage
            .patch_settings(
                owner_ctx(),
                tenant.into(),
                patched.version,
                RegistrationPolicyPatch {
                    member_self_service: Some(false),
                    ..Default::default()
                }
            )
            .unwrap(),
        patched
    );
    manage
        .patch_settings(
            owner_ctx(),
            tenant.into(),
            patched.version,
            RegistrationPolicyPatch {
                member_self_service: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
    let person = |email: &str, n: u8| {
        let mut connection = db.connect().unwrap();
        let id = Uuid::now_v7();
        let session = Uuid::now_v7();
        connection.execute(&format!("insert into {s}.accounts(id,email,status,password_hash,created_at_epoch,email_verified_at_epoch,email_verification_source)
            values($1,$2,'active','fixture',1,1,'personal_registration')"),&[&id,&email]).unwrap();
        connection.execute(&format!("insert into {s}.personal_sessions(id,account_id,entry_id,token_key_id,token_digest,created_at_epoch,expires_at_epoch,credentials_version)
            values($1,$2,'personal','key',$3,1,2000,1)"),&[&session,&id,&vec![n;32]]).unwrap();
        PersonalActor {
            account_id: id.to_string(),
            session_id: session.to_string(),
            entry_id: "personal".into(),
        }
    };
    let alice = person("alice@campus.example", 1);
    let bob = person("bob@campus.example", 2);
    let external = person("outside@fakecampus.example", 3);
    let charlie = person("charlie@campus.example", 4);
    let dana = person("dana@campus.example", 5);
    let existing = person("existing@campus.example", 6);
    assert_eq!(
        join.set_username(external.clone(), tenant.into(), "outsider".into()),
        Err(JoinError::NotFound)
    );
    assert!(join.preview(external, link.clone()).is_err());
    db.connect().unwrap().execute(&format!("insert into {s}.access_memberships(tenant_id,account_id,status,joined_at_epoch) values($1,$2,'active',1)"),&[&tenant,&Uuid::parse_str(&existing.account_id).unwrap()]).unwrap();
    for _ in 0..2 {
        join.set_username(existing.clone(), tenant.into(), "OLD-MEMBER".into())
            .unwrap();
    }
    assert_eq!(
        join.set_username(existing, tenant.into(), "replacement".into()),
        Err(JoinError::Conflict("username_already_set"))
    );

    let set_discovery = |visible| {
        let current = manage.settings(owner_ctx(), tenant.into()).unwrap();
        let mut p = current.policy;
        p.member_self_service = visible;
        manage
            .update_settings(owner_ctx(), tenant.into(), current.version, p)
            .unwrap()
    };

    let preview = join.preview(alice.clone(), link.clone()).unwrap();
    let before_toggle = manage.settings(owner_ctx(), tenant.into()).unwrap();
    let hidden = set_discovery(Some(false));
    assert!(hidden.version > before_toggle.version);
    assert_eq!(hidden.admission_version, before_toggle.admission_version);
    assert_eq!(
        manage.update_settings(
            owner_ctx(),
            tenant.into(),
            before_toggle.version,
            before_toggle.policy
        ),
        Err(JoinError::Conflict("policy_version"))
    );
    let intent = preview.intent_id;
    assert!(join
        .confirm(alice.clone(), intent, Uuid::now_v7(), Some("Alice".into()))
        .is_err());
    assert!(join
        .confirm(bob.clone(), intent, Uuid::now_v7(), Some("Alice".into()))
        .is_err());
    let send_id = Uuid::now_v7();
    join.start_challenge(alice.clone(), intent, send_id)
        .unwrap();
    join.start_challenge(alice.clone(), intent, send_id)
        .unwrap();
    let other_intent = join.preview(alice.clone(), link.clone()).unwrap().intent_id;
    assert_eq!(
        join.start_challenge(alice.clone(), other_intent, Uuid::now_v7()),
        Err(JoinError::RateLimited)
    );
    let r=db.connect().unwrap().query_one(&format!("select o.id,o.challenge_id,o.key_id,o.protected_payload from {s}.personal_email_outbox o join {s}.tenant_join_intents i using(challenge_id) where i.id=$1"),&[&intent]).unwrap();
    let payload = crypto
        .open(
            SecurityEnvelopePurpose::RecoveryEmail,
            &SecurityCryptoContext {
                reference_id: r.get(0),
                related_id: r.get(1),
            },
            &SecurityEnvelope {
                key_id: r.get(2),
                ciphertext: r.get(3),
            },
        )
        .unwrap();
    let code = payload.expose_secret().lines().last().unwrap().to_owned();
    let wrong = if code == "000000" { "000001" } else { "000000" };
    let retry = Uuid::now_v7();
    for _ in 0..2 {
        assert_eq!(
            join.verify_challenge(alice.clone(), intent, retry, SecretString::new(wrong)),
            Err(JoinError::Invalid("code"))
        );
    }
    join.verify_challenge(
        alice.clone(),
        intent,
        Uuid::now_v7(),
        SecretString::new(code),
    )
    .unwrap();
    let confirm_key = Uuid::now_v7();
    let confirmed = join
        .confirm(alice.clone(), intent, confirm_key, Some("ALICE".into()))
        .unwrap();
    assert!(confirmed.created);
    assert_eq!(
        join.confirm(alice.clone(), intent, confirm_key, Some("ALICE".into()))
            .unwrap(),
        confirmed
    );
    assert!(matches!(
        join.confirm(alice.clone(), intent, confirm_key, Some("OTHER".into())),
        Err(JoinError::Conflict(_))
    ));
    let snapshot = store
        .credential_snapshot_for_login(mode, Some(tenant), "AliCe")
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.id, alice.account_id);
    assert!(store
        .credential_snapshot_for_login(mode, None, "alice")
        .unwrap()
        .is_none());
    let before_change = manage.settings(owner_ctx(), tenant.into()).unwrap();
    let mut p = before_change.policy;
    p.email_proof = JoinEmailProof::VerifiedAccount;
    manage
        .update_settings(owner_ctx(), tenant.into(), before_change.version, p)
        .unwrap();
    assert!(join
        .confirm(alice.clone(), other_intent, Uuid::now_v7(), None)
        .is_err());
    let bob_intent = join.preview(bob.clone(), link.clone()).unwrap().intent_id;
    assert_eq!(
        join.confirm(
            bob.clone(),
            bob_intent,
            Uuid::now_v7(),
            Some("alice".into())
        ),
        Err(JoinError::Conflict("username_unavailable"))
    );
    let count: i64 = db
        .connect()
        .unwrap()
        .query_one(
            &format!(
                "select count(*) from {s}.access_memberships where tenant_id=$1 and account_id=$2"
            ),
            &[&tenant, &Uuid::parse_str(&bob.account_id).unwrap()],
        )
        .unwrap()
        .get(0);
    assert_eq!(count, 0);
    assert!(
        join.confirm(bob.clone(), bob_intent, Uuid::now_v7(), Some("bob".into()))
            .unwrap()
            .created
    );
    let charlie_i = join
        .preview(charlie.clone(), link.clone())
        .unwrap()
        .intent_id;
    let dana_i = join.preview(dana.clone(), link.clone()).unwrap().intent_id;
    let gate = std::sync::Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let handles = [(charlie, charlie_i), (dana, dana_i)].map(|(actor, intent)| {
            let join = &join;
            let gate = &gate;
            scope.spawn(move || {
                gate.wait();
                join.confirm(actor, intent, Uuid::now_v7(), Some("shared-alias".into()))
            })
        });
        handles.map(|h| h.join().unwrap())
    });
    assert_eq!(
        results
            .iter()
            .filter(|r| r.as_ref().is_ok_and(|v| v.created))
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == Err(JoinError::Conflict("username_unavailable")))
            .count(),
        1
    );
    let bob_id = Uuid::parse_str(&bob.account_id).unwrap();
    db.connect()
        .unwrap()
        .execute(
            &format!(
                "update {s}.access_memberships
                 set status='removed', removed_at_epoch=90, voluntary_leave=true
                 where tenant_id=$1 and account_id=$2"
            ),
            &[&tenant, &bob_id],
        )
        .unwrap();
    assert!(store
        .credential_snapshot_for_login(mode, Some(tenant), "bob")
        .unwrap()
        .is_none());
    let back = join.preview(bob.clone(), link.clone()).unwrap().intent_id;
    assert!(
        join.confirm(bob.clone(), back, Uuid::now_v7(), Some("bob".into()))
            .unwrap()
            .created
    );
    db.connect()
        .unwrap()
        .execute(
            &format!(
                "update {s}.access_memberships
                 set status='removed', removed_at_epoch=91, voluntary_leave=false
                 where tenant_id=$1 and account_id=$2"
            ),
            &[&tenant, &bob_id],
        )
        .unwrap();
    assert_eq!(join.preview(bob, link.clone()), Err(JoinError::NotFound));
    let auth = AuthConfig {
        allow_local_registration: true,
        access_token_ttl_secs: 60,
        refresh_token_ttl_secs: 120,
        session_ttl_secs: 240,
        verification_code_ttl_secs: 600,
        password_min_length: 8,
        password_max_length: 128,
    };
    let registration = CoreTenantRegistrationService::new(
        mode,
        auth.clone(),
        store.clone(),
        TestClock,
        UuidV7IdGenerator,
        NumericVerificationCodeGenerator,
    )
    .unwrap()
    .with_fixed_signup_entry("reports-web".into());
    let register = |email: &str, alias: Option<&str>| {
        registration.register_account_with_username(
            RegisterTenantAccountCommand {
                tenant_id: tenant.into(),
                email: email.into(),
                password: SecretString::new("Test-password-42"),
                display_name: None,
            },
            alias.map(str::to_owned),
        )
    };
    assert!(register("noalias@campus.example", None).is_err());
    assert!(register("wrong@other.example", Some("test")).is_err());
    let direct = register("fixed@campus.example", Some("fixed-user")).unwrap();
    set_discovery(Some(true));
    registration
        .verify_email(VerifyTenantEmailCommand {
            tenant_id: tenant.into(),
            email: direct.email,
            verification_code: direct.verification_code,
        })
        .unwrap();
    assert_eq!(
        store
            .credential_snapshot_for_login(mode, Some(tenant), "fixed-user")
            .unwrap()
            .unwrap()
            .id,
        direct.account_id
    );
    let personal = CorePersonalAccountService::new(
        mode,
        store.clone(),
        TestClock,
        (*crypto).clone(),
        UuidV7IdGenerator,
        auth,
    )
    .unwrap();
    let email = "fixed@campus.example";
    let login = || personal.login(email, SecretString::new("Test-password-42"));
    assert_eq!(
        personal
            .login(email, SecretString::new("wrong"))
            .unwrap_err(),
        PersonalAccountError::InvalidCredentials
    );
    let cookie = login().unwrap();
    let (actor, me) = personal.authenticate(&cookie).unwrap();
    assert_eq!(me.account_id, direct.account_id);
    let tenants = CorePersonalTenantOnboardingService::new(
        mode,
        catalog(),
        store.clone(),
        TestClock,
        UuidV7IdGenerator,
        AllowTenantCreation,
    );
    let visible = || {
        personal
            .list_tenants(&actor, AccessPageRequest::default())
            .unwrap()
            .into_iter()
            .map(|summary| summary.subject_tenant.tenant.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(visible(), [tenant]);
    set_discovery(Some(false));
    assert_eq!(set_discovery(None).policy.member_self_service, Some(false));
    assert!(visible().is_empty());
    assert!(personal.authenticate(&cookie).is_ok());
    for target in [tenant, "unknown-tenant"] {
        assert_eq!(
            tenants.leave_tenant(&actor, target.into()),
            Err(AccessError::NotFound("tenant"))
        );
        assert_eq!(
            join.set_username(actor.clone(), target.into(), "member".into()),
            Err(JoinError::NotFound)
        );
    }
    let created = tenants
        .create_tenant(
            &actor,
            "Independent team".into(),
            Uuid::now_v7().to_string(),
        )
        .unwrap();
    let second_id = created.tenant.tenant.id;
    assert_eq!(
        created.governance.owner_subject_id.as_deref(),
        Some(me.account_id.as_str())
    );
    assert_eq!(visible(), [second_id.as_str()]);
    let aid = Uuid::parse_str(&direct.account_id).unwrap();
    let grant = Uuid::now_v7();
    db.connect().unwrap().execute(&format!("insert into {s}.access_role_bindings
        (id,tenant_id,business_id,account_id,role_id,scope_kind,resource_type,created_at_epoch,created_by)
        select $1,tenant_id,business_id,$2,role_id,scope_kind,resource_type,100,$3 from {s}.access_role_bindings
        where account_id=$3 and tenant_id=$4 and business_id='idp' and scope_kind='type' and resource_type='idp.tenant'"),
        &[&grant,&aid,&owner,&tenant]).unwrap();
    assert!(visible().contains(&tenant.to_owned()));
    db.connect()
        .unwrap()
        .execute(
            &format!("delete from {s}.access_role_bindings where id=$1"),
            &[&grant],
        )
        .unwrap();
    assert_eq!(visible(), [second_id.as_str()]);
    assert!(personal.authenticate(&cookie).is_ok());
    let pending = register("closing@campus.example", Some("closing")).unwrap();
    let current = manage.settings(system(), tenant.into()).unwrap();
    let mut policy = current.policy;
    policy.allow_registration = false;
    let disabled = manage
        .update_settings(system(), tenant.into(), current.version, policy)
        .unwrap();
    assert!(registration
        .verify_email(VerifyTenantEmailCommand {
            tenant_id: tenant.into(),
            email: pending.email,
            verification_code: pending.verification_code
        })
        .is_err());
    assert!(join.preview(alice.clone(), link.clone()).is_err());
    let mut reopen = disabled.policy;
    reopen.allow_registration = true;
    manage
        .update_settings(owner_ctx(), tenant.into(), disabled.version, reopen)
        .unwrap();
    assert!(join.preview(alice, link).is_err());
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn registration_email_profile_checks_v4_policy_at_start_preparation_and_verified_activation() {
    use embedded_idp_security::RingRegistrationEmailCrypto;
    use embedded_idp_storage_postgres::PostgresRegistrationEmailStore;
    let fixture = Schema::new();
    let db = &fixture.0;
    let mode = TenancyMode::Enabled;
    let s = db.schema_name();
    // A real tenant_v7 tenant with the optional email capability already installed.
    db.initialize_access_schema_with_device_pqc(mode, &catalog())
        .unwrap();
    CoreAccessBootstrapService::new(mode, db.clone(), TestClock, UuidV7IdGenerator)
        .initialize(
            Account {
                id: Uuid::now_v7().to_string(),
                email: "platform@example.test".into(),
                password_hash: "fixture".into(),
                display_name: None,
                created_at: TestClock.now(),
                status: AccountStatus::Active,
            },
            "email-fixture".into(),
        )
        .unwrap();
    db.connect().unwrap().batch_execute(&format!("insert into {s}.access_tenants(id,kind,name,status,allow_registration,created_at_epoch) values('campus','tenant','Campus','active',true,1)")).unwrap();
    let plan = db.registration_email_migration_plan(mode).unwrap();
    db.apply_registration_email_foundation(&plan, "university", mode)
        .unwrap();
    let scope = RegistrationEmailScope::new("university", "students", "campus", mode).unwrap();
    db.bind_registration_email_product(&scope).unwrap();
    db.upgrade_access_schema_v4(mode).unwrap();
    let crypto = Arc::new(
        RingRegistrationEmailCrypto::new([1; 32], [2; 32], [3; 32], [4; 32], [5; 32]).unwrap(),
    );
    let email_store = PostgresRegistrationEmailStore::new(
        db.clone(),
        scope.clone(),
        RegistrationEmailPolicy::default(),
        crypto.clone(),
    )
    .unwrap();
    let prep = |email: &str, alias: Option<&str>| {
        PreparedRegistrationEmail::prepare_with_username(
            &scope,
            &*crypto,
            Uuid::now_v7(),
            email,
            &SecretString::new("Test-password-42"),
            None,
            alias,
        )
        .unwrap()
    };
    assert!(matches!(
        email_store.register(&prep("closed@campus.example", None)),
        Err(RegistrationEmailError::RegistrationClosed)
    ));
    db.register_fixed_signup_entry(mode, "campus", "students")
        .unwrap();
    db.connect().unwrap().execute(&format!("update {s}.tenant_registration_policies set username_mode='required',version=version+1 where tenant_id='campus'"),&[]).unwrap();
    assert!(matches!(
        email_store.register(&prep("missing@campus.example", None)),
        Err(RegistrationEmailError::InvalidInput("username_required"))
    ));
    let verified = prep("fresh@campus.example", Some("student-1"));
    let receipt = email_store.register(&verified).unwrap();
    assert_eq!(
        email_store.prepare(verified.context(), 1).unwrap(),
        RegistrationEmailPreparation::Prepared
    );
    let code_for = |id: Uuid| {
        let delivery: Vec<u8> = db
            .connect()
            .unwrap()
            .query_one(
                &format!(
                "select payload_cipher from {s}.registration_email_deliveries where context_id=$1"
            ),
                &[&id],
            )
            .unwrap()
            .get(0);
        let plain = crypto.open("delivery", &scope, &id, &delivery).unwrap();
        let name_len = u32::from_be_bytes(plain[0..4].try_into().unwrap()) as usize;
        let code_at = 4 + name_len + 4;
        std::str::from_utf8(&plain[code_at..code_at + 6])
            .unwrap()
            .to_owned()
    };
    let code = code_for(verified.context());
    assert_eq!(
        email_store
            .verify(
                Uuid::now_v7(),
                receipt.verification_context.expose_secret(),
                &code
            )
            .unwrap(),
        RegistrationEmailVerification::Verified
    );
    let proof: String = db
        .connect()
        .unwrap()
        .query_one(
            &format!(
                "select a.email_verification_source from {s}.accounts a
                 join {s}.tenant_member_aliases m on m.account_id=a.id
                 where m.tenant_id='campus' and m.normalized_username='student-1'
                   and m.active and a.status='active'"
            ),
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(proof, "fixed_signup");
    let late = prep("too-late@campus.example", Some("late"));
    let late_receipt = email_store.register(&late).unwrap();
    assert_eq!(
        email_store.prepare(late.context(), 1).unwrap(),
        RegistrationEmailPreparation::Prepared
    );
    let late_code = code_for(late.context());
    let blocked = prep("change@campus.example", Some("student-2"));
    email_store.register(&blocked).unwrap();
    db.connect().unwrap().execute(&format!("update {s}.tenant_registration_policies set version=version+1 where tenant_id='campus'"),&[]).unwrap();
    assert_eq!(
        email_store.prepare(blocked.context(), 1).unwrap(),
        RegistrationEmailPreparation::Suppressed
    );
    assert_eq!(
        email_store
            .verify(
                Uuid::now_v7(),
                late_receipt.verification_context.expose_secret(),
                &late_code
            )
            .unwrap(),
        RegistrationEmailVerification::Unavailable
    );
    let count: i64 = db
        .connect()
        .unwrap()
        .query_one(
            &format!("select count(*) from {s}.accounts where email='too-late@campus.example'"),
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(count, 0);
}
