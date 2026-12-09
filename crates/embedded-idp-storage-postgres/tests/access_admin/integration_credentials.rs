use super::*;
use embedded_idp_core::{access::integration_credentials::*, PhcClientSecretCodec};
use embedded_idp_security::RandomCredentialGenerator;

#[derive(Clone)]
struct TestClock(Arc<AtomicU64>);
impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}
type Service = CoreCredentialService<
    PostgresAccessStore,
    PhcClientSecretCodec,
    TestClock,
    RandomCredentialGenerator,
>;
fn setup(db: &Db, clock: &TestClock) -> Service {
    CoreCredentialService::new(
        db.store(),
        PhcClientSecretCodec,
        clock.clone(),
        RandomCredentialGenerator,
        CredentialPolicy::default(),
    )
}
fn id() -> String {
    Uuid::now_v7().to_string()
}
fn register() -> CredentialMutation {
    CredentialMutation::Register {
        read_user_info: false,
        grants: None,
        name: "Test reports".into(),
        bindings: vec![ServiceBinding {
            business_id: "reports".into(),
            token_profile: "web".into(),
            client_id: "client".into(),
            issuer: "issuer".into(),
            audience: "api".into(),
        }],
        ttl_seconds: Some(100),
    }
}
#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn integration_credentials_authority_replay_boundaries_and_key_lifecycle() {
    let db = Db::new(TenancyMode::Enabled);
    db.adapter.prepare_integration_decisions(db.mode).unwrap();
    let ctx = db.context(db.actor_session.to_string());
    let tenant = db.target();
    let clock = TestClock(Arc::new(AtomicU64::new(NOW)));
    let svc = setup(&db, &clock);
    let reader = setup(&db, &clock).with_admin_policy(|_, _, a| a == CredentialAction::Read);
    let rotator = setup(&db, &clock).with_admin_policy(|_, _, a| a == CredentialAction::Rotate);
    let req = id();
    let result = svc
        .mutate(ctx.clone(), tenant.into(), req.clone(), register())
        .unwrap();
    let sid = result.service.identity.service_id.clone();
    let first = result.issued.unwrap();
    assert!(
        !svc.authenticate(&first.credential_secret)
            .unwrap()
            .read_user_info
    );
    let mut enlarged = register();
    if let CredentialMutation::Register { read_user_info, .. } = &mut enlarged {
        *read_user_info = true;
    }
    assert!(matches!(
        svc.mutate(ctx.clone(), tenant.into(), req.clone(), enlarged),
        Err(CredentialError::Conflict("request_conflict"))
    ));
    assert!(
        matches!(svc.mutate(ctx.clone(),tenant.into(),req.clone(),register()),Err(CredentialError::SecretAlreadyIssued{credential_id,..}) if credential_id==first.credential_id)
    );
    assert!(matches!(
        svc.mutate(
            ctx.clone(),
            tenant.into(),
            req,
            CredentialMutation::Disable {
                service_id: sid.clone()
            }
        ),
        Err(CredentialError::Conflict("request_conflict"))
    ));
    assert_eq!(
        reader
            .get(ctx.clone(), tenant.into(), sid.clone())
            .unwrap()
            .credentials
            .len(),
        1
    );
    assert!(matches!(
        reader.mutate(ctx.clone(), tenant.into(), id(), register()),
        Err(CredentialError::Forbidden)
    ));
    assert!(matches!(
        rotator.mutate(
            ctx.clone(),
            tenant.into(),
            id(),
            CredentialMutation::Revoke {
                service_id: sid.clone(),
                credential_id: first.credential_id.clone()
            }
        ),
        Err(CredentialError::Forbidden)
    ));
    let owner_session = Uuid::now_v7();
    let session_sql = format!(
        "insert into {}.auth_sessions(
        purpose,tenant_id,id,account_id,client_id,status,created_at_epoch,expires_at_epoch,
        refresh_token_version,authenticated_at_epoch)
        values ('management',$1,$2,$3,'live-admin-client','active',$4,$5,1,$4)",
        db.schema()
    );
    db.adapter
        .connect()
        .unwrap()
        .execute(
            &session_sql,
            &[
                &tenant,
                &owner_session,
                &db.owner,
                &(NOW as i64),
                &((NOW + 1000) as i64),
            ],
        )
        .unwrap();
    let owner = AccessAdminContext {
        actor: AccessActor {
            tenant_id: tenant.into(),
            subject_id: db.owner.to_string(),
            session_id: owner_session.to_string(),
        },
        ..ctx.clone()
    };
    assert!(svc.get(owner.clone(), tenant.into(), sid.clone()).is_ok());
    assert!(matches!(
        svc.mutate(owner, "t2".into(), id(), register()),
        Err(CredentialError::Forbidden)
    ));
    let member = AccessAdminContext {
        actor: AccessActor {
            tenant_id: tenant.into(),
            subject_id: db.member.to_string(),
            session_id: db.member_session.to_string(),
        },
        ..ctx.clone()
    };
    for scope in [tenant, "t2"] {
        assert!(matches!(
            svc.mutate(member.clone(), scope.into(), id(), register()),
            Err(CredentialError::Forbidden)
        ));
    }
    assert!(matches!(
        svc.get(ctx.clone(), "t2".into(), sid.clone()),
        Err(CredentialError::NotFound)
    ));
    let page = reader.list(ctx.clone(), tenant.into(), None, 20).unwrap();
    assert_eq!(page.items.len(), 1);
    let rotate = CredentialMutation::Rotate {
        service_id: sid.clone(),
        credential_id: first.credential_id.clone(),
        ttl_seconds: Some(100),
        overlap_seconds: Some(5),
    };
    let second = rotator
        .mutate(ctx.clone(), tenant.into(), id(), rotate)
        .unwrap()
        .issued
        .unwrap();
    assert!(svc.authenticate(&second.credential_secret).is_ok());
    clock.0.store(NOW + 4, Ordering::SeqCst);
    assert!(svc.authenticate(&first.credential_secret).is_ok());
    clock.0.store(NOW + 5, Ordering::SeqCst);
    assert!(matches!(
        svc.authenticate(&first.credential_secret),
        Err(CredentialError::InvalidServiceCredential)
    ));
    clock.0.store(NOW + 100, Ordering::SeqCst);
    assert!(matches!(
        svc.authenticate(&second.credential_secret),
        Err(CredentialError::InvalidServiceCredential)
    ));
    let third = svc
        .mutate(
            ctx.clone(),
            tenant.into(),
            id(),
            CredentialMutation::Issue {
                service_id: sid.clone(),
                ttl_seconds: None,
            },
        )
        .unwrap()
        .issued
        .unwrap();
    let fourth = rotator
        .mutate(
            ctx.clone(),
            tenant.into(),
            id(),
            CredentialMutation::Rotate {
                service_id: sid.clone(),
                credential_id: third.credential_id.clone(),
                ttl_seconds: None,
                overlap_seconds: None,
            },
        )
        .unwrap()
        .issued
        .unwrap();
    let revoke = CredentialMutation::Revoke {
        service_id: sid.clone(),
        credential_id: third.credential_id,
    };
    rotator
        .mutate(ctx.clone(), tenant.into(), id(), revoke)
        .unwrap();
    assert!(svc.authenticate(&third.credential_secret).is_err());
    assert!(svc.authenticate(&fourth.credential_secret).is_ok());
    let entry = format!(
        "select digest, row_to_json(e)::text from {s}.integration_credentials c join {s}.integration_credential_events e on c.credential_id=e.issued_id where c.credential_id=$1",
        s = db.schema()
    );
    let row = db
        .adapter
        .connect()
        .unwrap()
        .query_one(&entry, &[&first.credential_id])
        .unwrap();
    let secret = first
        .credential_secret
        .expose_secret()
        .split('.')
        .next_back()
        .unwrap();
    assert!(row.get::<_, String>(0).starts_with("$argon2"));
    assert!(!row.get::<_, String>(0).contains(secret));
    assert!(!row.get::<_, String>(1).contains(secret));
    svc.mutate(
        ctx.clone(),
        tenant.into(),
        id(),
        CredentialMutation::Disable { service_id: sid },
    )
    .unwrap();
    assert!(setup(&db, &clock)
        .authenticate(&fourth.credential_secret)
        .is_err());
}
#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn integration_credentials_concurrent_rotation_commit_and_rollback() {
    let db = Db::new(TenancyMode::Disabled);
    db.adapter.prepare_integration_decisions(db.mode).unwrap();
    let svc = Arc::new(setup(&db, &TestClock(Arc::new(AtomicU64::new(NOW)))));
    let ctx = db.context(db.actor_session.to_string());
    let created = svc
        .mutate(ctx.clone(), "0".into(), id(), register())
        .unwrap();
    let sid = created.service.identity.service_id;
    let first = created.issued.unwrap();
    let rotation = CredentialMutation::Rotate {
        service_id: sid.clone(),
        credential_id: first.credential_id.clone(),
        ttl_seconds: None,
        overlap_seconds: Some(5),
    };
    let s = db.schema();
    let mut admin = db.adapter.connect().unwrap();
    admin.batch_execute(&format!("create function {s}.reject_credential_receipt() returns trigger language plpgsql as $$ begin raise exception 'injected failure'; end $$; create trigger reject_receipt before insert on {s}.integration_credential_events for each row execute function {s}.reject_credential_receipt()")).unwrap();
    assert!(matches!(
        svc.mutate(ctx.clone(), "0".into(), id(), rotation.clone()),
        Err(CredentialError::Unavailable)
    ));
    let state = svc.get(ctx.clone(), "0".into(), sid.clone()).unwrap();
    assert_eq!(state.credentials.len(), 1);
    assert!(state.credentials[0].old_valid_until_unix_secs.is_none());
    assert!(svc.authenticate(&first.credential_secret).is_ok());
    admin
        .batch_execute(&format!(
            "drop trigger reject_receipt on {s}.integration_credential_events"
        ))
        .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let gate = barrier.clone();
        let cmd = rotation.clone();
        let svc = svc.clone();
        let ctx = ctx.clone();
        handles.push(thread::spawn(move || {
            gate.wait();
            svc.mutate(ctx, "0".into(), id(), cmd)
        }));
    }
    let mut results = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results
        .iter()
        .any(|r| matches!(r, Err(CredentialError::Conflict("rotation_in_progress")))));
    let second = results
        .drain(..)
        .find_map(Result::ok)
        .unwrap()
        .issued
        .unwrap();
    let gate = Arc::new(Barrier::new(2));
    let left = gate.clone();
    let copy = svc.clone();
    let actor = ctx.clone();
    let service_id = sid.clone();
    let disable = thread::spawn(move || {
        left.wait();
        copy.mutate(
            actor,
            "0".into(),
            id(),
            CredentialMutation::Disable { service_id },
        )
    });
    gate.wait();
    let rotate = svc.mutate(
        ctx,
        "0".into(),
        id(),
        CredentialMutation::Rotate {
            service_id: sid,
            credential_id: second.credential_id.clone(),
            ttl_seconds: None,
            overlap_seconds: None,
        },
    );
    assert!(rotate.is_err());
    disable.join().unwrap().unwrap();
    assert!(svc.authenticate(&first.credential_secret).is_err());
    assert!(svc.authenticate(&second.credential_secret).is_err());
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn integration_user_info_returns_only_current_business_grants_at_binding_scope() {
    let db = Db::new(TenancyMode::Enabled);
    let s = db.schema();
    let mut connection = db.adapter.connect().unwrap();
    let session_id = Uuid::now_v7();
    connection.execute(&format!("insert into {s}.auth_sessions(tenant_id,id,account_id,client_id,status,created_at_epoch,expires_at_epoch,refresh_token_version,authenticated_at_epoch)
        values('t1',$1,$2,'live-admin-client','active',1,extract(epoch from current_timestamp)::bigint+3600,1,1)"),
        &[&session_id,&db.member]).unwrap();
    let actor = AccessActor {
        tenant_id: "t1".into(),
        subject_id: db.member.to_string(),
        session_id: session_id.to_string(),
    };
    let reader = Uuid::now_v7();
    let admin = Uuid::now_v7();
    connection.execute(&format!("insert into {s}.access_roles(tenant_id,business_id,id,key,name,status,kind,created_at_epoch)
        values('t1','f_01',$1,'reader','Reader','active','business',1),('t1','f_01',$2,'business_admin','Admin','active','business_admin',1)"),&[&reader,&admin]).unwrap();
    connection.execute(&format!("insert into {s}.access_role_permissions(tenant_id,business_id,role_id,resource_type,action)
        values('t1','f_01',$1,'report','read')"),&[&reader]).unwrap();
    connection.execute(&format!("insert into {s}.access_role_bindings(id,tenant_id,business_id,account_id,role_id,scope_kind,resource_type,resource_id,created_at_epoch,created_by)
        values($1,'t1','f_01',$2,$3,'instance','report','one',1,$2),($4,'t1','f_01',$2,$5,'business',null,null,1,$2)"),
        &[&Uuid::now_v7(),&db.member,&reader,&Uuid::now_v7(),&admin]).unwrap();
    let store = db.store();
    let info = store.user_info(&actor, "f_01").unwrap().unwrap();
    assert_eq!(info.email, "member@example.test");
    assert_eq!(info.roles.len(), 2);
    let actions = |grant: &IntegrationRoleGrant| {
        grant
            .permissions
            .iter()
            .map(|p| p.action.clone())
            .collect::<Vec<_>>()
    };
    let grant = info.roles.iter().find(|r| r.key == "reader").unwrap();
    assert_eq!(
        grant.scope,
        RoleBindingScope::Resource {
            resource_type: "report".into(),
            scope: ResourceScope::Instance("one".into())
        }
    );
    assert_eq!(actions(grant), ["read"]);
    let grant = info
        .roles
        .iter()
        .find(|r| r.key == "business_admin")
        .unwrap();
    assert_eq!(grant.scope, RoleBindingScope::Business);
    assert_eq!(actions(grant), ["read", "update"]);
    connection.execute(&format!("update {s}.access_permissions set enabled=false where tenant_id='t1' and business_id='f_01' and action='update'"),&[]).unwrap();
    connection
        .execute(
            &format!("update {s}.access_roles set status='disabled' where id=$1"),
            &[&reader],
        )
        .unwrap();
    let roles = store.user_info(&actor, "f_01").unwrap().unwrap().roles;
    assert_eq!(roles.len(), 1);
    assert_eq!(actions(&roles[0]), ["read"]);
    assert!(store
        .user_info(&actor, "elsewhere")
        .unwrap()
        .unwrap()
        .roles
        .is_empty());
    assert!(store
        .user_info(
            &AccessActor {
                tenant_id: "t2".into(),
                ..actor.clone()
            },
            "f_01"
        )
        .unwrap()
        .is_none());
    connection
        .execute(
            &format!("update {s}.auth_sessions set status='revoked' where id=$1"),
            &[&session_id],
        )
        .unwrap();
    assert!(store.user_info(&actor, "f_01").unwrap().is_none());
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn scoped_grants_usage_and_application_tokens_follow_committed_state() {
    use embedded_idp_core::access::integration_oauth::*;
    let db = Db::new(TenancyMode::Enabled);
    db.adapter.prepare_integration_decisions(db.mode).unwrap();
    db.adapter.prepare_integration_usage(db.mode).unwrap();
    db.adapter.prepare_integration_oauth(db.mode).unwrap();
    db.adapter.prepare_integration_oauth(db.mode).unwrap();
    let tenant = db.target().to_owned();
    let ctx = db.context(db.actor_session.to_string());
    let clock = TestClock(Arc::new(AtomicU64::new(NOW)));
    let credentials = Arc::new(setup(&db, &clock));
    let oauth = || {
        CoreIntegrationOAuth::new(
            credentials.clone(),
            Arc::new(db.store()),
            Arc::new(RandomCredentialGenerator),
            Arc::new(clock.clone()),
            "https://api.example.test".into(),
        )
    };
    let primary = oauth();
    let other = oauth();
    let mut registration = register();
    if let CredentialMutation::Register { grants, .. } = &mut registration {
        *grants = Some(vec![BindingGrant {
            business_id: "reports".into(),
            token_profile: "web".into(),
            scopes: vec![
                IntegrationScope::DecisionsCheck,
                IntegrationScope::UserInfoProfile,
                IntegrationScope::UserInfoEmail,
            ],
        }]);
    }
    let created = credentials
        .mutate(ctx.clone(), tenant.clone(), id(), registration)
        .unwrap();
    let sid = created.service.identity.service_id;
    let direct = created.issued.unwrap();
    let mode = |mode, expected| OAuthModeChange {
        method: ClientAuthenticationMethod::SecretBasic,
        mode,
        expected_version: expected,
        request_id: id(),
        reason: "Migrated product backend".into(),
    };
    assert!(matches!(
        primary.issue_with_secret(&sid, &direct.credential_secret, None),
        Err(ApplicationOAuthError::InvalidClient)
    ));
    assert_eq!(
        primary
            .change_mode(
                ctx.clone(),
                tenant.clone(),
                sid.clone(),
                mode(IntegrationAuthenticationMode::Dual, 1)
            )
            .unwrap()
            .version,
        2
    );
    assert!(primary
        .authenticate_resource(&direct.credential_secret)
        .is_ok());
    let issued = primary
        .issue_with_secret(
            &sid,
            &direct.credential_secret,
            Some("userinfo.profile userinfo.email"),
        )
        .unwrap();
    assert_eq!(issued.expires_in, 100);
    assert!(matches!(
        primary.issue_with_secret(
            &sid,
            &direct.credential_secret,
            Some("userinfo.entitlements")
        ),
        Err(ApplicationOAuthError::InvalidScope)
    ));
    let validated = other.authenticate_resource(&issued.access_token).unwrap();
    assert_eq!(
        validated.identity.binding_scopes("reports", "web"),
        &[
            IntegrationScope::UserInfoProfile,
            IntegrationScope::UserInfoEmail
        ]
    );
    let mut update = GrantUpdate {
        expected_version: 1,
        grants: created.service.identity.grants,
        confirmed_additions: vec![],
        reason: None,
    };
    update.grants[0]
        .scopes
        .retain(|scope| *scope != IntegrationScope::UserInfoEmail);
    let request = id();
    assert_eq!(
        credentials
            .update_grants(
                ctx.clone(),
                tenant.clone(),
                sid.clone(),
                request.clone(),
                update.clone()
            )
            .unwrap()
            .grant_version,
        2
    );
    assert_eq!(
        credentials
            .update_grants(ctx.clone(), tenant.clone(), sid.clone(), request, update)
            .unwrap()
            .grant_version,
        2
    );
    assert!(matches!(
        other.authenticate_resource(&issued.access_token),
        Err(ApplicationOAuthError::InvalidToken)
    ));
    assert!(!credentials
        .authenticate(&direct.credential_secret)
        .unwrap()
        .binding_scopes("reports", "web")
        .contains(&IntegrationScope::UserInfoEmail));

    let old_token = primary
        .issue_with_secret(&sid, &direct.credential_secret, None)
        .unwrap();
    let next = credentials
        .mutate(
            ctx.clone(),
            tenant.clone(),
            id(),
            CredentialMutation::Rotate {
                service_id: sid.clone(),
                credential_id: direct.credential_id.clone(),
                ttl_seconds: Some(100),
                overlap_seconds: Some(20),
            },
        )
        .unwrap()
        .issued
        .unwrap();
    let new_token = primary
        .issue_with_secret(&sid, &next.credential_secret, None)
        .unwrap();
    assert!(other.authenticate_resource(&old_token.access_token).is_ok());
    assert_eq!(
        primary
            .change_mode(
                ctx.clone(),
                tenant.clone(),
                sid.clone(),
                mode(IntegrationAuthenticationMode::OAuthOnly, 2)
            )
            .unwrap()
            .version,
        3
    );
    assert!(matches!(
        other.authenticate_resource(&next.credential_secret),
        Err(ApplicationOAuthError::InvalidClient)
    ));
    assert!(db.adapter.inspect_integration_oauth(false).is_err());
    credentials
        .mutate(
            ctx.clone(),
            tenant.clone(),
            id(),
            CredentialMutation::Revoke {
                service_id: sid.clone(),
                credential_id: direct.credential_id.clone(),
            },
        )
        .unwrap();
    assert!(matches!(
        other.authenticate_resource(&old_token.access_token),
        Err(ApplicationOAuthError::InvalidToken)
    ));
    assert!(other.authenticate_resource(&new_token.access_token).is_ok());

    let usage = db.store();
    for (credential_id, observed_at) in [
        (&direct.credential_id, NOW + 2),
        (&next.credential_id, NOW + 8),
        (&next.credential_id, NOW + 5),
    ] {
        CredentialUsageStore::record(
            &usage,
            &CredentialUsageEvent {
                service_id: sid.clone(),
                credential_id: credential_id.clone(),
                endpoint: "decisions",
                mode: "direct",
                outcome: "deny",
                successful: true,
                observed_at,
            },
        )
        .unwrap();
    }
    let base = NOW - NOW % 3600;
    let first =
        CredentialUsageStore::read(&usage, &sid, &direct.credential_id, base, base + 3600).unwrap();
    let second =
        CredentialUsageStore::read(&usage, &sid, &next.credential_id, base, base + 3600).unwrap();
    assert_eq!((first.buckets[0].count, second.buckets[0].count), (1, 2));
    assert_eq!(second.last_success_at, Some(NOW + 8));
    assert_eq!(
        primary
            .change_mode(
                ctx,
                tenant,
                sid,
                mode(IntegrationAuthenticationMode::Direct, 3)
            )
            .unwrap()
            .version,
        4
    );
    assert!(matches!(
        other.authenticate_resource(&new_token.access_token),
        Err(ApplicationOAuthError::InvalidToken)
    ));
}
