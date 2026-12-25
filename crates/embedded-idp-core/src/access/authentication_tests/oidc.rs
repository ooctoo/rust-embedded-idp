use super::*;
impl IdTokenIssuer for Tok {
    fn issue_id_token(&self, claims: &IdTokenClaims) -> Result<SecretString, TokenError> {
        Ok(SecretString::new(format!(
            "id/{}/{}/{}",
            claims.tenant_id, claims.subject_account_id, claims.audience
        )))
    }
}
impl TenantOidcTransaction for T<'_> {
    fn oidc_client(&mut self, client: &str) -> Result<Option<OidcClient>, StoreError> {
        if let Some(p) = &self.d.oidc_profile {
            if p.client_id == client {
                return Ok(Some(OidcClient {
                    client_id: client.into(),
                    client_name: "channel".into(),
                    redirect_uris: p.approved_redirect_uris.clone(),
                    client_type: OidcClientType::ProfilePublic,
                    pkce_required: true,
                    client_secret_hash: None,
                }));
            }
        }
        Ok(self
            .d
            .clients
            .iter()
            .any(|c| c == client)
            .then(|| OidcClient {
                client_id: client.into(),
                client_name: "test".into(),
                redirect_uris: self
                    .d
                    .client_redirect_uris
                    .get(client)
                    .cloned()
                    .unwrap_or_else(|| {
                        vec![if self.d.confidential_client {
                            "https://client.test/callback".into()
                        } else {
                            "testapp://callback".into()
                        }]
                    }),
                client_type: if self.d.confidential_client {
                    OidcClientType::ConfidentialWeb
                } else {
                    OidcClientType::PublicDesktop
                },
                pkce_required: true,
                client_secret_hash: self.d.confidential_client.then(|| "synthetic-hash".into()),
            }))
    }
    fn oidc_login_profile(&mut self, _: &str) -> Result<Option<OidcLoginProfile>, StoreError> {
        Ok(self.d.oidc_profile.clone())
    }
    fn insert_access_only_session(&mut self, s: &TenantSession) -> Result<(), StoreError> {
        self.d.sessions.push(s.clone());
        Ok(())
    }
    fn insert_authorization(&mut self, code: &TenantAuthorizationCode) -> Result<(), StoreError> {
        self.d.authorizations.push(code.clone());
        Ok(())
    }
    fn find_authorization(
        &mut self,
        digest: &[u8; 32],
    ) -> Result<Option<TenantAuthorizationCode>, StoreError> {
        Ok(self
            .d
            .authorizations
            .iter()
            .find(|c| &c.code_digest == digest)
            .cloned())
    }
    fn lock_authorization(
        &mut self,
        tenant: &str,
        digest: &[u8; 32],
    ) -> Result<Option<TenantAuthorizationCode>, StoreError> {
        Ok(self
            .find_authorization(digest)?
            .filter(|c| c.tenant_id == tenant))
    }
    fn consume_authorization(
        &mut self,
        tenant: &str,
        digest: &[u8; 32],
        now: SystemTime,
    ) -> Result<(), StoreError> {
        let code = self
            .d
            .authorizations
            .iter_mut()
            .find(|c| {
                c.tenant_id == tenant
                    && &c.code_digest == digest
                    && c.consumed_at.is_none()
                    && c.expires_at > now
            })
            .ok_or(StoreError::Conflict("code"))?;
        code.consumed_at = Some(now);
        Ok(())
    }
}
struct Secrets;
impl ClientSecretVerifier for Secrets {
    fn verify_client_secret(&self, raw: &str, stored: &str) -> Result<bool, ClientSecretError> {
        Ok(raw == "synthetic-secret" && stored == "synthetic-hash")
    }
}
#[test]
fn tenant_code_keeps_scope_and_source_and_rolls_back_failed_issuance() {
    let s = seed();
    let auth = svc(LoginTenantPolicy::ChooseAfterAuthentication, s.clone());
    let TenantLoginOutcome::SelectionRequired(ticket) = auth.login(login()).unwrap() else {
        panic!()
    };
    let initial = auth.select_tenant(ticket.ticket, "t1".into()).unwrap();
    let actor = AccessActor {
        tenant_id: "t1".into(),
        subject_id: "a".into(),
        session_id: initial.session.id.clone(),
    };
    let oidc = CoreTenantOidcService::new(
        svc(LoginTenantPolicy::ChooseAfterAuthentication, s.clone()),
        "https://idp.example.test".into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid profile".into(),
        Secrets,
    )
    .unwrap();
    let request = TenantAuthorizationRequest {
        response_type: "code".into(),
        client_id: "web".into(),
        redirect_uri: "testapp://callback".into(),
        scope: "openid".into(),
        state: None,
        nonce: Some("nonce".into()),
        code_challenge: Some("a".repeat(43)),
        code_challenge_method: Some(PkceChallengeMethod::Plain),
    };
    let grant = oidc.authorize(actor, request.clone()).unwrap();
    let cmd = TenantCodeExchange {
        browser_origin: None,
        grant_type: "authorization_code".into(),
        client_id: "web".into(),
        code: grant.code,
        redirect_uri: request.redirect_uri.clone(),
        client_secret: None,
        code_verifier: Some(SecretString::new("a".repeat(43))),
    };
    let mut bad = cmd.clone();
    bad.code_verifier = Some(SecretString::new(" a".repeat(43)));
    assert!(oidc.exchange(bad).is_err());
    s.0.lock().unwrap().fail_insert = true;
    assert!(oidc.exchange(cmd.clone()).is_err());
    {
        let d = s.0.lock().unwrap();
        assert_eq!(d.sessions.len(), 1);
        assert!(d.authorizations[0].consumed_at.is_none());
    }
    s.0.lock().unwrap().fail_insert = false;
    let exchanged = oidc.exchange(cmd.clone()).unwrap();
    assert!(exchanged.id_token.is_some());
    assert!(oidc.exchange(cmd).is_err());
    let actor = auth
        .authenticate(exchanged.login.tokens.access_token)
        .unwrap();
    assert!(oidc
        .authorize(
            actor,
            TenantAuthorizationRequest {
                scope: "profile".into(),
                ..request
            }
        )
        .is_err());
    let TenantRefreshOutcome::Rotated { session, tokens } = auth
        .rotate_refresh(exchanged.login.tokens.refresh_token.unwrap())
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(session.scope.as_deref(), Some("openid"));
    assert!(auth.authenticate(tokens.access_token.token.clone()).is_ok());
    let ticket = auth.begin_switch(tokens.access_token.token).unwrap();
    let selected = auth.select_tenant(ticket.ticket, "t2".into()).unwrap();
    assert_eq!(selected.session.scope.as_deref(), Some("openid"));
    assert!(auth.authenticate(selected.tokens.access_token).is_ok());
}

#[test]
fn confidential_code_exchange_budget_rejection_preserves_code_and_session_state() {
    use crate::{BudgetedClientSecretCodec, PasswordWorkBudget};

    let s = seed();
    s.0.lock().unwrap().confidential_client = true;
    let policy = LoginTenantPolicy::Fixed {
        tenant_id: "t1".into(),
    };
    let auth = svc(policy.clone(), s.clone());
    let TenantLoginOutcome::Authenticated(initial) = auth.login(login()).unwrap() else {
        panic!()
    };
    let budget = PasswordWorkBudget::default();
    let oidc = CoreTenantOidcService::new(
        svc(policy, s.clone()),
        "https://idp.example.test".into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid profile".into(),
        BudgetedClientSecretCodec::new(Secrets, budget.clone()),
    )
    .unwrap();
    let actor = AccessActor {
        tenant_id: "t1".into(),
        subject_id: "a".into(),
        session_id: initial.session.id,
    };
    let request = TenantAuthorizationRequest {
        response_type: "code".into(),
        client_id: "web".into(),
        redirect_uri: "https://client.test/callback".into(),
        scope: "openid".into(),
        state: None,
        nonce: None,
        code_challenge: Some("a".repeat(43)),
        code_challenge_method: Some(PkceChallengeMethod::Plain),
    };
    let grant = oidc.authorize(actor, request.clone()).unwrap();
    let command = TenantCodeExchange {
        browser_origin: None,
        grant_type: "authorization_code".into(),
        client_id: "web".into(),
        code: grant.code.clone(),
        redirect_uri: request.redirect_uri,
        client_secret: Some(SecretString::new("synthetic-secret")),
        code_verifier: Some(SecretString::new("a".repeat(43))),
    };
    let permits: Vec<_> = (0..4).map(|_| budget.try_login().unwrap()).collect();
    assert!(matches!(
        oidc.exchange(command.clone()),
        Err(TenantAuthError::Store(StoreError::Backend(message)))
            if message == "password.work_unavailable"
    ));
    {
        let data = s.0.lock().unwrap();
        assert_eq!(data.sessions.len(), 1);
        assert_eq!(data.authorizations.len(), 1);
        assert!(data.authorizations[0].consumed_at.is_none());
    }

    drop(permits);
    assert!(oidc.exchange(command).unwrap().id_token.is_some());
    let data = s.0.lock().unwrap();
    assert_eq!(data.sessions.len(), 2);
    assert!(data.authorizations[0].consumed_at.is_some());
}

impl TenantOidcResourceTransaction for T<'_> {
    fn user_profile(
        &mut self,
        _: &str,
        account: &str,
    ) -> Result<Option<TenantUserProfile>, StoreError> {
        if self.d.fail_insert {
            return Err(StoreError::Backend("profile unavailable".into()));
        }
        Ok(Some(TenantUserProfile {
            subject_account_id: account.into(),
            email: "a@example.com".into(),
            display_name: Some("Account A".into()),
        }))
    }
}
fn resource_request(token: SecretString) -> TenantTokenRequest {
    TenantTokenRequest {
        client_id: "web".into(),
        client_secret: Some(SecretString::new("synthetic-secret")),
        token,
        token_type_hint: None,
    }
}
#[test]
fn resource_introspection_authenticates_inactive_tokens_and_logout_is_scoped_atomic() {
    let s = seed();
    let auth = svc(
        LoginTenantPolicy::Fixed {
            tenant_id: "t1".into(),
        },
        s.clone(),
    );
    let TenantLoginOutcome::Authenticated(initial) = auth.login(login()).unwrap() else {
        panic!()
    };
    let oidc = CoreTenantOidcService::new(
        svc(
            LoginTenantPolicy::Fixed {
                tenant_id: "t1".into(),
            },
            s.clone(),
        ),
        "https://idp.example.test".into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid profile email".into(),
        Secrets,
    )
    .unwrap();
    assert_eq!(
        oidc.introspect_token(resource_request(SecretString::new("invalid"))),
        Err(TenantAuthError::InvalidClient)
    );
    s.0.lock().unwrap().confidential_client = true;
    let mut wrong = resource_request(SecretString::new("invalid"));
    wrong.client_secret = None;
    assert_eq!(
        oidc.introspect_token(wrong),
        Err(TenantAuthError::InvalidClient)
    );
    assert_eq!(
        oidc.introspect_token(resource_request(SecretString::new("invalid")))
            .unwrap(),
        None
    );
    let info = oidc
        .introspect_token(resource_request(initial.tokens.refresh_token.clone()))
        .unwrap()
        .unwrap();
    assert_eq!(info.tenant_id, "t1");
    assert_eq!(info.token_type, TenantTokenType::Refresh);
    let TenantRefreshOutcome::Rotated { tokens, .. } = auth
        .rotate_refresh(initial.tokens.refresh_token.clone())
        .unwrap()
    else {
        panic!()
    };
    for invalid_client in [true, false] {
        let mut request = resource_request(tokens.refresh_token.clone());
        if invalid_client {
            request.client_id = "other".into();
        } else {
            request.client_secret = None;
        }
        assert_eq!(
            oidc.logout_session(request),
            Err(TenantAuthError::InvalidClient)
        );
        assert!(auth.authenticate(tokens.access_token.token.clone()).is_ok());
    }
    // A retired token cannot be used to log out a live family without proof.
    oidc.logout_session(resource_request(initial.tokens.refresh_token))
        .unwrap();
    assert!(auth.authenticate(tokens.access_token.token.clone()).is_ok());
    s.0.lock().unwrap().fail_insert = true;
    assert!(oidc
        .revoke_token(resource_request(tokens.access_token.token.clone()))
        .is_err());
    assert!(auth.authenticate(tokens.access_token.token.clone()).is_ok());
    s.0.lock().unwrap().fail_insert = false;
    oidc.logout_session(resource_request(tokens.refresh_token.clone()))
        .unwrap();
    assert_eq!(
        oidc.introspect_token(resource_request(tokens.access_token.token))
            .unwrap(),
        None
    );
    oidc.logout_session(resource_request(tokens.refresh_token))
        .unwrap();
    assert!(s
        .0
        .lock()
        .unwrap()
        .refreshes
        .iter()
        .all(|r| r.revocation_reason == Some(RefreshTokenRevocationReason::Logout)));
}

#[test]
fn confidential_resource_budget_rejection_does_not_revoke_session_or_refresh_family() {
    use crate::{BudgetedClientSecretCodec, PasswordWorkBudget};

    let s = seed();
    s.0.lock().unwrap().confidential_client = true;
    let auth = svc(
        LoginTenantPolicy::Fixed {
            tenant_id: "t1".into(),
        },
        s.clone(),
    );
    let TenantLoginOutcome::Authenticated(initial) = auth.login(login()).unwrap() else {
        panic!()
    };
    let budget = PasswordWorkBudget::default();
    let oidc = CoreTenantOidcService::new(
        svc(
            LoginTenantPolicy::Fixed {
                tenant_id: "t1".into(),
            },
            s.clone(),
        ),
        "https://idp.example.test".into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid profile email".into(),
        BudgetedClientSecretCodec::new(Secrets, budget.clone()),
    )
    .unwrap();
    let command = resource_request(initial.tokens.access_token.clone());
    let permits: Vec<_> = (0..4).map(|_| budget.try_login().unwrap()).collect();
    assert!(matches!(
        oidc.revoke_token(command.clone()),
        Err(TenantAuthError::Store(StoreError::Backend(message)))
            if message == "password.work_unavailable"
    ));
    {
        let data = s.0.lock().unwrap();
        assert_eq!(data.sessions[0].status, SessionStatus::Active);
        assert!(data
            .refreshes
            .iter()
            .all(|record| record.revoked_at.is_none()));
    }

    drop(permits);
    oidc.revoke_token(command).unwrap();
    let data = s.0.lock().unwrap();
    assert_eq!(data.sessions[0].status, SessionStatus::Revoked);
    assert!(data
        .refreshes
        .iter()
        .all(|record| record.revoked_at.is_some()));
}
#[test]
fn userinfo_rechecks_identity_and_releases_only_scope_authorized_claims() {
    let s = seed();
    let auth = svc(
        LoginTenantPolicy::Fixed {
            tenant_id: "t1".into(),
        },
        s.clone(),
    );
    let TenantLoginOutcome::Authenticated(initial) = auth.login(login()).unwrap() else {
        panic!()
    };
    let oidc = CoreTenantOidcService::new(
        svc(
            LoginTenantPolicy::Fixed {
                tenant_id: "t1".into(),
            },
            s.clone(),
        ),
        "https://idp.example.test".into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid profile email".into(),
        Secrets,
    )
    .unwrap();
    for (scope, email, name) in [
        ("openid", false, false),
        ("openid email", true, false),
        ("openid profile", false, true),
    ] {
        let raw = Tok
            .issue_scoped_access_token("t1", &initial.session.id, "a", "web", C.now(), scope)
            .unwrap()
            .token;
        let info = oidc.user_info(raw).unwrap();
        assert_eq!(info.email.is_some(), email);
        assert_eq!(info.display_name.is_some(), name);
        assert_eq!(info.tenant_id, "t1");
    }
    assert!(matches!(
        oidc.user_info(initial.tokens.access_token),
        Err(TenantAuthError::Access(AccessError::Forbidden))
    ));
    let raw = Tok
        .issue_scoped_access_token("t1", &initial.session.id, "a", "web", C.now(), "openid")
        .unwrap()
        .token;
    s.0.lock().unwrap().fail_insert = true;
    assert!(matches!(
        oidc.user_info(raw.clone()),
        Err(TenantAuthError::Store(_))
    ));
    s.0.lock().unwrap().fail_insert = false;
    s.0.lock().unwrap().members[0].status = MembershipStatus::Suspended;
    assert!(oidc.user_info(raw).is_err());
}

#[test]
fn ordinary_oidc_enforces_s256_and_rechecks_short_source_before_consuming_code() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use sha2::{Digest, Sha256};
    let s = seed();
    let policy = LoginTenantPolicy::ChooseAfterAuthentication;
    let auth = svc(policy.clone(), s.clone());
    let TenantLoginOutcome::SelectionRequired(ticket) = auth.login(login()).unwrap() else {
        panic!()
    };
    let initial = auth.select_tenant(ticket.ticket, "t1".into()).unwrap();
    let actor = auth
        .authenticate(initial.tokens.access_token.clone())
        .unwrap();
    let make = || {
        CoreTenantOidcService::new(
            svc(policy.clone(), s.clone())
                .with_restricted_browser_isolation(120)
                .unwrap(),
            "https://idp.example.test".into(),
            OidcConfig {
                authorization_code_ttl_secs: 60,
                require_pkce_for_public_clients: true,
            },
            "openid profile".into(),
            Secrets,
        )
        .unwrap()
    };
    let verifier = "a".repeat(43);
    let request = TenantAuthorizationRequest {
        response_type: "code".into(),
        client_id: "web".into(),
        redirect_uri: "testapp://callback".into(),
        scope: "openid".into(),
        state: None,
        nonce: None,
        code_challenge: Some(verifier.clone()),
        code_challenge_method: Some(PkceChallengeMethod::Plain),
    };
    let old_code = make().authorize(actor.clone(), request.clone()).unwrap();
    let strict = make().with_required_s256_pkce();
    assert!(strict.authorize(actor.clone(), request.clone()).is_err());
    let command = |code| TenantCodeExchange {
        browser_origin: None,
        grant_type: "authorization_code".into(),
        client_id: "web".into(),
        code,
        redirect_uri: "testapp://callback".into(),
        client_secret: None,
        code_verifier: Some(SecretString::new(verifier.clone())),
    };
    assert!(strict.exchange(command(old_code.code)).is_err());
    assert!(s.0.lock().unwrap().authorizations[0].consumed_at.is_none());
    let request = TenantAuthorizationRequest {
        code_challenge: Some(Base64UrlUnpadded::encode_string(&Sha256::digest(
            verifier.as_bytes(),
        ))),
        code_challenge_method: Some(PkceChallengeMethod::S256),
        ..request
    };
    let code = strict.authorize(actor.clone(), request.clone()).unwrap();
    let proof = TenantAuthenticationProof {
        proof: DeviceProofPresentation {
            device_id: "d1".into(),
            key_id: Base64UrlUnpadded::encode_string(&[1; 32]),
            challenge: Base64UrlUnpadded::encode_string(&[2; 32]),
            signature: Base64UrlUnpadded::encode_string(&[3; 64]),
            signed_at: C.now(),
        },
        binding: DeviceRequestBinding::new(
            "t1",
            DeviceProofProfile::new(TENANT_DEVICE_AUTH_PROFILE).unwrap(),
            "api",
            CanonicalHttpMethod::Post,
            "/oidc/token",
            [0; 32],
        )
        .unwrap(),
    };
    assert!(matches!(
        TenantOidcAuthorizationService::exchange(&strict, command(code.code.clone()), Some(proof)),
        Err(TenantAuthError::DeviceProofRequired)
    ));
    assert!(s
        .0
        .lock()
        .unwrap()
        .authorizations
        .iter()
        .all(|c| c.consumed_at.is_none()));
    // Simulate a pre-existing short session when the ordinary lifetime is raised.
    {
        let mut d = s.0.lock().unwrap();
        let source = d
            .sessions
            .iter_mut()
            .find(|s| s.id == actor.session_id)
            .unwrap();
        source.expires_at = source.created_at + Duration::from_secs(60);
    }
    assert!(strict.authorize(actor, request).is_err());
    assert!(strict.exchange(command(code.code)).is_err());
    assert!(s
        .0
        .lock()
        .unwrap()
        .authorizations
        .iter()
        .all(|c| c.consumed_at.is_none()));
}

#[test]
fn integration_subject_uses_exchanged_access_token_and_rechecks_live_session() {
    use crate::access::integration_credentials::ServiceIdentity;
    let store = seed();
    let policy = LoginTenantPolicy::Fixed {
        tenant_id: "t1".into(),
    };
    let auth = Arc::new(svc(policy.clone(), store.clone()));
    let TenantLoginOutcome::Authenticated(login) = auth.login(login()).unwrap() else {
        panic!()
    };
    let actor = auth.authenticate(login.tokens.access_token).unwrap();
    let oidc = CoreTenantOidcService::new(
        svc(policy, store.clone()),
        "https://issuer.test".into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid".into(),
        Secrets,
    )
    .unwrap();
    let redirect = "testapp://callback";
    let authorization = oidc
        .authorize(
            actor,
            TenantAuthorizationRequest {
                response_type: "code".into(),
                client_id: "web".into(),
                redirect_uri: redirect.into(),
                scope: "openid".into(),
                state: None,
                nonce: None,
                code_challenge: Some("a".repeat(43)),
                code_challenge_method: Some(PkceChallengeMethod::Plain),
            },
        )
        .unwrap();
    let exchange = oidc
        .exchange(TenantCodeExchange {
            browser_origin: None,
            grant_type: "authorization_code".into(),
            client_id: "web".into(),
            code: authorization.code,
            redirect_uri: redirect.into(),
            client_secret: None,
            code_verifier: Some(SecretString::new("a".repeat(43))),
        })
        .unwrap();
    let profiles = IntegrationProfiles::new(vec![IntegrationProfile {
        token_profile: "reports".into(),
        client_id: "web".into(),
        issuer: "https://issuer.test".into(),
        audience: "sample-api".into(),
        authentication: auth,
    }])
    .unwrap();
    let service = ServiceIdentity {
        read_user_info: false,
        grants: Vec::new(),
        grant_version: 1,
        requires_user_grants: false,
        service_id: "svc".into(),
        tenant_id: "t1".into(),
        bindings: vec![profiles.binding("reports", "reports").unwrap()],
    };
    let verify = |token| profiles.authenticate_bound(&service, "reports", "reports", token);
    let access = exchange.login.tokens.access_token;
    let actor = verify(access.clone()).unwrap();
    assert_eq!(
        (&*actor.tenant_id, &*actor.subject_id, &actor.session_id),
        ("t1", "a", &exchange.login.session.id)
    );
    assert_eq!(
        verify(exchange.id_token.unwrap()),
        Err(DecisionError::InvalidSubject)
    );
    let mut changed = service.clone();
    changed.bindings[0].client_id = "other".into();
    assert_eq!(
        profiles.authenticate_bound(&changed, "reports", "reports", access.clone()),
        Err(DecisionError::ScopeDenied)
    );
    store
        .0
        .lock()
        .unwrap()
        .sessions
        .iter_mut()
        .find(|s| s.id == actor.session_id)
        .unwrap()
        .status = SessionStatus::Revoked;
    assert_eq!(verify(access), Err(DecisionError::InvalidSubject));
}

#[test]
fn oidc_login_channel_spa_rechecks_approval_and_never_inserts_refresh() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use sha2::{Digest, Sha256};
    let s = seed();
    let policy = LoginTenantPolicy::ChooseAfterAuthentication;
    let auth = svc(policy.clone(), s.clone());
    let TenantLoginOutcome::SelectionRequired(ticket) = auth.login(login()).unwrap() else {
        panic!()
    };
    let initial = auth.select_tenant(ticket.ticket, "t1".into()).unwrap();
    let actor = auth.authenticate(initial.tokens.access_token).unwrap();
    let uri = "https://reports.test/callback";
    let origin = "https://reports.test";
    s.0.lock().unwrap().oidc_profile = Some(OidcLoginProfile {
        tenant_id: "t1".into(),
        client_id: "web".into(),
        login_entry: "login".into(),
        issuer: "https://idp.example.test".into(),
        channel: OidcLoginChannel::WebSpa,
        application_identity: None,
        approved_redirect_uris: vec![uri.into()],
        approved_browser_origins: vec![origin.into()],
        redirect_uris: vec![uri.into()],
        browser_origins: vec![origin.into()],
        enabled: true,
        version: 1,
    });
    let oidc = CoreTenantOidcService::new(
        svc(policy, s.clone()),
        "https://idp.example.test".into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid".into(),
        Secrets,
    )
    .unwrap();
    let verifier = "p".repeat(43);
    let request = TenantAuthorizationRequest {
        response_type: "code".into(),
        client_id: "web".into(),
        redirect_uri: uri.into(),
        scope: "openid".into(),
        state: Some("state".into()),
        nonce: Some("nonce".into()),
        code_challenge: Some(Base64UrlUnpadded::encode_string(&Sha256::digest(
            verifier.as_bytes(),
        ))),
        code_challenge_method: Some(PkceChallengeMethod::S256),
    };
    let run = |c| TenantCodeExchange {
        grant_type: "authorization_code".into(),
        code: c,
        client_id: "web".into(),
        redirect_uri: uri.into(),
        client_secret: None,
        code_verifier: Some(SecretString::new(verifier.clone())),
        browser_origin: Some(origin.into()),
    };
    let first = oidc.authorize(actor.clone(), request.clone()).unwrap();
    let request_exchange = run(first.code);
    assert!(oidc
        .exchange(TenantCodeExchange {
            browser_origin: Some("https://reports.test:8443".into()),
            ..request_exchange.clone()
        })
        .is_err());
    let refresh_count = s.0.lock().unwrap().refreshes.len();
    let result = oidc.exchange(request_exchange.clone()).unwrap();
    assert!(result.login.tokens.refresh_token.is_none() && result.id_token.is_some());
    assert_eq!(result.browser_origin.as_deref(), Some(origin));
    assert_eq!(s.0.lock().unwrap().refreshes.len(), refresh_count);
    assert!(oidc.exchange(request_exchange).is_err());
    let old = oidc.authorize(actor.clone(), request.clone()).unwrap();
    s.0.lock().unwrap().oidc_profile.as_mut().unwrap().version += 1;
    assert!(oidc.exchange(run(old.code)).is_err());
    s.0.lock().unwrap().oidc_profile.as_mut().unwrap().tenant_id = "t2".into();
    assert!(oidc.authorize(actor, request).is_err());
}

fn svc_for_client(
    client_id: &str,
    policy: LoginTenantPolicy,
    s: S,
    require_device_proof: bool,
) -> CoreTenantAuthenticationService<S, Tok, G, Dg, C, I> {
    CoreTenantAuthenticationService::new(
        TenancyMode::Enabled,
        AuthConfig {
            allow_local_registration: true,
            access_token_ttl_secs: 60,
            refresh_token_ttl_secs: 120,
            session_ttl_secs: 120,
            verification_code_ttl_secs: 60,
            password_min_length: 8,
            password_max_length: 128,
        },
        TenantLoginEntry {
            client_id: client_id.into(),
            login_entry: format!("{client_id}-login"),
            policy,
            require_device_proof,
        },
        s,
        Tok,
        G,
        Dg,
        C,
        I,
    )
    .unwrap()
}

#[test]
fn tenant_oidc_supports_rfc8252_dynamic_loopback_ports_and_private_use_uris() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use sha2::{Digest, Sha256};

    let s = seed();
    {
        let mut d = s.0.lock().unwrap();
        d.clients.push("desktop-app".into());
        d.client_redirect_uris.insert(
            "desktop-app".into(),
            vec![
                "http://127.0.0.1/callback".into(),
                "http://[::1]/callback".into(),
                "com.example.desktop:/oauth/callback".into(),
            ],
        );
    }
    let policy = LoginTenantPolicy::Fixed {
        tenant_id: "t1".into(),
    };
    let desktop_auth = svc_for_client("desktop-app", policy.clone(), s.clone(), false);
    let TenantLoginOutcome::Authenticated(initial) = desktop_auth.login(login()).unwrap() else {
        panic!()
    };
    let actor = desktop_auth
        .authenticate(initial.tokens.access_token)
        .unwrap();
    let oidc = CoreTenantOidcService::new(
        svc_for_client("desktop-app", policy.clone(), s.clone(), false),
        "https://idp.example.com".into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid profile".into(),
        Secrets,
    )
    .unwrap()
    .with_required_s256_pkce();

    let verifier = "v".repeat(43);
    let challenge = Base64UrlUnpadded::encode_string(&Sha256::digest(verifier.as_bytes()));
    let make_req = |redirect_uri: &str| TenantAuthorizationRequest {
        response_type: "code".into(),
        client_id: "desktop-app".into(),
        redirect_uri: redirect_uri.into(),
        scope: "openid profile".into(),
        state: Some("state-1".into()),
        nonce: Some("nonce-1".into()),
        code_challenge: Some(challenge.clone()),
        code_challenge_method: Some(PkceChallengeMethod::S256),
    };

    // 1. Dynamic IPv4 loopback port: persisted with actual port, exact match required on exchange
    let v4_runtime = "http://127.0.0.1:49152/callback";
    let grant = oidc
        .authorize(actor.clone(), make_req(v4_runtime))
        .expect("dynamic IPv4 loopback port should authorize");
    assert_eq!(grant.redirect_uri, v4_runtime);
    assert_eq!(
        s.0.lock()
            .unwrap()
            .authorizations
            .last()
            .unwrap()
            .redirect_uri,
        v4_runtime
    );

    // Mismatched port or portless redirect must fail exchange without consuming code
    for wrong_redirect in [
        "http://127.0.0.1:49153/callback",
        "http://127.0.0.1/callback",
    ] {
        assert_eq!(
            oidc.exchange(TenantCodeExchange {
                browser_origin: None,
                grant_type: "authorization_code".into(),
                client_id: "desktop-app".into(),
                code: grant.code.clone(),
                redirect_uri: wrong_redirect.into(),
                client_secret: None,
                code_verifier: Some(SecretString::new(verifier.clone())),
            }),
            Err(TenantAuthError::InvalidGrant)
        );
    }
    assert!(s
        .0
        .lock()
        .unwrap()
        .authorizations
        .last()
        .unwrap()
        .consumed_at
        .is_none());

    let exchanged = oidc
        .exchange(TenantCodeExchange {
            browser_origin: None,
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: grant.code,
            redirect_uri: v4_runtime.into(),
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier.clone())),
        })
        .expect("exact persisted runtime port should exchange");
    assert_eq!(exchanged.login.session.client_id, "desktop-app");
    assert_eq!(
        exchanged.id_token.unwrap().expose_secret(),
        "id/t1/a/desktop-app"
    );

    // 2. Dynamic IPv6 loopback port and RFC 8252 §7.1 single-slash private-use URI
    for runtime_uri in [
        "http://[::1]:54321/callback",
        "com.example.desktop:/oauth/callback",
    ] {
        let g = oidc
            .authorize(actor.clone(), make_req(runtime_uri))
            .expect("RFC 8252 redirect should authorize");
        assert_eq!(g.redirect_uri, runtime_uri);
        assert!(oidc
            .exchange(TenantCodeExchange {
                browser_origin: None,
                grant_type: "authorization_code".into(),
                client_id: "desktop-app".into(),
                code: g.code,
                redirect_uri: runtime_uri.into(),
                client_secret: None,
                code_verifier: Some(SecretString::new(verifier.clone())),
            })
            .is_ok());
    }

    // 3. Reject invalid runtime redirects at authorize()
    for bad_uri in [
        "http://127.0.0.1:0/callback",
        "http://[::1]:0/callback",
        "http://127.0.0.1:49152/other",
        "http://127.0.0.1.evil.example.com:49152/callback",
        "http://127.0.0.1@evil.example.com/callback",
        "http://127.0.0.1:49152/callback#frag",
        "com.example.desktop:/oauth/callback#frag",
        "com.example.desktop:/oauth/*",
    ] {
        assert_eq!(
            oidc.authorize(actor.clone(), make_req(bad_uri)),
            Err(TenantAuthError::InvalidAuthorization),
            "expected invalid redirect to be rejected: {bad_uri}"
        );
    }

    // 4. Re-validate against client registration on exchange: pinning to a fixed port rejects
    // an outstanding code issued for another ephemeral port, and fixed port never swaps ports.
    let pending = oidc
        .authorize(actor.clone(), make_req("http://127.0.0.1:52000/callback"))
        .unwrap();
    s.0.lock().unwrap().client_redirect_uris.insert(
        "desktop-app".into(),
        vec!["http://127.0.0.1:8080/callback".into()],
    );
    assert_eq!(
        oidc.exchange(TenantCodeExchange {
            browser_origin: None,
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: pending.code,
            redirect_uri: "http://127.0.0.1:52000/callback".into(),
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier.clone())),
        }),
        Err(TenantAuthError::InvalidGrant)
    );
    assert_eq!(
        oidc.authorize(actor.clone(), make_req("http://127.0.0.1:9090/callback")),
        Err(TenantAuthError::InvalidAuthorization)
    );
    assert!(oidc
        .authorize(actor, make_req("http://127.0.0.1:8080/callback"))
        .is_ok());
}

#[test]
fn cross_client_source_allowlist_preserves_default_isolation_target_ownership_and_session_guards() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use sha2::{Digest, Sha256};

    let s = seed();
    {
        let mut d = s.0.lock().unwrap();
        d.clients
            .extend(["web-app".into(), "desktop-app".into(), "other-app".into()]);
        d.client_redirect_uris.insert(
            "desktop-app".into(),
            vec![
                "http://127.0.0.1/callback".into(),
                "com.example.desktop:/oauth/callback".into(),
            ],
        );
    }
    let policy = LoginTenantPolicy::Fixed {
        tenant_id: "t1".into(),
    };
    let web_auth = svc_for_client("web-app", policy.clone(), s.clone(), false);
    let other_auth = svc_for_client("other-app", policy.clone(), s.clone(), false);
    let desktop_auth = svc_for_client("desktop-app", policy.clone(), s.clone(), false);

    let TenantLoginOutcome::Authenticated(web_login) = web_auth.login(login()).unwrap() else {
        panic!()
    };
    let web_actor = web_auth
        .authenticate(web_login.tokens.access_token.clone())
        .unwrap();
    let TenantLoginOutcome::Authenticated(other_login) = other_auth.login(login()).unwrap() else {
        panic!()
    };
    let other_actor = other_auth
        .authenticate(other_login.tokens.access_token.clone())
        .unwrap();
    let TenantLoginOutcome::Authenticated(desktop_login) = desktop_auth.login(login()).unwrap()
    else {
        panic!()
    };
    let desktop_actor = desktop_auth
        .authenticate(desktop_login.tokens.access_token.clone())
        .unwrap();

    let verifier = "c".repeat(43);
    let challenge = Base64UrlUnpadded::encode_string(&Sha256::digest(verifier.as_bytes()));
    let request = TenantAuthorizationRequest {
        response_type: "code".into(),
        client_id: "desktop-app".into(),
        redirect_uri: "http://127.0.0.1:49152/callback".into(),
        scope: "openid profile".into(),
        state: Some("consent-state".into()),
        nonce: Some("consent-nonce".into()),
        code_challenge: Some(challenge),
        code_challenge_method: Some(PkceChallengeMethod::S256),
    };

    // 1. Default (no allowlist): cross-client web-app session is rejected; desktop-app self still works
    let default_oidc = CoreTenantOidcService::new(
        svc_for_client("desktop-app", policy.clone(), s.clone(), false),
        "https://idp.example.com".into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid profile".into(),
        Secrets,
    )
    .unwrap();
    assert_eq!(
        default_oidc.authorize(web_actor.clone(), request.clone()),
        Err(TenantAuthError::InvalidSession)
    );
    assert_eq!(
        TenantOidcAuthorizationService::authenticate(
            &default_oidc,
            web_login.tokens.access_token.clone()
        ),
        Err(TenantAuthError::InvalidSession)
    );
    assert!(default_oidc
        .authorize(desktop_actor.clone(), request.clone())
        .is_ok());

    // 2. Opt-in allowlist: web-app is permitted, other-app is still rejected
    let allowlisted_oidc = CoreTenantOidcService::new(
        svc_for_client("desktop-app", policy.clone(), s.clone(), false),
        "https://idp.example.com".into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid profile".into(),
        Secrets,
    )
    .unwrap()
    .with_allowed_source_client_ids(vec!["web-app".into()]);

    assert_eq!(
        allowlisted_oidc.authorize(other_actor, request.clone()),
        Err(TenantAuthError::InvalidSession)
    );
    assert_eq!(
        TenantOidcAuthorizationService::authenticate(
            &allowlisted_oidc,
            other_login.tokens.access_token
        ),
        Err(TenantAuthError::InvalidSession)
    );
    let authed_web_actor = TenantOidcAuthorizationService::authenticate(
        &allowlisted_oidc,
        web_login.tokens.access_token.clone(),
    )
    .expect("allowlisted source bearer should authenticate for OIDC authorize");
    assert_eq!(authed_web_actor, web_actor);

    let grant = allowlisted_oidc
        .authorize(web_actor.clone(), request.clone())
        .expect("allowlisted first-party web session should authorize desktop client");
    assert_eq!(grant.redirect_uri, "http://127.0.0.1:49152/callback");

    let exchanged = allowlisted_oidc
        .exchange(TenantCodeExchange {
            browser_origin: None,
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: grant.code,
            redirect_uri: "http://127.0.0.1:49152/callback".into(),
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier.clone())),
        })
        .expect("cross-client code exchange should succeed");

    // Issued session, access token, refresh token, and ID token strictly belong to desktop-app
    assert_eq!(exchanged.login.session.client_id, "desktop-app");
    assert_eq!(exchanged.login.session.device_id, None);
    assert_eq!(
        exchanged.login.session.scope.as_deref(),
        Some("openid profile")
    );
    assert_eq!(
        exchanged.id_token.as_ref().unwrap().expose_secret(),
        "id/t1/a/desktop-app"
    );
    assert!(desktop_auth
        .authenticate(exchanged.login.tokens.access_token.clone())
        .is_ok());
    assert_eq!(
        web_auth.authenticate(exchanged.login.tokens.access_token.clone()),
        Err(TenantAuthError::InvalidSession)
    );
    let desktop_refresh = exchanged.login.tokens.refresh_token.clone().unwrap();
    assert_eq!(
        web_auth.refresh_ordinary(desktop_refresh.clone()),
        Err(TenantAuthError::InvalidRefresh)
    );
    assert!(matches!(
        desktop_auth.refresh_ordinary(desktop_refresh),
        Ok(TenantRefreshOutcome::Rotated { ref session, .. }) if session.client_id == "desktop-app"
    ));

    // OIDC resource endpoints on desktop-app still reject web-app's access token
    assert_eq!(
        allowlisted_oidc.user_info(web_login.tokens.access_token.clone()),
        Err(TenantAuthError::InvalidSession)
    );

    // 3. Revoked source session between authorize() and exchange() must fail without consuming code
    let pending_for_revoke = allowlisted_oidc
        .authorize(web_actor.clone(), request.clone())
        .unwrap();
    s.0.lock()
        .unwrap()
        .sessions
        .iter_mut()
        .find(|sess| sess.id == web_actor.session_id)
        .unwrap()
        .status = SessionStatus::Revoked;
    assert_eq!(
        allowlisted_oidc.authorize(web_actor.clone(), request.clone()),
        Err(TenantAuthError::InvalidSession)
    );
    assert_eq!(
        allowlisted_oidc.exchange(TenantCodeExchange {
            browser_origin: None,
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: pending_for_revoke.code,
            redirect_uri: "http://127.0.0.1:49152/callback".into(),
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier.clone())),
        }),
        Err(TenantAuthError::InvalidSession)
    );

    // 4. Expired source session must fail at authorize() and exchange()
    {
        let mut d = s.0.lock().unwrap();
        let sess = d
            .sessions
            .iter_mut()
            .find(|sess| sess.id == web_actor.session_id)
            .unwrap();
        sess.status = SessionStatus::Active;
        sess.expires_at = C.now();
    }
    assert_eq!(
        allowlisted_oidc.authorize(web_actor.clone(), request.clone()),
        Err(TenantAuthError::InvalidSession)
    );

    // Restore active web session for device_id & purpose checks
    {
        let mut d = s.0.lock().unwrap();
        let sess = d
            .sessions
            .iter_mut()
            .find(|sess| sess.id == web_actor.session_id)
            .unwrap();
        sess.expires_at = C.now() + Duration::from_secs(120);
    }

    // 5. Device-bound source session is rejected at authorize() and exchange()
    let pending_for_device = allowlisted_oidc
        .authorize(web_actor.clone(), request.clone())
        .unwrap();
    {
        let mut d = s.0.lock().unwrap();
        let sess = d
            .sessions
            .iter_mut()
            .find(|sess| sess.id == web_actor.session_id)
            .unwrap();
        sess.device_id = Some("dev-web-1".into());
    }
    assert_eq!(
        allowlisted_oidc.authorize(web_actor.clone(), request.clone()),
        Err(TenantAuthError::InvalidSession)
    );
    assert_eq!(
        allowlisted_oidc.exchange(TenantCodeExchange {
            browser_origin: None,
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: pending_for_device.code,
            redirect_uri: "http://127.0.0.1:49152/callback".into(),
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier.clone())),
        }),
        Err(TenantAuthError::DeviceProofRequired)
    );

    // 6. Target requiring device proof rejects device-less cross-client source session
    {
        let mut d = s.0.lock().unwrap();
        let sess = d
            .sessions
            .iter_mut()
            .find(|sess| sess.id == web_actor.session_id)
            .unwrap();
        sess.device_id = None;
    }
    let proof_required_oidc = CoreTenantOidcService::new(
        svc_for_client("desktop-app", policy.clone(), s.clone(), true),
        "https://idp.example.com".into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid profile".into(),
        Secrets,
    )
    .unwrap()
    .with_allowed_source_client_ids(vec!["web-app".into()]);
    assert_eq!(
        proof_required_oidc.authorize(web_actor.clone(), request.clone()),
        Err(TenantAuthError::DeviceProofRequired)
    );

    // 7. Management-purpose source session is rejected even if client_id is in allowlist
    {
        let mut d = s.0.lock().unwrap();
        let sess = d
            .sessions
            .iter_mut()
            .find(|sess| sess.id == web_actor.session_id)
            .unwrap();
        sess.purpose = AccessTokenPurpose::Management;
    }
    assert_eq!(
        allowlisted_oidc.authorize(web_actor.clone(), request.clone()),
        Err(TenantAuthError::InvalidSession)
    );

    // 8. Restricted short-lived browser source session is still rejected under browser isolation
    {
        let mut d = s.0.lock().unwrap();
        let sess = d
            .sessions
            .iter_mut()
            .find(|sess| sess.id == web_actor.session_id)
            .unwrap();
        sess.purpose = AccessTokenPurpose::Business;
        sess.expires_at = sess.created_at + Duration::from_secs(60);
    }
    let isolated_oidc = CoreTenantOidcService::new(
        svc_for_client("desktop-app", policy, s, false)
            .with_restricted_browser_isolation(120)
            .unwrap(),
        "https://idp.example.com".into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid profile".into(),
        Secrets,
    )
    .unwrap()
    .with_allowed_source_client_ids(vec!["web-app".into()]);
    assert_eq!(
        isolated_oidc.authorize(web_actor, request),
        Err(TenantAuthError::InvalidSession)
    );
}
