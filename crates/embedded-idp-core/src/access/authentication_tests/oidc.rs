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
        if let Some(custom) = self.d.custom_clients.get(client) {
            return Ok(Some(custom.clone()));
        }
        Ok(self
            .d
            .clients
            .iter()
            .any(|c| c == client)
            .then(|| OidcClient {
                client_id: client.into(),
                client_name: "test".into(),
                redirect_uris: vec![if self.d.confidential_client {
                    "https://client.test/callback".into()
                } else {
                    "testapp://callback".into()
                }],
                client_type: if self.d.confidential_client {
                    OidcClientType::ConfidentialWeb
                } else {
                    OidcClientType::PublicDesktop
                },
                pkce_required: true,
                client_secret_hash: self.d.confidential_client.then(|| "synthetic-hash".into()),
            }))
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
        .rotate_refresh(exchanged.login.tokens.refresh_token)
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

fn s256_challenge(verifier: &str) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use sha2::{Digest, Sha256};
    Base64UrlUnpadded::encode_string(&Sha256::digest(verifier.as_bytes()))
}

#[test]
fn authorize_and_exchange_support_rfc8252_dynamic_loopback_ports_and_private_use_uris() {
    let s = seed();
    let policy = LoginTenantPolicy::Fixed {
        tenant_id: "t1".into(),
    };
    {
        let mut d = s.0.lock().unwrap();
        d.clients.push("desktop-app".into());
        d.custom_clients.insert(
            "desktop-app".into(),
            OidcClient {
                client_id: "desktop-app".into(),
                client_name: "Desktop App".into(),
                redirect_uris: vec![
                    "http://127.0.0.1/callback".into(),
                    "http://[::1]/callback".into(),
                    "com.example.desktop:/oauth/callback".into(),
                    "http://localhost/callback".into(),
                ],
                client_type: OidcClientType::PublicDesktop,
                pkce_required: true,
                client_secret_hash: None,
            },
        );
    }
    let auth = svc_client_with_proof(
        TenancyMode::Enabled,
        policy.clone(),
        s.clone(),
        "desktop-app",
        "desktop-login",
        false,
    );
    let TenantLoginOutcome::Authenticated(initial) = auth.login(login()).unwrap() else {
        panic!()
    };
    let actor = auth
        .authenticate(initial.tokens.access_token.clone())
        .unwrap();
    let oidc = CoreTenantOidcService::new(
        svc_client_with_proof(
            TenancyMode::Enabled,
            policy.clone(),
            s.clone(),
            "desktop-app",
            "desktop-login",
            false,
        ),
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

    let verifier = "v".repeat(48);
    let challenge = s256_challenge(&verifier);

    // 1. Dynamic IPv4 loopback port: persisted with actual port; exchange requires exact port.
    let ipv4_uri = "http://127.0.0.1:49152/callback".to_string();
    let grant = oidc
        .authorize(
            actor.clone(),
            TenantAuthorizationRequest {
                response_type: "code".into(),
                client_id: "desktop-app".into(),
                redirect_uri: ipv4_uri.clone(),
                scope: "openid".into(),
                state: Some("st-1".into()),
                nonce: Some("nonce-1".into()),
                code_challenge: Some(challenge.clone()),
                code_challenge_method: Some(PkceChallengeMethod::S256),
            },
        )
        .unwrap();
    assert_eq!(grant.redirect_uri, ipv4_uri);
    assert_eq!(
        s.0.lock()
            .unwrap()
            .authorizations
            .last()
            .unwrap()
            .redirect_uri,
        ipv4_uri
    );

    // Exchange with a different port or omitted port must fail without consuming the code.
    for wrong_uri in [
        "http://127.0.0.1:49153/callback",
        "http://127.0.0.1/callback",
        "http://[::1]:49152/callback",
    ] {
        assert_eq!(
            oidc.exchange(TenantCodeExchange {
                grant_type: "authorization_code".into(),
                client_id: "desktop-app".into(),
                code: grant.code.clone(),
                redirect_uri: wrong_uri.into(),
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
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: grant.code,
            redirect_uri: ipv4_uri,
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier.clone())),
        })
        .unwrap();
    assert_eq!(exchanged.login.session.client_id, "desktop-app");
    assert_eq!(
        exchanged.id_token.as_ref().unwrap().expose_secret(),
        "id/t1/a/desktop-app"
    );

    // 2. Dynamic IPv6 loopback port [::1].
    let ipv6_uri = "http://[::1]:54321/callback".to_string();
    let ipv6_grant = oidc
        .authorize(
            actor.clone(),
            TenantAuthorizationRequest {
                response_type: "code".into(),
                client_id: "desktop-app".into(),
                redirect_uri: ipv6_uri.clone(),
                scope: "openid".into(),
                state: None,
                nonce: None,
                code_challenge: Some(challenge.clone()),
                code_challenge_method: Some(PkceChallengeMethod::S256),
            },
        )
        .unwrap();
    assert_eq!(ipv6_grant.redirect_uri, ipv6_uri);
    assert_eq!(
        oidc.exchange(TenantCodeExchange {
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: ipv6_grant.code.clone(),
            redirect_uri: "http://[::1]:54322/callback".into(),
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier.clone())),
        }),
        Err(TenantAuthError::InvalidGrant)
    );
    assert!(oidc
        .exchange(TenantCodeExchange {
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: ipv6_grant.code,
            redirect_uri: ipv6_uri,
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier.clone())),
        })
        .is_ok());

    // 3. RFC 8252 §7.1 single-slash dotted private-use URI.
    let private_uri = "com.example.desktop:/oauth/callback".to_string();
    let private_grant = oidc
        .authorize(
            actor.clone(),
            TenantAuthorizationRequest {
                response_type: "code".into(),
                client_id: "desktop-app".into(),
                redirect_uri: private_uri.clone(),
                scope: "openid".into(),
                state: None,
                nonce: None,
                code_challenge: Some(challenge.clone()),
                code_challenge_method: Some(PkceChallengeMethod::S256),
            },
        )
        .unwrap();
    assert!(oidc
        .exchange(TenantCodeExchange {
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: private_grant.code,
            redirect_uri: private_uri,
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier.clone())),
        })
        .is_ok());

    // 4. Reject invalid ports, host confusion, wrong path, fragments, and localhost dynamic ports.
    for rejected_uri in [
        "http://127.0.0.1:0/callback",
        "http://[::1]:0/callback",
        "http://127.0.0.1:49152/other",
        "http://127.0.0.1.example.com/callback",
        "http://127.0.0.1@example.com/callback",
        "http://localhost:49152/callback",
        "http://127.0.0.1:49152/callback#frag",
        "com.example.desktop:/oauth/callback#frag",
    ] {
        assert_eq!(
            oidc.authorize(
                actor.clone(),
                TenantAuthorizationRequest {
                    response_type: "code".into(),
                    client_id: "desktop-app".into(),
                    redirect_uri: rejected_uri.into(),
                    scope: "openid".into(),
                    state: None,
                    nonce: None,
                    code_challenge: Some(challenge.clone()),
                    code_challenge_method: Some(PkceChallengeMethod::S256),
                },
            ),
            Err(TenantAuthError::InvalidAuthorization),
            "expected authorize to reject {rejected_uri}"
        );
    }

    // 5. If client updates registered redirect URI to a fixed port before exchange, exchange rejects.
    let pending_grant = oidc
        .authorize(
            actor.clone(),
            TenantAuthorizationRequest {
                response_type: "code".into(),
                client_id: "desktop-app".into(),
                redirect_uri: "http://127.0.0.1:50001/callback".into(),
                scope: "openid".into(),
                state: None,
                nonce: None,
                code_challenge: Some(challenge.clone()),
                code_challenge_method: Some(PkceChallengeMethod::S256),
            },
        )
        .unwrap();
    {
        let mut d = s.0.lock().unwrap();
        d.custom_clients
            .get_mut("desktop-app")
            .unwrap()
            .redirect_uris = vec!["http://127.0.0.1:8080/callback".into()];
    }
    assert_eq!(
        oidc.exchange(TenantCodeExchange {
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: pending_grant.code,
            redirect_uri: "http://127.0.0.1:50001/callback".into(),
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier)),
        }),
        Err(TenantAuthError::InvalidGrant)
    );
    // And fixed-port client rejects a different port at authorize time too.
    assert_eq!(
        oidc.authorize(
            actor,
            TenantAuthorizationRequest {
                response_type: "code".into(),
                client_id: "desktop-app".into(),
                redirect_uri: "http://127.0.0.1:9090/callback".into(),
                scope: "openid".into(),
                state: None,
                nonce: None,
                code_challenge: Some(challenge),
                code_challenge_method: Some(PkceChallengeMethod::S256),
            },
        ),
        Err(TenantAuthError::InvalidAuthorization)
    );
}

#[test]
fn cross_client_authorization_requires_opt_in_allowlist_and_isolates_target_client_tokens() {
    let s = seed();
    let policy = LoginTenantPolicy::Fixed {
        tenant_id: "t1".into(),
    };
    {
        let mut d = s.0.lock().unwrap();
        d.clients
            .extend(["web-app".into(), "desktop-app".into(), "other-app".into()]);
        d.custom_clients.insert(
            "web-app".into(),
            OidcClient {
                client_id: "web-app".into(),
                client_name: "Web App".into(),
                redirect_uris: vec!["https://web.example.com/callback".into()],
                client_type: OidcClientType::ConfidentialWeb,
                pkce_required: true,
                client_secret_hash: Some("synthetic-hash".into()),
            },
        );
        d.custom_clients.insert(
            "desktop-app".into(),
            OidcClient {
                client_id: "desktop-app".into(),
                client_name: "Desktop App".into(),
                redirect_uris: vec![
                    "http://127.0.0.1/callback".into(),
                    "com.example.desktop:/oauth/callback".into(),
                ],
                client_type: OidcClientType::PublicDesktop,
                pkce_required: true,
                client_secret_hash: None,
            },
        );
        d.custom_clients.insert(
            "other-app".into(),
            OidcClient {
                client_id: "other-app".into(),
                client_name: "Other App".into(),
                redirect_uris: vec!["https://other.example.com/callback".into()],
                client_type: OidcClientType::ConfidentialWeb,
                pkce_required: true,
                client_secret_hash: Some("synthetic-hash".into()),
            },
        );
    }

    let web_auth = svc_client_with_proof(
        TenancyMode::Enabled,
        policy.clone(),
        s.clone(),
        "web-app",
        "web-login",
        false,
    );
    let desktop_auth = svc_client_with_proof(
        TenancyMode::Enabled,
        policy.clone(),
        s.clone(),
        "desktop-app",
        "desktop-login",
        false,
    );
    let other_auth = svc_client_with_proof(
        TenancyMode::Enabled,
        policy.clone(),
        s.clone(),
        "other-app",
        "other-login",
        false,
    );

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

    let make_desktop_oidc = || {
        CoreTenantOidcService::new(
            svc_client_with_proof(
                TenancyMode::Enabled,
                policy.clone(),
                s.clone(),
                "desktop-app",
                "desktop-login",
                false,
            ),
            "https://idp.example.com".into(),
            OidcConfig {
                authorization_code_ttl_secs: 60,
                require_pkce_for_public_clients: true,
            },
            "openid profile email".into(),
            Secrets,
        )
        .unwrap()
        .with_required_s256_pkce()
    };

    let verifier = "w".repeat(48);
    let request = TenantAuthorizationRequest {
        response_type: "code".into(),
        client_id: "desktop-app".into(),
        redirect_uri: "http://127.0.0.1:52100/callback".into(),
        scope: "openid profile".into(),
        state: Some("state-cross".into()),
        nonce: Some("nonce-cross".into()),
        code_challenge: Some(s256_challenge(&verifier)),
        code_challenge_method: Some(PkceChallengeMethod::S256),
    };

    // Default (no allowlist): cross-client web session is rejected (100% backward compatible).
    let default_oidc = make_desktop_oidc();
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

    // Opt-in allowlist permits first-party web-app session to authorize desktop-app.
    let cross_oidc = make_desktop_oidc().with_allowed_source_client_ids(vec!["web-app".into()]);

    // Unlisted client is still rejected.
    assert_eq!(
        cross_oidc.authorize(other_actor, request.clone()),
        Err(TenantAuthError::InvalidSession)
    );
    assert_eq!(
        TenantOidcAuthorizationService::authenticate(
            &cross_oidc,
            other_login.tokens.access_token.clone()
        ),
        Err(TenantAuthError::InvalidSession)
    );

    // Management session is rejected even when client_id matches the allowlist.
    {
        let mut d = s.0.lock().unwrap();
        d.sessions.push(TenantSession {
            purpose: AccessTokenPurpose::Management,
            tenant_id: "t1".into(),
            id: "sess-mgmt-web".into(),
            account_id: "a".into(),
            client_id: "web-app".into(),
            device_id: None,
            scope: None,
            authenticated_at: C.now(),
            status: SessionStatus::Active,
            created_at: C.now(),
            expires_at: C.now() + Duration::from_secs(120),
            refresh_token_version: 1,
        });
    }
    assert_eq!(
        cross_oidc.authorize(
            AccessActor {
                tenant_id: "t1".into(),
                subject_id: "a".into(),
                session_id: "sess-mgmt-web".into(),
            },
            request.clone(),
        ),
        Err(TenantAuthError::InvalidSession)
    );

    // Transport authenticate accepts whitelisted web-app token, while user_info strictly rejects it.
    assert_eq!(
        TenantOidcAuthorizationService::authenticate(
            &cross_oidc,
            web_login.tokens.access_token.clone()
        )
        .unwrap(),
        web_actor
    );
    assert_eq!(
        cross_oidc.user_info(web_login.tokens.access_token.clone()),
        Err(TenantAuthError::InvalidSession)
    );

    // Authorize + exchange produces independent desktop-app session, tokens, and ID token aud.
    let grant = cross_oidc
        .authorize(web_actor.clone(), request.clone())
        .unwrap();
    assert_eq!(grant.redirect_uri, request.redirect_uri);

    // Removing the allowlist before exchange prevents redeeming the previously issued code.
    assert_eq!(
        default_oidc.exchange(TenantCodeExchange {
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: grant.code.clone(),
            redirect_uri: request.redirect_uri.clone(),
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier.clone())),
        }),
        Err(TenantAuthError::InvalidSession)
    );

    let exchanged = cross_oidc
        .exchange(TenantCodeExchange {
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: grant.code,
            redirect_uri: request.redirect_uri.clone(),
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier.clone())),
        })
        .unwrap();
    assert_eq!(exchanged.login.session.client_id, "desktop-app");
    assert!(exchanged.login.session.device_id.is_none());
    assert_ne!(exchanged.login.session.id, web_login.session.id);
    assert_eq!(exchanged.scope, "openid profile");
    assert_eq!(
        exchanged.id_token.as_ref().unwrap().expose_secret(),
        "id/t1/a/desktop-app"
    );

    // Target tokens belong strictly to desktop-app and are rejected by web-app.
    assert!(desktop_auth
        .authenticate(exchanged.login.tokens.access_token.clone())
        .is_ok());
    assert_eq!(
        web_auth.authenticate(exchanged.login.tokens.access_token.clone()),
        Err(TenantAuthError::InvalidSession)
    );
    let user_info = cross_oidc
        .user_info(exchanged.login.tokens.access_token.clone())
        .unwrap();
    assert_eq!(user_info.client_id, "desktop-app");
    assert!(user_info.display_name.is_some());
    assert!(user_info.email.is_none());

    // Refresh token belongs to desktop-app and cannot rotate on web-app.
    assert_eq!(
        web_auth.rotate_refresh(exchanged.login.tokens.refresh_token.clone()),
        Err(TenantAuthError::InvalidRefresh)
    );
    let TenantRefreshOutcome::Rotated { session, .. } = desktop_auth
        .rotate_refresh(exchanged.login.tokens.refresh_token)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(session.client_id, "desktop-app");

    // Target client itself can still authorize itself when allowlist is configured.
    let desktop_actor = desktop_auth
        .authenticate(exchanged.login.tokens.access_token)
        .unwrap();
    let self_grant = cross_oidc.authorize(desktop_actor, request).unwrap();
    assert!(cross_oidc
        .exchange(TenantCodeExchange {
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: self_grant.code,
            redirect_uri: self_grant.redirect_uri,
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier)),
        })
        .is_ok());
}

#[test]
fn cross_client_authorization_preserves_expiry_revocation_and_device_checks() {
    let s = seed();
    let policy = LoginTenantPolicy::Fixed {
        tenant_id: "t1".into(),
    };
    {
        let mut d = s.0.lock().unwrap();
        d.clients.extend(["web-app".into(), "desktop-app".into()]);
        d.custom_clients.insert(
            "web-app".into(),
            OidcClient {
                client_id: "web-app".into(),
                client_name: "Web App".into(),
                redirect_uris: vec!["https://web.example.com/callback".into()],
                client_type: OidcClientType::ConfidentialWeb,
                pkce_required: true,
                client_secret_hash: Some("synthetic-hash".into()),
            },
        );
        d.custom_clients.insert(
            "desktop-app".into(),
            OidcClient {
                client_id: "desktop-app".into(),
                client_name: "Desktop App".into(),
                redirect_uris: vec!["com.example.desktop:/oauth/callback".into()],
                client_type: OidcClientType::PublicDesktop,
                pkce_required: true,
                client_secret_hash: None,
            },
        );
    }

    let web_auth = svc_client_with_proof(
        TenancyMode::Enabled,
        policy.clone(),
        s.clone(),
        "web-app",
        "web-login",
        false,
    );
    let TenantLoginOutcome::Authenticated(web_login) = web_auth.login(login()).unwrap() else {
        panic!()
    };
    let web_actor = web_auth
        .authenticate(web_login.tokens.access_token.clone())
        .unwrap();

    let oidc = CoreTenantOidcService::new(
        svc_client_with_proof(
            TenancyMode::Enabled,
            policy.clone(),
            s.clone(),
            "desktop-app",
            "desktop-login",
            false,
        ),
        "https://idp.example.com".into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid".into(),
        Secrets,
    )
    .unwrap()
    .with_required_s256_pkce()
    .with_allowed_source_client_ids(vec!["web-app".into()]);

    let verifier = "z".repeat(48);
    let request = TenantAuthorizationRequest {
        response_type: "code".into(),
        client_id: "desktop-app".into(),
        redirect_uri: "com.example.desktop:/oauth/callback".into(),
        scope: "openid".into(),
        state: None,
        nonce: None,
        code_challenge: Some(s256_challenge(&verifier)),
        code_challenge_method: Some(PkceChallengeMethod::S256),
    };

    // 1. Source session revoked after authorize -> exchange fails and code remains unconsumed.
    let grant = oidc.authorize(web_actor.clone(), request.clone()).unwrap();
    {
        let mut d = s.0.lock().unwrap();
        d.sessions
            .iter_mut()
            .find(|sess| sess.id == web_actor.session_id)
            .unwrap()
            .status = SessionStatus::Revoked;
    }
    assert_eq!(
        oidc.authorize(web_actor.clone(), request.clone()),
        Err(TenantAuthError::InvalidSession)
    );
    assert_eq!(
        oidc.exchange(TenantCodeExchange {
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: grant.code.clone(),
            redirect_uri: request.redirect_uri.clone(),
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier.clone())),
        }),
        Err(TenantAuthError::InvalidSession)
    );
    assert!(s.0.lock().unwrap().authorizations[0].consumed_at.is_none());

    // 2. Source session expired -> both authorize and exchange fail.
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
        oidc.authorize(web_actor.clone(), request.clone()),
        Err(TenantAuthError::InvalidSession)
    );
    assert_eq!(
        oidc.exchange(TenantCodeExchange {
            grant_type: "authorization_code".into(),
            client_id: "desktop-app".into(),
            code: grant.code,
            redirect_uri: request.redirect_uri.clone(),
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier.clone())),
        }),
        Err(TenantAuthError::InvalidSession)
    );

    // 3. Target requiring device proof rejects device-less web source session.
    {
        let mut d = s.0.lock().unwrap();
        let sess = d
            .sessions
            .iter_mut()
            .find(|sess| sess.id == web_actor.session_id)
            .unwrap();
        sess.expires_at = C.now() + Duration::from_secs(120);
    }
    let proof_required_oidc = CoreTenantOidcService::new(
        svc_client_with_proof(
            TenancyMode::Enabled,
            policy.clone(),
            s.clone(),
            "desktop-app",
            "desktop-login",
            true,
        ),
        "https://idp.example.com".into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid".into(),
        Secrets,
    )
    .unwrap()
    .with_allowed_source_client_ids(vec!["web-app".into()]);
    assert_eq!(
        proof_required_oidc.authorize(web_actor.clone(), request.clone()),
        Err(TenantAuthError::DeviceProofRequired)
    );

    // 4. A source device belongs to web-app and cannot authorize desktop-app.
    let key_id = {
        use base64ct::{Base64UrlUnpadded, Encoding};
        Base64UrlUnpadded::encode_string(&[7; 32])
    };
    {
        let mut d = s.0.lock().unwrap();
        d.sessions
            .iter_mut()
            .find(|sess| sess.id == web_actor.session_id)
            .unwrap()
            .device_id = Some("dev-web-1".into());
        d.proof_devices.push(TenantProofDevice {
            tenant_id: "t1".into(),
            id: "dev-web-1".into(),
            client_id: "web-app".into(),
            proof_key_id: Some(key_id.clone()),
            status: DeviceStatus::Revoked,
            version: 1,
            key_version: Some(1),
        });
        d.proof_keys.push(TenantProofKey {
            tenant_id: "t1".into(),
            key_id: key_id.clone(),
            device_id: "dev-web-1".into(),
            public_jwk: "{}".into(),
            version: 1,
            status: DeviceProofKeyStatus::Active,
        });
        d.proof_bindings.push(TenantProofBinding {
            tenant_id: "t1".into(),
            account_id: "a".into(),
            device_id: "dev-web-1".into(),
            status: AccountDeviceBindingStatus::Active,
        });
    }
    // Revoked device on source session fails authorize.
    assert_eq!(
        oidc.authorize(web_actor.clone(), request.clone()),
        Err(TenantAuthError::InvalidSession)
    );

    // Even an active binding is only usable by its own client.
    {
        let mut d = s.0.lock().unwrap();
        d.proof_devices[0].status = DeviceStatus::Active;
    }
    assert_eq!(
        web_auth
            .authenticate(web_login.tokens.access_token.clone())
            .unwrap(),
        web_actor
    );
    let before = s.0.lock().unwrap().authorizations.len();
    for target in [&oidc, &proof_required_oidc] {
        assert_eq!(
            target.authorize(web_actor.clone(), request.clone()),
            Err(TenantAuthError::InvalidSession)
        );
        assert_eq!(
            TenantOidcAuthorizationService::authenticate(
                target,
                web_login.tokens.access_token.clone()
            ),
            Err(TenantAuthError::InvalidSession)
        );
    }
    assert_eq!(s.0.lock().unwrap().authorizations.len(), before);
}
