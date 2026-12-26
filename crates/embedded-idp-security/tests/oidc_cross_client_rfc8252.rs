use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use embedded_idp_core::{
    access::*, digest_refresh_token, AccessTokenValidator, AuthConfig, ClientSecretError,
    ClientSecretHasher, ClientSecretVerifier, Clock, IdGenerator, OidcClient, OidcClientType,
    OidcConfig, PhcClientSecretCodec, PkceChallengeMethod, RefreshTokenDigester,
    RefreshTokenGenerator, RefreshTokenRevocationReason, SecretString, SessionStatus, StoreError,
    TokenError,
};
use embedded_idp_security::{ProductionJwtConfig, Rs256JwtService, RsaSigningKeyConfig};
use serde_json::Value;
use sha2::{Digest, Sha256};

const NOW_SECS: u64 = 1_800_000_000;

#[derive(Clone)]
struct FixedClock(SystemTime);
impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        self.0
    }
}

#[derive(Clone, Default)]
struct SeqIds(Arc<AtomicUsize>);
impl IdGenerator for SeqIds {
    fn next_id(&self, prefix: &str) -> String {
        format!("{prefix}-{}", self.0.fetch_add(1, Ordering::Relaxed) + 1)
    }
}

#[derive(Clone, Default)]
struct SeqTokens(Arc<AtomicUsize>);
impl RefreshTokenGenerator for SeqTokens {
    fn generate_refresh_token(&self) -> Result<SecretString, TokenError> {
        Ok(SecretString::new(format!(
            "opaque-token-{}",
            self.0.fetch_add(1, Ordering::Relaxed) + 1
        )))
    }
}

#[derive(Clone, Copy)]
struct ShaDigester;
impl RefreshTokenDigester for ShaDigester {
    fn digest_refresh_token(&self, token: &str) -> Result<[u8; 32], TokenError> {
        Ok(digest_refresh_token(token))
    }
}

#[derive(Clone, Copy)]
struct SyntheticSecrets;
impl ClientSecretVerifier for SyntheticSecrets {
    fn verify_client_secret(&self, raw: &str, stored: &str) -> Result<bool, ClientSecretError> {
        Ok(raw == "synthetic-secret" && stored == "synthetic-hash")
    }
}

#[derive(Clone)]
struct StoreState {
    account: TenantLoginIdentity,
    tenant: Tenant,
    membership: TenantMembership,
    clients: BTreeMap<String, OidcClient>,
    sessions: Vec<TenantSession>,
    refreshes: Vec<TenantRefreshRecord>,
    authorizations: Vec<TenantAuthorizationCode>,
}

#[derive(Clone)]
struct MemoryStore(Arc<Mutex<StoreState>>);

struct MemoryTx {
    state: StoreState,
}

impl TenantAuthStore for MemoryStore {
    type Transaction<'a> = MemoryTx;

    fn auth_transaction<R>(
        &self,
        _mode: TenancyMode,
        run: impl FnOnce(&mut Self::Transaction<'_>) -> Result<R, TenantAuthError>,
    ) -> Result<R, TenantAuthError> {
        let mut guard = self.0.lock().unwrap();
        let mut tx = MemoryTx {
            state: guard.clone(),
        };
        let out = run(&mut tx)?;
        *guard = tx.state;
        Ok(out)
    }
}

impl TenantAuthTransaction for MemoryTx {
    fn lock_tenants(&mut self, _tenant_ids: &[String]) -> Result<(), StoreError> {
        Ok(())
    }

    fn lock_account_by_email(
        &mut self,
        email: &str,
    ) -> Result<Option<TenantLoginIdentity>, StoreError> {
        Ok((email == "user@example.com").then(|| self.state.account.clone()))
    }

    fn lock_account(
        &mut self,
        account_id: &str,
    ) -> Result<Option<TenantLoginIdentity>, StoreError> {
        Ok((account_id == self.state.account.id).then(|| self.state.account.clone()))
    }

    fn client_exists(&mut self, client_id: &str) -> Result<bool, StoreError> {
        Ok(self.state.clients.contains_key(client_id))
    }

    fn tenant(&mut self, tenant_id: &str) -> Result<Option<Tenant>, StoreError> {
        Ok((tenant_id == self.state.tenant.id).then(|| self.state.tenant.clone()))
    }

    fn membership(
        &mut self,
        tenant_id: &str,
        account_id: &str,
    ) -> Result<Option<TenantMembership>, StoreError> {
        Ok((tenant_id == self.state.membership.tenant_id
            && account_id == self.state.membership.subject_id)
            .then(|| self.state.membership.clone()))
    }

    fn find_selection(
        &mut self,
        _digest: &[u8; 32],
    ) -> Result<Option<TenantSelectionRecord>, StoreError> {
        Ok(None)
    }

    fn lock_selection(
        &mut self,
        _digest: &[u8; 32],
    ) -> Result<Option<TenantSelectionRecord>, StoreError> {
        Ok(None)
    }

    fn insert_selection(&mut self, _record: &TenantSelectionRecord) -> Result<(), StoreError> {
        Ok(())
    }

    fn consume_selection(&mut self, _id: &str, _now: SystemTime) -> Result<(), StoreError> {
        Ok(())
    }

    fn list_tenants(
        &mut self,
        _account_id: &str,
        _page: &AccessPageRequest,
    ) -> Result<Vec<SubjectTenant>, StoreError> {
        Ok(vec![])
    }

    fn session_device(
        &mut self,
        _tenant: &str,
        _account: &str,
        _device: &str,
    ) -> Result<Option<TenantSessionDevice>, StoreError> {
        Ok(None)
    }

    fn session(
        &mut self,
        tenant_id: &str,
        session_id: &str,
    ) -> Result<Option<TenantSession>, StoreError> {
        Ok(self
            .state
            .sessions
            .iter()
            .find(|s| s.tenant_id == tenant_id && s.id == session_id)
            .cloned())
    }

    fn insert_session(
        &mut self,
        session: &TenantSession,
        refresh_id: &str,
        digest: &[u8; 32],
        refresh_expires_at: SystemTime,
    ) -> Result<(), StoreError> {
        self.state.sessions.push(session.clone());
        self.state.refreshes.push(TenantRefreshRecord {
            tenant_id: session.tenant_id.clone(),
            id: refresh_id.to_string(),
            session_id: session.id.clone(),
            token_digest: *digest,
            token_version: session.refresh_token_version,
            issued_at: session.created_at,
            expires_at: refresh_expires_at,
            revoked_at: None,
            revocation_reason: None,
        });
        Ok(())
    }
}

impl TenantRefreshTransaction for MemoryTx {
    fn find_refresh(
        &mut self,
        digest: &[u8; 32],
    ) -> Result<Option<TenantRefreshRecord>, StoreError> {
        Ok(self
            .state
            .refreshes
            .iter()
            .find(|r| &r.token_digest == digest)
            .cloned())
    }

    fn lock_refresh_session(
        &mut self,
        tenant: &str,
        id: &str,
    ) -> Result<Option<TenantSession>, StoreError> {
        self.session(tenant, id)
    }

    fn lock_refresh_record(
        &mut self,
        tenant: &str,
        digest: &[u8; 32],
    ) -> Result<Option<TenantRefreshRecord>, StoreError> {
        Ok(self
            .state
            .refreshes
            .iter()
            .find(|r| r.tenant_id == tenant && &r.token_digest == digest)
            .cloned())
    }

    fn rotate_refresh_records(
        &mut self,
        session: &TenantSession,
        previous: &TenantRefreshRecord,
        next: &TenantRefreshRecord,
    ) -> Result<(), StoreError> {
        self.state
            .sessions
            .iter_mut()
            .find(|s| s.tenant_id == session.tenant_id && s.id == session.id)
            .unwrap()
            .refresh_token_version = next.token_version;
        let old = self
            .state
            .refreshes
            .iter_mut()
            .find(|r| r.tenant_id == previous.tenant_id && r.id == previous.id)
            .unwrap();
        old.revoked_at = Some(next.issued_at);
        old.revocation_reason = Some(RefreshTokenRevocationReason::Rotated);
        self.state.refreshes.push(next.clone());
        Ok(())
    }

    fn revoke_refresh_family(
        &mut self,
        session: &TenantSession,
        reason: RefreshTokenRevocationReason,
        now: SystemTime,
    ) -> Result<(), StoreError> {
        if let Some(target) = self
            .state
            .sessions
            .iter_mut()
            .find(|s| s.tenant_id == session.tenant_id && s.id == session.id)
        {
            target.status = SessionStatus::Revoked;
        }
        for refresh in self
            .state
            .refreshes
            .iter_mut()
            .filter(|r| r.tenant_id == session.tenant_id && r.session_id == session.id)
        {
            if refresh.revoked_at.is_none() {
                refresh.revoked_at = Some(now);
                refresh.revocation_reason = Some(reason);
            }
        }
        Ok(())
    }
}

impl TenantOidcTransaction for MemoryTx {
    fn oidc_client(&mut self, client: &str) -> Result<Option<OidcClient>, StoreError> {
        Ok(self.state.clients.get(client).cloned())
    }

    fn insert_authorization(&mut self, code: &TenantAuthorizationCode) -> Result<(), StoreError> {
        self.state.authorizations.push(code.clone());
        Ok(())
    }

    fn find_authorization(
        &mut self,
        digest: &[u8; 32],
    ) -> Result<Option<TenantAuthorizationCode>, StoreError> {
        Ok(self
            .state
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
            .state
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

impl TenantOidcResourceTransaction for MemoryTx {
    fn user_profile(
        &mut self,
        _tenant: &str,
        account: &str,
    ) -> Result<Option<TenantUserProfile>, StoreError> {
        Ok(Some(TenantUserProfile {
            subject_account_id: account.to_string(),
            email: "user@example.com".to_string(),
            display_name: Some("Example User".to_string()),
        }))
    }
}

fn signing_key(encoded: &str) -> RsaSigningKeyConfig {
    RsaSigningKeyConfig::from_private_key_der(Base64::decode_vec(encoded.trim()).unwrap()).unwrap()
}

fn jwt_service(audience: &str, key: RsaSigningKeyConfig) -> Rs256JwtService {
    Rs256JwtService::new(
        ProductionJwtConfig {
            issuer: "https://idp.example.com".to_string(),
            audience: audience.to_string(),
            scope: "openid profile email".to_string(),
            access_token_ttl_secs: 300,
            refresh_token_ttl_secs: 3600,
            clock_skew_secs: 30,
        },
        key,
        Vec::new(),
    )
    .unwrap()
}

fn jwt_payload(token: &str) -> Value {
    let encoded = token.split('.').nth(1).unwrap();
    let bytes = Base64UrlUnpadded::decode_vec(encoded).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn s256_challenge(verifier: &str) -> String {
    Base64UrlUnpadded::encode_string(&Sha256::digest(verifier.as_bytes()))
}

#[test]
fn first_party_web_session_authorizes_independent_desktop_oidc_client_with_rfc8252_and_distinct_jwt_aud(
) {
    let now = UNIX_EPOCH + Duration::from_secs(NOW_SECS);
    let clock = FixedClock(now);
    let ids = SeqIds::default();
    let tokens = SeqTokens::default();

    let mut clients = BTreeMap::new();
    clients.insert(
        "web-app".to_string(),
        OidcClient {
            client_id: "web-app".to_string(),
            client_name: "Web App".to_string(),
            redirect_uris: vec!["https://web.example.com/callback".to_string()],
            client_type: OidcClientType::ConfidentialWeb,
            pkce_required: true,
            client_secret_hash: Some("synthetic-hash".to_string()),
        },
    );
    clients.insert(
        "desktop-app".to_string(),
        OidcClient {
            client_id: "desktop-app".to_string(),
            client_name: "Desktop App".to_string(),
            redirect_uris: vec![
                "http://127.0.0.1/callback".to_string(),
                "http://[::1]/callback".to_string(),
                "com.example.desktop:/oauth/callback".to_string(),
            ],
            client_type: OidcClientType::PublicDesktop,
            pkce_required: true,
            client_secret_hash: None,
        },
    );

    let password_hash = PhcClientSecretCodec
        .hash_client_secret("synthetic-pass1")
        .unwrap();
    let store = MemoryStore(Arc::new(Mutex::new(StoreState {
        account: TenantLoginIdentity {
            id: "acct-example-1".to_string(),
            password_hash: SecretString::new(password_hash),
            active: true,
        },
        tenant: Tenant {
            id: "tenant-1".to_string(),
            name: "Tenant One".to_string(),
            status: TenantStatus::Active,
            allow_registration: true,
        },
        membership: TenantMembership {
            tenant_id: "tenant-1".to_string(),
            subject_id: "acct-example-1".to_string(),
            status: MembershipStatus::Active,
            joined_at: UNIX_EPOCH,
            version: 1,
        },
        clients,
        sessions: Vec::new(),
        refreshes: Vec::new(),
        authorizations: Vec::new(),
    })));

    let auth_config = AuthConfig {
        allow_local_registration: true,
        access_token_ttl_secs: 300,
        refresh_token_ttl_secs: 3600,
        session_ttl_secs: 3600,
        verification_code_ttl_secs: 300,
        password_min_length: 8,
        password_max_length: 128,
    };
    let policy = LoginTenantPolicy::Fixed {
        tenant_id: "tenant-1".to_string(),
    };

    let make_web_jwt = || {
        jwt_service(
            "web-api",
            signing_key(include_str!("fixtures/rsa_3072_key_1.pk8.b64")),
        )
    };
    let make_desktop_jwt = || {
        jwt_service(
            "desktop-api",
            signing_key(include_str!("fixtures/rsa_3072_key_2.pk8.b64")),
        )
    };
    let web_jwt = make_web_jwt();
    let desktop_jwt = make_desktop_jwt();

    let web_auth = CoreTenantAuthenticationService::new(
        TenancyMode::Enabled,
        auth_config.clone(),
        TenantLoginEntry {
            client_id: "web-app".to_string(),
            login_entry: "web-login".to_string(),
            policy: policy.clone(),
            require_device_proof: false,
        },
        store.clone(),
        make_web_jwt(),
        tokens.clone(),
        ShaDigester,
        clock.clone(),
        ids.clone(),
    )
    .unwrap();

    let desktop_auth = CoreTenantAuthenticationService::new(
        TenancyMode::Enabled,
        auth_config.clone(),
        TenantLoginEntry {
            client_id: "desktop-app".to_string(),
            login_entry: "desktop-oidc".to_string(),
            policy: policy.clone(),
            require_device_proof: false,
        },
        store.clone(),
        make_desktop_jwt(),
        tokens.clone(),
        ShaDigester,
        clock.clone(),
        ids.clone(),
    )
    .unwrap();

    let desktop_oidc = CoreTenantOidcService::new(
        CoreTenantAuthenticationService::new(
            TenancyMode::Enabled,
            auth_config,
            TenantLoginEntry {
                client_id: "desktop-app".to_string(),
                login_entry: "desktop-oidc".to_string(),
                policy,
                require_device_proof: false,
            },
            store.clone(),
            make_desktop_jwt(),
            tokens,
            ShaDigester,
            clock,
            ids,
        )
        .unwrap(),
        "https://idp.example.com".to_string(),
        OidcConfig {
            authorization_code_ttl_secs: 120,
            require_pkce_for_public_clients: true,
        },
        "openid profile email".to_string(),
        SyntheticSecrets,
    )
    .unwrap()
    .with_required_s256_pkce()
    .with_allowed_source_client_ids(vec!["web-app".to_string()]);

    // 1. User authenticates on first-party web-app (aud = "web-api").
    let TenantLoginOutcome::Authenticated(web_login) = web_auth
        .login(TenantPasswordLogin {
            email: "user@example.com".to_string(),
            password: SecretString::new("synthetic-pass1"),
        })
        .unwrap()
    else {
        panic!("expected authenticated web login")
    };
    let web_claims = jwt_payload(web_login.tokens.access_token.expose_secret());
    assert_eq!(web_claims["aud"], "web-api");
    assert_eq!(web_claims["client_id"], "web-app");

    let web_actor = web_auth
        .authenticate(web_login.tokens.access_token.clone())
        .unwrap();

    // 2. After explicit user consent, web-app session authorizes desktop-app with dynamic loopback port.
    let verifier = "pkce-verifier-for-desktop-app-0123456789abcdef";
    let loopback_uri = "http://127.0.0.1:51234/callback".to_string();
    let grant = desktop_oidc
        .authorize(
            web_actor.clone(),
            TenantAuthorizationRequest {
                response_type: "code".to_string(),
                client_id: "desktop-app".to_string(),
                redirect_uri: loopback_uri.clone(),
                scope: "openid profile".to_string(),
                state: Some("state-desktop".to_string()),
                nonce: Some("nonce-desktop".to_string()),
                code_challenge: Some(s256_challenge(verifier)),
                code_challenge_method: Some(PkceChallengeMethod::S256),
            },
        )
        .unwrap();
    assert_eq!(grant.redirect_uri, loopback_uri);

    // 3. Desktop app exchanges code with exact ephemeral port and receives tokens with desktop-api aud.
    let exchanged = desktop_oidc
        .exchange(TenantCodeExchange {
            grant_type: "authorization_code".to_string(),
            client_id: "desktop-app".to_string(),
            code: grant.code,
            redirect_uri: loopback_uri,
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier)),
        })
        .unwrap();

    assert_eq!(exchanged.login.session.client_id, "desktop-app");
    assert_ne!(exchanged.login.session.id, web_login.session.id);

    let desktop_access_claims = jwt_payload(exchanged.login.tokens.access_token.expose_secret());
    assert_eq!(desktop_access_claims["aud"], "desktop-api");
    assert_eq!(desktop_access_claims["client_id"], "desktop-app");
    assert_eq!(desktop_access_claims["scope"], "openid profile");
    assert_eq!(desktop_access_claims["sub"], "acct-example-1");
    assert_eq!(desktop_access_claims["tenant_id"], "tenant-1");
    assert_eq!(desktop_access_claims["sid"], exchanged.login.session.id);

    let id_token = exchanged.id_token.as_ref().expect("expected id_token");
    let id_claims = jwt_payload(id_token.expose_secret());
    assert_eq!(id_claims["tenant_id"], "tenant-1");
    assert_eq!(id_claims["aud"], "desktop-app");
    assert_eq!(id_claims["iss"], "https://idp.example.com");
    assert_eq!(id_claims["sub"], "acct-example-1");
    assert_eq!(id_claims["nonce"], "nonce-desktop");

    // 4. Verify strict JWT audience and client isolation between web-app and desktop-app.
    assert!(desktop_jwt
        .validate_access_token(exchanged.login.tokens.access_token.expose_secret(), now)
        .unwrap()
        .is_some());
    assert!(web_jwt
        .validate_access_token(exchanged.login.tokens.access_token.expose_secret(), now)
        .unwrap()
        .is_none());
    assert!(desktop_jwt
        .validate_access_token(web_login.tokens.access_token.expose_secret(), now)
        .unwrap()
        .is_none());
    assert!(desktop_auth
        .authenticate(exchanged.login.tokens.access_token.clone())
        .is_ok());
    assert_eq!(
        web_auth.authenticate(exchanged.login.tokens.access_token.clone()),
        Err(TenantAuthError::InvalidSession)
    );
    assert_eq!(
        desktop_oidc.user_info(web_login.tokens.access_token),
        Err(TenantAuthError::InvalidSession)
    );
    let user_info = desktop_oidc
        .user_info(exchanged.login.tokens.access_token)
        .unwrap();
    assert_eq!(user_info.client_id, "desktop-app");
    assert_eq!(user_info.display_name.as_deref(), Some("Example User"));
    assert_eq!(user_info.email, None);

    // 5. RFC 8252 §7.1 single-slash dotted private-use URI also works end-to-end.
    let private_uri = "com.example.desktop:/oauth/callback".to_string();
    let private_grant = desktop_oidc
        .authorize(
            web_actor,
            TenantAuthorizationRequest {
                response_type: "code".to_string(),
                client_id: "desktop-app".to_string(),
                redirect_uri: private_uri.clone(),
                scope: "openid".to_string(),
                state: None,
                nonce: None,
                code_challenge: Some(s256_challenge(verifier)),
                code_challenge_method: Some(PkceChallengeMethod::S256),
            },
        )
        .unwrap();
    let private_exchanged = desktop_oidc
        .exchange(TenantCodeExchange {
            grant_type: "authorization_code".to_string(),
            client_id: "desktop-app".to_string(),
            code: private_grant.code,
            redirect_uri: private_uri,
            client_secret: None,
            code_verifier: Some(SecretString::new(verifier)),
        })
        .unwrap();
    assert_eq!(private_exchanged.login.session.client_id, "desktop-app");
    assert_eq!(
        jwt_payload(private_exchanged.login.tokens.access_token.expose_secret())["aud"],
        "desktop-api"
    );
}
