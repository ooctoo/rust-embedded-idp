use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use embedded_idp_core::access::*;
use embedded_idp_core::{
    digest_refresh_token, AccessTokenPurpose, AccessTokenValidator, AuthConfig, ClientSecretError,
    ClientSecretVerifier, Clock, IdGenerator, OidcClient, OidcClientType, OidcConfig,
    PkceChallengeMethod, RefreshTokenDigester, RefreshTokenGenerator, RefreshTokenRevocationReason,
    SecretString, SessionStatus, StoreError, TokenError,
};
use embedded_idp_security::{JwtService, JwtSigningAlgorithm, JwtSigningKey, ProductionJwtConfig};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy)]
struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }
}

#[derive(Clone, Copy)]
struct SeqIds;
impl IdGenerator for SeqIds {
    fn next_id(&self, prefix: &str) -> String {
        static NEXT: AtomicUsize = AtomicUsize::new(1);
        format!("{prefix}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

#[derive(Clone, Copy)]
struct SeqTokens;
impl RefreshTokenGenerator for SeqTokens {
    fn generate_refresh_token(&self) -> Result<SecretString, TokenError> {
        Ok(SecretString::new(SeqIds.next_id("tok")))
    }
}

#[derive(Clone, Copy)]
struct ShaDigester;
impl RefreshTokenDigester for ShaDigester {
    fn digest_refresh_token(&self, raw: &str) -> Result<[u8; 32], TokenError> {
        Ok(digest_refresh_token(raw))
    }
}

struct NoopSecrets;
impl ClientSecretVerifier for NoopSecrets {
    fn verify_client_secret(&self, _raw: &str, _stored: &str) -> Result<bool, ClientSecretError> {
        Ok(false)
    }
}

#[derive(Clone)]
struct MemoryData {
    accounts: BTreeMap<String, TenantLoginIdentity>,
    tenants: BTreeMap<String, Tenant>,
    memberships: Vec<TenantMembership>,
    clients: BTreeMap<String, OidcClient>,
    sessions: Vec<TenantSession>,
    refreshes: Vec<TenantRefreshRecord>,
    authorizations: Vec<TenantAuthorizationCode>,
}

#[derive(Clone)]
struct MemoryStore(Arc<Mutex<MemoryData>>);

struct MemoryTx<'a> {
    data: MemoryData,
    _store: &'a MemoryStore,
}

impl TenantAuthStore for MemoryStore {
    type Transaction<'a> = MemoryTx<'a>;

    fn credential_snapshot_by_email(
        &self,
        _mode: TenancyMode,
        email: &str,
    ) -> Result<Option<TenantLoginIdentity>, TenantAuthError> {
        let data = self.0.lock().unwrap();
        Ok((email == "user@example.com")
            .then(|| data.accounts.get("acct-1").cloned())
            .flatten())
    }

    fn auth_transaction<R>(
        &self,
        _mode: TenancyMode,
        run: impl FnOnce(&mut Self::Transaction<'_>) -> Result<R, TenantAuthError>,
    ) -> Result<R, TenantAuthError> {
        let mut guard = self.0.lock().unwrap();
        let mut tx = MemoryTx {
            data: guard.clone(),
            _store: self,
        };
        let result = run(&mut tx);
        if result.is_ok() {
            *guard = tx.data;
        }
        result
    }
}

impl TenantAuthTransaction for MemoryTx<'_> {
    fn lock_tenants(&mut self, _tenant_ids: &[String]) -> Result<(), StoreError> {
        Ok(())
    }

    fn lock_account_by_email(
        &mut self,
        email: &str,
    ) -> Result<Option<TenantLoginIdentity>, StoreError> {
        Ok((email == "user@example.com")
            .then(|| self.data.accounts.get("acct-1").cloned())
            .flatten())
    }

    fn lock_account(
        &mut self,
        account_id: &str,
    ) -> Result<Option<TenantLoginIdentity>, StoreError> {
        Ok(self.data.accounts.get(account_id).cloned())
    }

    fn client_exists(&mut self, client_id: &str) -> Result<bool, StoreError> {
        Ok(self.data.clients.contains_key(client_id))
    }

    fn tenant(&mut self, tenant_id: &str) -> Result<Option<Tenant>, StoreError> {
        Ok(self.data.tenants.get(tenant_id).cloned())
    }

    fn membership(
        &mut self,
        tenant_id: &str,
        account_id: &str,
    ) -> Result<Option<TenantMembership>, StoreError> {
        Ok(self
            .data
            .memberships
            .iter()
            .find(|m| m.tenant_id == tenant_id && m.subject_id == account_id)
            .cloned())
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

    fn has_tenant_management_grant(
        &mut self,
        _tenant_id: &str,
        _account_id: &str,
    ) -> Result<bool, StoreError> {
        Ok(false)
    }

    fn list_tenants(
        &mut self,
        _account_id: &str,
        _purpose: AccessTokenPurpose,
        _page: &AccessPageRequest,
    ) -> Result<Vec<SubjectTenant>, StoreError> {
        Ok(Vec::new())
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
            .data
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
        self.data.sessions.push(session.clone());
        self.data.refreshes.push(TenantRefreshRecord {
            tenant_id: session.tenant_id.clone(),
            id: refresh_id.into(),
            session_id: session.id.clone(),
            token_digest: *digest,
            token_version: 1,
            issued_at: session.created_at,
            expires_at: refresh_expires_at,
            revoked_at: None,
            revocation_reason: None,
        });
        Ok(())
    }
}

impl TenantRefreshTransaction for MemoryTx<'_> {
    fn find_refresh(
        &mut self,
        digest: &[u8; 32],
    ) -> Result<Option<TenantRefreshRecord>, StoreError> {
        Ok(self
            .data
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
            .data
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
        self.data
            .sessions
            .iter_mut()
            .find(|s| s.tenant_id == session.tenant_id && s.id == session.id)
            .unwrap()
            .refresh_token_version = next.token_version;
        let old = self
            .data
            .refreshes
            .iter_mut()
            .find(|r| r.tenant_id == previous.tenant_id && r.id == previous.id)
            .unwrap();
        old.revoked_at = Some(next.issued_at);
        old.revocation_reason = Some(RefreshTokenRevocationReason::Rotated);
        self.data.refreshes.push(next.clone());
        Ok(())
    }

    fn revoke_refresh_family(
        &mut self,
        session: &TenantSession,
        reason: RefreshTokenRevocationReason,
        now: SystemTime,
    ) -> Result<(), StoreError> {
        self.data
            .sessions
            .iter_mut()
            .find(|s| s.tenant_id == session.tenant_id && s.id == session.id)
            .unwrap()
            .status = SessionStatus::Revoked;
        for r in &mut self.data.refreshes {
            if r.tenant_id == session.tenant_id && r.session_id == session.id {
                r.revoked_at = Some(now);
                r.revocation_reason = Some(reason);
            }
        }
        Ok(())
    }
}

impl TenantOidcTransaction for MemoryTx<'_> {
    fn oidc_client(&mut self, client: &str) -> Result<Option<OidcClient>, StoreError> {
        Ok(self.data.clients.get(client).cloned())
    }

    fn insert_authorization(&mut self, code: &TenantAuthorizationCode) -> Result<(), StoreError> {
        self.data.authorizations.push(code.clone());
        Ok(())
    }

    fn find_authorization(
        &mut self,
        digest: &[u8; 32],
    ) -> Result<Option<TenantAuthorizationCode>, StoreError> {
        Ok(self
            .data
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
        let row = self
            .data
            .authorizations
            .iter_mut()
            .find(|c| {
                c.tenant_id == tenant
                    && &c.code_digest == digest
                    && c.consumed_at.is_none()
                    && c.expires_at > now
            })
            .ok_or(StoreError::Conflict("authorization_code"))?;
        row.consumed_at = Some(now);
        Ok(())
    }
}

fn jwt_service(issuer: &str, audience: &str, seed: u8) -> JwtService {
    let key = JwtSigningKey::from_bytes(JwtSigningAlgorithm::MlDsa44, vec![seed; 32])
        .expect("synthetic ML-DSA-44 signing key");
    JwtService::from_signing_key(
        ProductionJwtConfig {
            issuer: issuer.into(),
            audience: audience.into(),
            scope: "openid profile email".into(),
            access_token_ttl_secs: 300,
            refresh_token_ttl_secs: 600,
            clock_skew_secs: 5,
        },
        key,
        AccessTokenPurpose::Business,
    )
    .expect("jwt service")
}

fn decode_jwt_payload(token: &str) -> serde_json::Value {
    let payload_b64 = token.split('.').nth(1).expect("jwt payload segment");
    let bytes = Base64UrlUnpadded::decode_vec(payload_b64).expect("base64url payload");
    serde_json::from_slice(&bytes).expect("json jwt claims")
}

#[test]
fn cross_client_authorization_issues_independent_target_jwt_audience_and_rfc8252_redirects() {
    let issuer = "https://idp.example.com";
    let web_jwt = jwt_service(issuer, "web-api", 0x11);
    let desktop_jwt = jwt_service(issuer, "desktop-api", 0x22);

    let now = FixedClock.now();
    let web_session_id = "sess-web-1".to_string();
    let mut clients = BTreeMap::new();
    clients.insert(
        "web-app".into(),
        OidcClient {
            client_id: "web-app".into(),
            client_name: "Web App".into(),
            redirect_uris: vec!["https://app.example.com/callback".into()],
            client_type: OidcClientType::ConfidentialWeb,
            pkce_required: true,
            client_secret_hash: Some("synthetic-hash".into()),
        },
    );
    clients.insert(
        "desktop-app".into(),
        OidcClient {
            client_id: "desktop-app".into(),
            client_name: "Desktop App".into(),
            redirect_uris: vec![
                "http://127.0.0.1/callback".into(),
                "http://[::1]/callback".into(),
                "com.example.desktop:/oauth/callback".into(),
            ],
            client_type: OidcClientType::PublicDesktop,
            pkce_required: true,
            client_secret_hash: None,
        },
    );

    let mut accounts = BTreeMap::new();
    accounts.insert(
        "acct-1".into(),
        TenantLoginIdentity {
            credentials_version: 1,
            id: "acct-1".into(),
            password_hash: SecretString::new("unused"),
            active: true,
        },
    );
    let mut tenants = BTreeMap::new();
    tenants.insert(
        "t1".into(),
        Tenant {
            id: "t1".into(),
            name: "Tenant One".into(),
            status: TenantStatus::Active,
            allow_registration: true,
        },
    );

    let store = MemoryStore(Arc::new(Mutex::new(MemoryData {
        accounts,
        tenants,
        memberships: vec![TenantMembership {
            tenant_id: "t1".into(),
            subject_id: "acct-1".into(),
            status: MembershipStatus::Active,
            joined_at: UNIX_EPOCH,
            version: 1,
        }],
        clients,
        sessions: vec![TenantSession {
            purpose: AccessTokenPurpose::Business,
            tenant_id: "t1".into(),
            id: web_session_id.clone(),
            account_id: "acct-1".into(),
            client_id: "web-app".into(),
            device_id: None,
            scope: None,
            authenticated_at: now,
            status: SessionStatus::Active,
            created_at: now,
            expires_at: now + Duration::from_secs(3600),
            refresh_token_version: 1,
        }],
        refreshes: Vec::new(),
        authorizations: Vec::new(),
    })));

    let auth_config = AuthConfig {
        allow_local_registration: true,
        access_token_ttl_secs: 300,
        refresh_token_ttl_secs: 600,
        session_ttl_secs: 1800,
        verification_code_ttl_secs: 60,
        password_min_length: 8,
        password_max_length: 128,
    };
    let policy = LoginTenantPolicy::Fixed {
        tenant_id: "t1".into(),
    };

    let web_auth = CoreTenantAuthenticationService::new(
        TenancyMode::Enabled,
        auth_config.clone(),
        TenantLoginEntry {
            client_id: "web-app".into(),
            login_entry: "web-login".into(),
            policy: policy.clone(),
            require_device_proof: false,
        },
        store.clone(),
        jwt_service(issuer, "web-api", 0x11),
        SeqTokens,
        ShaDigester,
        FixedClock,
        SeqIds,
    )
    .unwrap();

    let desktop_auth = CoreTenantAuthenticationService::new(
        TenancyMode::Enabled,
        auth_config.clone(),
        TenantLoginEntry {
            client_id: "desktop-app".into(),
            login_entry: "desktop-login".into(),
            policy: policy.clone(),
            require_device_proof: false,
        },
        store.clone(),
        jwt_service(issuer, "desktop-api", 0x22),
        SeqTokens,
        ShaDigester,
        FixedClock,
        SeqIds,
    )
    .unwrap();

    let desktop_oidc = CoreTenantOidcService::new(
        CoreTenantAuthenticationService::new(
            TenancyMode::Enabled,
            auth_config,
            TenantLoginEntry {
                client_id: "desktop-app".into(),
                login_entry: "desktop-login".into(),
                policy,
                require_device_proof: false,
            },
            store.clone(),
            jwt_service(issuer, "desktop-api", 0x22),
            SeqTokens,
            ShaDigester,
            FixedClock,
            SeqIds,
        )
        .unwrap(),
        issuer.into(),
        OidcConfig {
            authorization_code_ttl_secs: 60,
            require_pkce_for_public_clients: true,
        },
        "openid profile email".into(),
        NoopSecrets,
    )
    .unwrap()
    .with_required_s256_pkce()
    .with_allowed_source_client_ids(vec!["web-app".into()]);

    // Authenticate first-party Web session via web_auth (audience = "web-api")
    let web_access = embedded_idp_core::AccessTokenIssuer::issue_access_token(
        &web_jwt,
        "t1",
        &web_session_id,
        "acct-1",
        "web-app",
        now,
    )
    .unwrap();
    let web_actor = web_auth.authenticate(web_access.token).unwrap();

    // Test both RFC 8252 dynamic loopback IP port and single-slash reverse-DNS private-use URI
    let verifier = "s".repeat(48);
    let challenge = Base64UrlUnpadded::encode_string(&Sha256::digest(verifier.as_bytes()));

    for runtime_redirect in [
        "http://127.0.0.1:49152/callback",
        "http://[::1]:54321/callback",
        "com.example.desktop:/oauth/callback",
    ] {
        let grant = desktop_oidc
            .authorize(
                web_actor.clone(),
                TenantAuthorizationRequest {
                    response_type: "code".into(),
                    client_id: "desktop-app".into(),
                    redirect_uri: runtime_redirect.into(),
                    scope: "openid profile".into(),
                    state: Some("st-1".into()),
                    nonce: Some("nc-1".into()),
                    code_challenge: Some(challenge.clone()),
                    code_challenge_method: Some(PkceChallengeMethod::S256),
                },
            )
            .expect("cross-client authorization should succeed");
        assert_eq!(grant.redirect_uri, runtime_redirect);

        let exchanged = desktop_oidc
            .exchange(TenantCodeExchange {
                browser_origin: None,
                grant_type: "authorization_code".into(),
                client_id: "desktop-app".into(),
                code: grant.code,
                redirect_uri: runtime_redirect.into(),
                client_secret: None,
                code_verifier: Some(SecretString::new(verifier.clone())),
            })
            .expect("code exchange should issue target-owned tokens");

        // Verify target session ownership
        assert_eq!(exchanged.login.session.client_id, "desktop-app");
        assert_ne!(exchanged.login.session.id, web_session_id);

        // Verify Access Token carries desktop-app's independent JWT audience ("desktop-api")
        let access_claims = decode_jwt_payload(exchanged.login.tokens.access_token.expose_secret());
        assert_eq!(access_claims["aud"], "desktop-api");
        assert_eq!(access_claims["client_id"], "desktop-app");
        assert_eq!(access_claims["sub"], "acct-1");
        assert_eq!(access_claims["scope"], "openid profile");

        // Target JWT validator accepts it; web JWT validator rejects it (different aud & key)
        let validated_desktop = desktop_jwt
            .validate_access_token(exchanged.login.tokens.access_token.expose_secret(), now)
            .unwrap()
            .expect("desktop JWT service must accept target access token");
        assert_eq!(validated_desktop.client_id, "desktop-app");
        assert_eq!(
            web_jwt
                .validate_access_token(exchanged.login.tokens.access_token.expose_secret(), now)
                .unwrap(),
            None
        );

        // Verify ID Token carries aud = "desktop-app"
        let id_token = exchanged.id_token.expect("openid scope issues id_token");
        let id_claims = decode_jwt_payload(id_token.expose_secret());
        assert_eq!(id_claims["aud"], "desktop-app");
        assert_eq!(id_claims["iss"], issuer);
        assert_eq!(id_claims["sub"], "acct-1");
        assert_eq!(id_claims["nonce"], "nc-1");

        // Verify desktop refresh token rotates under desktop_auth only
        let refresh = exchanged
            .login
            .tokens
            .refresh_token
            .expect("desktop session issues refresh token");
        assert!(matches!(
            desktop_auth.refresh_ordinary(refresh),
            Ok(TenantRefreshOutcome::Rotated { ref session, .. }) if session.client_id == "desktop-app"
        ));
    }
}
