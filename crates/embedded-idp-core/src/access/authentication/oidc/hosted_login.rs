use super::*;
use uuid::Uuid;

pub const HOSTED_LOGIN_TTL_SECS: u64 = 300;
pub struct HostedLoginStart {
    pub id: Uuid,
    pub cookie: SecretString,
    pub csrf: SecretString,
    pub tenant_id: String,
    pub login_entry: String,
    pub tenant_name: String,
    pub accepts_username: bool,
}
pub struct HostedLoginPrompt {
    pub tenant_id: String,
    pub login_entry: String,
    pub tenant_name: String,
    pub accepts_username: bool,
}
#[derive(Clone)]
pub struct HostedBrowserProof {
    pub id: Uuid,
    pub cookie: SecretString,
    pub csrf: SecretString,
}
pub struct HostedLoginRecord {
    pub id: Uuid,
    pub tenant_id: String,
    pub login_entry: String,
    pub issuer: String,
    pub profile_version: u64,
    pub request: TenantAuthorizationRequest,
    pub expires: SystemTime,
    pub attempts: u32,
}
pub trait HostedLoginTransaction: TenantOidcTransaction {
    fn save_hosted(
        &mut self,
        record: &HostedLoginRecord,
        cookie: &[u8; 32],
        csrf: &[u8; 32],
        now: SystemTime,
    ) -> Result<(), StoreError>;
    fn lock_hosted(
        &mut self,
        id: Uuid,
        cookie: &[u8; 32],
        csrf: &[u8; 32],
    ) -> Result<Option<HostedLoginRecord>, StoreError>;
    fn charge_hosted_attempt(&mut self, id: Uuid) -> Result<(), StoreError>;
    fn consume_hosted(&mut self, id: Uuid) -> Result<(), StoreError>;
    fn hosted_aliases_enabled(&mut self, tenant: &str) -> Result<bool, StoreError>;
}
pub trait HostedLoginService: Send + Sync {
    fn begin(
        &self,
        request: TenantAuthorizationRequest,
    ) -> Result<HostedLoginStart, TenantAuthError>;
    fn submit(
        &self,
        proof: HostedBrowserProof,
        credentials: TenantPasswordLogin,
    ) -> Result<TenantAuthorizationResult, TenantAuthError>;
    fn retry_prompt(
        &self,
        proof: &HostedBrowserProof,
    ) -> Result<HostedLoginPrompt, TenantAuthError>;
    fn cancel(&self, proof: HostedBrowserProof) -> Result<(), TenantAuthError>;
}
impl<S, T, G, D, C, I, V> CoreTenantOidcService<S, T, G, D, C, I, V>
where
    S: TenantAuthStore,
    for<'a> S::Transaction<'a>: HostedLoginTransaction,
    T: TokenIssuer + AccessTokenValidator + ScopedAccessTokenIssuer + IdTokenIssuer,
    G: RefreshTokenGenerator,
    D: RefreshTokenDigester,
    C: Clock,
    I: IdGenerator,
    V: ClientSecretVerifier,
{
    fn hosted_tenant(&self) -> Result<&str, TenantAuthError> {
        match &self.auth.entry.policy {
            LoginTenantPolicy::Fixed { tenant_id }
                if self.auth.mode == TenancyMode::Enabled
                    && self.auth.purpose == AccessTokenPurpose::Business
                    && !self.auth.entry.require_device_proof
                    && tenant_id != SYSTEM_TENANT_ID =>
            {
                Ok(tenant_id)
            }
            _ => Err(TenantAuthError::InvalidAuthorization),
        }
    }
    fn hosted_profile(
        &self,
        tx: &mut impl HostedLoginTransaction,
        tenant: &str,
        request: &TenantAuthorizationRequest,
    ) -> Result<(String, u64), TenantAuthError> {
        let scope = self.authorization_scope(request, tenant)?;
        if request.state.as_deref().is_none_or(str::is_empty)
            || request.nonce.as_deref().is_none_or(str::is_empty)
            || request.code_challenge_method != Some(PkceChallengeMethod::S256)
            || !scope.split_whitespace().any(|s| s == "openid")
        {
            return Err(TenantAuthError::InvalidAuthorization);
        }
        let (version, _) = self.authorization_profile(tx, tenant, request, &scope)?;
        Ok((scope, version.ok_or(TenantAuthError::InvalidClient)?))
    }
    fn current_hosted(
        &self,
        tx: &mut impl HostedLoginTransaction,
        proof: &HostedBrowserProof,
    ) -> Result<HostedLoginRecord, TenantAuthError> {
        if proof.id.is_nil()
            || proof.cookie.expose_secret().is_empty()
            || proof.csrf.expose_secret().is_empty()
            || proof.cookie.expose_secret().len() > 512
            || proof.csrf.expose_secret().len() > 512
        {
            return Err(TenantAuthError::InvalidAuthorization);
        }
        let tenant = self.hosted_tenant()?;
        tx.lock_tenants(&[tenant.to_string()])?;
        let digest = |value: &SecretString| {
            self.auth
                .digester
                .digest_refresh_token(value.expose_secret())
                .map_err(|error| match error {
                    crate::TokenError::InvalidRefreshTokenEncoding => {
                        TenantAuthError::InvalidAuthorization
                    }
                    other => TenantAuthError::Token(other),
                })
        };
        let cookie = digest(&proof.cookie)?;
        let csrf = digest(&proof.csrf)?;
        let row = tx
            .lock_hosted(proof.id, &cookie, &csrf)?
            .ok_or(TenantAuthError::InvalidAuthorization)?;
        if row.tenant_id != tenant
            || row.issuer != self.issuer
            || row.login_entry != self.auth.entry.login_entry
            || row.request.client_id != self.auth.entry.client_id
            || row.expires <= self.auth.clock.now()
            || tx
                .tenant(tenant)?
                .is_none_or(|t| t.status != TenantStatus::Active)
        {
            return Err(TenantAuthError::InvalidAuthorization);
        }
        let (_, version) = self.hosted_profile(tx, tenant, &row.request)?;
        if row.profile_version != version {
            return Err(TenantAuthError::InvalidAuthorization);
        }
        Ok(row)
    }
}
impl<S, T, G, D, C, I, V> HostedLoginService for CoreTenantOidcService<S, T, G, D, C, I, V>
where
    S: TenantAuthStore,
    for<'a> S::Transaction<'a>: HostedLoginTransaction,
    T: TokenIssuer + AccessTokenValidator + ScopedAccessTokenIssuer + IdTokenIssuer + Send + Sync,
    G: RefreshTokenGenerator + Send + Sync,
    D: RefreshTokenDigester + Send + Sync,
    C: Clock + Send + Sync,
    I: IdGenerator + Send + Sync,
    V: ClientSecretVerifier + Send + Sync,
{
    fn begin(
        &self,
        request: TenantAuthorizationRequest,
    ) -> Result<HostedLoginStart, TenantAuthError> {
        let tenant = self.hosted_tenant()?;
        self.auth.store.auth_transaction(self.auth.mode, |tx| {
            tx.lock_tenants(&[tenant.to_string()])?;
            let target = tx
                .tenant(tenant)?
                .filter(|t| t.status == TenantStatus::Active)
                .ok_or(TenantAuthError::InvalidAuthorization)?;
            let (_, version) = self.hosted_profile(tx, tenant, &request)?;
            let now = self.auth.clock.now();
            let expiry = now
                .checked_add(Duration::from_secs(HOSTED_LOGIN_TTL_SECS))
                .ok_or(TenantAuthError::InvalidAuthorization)?;
            let cookie = self.auth.generator.generate_refresh_token()?;
            let csrf = self.auth.generator.generate_refresh_token()?;
            let id = Uuid::parse_str(&self.auth.ids.next_id("hosted_login"))
                .map_err(|_| TenantAuthError::InvalidAuthorization)?;
            let cookie_digest = self
                .auth
                .digester
                .digest_refresh_token(cookie.expose_secret())?;
            let csrf_digest = self
                .auth
                .digester
                .digest_refresh_token(csrf.expose_secret())?;
            let entry = self.auth.entry.login_entry.clone();
            let record = HostedLoginRecord {
                id,
                tenant_id: tenant.into(),
                login_entry: entry.clone(),
                issuer: self.issuer.clone(),
                profile_version: version,
                request,
                expires: expiry,
                attempts: 0,
            };
            tx.save_hosted(&record, &cookie_digest, &csrf_digest, now)?;
            Ok(HostedLoginStart {
                id,
                cookie,
                csrf,
                tenant_id: tenant.into(),
                login_entry: entry,
                tenant_name: target.name,
                accepts_username: tx.hosted_aliases_enabled(tenant)?,
            })
        })
    }
    fn submit(
        &self,
        proof: HostedBrowserProof,
        credentials: TenantPasswordLogin,
    ) -> Result<TenantAuthorizationResult, TenantAuthError> {
        let tenant = self.hosted_tenant()?;
        self.auth.store.auth_transaction(self.auth.mode, |tx| {
            let row = self.current_hosted(tx, &proof)?;
            if row.attempts >= 5 {
                return Err(StoreError::Conflict("hosted_login.attempt_limit").into());
            }
            tx.charge_hosted_attempt(row.id)?;
            Ok(())
        })?;
        // Credential hashing is bounded by the host's shared password work budget outside
        // database transactions. Recheck the locked identity, tenant and browser transaction.
        let snapshot = self
            .auth
            .verified_login_snapshot(&credentials, Some(tenant))?;
        self.auth.store.auth_transaction(self.auth.mode, |tx| {
            let row = self.current_hosted(tx, &proof)?;
            let account =
                self.auth
                    .recheck_login_snapshot(tx, &credentials, Some(tenant), &snapshot)?;
            if !self.auth.require_member(tx, tenant, &account.id)? {
                return Err(TenantAuthError::InvalidCredentials);
            }
            let now = self.auth.clock.now();
            let scope = self.authorization_scope(&row.request, tenant)?;
            let session = TenantSession {
                purpose: AccessTokenPurpose::Business,
                tenant_id: tenant.into(),
                id: self.auth.ids.next_id("sess"),
                account_id: account.id.clone(),
                client_id: self.auth.entry.client_id.clone(),
                device_id: None,
                scope: Some(scope.clone()),
                authenticated_at: now,
                status: SessionStatus::Active,
                created_at: now,
                expires_at: now
                    .checked_add(Duration::from_secs(self.auth.config.session_ttl_secs))
                    .ok_or(TenantAuthError::InvalidSession)?,
                refresh_token_version: 1,
            };
            tx.insert_access_only_session(&session)?;
            let actor = AccessActor {
                tenant_id: tenant.into(),
                subject_id: account.id,
                session_id: session.id,
            };
            let auth = self.authorize_locked(tx, actor, row.request, scope)?;
            if self.auth.clock.now() >= row.expires {
                return Err(TenantAuthError::InvalidAuthorization);
            }
            tx.consume_hosted(row.id)?;
            Ok(auth)
        })
    }
    fn retry_prompt(
        &self,
        proof: &HostedBrowserProof,
    ) -> Result<HostedLoginPrompt, TenantAuthError> {
        self.auth.store.auth_transaction(self.auth.mode, |tx| {
            let row = self.current_hosted(tx, proof)?;
            let target = tx
                .tenant(&row.tenant_id)?
                .ok_or(TenantAuthError::InvalidAuthorization)?;
            Ok(HostedLoginPrompt {
                accepts_username: tx.hosted_aliases_enabled(&row.tenant_id)?,
                tenant_name: target.name,
                tenant_id: row.tenant_id,
                login_entry: row.login_entry,
            })
        })
    }
    fn cancel(&self, proof: HostedBrowserProof) -> Result<(), TenantAuthError> {
        self.auth.store.auth_transaction(self.auth.mode, |tx| {
            let row = self.current_hosted(tx, &proof)?;
            tx.consume_hosted(row.id)?;
            Ok(())
        })
    }
}
