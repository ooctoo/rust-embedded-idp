mod device_transport;
pub use device_transport::*;
mod oidc;
pub use oidc::*;
mod browser;
mod device_login;
mod management;
mod refresh;
pub use browser::*;
pub use device_login::*;
pub use management::*;
pub use refresh::*;

use super::{query::validate_id, service::finish_page, *};
use crate::service::password::verify_password_or_dummy;
use crate::{
    AccessTokenPurpose, AccessTokenValidator, AuthConfig, Clock, ConfigValidationError,
    IdGenerator, IssuedTokenBundle, RefreshTokenDigester, RefreshTokenGenerator, SecretString,
    SessionStatus, StoreError, TokenError, TokenIssuer, ValidatedAccessToken,
};
use std::time::{Duration, SystemTime};

const SELECTION_PURPOSE: &str = "tenant_selection";
const SELECTION_TTL_SECS: u64 = 300;

/// Trusted host configuration, never deserialized from a login request.
#[derive(Debug, Clone)]
pub struct TenantLoginEntry {
    pub client_id: String,
    pub login_entry: String,
    pub policy: LoginTenantPolicy,
    /// Missing proof must never issue a device-less business session.
    pub require_device_proof: bool,
}
#[derive(Debug, Clone)]
pub struct TenantPasswordLogin {
    pub email: String,
    pub password: SecretString,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantSession {
    pub purpose: AccessTokenPurpose,
    pub tenant_id: String,
    pub id: String,
    pub account_id: String,
    pub client_id: String,
    pub device_id: Option<String>,
    /// None uses the host default; Some is the exact delegated OAuth scope.
    pub scope: Option<String>,
    pub authenticated_at: SystemTime,
    pub status: SessionStatus,
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
    pub refresh_token_version: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantLoginSession {
    pub session: TenantSession,
    pub tokens: IssuedTokenBundle,
}
/// Current person and device from a validated business access token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedDeviceSession {
    pub tenant_id: String,
    pub subject_id: String,
    pub session_id: String,
    pub device_id: String,
    pub session_expires_at: SystemTime,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantSelectionTicket {
    pub ticket: SecretString,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TenantLoginOutcome {
    Authenticated(TenantLoginSession),
    SelectionRequired(TenantSelectionTicket),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionSource {
    pub tenant_id: String,
    pub session_id: String,
}
/// Persistence projection: never includes the raw selection credential.
#[derive(Clone, PartialEq, Eq)]
pub struct TenantSelectionRecord {
    pub id: String,
    pub ticket_digest: [u8; 32],
    pub account_id: String,
    pub client_id: String,
    pub login_entry: String,
    pub purpose: String,
    pub authenticated_at: SystemTime,
    pub expires_at: SystemTime,
    pub consumed_at: Option<SystemTime>,
    pub revoked_at: Option<SystemTime>,
    pub source: Option<SelectionSource>,
}
#[derive(Clone)]
pub struct TenantLoginIdentity {
    /// Rechecked after password verification so a credential retirement during that work wins.
    pub credentials_version: u64,
    pub id: String,
    pub password_hash: SecretString,
    pub active: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TenantAuthError {
    Access(AccessError),
    Configuration(ConfigValidationError),
    Store(StoreError),
    Token(TokenError),
    InvalidCredentials,
    InvalidSelection,
    InvalidSession,
    InvalidRefresh,
    InvalidAuthorization,
    InvalidGrant,
    InvalidClient,
    DeviceProofRequired,
    DeviceProof(crate::DeviceRequestVerificationError),
    Security(crate::SecurityContractError),
}
impl From<AccessError> for TenantAuthError {
    fn from(e: AccessError) -> Self {
        Self::Access(e)
    }
}
impl From<StoreError> for TenantAuthError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}
impl From<TokenError> for TenantAuthError {
    fn from(e: TokenError) -> Self {
        Self::Token(e)
    }
}

pub trait TenantAuthTransaction {
    /// Sorted, deduplicated shared tenant locks; call before any account/ticket locks.
    fn lock_tenants(&mut self, tenant_ids: &[String]) -> Result<(), StoreError>;
    fn lock_login_identity(
        &mut self,
        _fixed_tenant: Option<&str>,
        identifier: &str,
    ) -> Result<Option<TenantLoginIdentity>, StoreError> {
        self.lock_account_by_email(identifier)
    }
    fn lock_account_by_email(
        &mut self,
        email: &str,
    ) -> Result<Option<TenantLoginIdentity>, StoreError>;
    fn lock_account(&mut self, account_id: &str)
        -> Result<Option<TenantLoginIdentity>, StoreError>;
    /// Display metadata for an already authenticated management session.
    fn management_account_profile(
        &mut self,
        _tenant: &str,
        _account: &str,
    ) -> Result<Option<TenantUserProfile>, StoreError> {
        Ok(None)
    }
    fn client_exists(&mut self, client_id: &str) -> Result<bool, StoreError>;
    fn tenant(&mut self, tenant_id: &str) -> Result<Option<Tenant>, StoreError>;
    fn membership(
        &mut self,
        tenant_id: &str,
        account_id: &str,
    ) -> Result<Option<TenantMembership>, StoreError>;
    /// Non-locking hint ONLY, re-read with lock_selection after account lock.
    fn find_selection(
        &mut self,
        digest: &[u8; 32],
    ) -> Result<Option<TenantSelectionRecord>, StoreError>;
    fn lock_selection(
        &mut self,
        digest: &[u8; 32],
    ) -> Result<Option<TenantSelectionRecord>, StoreError>;
    fn insert_selection(&mut self, record: &TenantSelectionRecord) -> Result<(), StoreError>;
    fn consume_selection(&mut self, id: &str, now: SystemTime) -> Result<(), StoreError>;
    /// Recheck the current tenant-management grant while the actor and tenant are locked.
    fn has_tenant_management_grant(
        &mut self,
        tenant_id: &str,
        account_id: &str,
    ) -> Result<bool, StoreError>;
    fn list_tenants(
        &mut self,
        account_id: &str,
        purpose: AccessTokenPurpose,
        page: &AccessPageRequest,
    ) -> Result<Vec<SubjectTenant>, StoreError>;
    /// Dedicated channel clients are bound to one tenant and cannot select another.
    fn client_allows_tenant_selection(&mut self, _client: &str) -> Result<bool, StoreError> {
        Ok(true)
    }
    /// Current device/key/binding snapshot for a session. Called after the domain
    /// and account locks. Revocation writes must follow the same lock protocol.
    fn session_device(
        &mut self,
        tenant: &str,
        account: &str,
        device: &str,
    ) -> Result<Option<TenantSessionDevice>, StoreError>;
    fn session(
        &mut self,
        tenant_id: &str,
        session_id: &str,
    ) -> Result<Option<TenantSession>, StoreError>;
    /// Insert session and initial refresh digest atomically; no plaintext credential.
    fn insert_session(
        &mut self,
        session: &TenantSession,
        refresh_id: &str,
        digest: &[u8; 32],
        refresh_expires_at: SystemTime,
    ) -> Result<(), StoreError>;
}
pub trait TenantAuthStore: Send + Sync {
    type Transaction<'a>: TenantAuthTransaction
    where
        Self: 'a;
    /// Read the account credential snapshot without taking an account or
    /// membership lock.  Login performs password work against this snapshot
    /// before entering the private authentication transaction, then rechecks
    /// the locked account before issuing any session or device proof.
    fn credential_snapshot_by_email(
        &self,
        mode: TenancyMode,
        email: &str,
    ) -> Result<Option<TenantLoginIdentity>, TenantAuthError>;
    fn credential_snapshot_for_login(
        &self,
        mode: TenancyMode,
        _fixed_tenant: Option<&str>,
        identifier: &str,
    ) -> Result<Option<TenantLoginIdentity>, TenantAuthError> {
        self.credential_snapshot_by_email(mode, identifier)
    }
    /// Read Committed, shared access_state lock and mode/bootstrap check before
    /// callback. Core then locks domains -> account -> ticket. Commit only on Ok.
    fn auth_transaction<R>(
        &self,
        mode: TenancyMode,
        run: impl FnOnce(&mut Self::Transaction<'_>) -> Result<R, TenantAuthError>,
    ) -> Result<R, TenantAuthError>;
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantLoginCapabilities {
    pub mode: TenancyMode,
    pub policy: LoginTenantPolicy,
}

pub struct BusinessSubjectAuthorization {
    pub actor: AccessActor,
    pub scopes: Vec<String>,
}

/// HTTP adapters depend on this object-safe service; no database rules in handlers.
pub trait TenantAuthenticationService: Send + Sync {
    fn login_capabilities(&self) -> TenantLoginCapabilities;
    fn login(&self, command: TenantPasswordLogin) -> Result<TenantLoginOutcome, TenantAuthError>;
    fn list_tenants(
        &self,
        ticket: SecretString,
        page: AccessPageRequest,
    ) -> Result<AccessPage<SubjectTenant>, TenantAuthError>;
    fn select_tenant(
        &self,
        ticket: SecretString,
        tenant_id: String,
    ) -> Result<TenantLoginSession, TenantAuthError>;
    fn authenticate(&self, access_token: SecretString) -> Result<AccessActor, TenantAuthError>;
    fn authenticate_business_subject(
        &self,
        access_token: SecretString,
    ) -> Result<BusinessSubjectAuthorization, TenantAuthError> {
        Ok(BusinessSubjectAuthorization {
            actor: self.authenticate(access_token)?,
            scopes: Vec::new(),
        })
    }
    fn begin_switch(
        &self,
        access_token: SecretString,
    ) -> Result<TenantSelectionTicket, TenantAuthError>;
}

pub struct CoreTenantAuthenticationService<S, T, G, D, C, I> {
    pub(super) mode: TenancyMode,
    purpose: AccessTokenPurpose,
    config: AuthConfig,
    restricted_browser_isolation_secs: Option<u64>,
    restricted_browser_selection: bool,
    pub(super) entry: TenantLoginEntry,
    pub(super) store: S,
    tokens: T,
    pub(super) generator: G,
    digester: D,
    pub(super) clock: C,
    pub(super) ids: I,
    password_work: crate::PasswordWorkBudget,
}
impl<S, T, G, D, C, I> CoreTenantAuthenticationService<S, T, G, D, C, I> {
    /// Isolate restricted-browser selection tickets from ordinary token issuance.
    /// Configure the same bound on both services before converting the browser
    /// service with `into_restricted_browser`. Short-lived source sessions cannot
    /// switch through the ordinary service into a longer-lived session.
    pub fn with_restricted_browser_isolation(
        mut self,
        lifetime_secs: u64,
    ) -> Result<Self, TenantAuthError> {
        if !(60..=3600).contains(&lifetime_secs) {
            return Err(AccessError::InvalidInput("browser_session_lifetime").into());
        }
        self.restricted_browser_isolation_secs = Some(lifetime_secs);
        Ok(self)
    }

    fn validate_login_tenant(&self, tenant: &str) -> Result<(), AccessError> {
        if self.purpose == AccessTokenPurpose::Management
            && self.entry.policy
                == (LoginTenantPolicy::Fixed {
                    tenant_id: SYSTEM_TENANT_ID.into(),
                })
            && tenant == SYSTEM_TENANT_ID
        {
            return Ok(());
        }
        self.entry.policy.validate_selection(self.mode, tenant)
    }
    fn selection_purpose(&self) -> &'static str {
        if self.restricted_browser_selection {
            return self.restricted_selection_purpose();
        }
        match self.purpose {
            AccessTokenPurpose::Business => SELECTION_PURPOSE,
            AccessTokenPurpose::Management => "management_tenant_selection",
        }
    }
    fn restricted_selection_purpose(&self) -> &'static str {
        match self.purpose {
            AccessTokenPurpose::Business => "restricted_browser_tenant_selection",
            AccessTokenPurpose::Management => "restricted_browser_management_tenant_selection",
        }
    }
    fn require_switch_lifetime(&self, session: &TenantSession) -> Result<(), TenantAuthError> {
        if self.restricted_browser_isolation_secs.is_some()
            && !self.restricted_browser_selection
            && session
                .expires_at
                .duration_since(session.created_at)
                .map_err(|_| TenantAuthError::InvalidSession)?
                < Duration::from_secs(self.config.session_ttl_secs)
        {
            // Without a persisted channel marker, any shorter source requires
            // fresh authentication, including sessions from an older bound.
            return Err(TenantAuthError::InvalidSession);
        }
        Ok(())
    }
    pub fn new(
        mode: TenancyMode,
        config: AuthConfig,
        entry: TenantLoginEntry,
        store: S,
        tokens: T,
        generator: G,
        digester: D,
        clock: C,
        ids: I,
    ) -> Result<Self, TenantAuthError> {
        Self::new_with_purpose(
            mode,
            config,
            entry,
            store,
            tokens,
            generator,
            digester,
            clock,
            ids,
            AccessTokenPurpose::Business,
        )
    }
    fn new_with_purpose(
        mode: TenancyMode,
        config: AuthConfig,
        entry: TenantLoginEntry,
        store: S,
        tokens: T,
        generator: G,
        digester: D,
        clock: C,
        ids: I,
        purpose: AccessTokenPurpose,
    ) -> Result<Self, TenantAuthError> {
        config.validate().map_err(TenantAuthError::Configuration)?;
        if purpose != AccessTokenPurpose::Management
            || entry.policy
                != (LoginTenantPolicy::Fixed {
                    tenant_id: SYSTEM_TENANT_ID.into(),
                })
        {
            entry.policy.validate(mode)?;
        }
        validate_id(&entry.client_id, 128, "client_id")?;
        validate_id(&entry.login_entry, 128, "login_entry")?;
        Ok(Self {
            mode,
            purpose,
            config,
            restricted_browser_isolation_secs: None,
            restricted_browser_selection: false,
            entry,
            store,
            tokens,
            generator,
            digester,
            clock,
            ids,
            password_work: crate::PasswordWorkBudget::default(),
        })
    }

    /// Trusted Host composition can share one bounded password budget across
    /// all login entries mounted by the process.
    pub fn with_password_work_budget(mut self, budget: crate::PasswordWorkBudget) -> Self {
        self.password_work = budget;
        self
    }
}
impl<S, T, G, D, C, I> CoreTenantAuthenticationService<S, T, G, D, C, I>
where
    S: TenantAuthStore,
    T: TokenIssuer + AccessTokenValidator + crate::ScopedAccessTokenIssuer,
    G: RefreshTokenGenerator,
    D: RefreshTokenDigester,
    C: Clock,
    I: IdGenerator,
{
    fn verified_login_snapshot(
        &self,
        command: &TenantPasswordLogin,
        fixed_tenant: Option<&str>,
    ) -> Result<TenantLoginIdentity, TenantAuthError> {
        if command.email.trim().is_empty()
            || command.password.expose_secret().is_empty()
            || command.password.expose_secret().chars().count() > self.config.password_max_length
        {
            return Err(TenantAuthError::InvalidCredentials);
        }
        let snapshot =
            self.store
                .credential_snapshot_for_login(self.mode, fixed_tenant, &command.email)?;
        let permit = self.password_work.try_login()?;
        let password_valid = verify_password_or_dummy(
            snapshot
                .as_ref()
                .map(|account| account.password_hash.expose_secret()),
            command.password.expose_secret(),
        )?;
        drop(permit);
        let snapshot = snapshot.ok_or(TenantAuthError::InvalidCredentials)?;
        if !snapshot.active || !password_valid {
            return Err(TenantAuthError::InvalidCredentials);
        }
        Ok(snapshot)
    }
    fn recheck_login_snapshot(
        &self,
        tx: &mut impl TenantAuthTransaction,
        command: &TenantPasswordLogin,
        fixed_tenant: Option<&str>,
        snapshot: &TenantLoginIdentity,
    ) -> Result<TenantLoginIdentity, TenantAuthError> {
        let account = tx
            .lock_login_identity(fixed_tenant, &command.email)?
            .ok_or(TenantAuthError::InvalidCredentials)?;
        if account.id != snapshot.id
            || account.credentials_version != snapshot.credentials_version
            || account.active != snapshot.active
            || account.password_hash.expose_secret() != snapshot.password_hash.expose_secret()
            || !tx.client_exists(&self.entry.client_id)?
        {
            return Err(TenantAuthError::InvalidCredentials);
        }
        Ok(account)
    }
    fn login_with_device_step(
        &self,
        command: TenantPasswordLogin,
        attach: impl FnOnce(
            &mut S::Transaction<'_>,
            &str,
            &str,
            &str,
        ) -> Result<Option<String>, TenantAuthError>,
    ) -> Result<TenantLoginOutcome, TenantAuthError> {
        let fixed_tenant = match (&self.entry.policy, self.purpose) {
            (LoginTenantPolicy::Fixed { tenant_id }, AccessTokenPurpose::Business)
                if tenant_id != SYSTEM_TENANT_ID =>
            {
                Some(tenant_id.as_str())
            }
            _ => None,
        };
        let snapshot = self.verified_login_snapshot(&command, fixed_tenant)?;
        self.store.auth_transaction(self.mode, |tx| {
            if let LoginTenantPolicy::Fixed { tenant_id } = &self.entry.policy {
                tx.lock_tenants(&[tenant_id.clone()])?;
            }
            let account = self.recheck_login_snapshot(tx, &command, fixed_tenant, &snapshot)?;
            match &self.entry.policy {
                LoginTenantPolicy::Fixed { tenant_id } => {
                    if !self.require_member(tx, tenant_id, &account.id)? {
                        return Err(TenantAuthError::InvalidCredentials);
                    }
                    let session_id = self.ids.next_id("sess");
                    let device = attach(tx, tenant_id, &account.id, &session_id)?;
                    self.issue_session(
                        tx,
                        tenant_id,
                        &account.id,
                        self.clock.now(),
                        device,
                        session_id,
                    )
                    .map(TenantLoginOutcome::Authenticated)
                }
                LoginTenantPolicy::ChooseAfterAuthentication => self
                    .issue_selection(tx, &account.id, None, self.clock.now())
                    .map(TenantLoginOutcome::SelectionRequired),
            }
        })
    }
    fn select_with_device_step(
        &self,
        ticket: SecretString,
        tenant_id: String,
        attach: impl FnOnce(
            &mut S::Transaction<'_>,
            &str,
            &str,
            &str,
        ) -> Result<Option<String>, TenantAuthError>,
    ) -> Result<TenantLoginSession, TenantAuthError> {
        self.require_choose()?;
        self.validate_login_tenant(&tenant_id)
            .map_err(|_| TenantAuthError::InvalidSelection)?;
        let digest = self
            .digester
            .digest_refresh_token(ticket.expose_secret())
            .map_err(|_| TenantAuthError::InvalidSelection)?;
        self.store.auth_transaction(self.mode, |tx| {
            let record = self.selection(tx, &digest, Some(&tenant_id))?;
            if !self.require_member(tx, &tenant_id, &record.account_id)? {
                return Err(TenantAuthError::InvalidSelection);
            }
            let session_id = self.ids.next_id("sess");
            let device = attach(tx, &tenant_id, &record.account_id, &session_id)?;
            let now = self.clock.now();
            if record.expires_at <= now {
                return Err(TenantAuthError::InvalidSelection);
            }
            let source = record
                .source
                .as_ref()
                .map(|source| {
                    self.active_session(
                        tx,
                        &source.tenant_id,
                        &source.session_id,
                        &record.account_id,
                        now,
                    )
                })
                .transpose()?;
            if let Some(source) = &source {
                self.require_switch_lifetime(source)?;
            }
            let scope = source.as_ref().and_then(|s| s.scope.clone());
            let authenticated_at = source
                .as_ref()
                .map(|s| s.authenticated_at)
                .unwrap_or(record.authenticated_at);
            tx.consume_selection(&record.id, now)?;
            self.issue_session_using(
                tx,
                &tenant_id,
                &record.account_id,
                now,
                device,
                scope.clone(),
                authenticated_at,
                session_id,
                |session, access_expiry| {
                    if let Some(scope) = scope {
                        let access = self.tokens.issue_scoped_access_token_with_expiry(
                            &tenant_id,
                            &session.id,
                            &record.account_id,
                            &session.client_id,
                            now,
                            &scope,
                            access_expiry,
                        )?;
                        Ok(IssuedTokenBundle {
                            access_token: access.token,
                            access_expires_at: access.expires_at,
                            refresh_token: self.generator.generate_refresh_token()?,
                            refresh_expires_at: now
                                .checked_add(Duration::from_secs(
                                    self.config.refresh_token_ttl_secs,
                                ))
                                .ok_or_else(|| {
                                    TokenError::IssuerRejected("refresh expiry overflow".into())
                                })?,
                            refresh_token_version: 1,
                        })
                    } else {
                        self.tokens.issue_session_tokens_with_access_expiry(
                            &tenant_id,
                            &session.id,
                            &record.account_id,
                            &session.client_id,
                            1,
                            now,
                            access_expiry,
                        )
                    }
                },
            )
        })
    }
    fn require_member(
        &self,
        tx: &mut impl TenantAuthTransaction,
        tenant: &str,
        account: &str,
    ) -> Result<bool, TenantAuthError> {
        self.validate_login_tenant(tenant)?;
        Ok(tx
            .tenant(tenant)?
            .is_some_and(|t| t.id == tenant && t.status == TenantStatus::Active)
            && tx.membership(tenant, account)?.is_some_and(|m| {
                m.tenant_id == tenant
                    && m.subject_id == account
                    && m.status == MembershipStatus::Active
            })
            && (self.purpose != AccessTokenPurpose::Management
                || tenant == SYSTEM_TENANT_ID
                || tx.has_tenant_management_grant(tenant, account)?))
    }
    fn issue_session(
        &self,
        tx: &mut impl TenantAuthTransaction,
        tenant: &str,
        account: &str,
        now: SystemTime,
        device_id: Option<String>,
        session_id: String,
    ) -> Result<TenantLoginSession, TenantAuthError> {
        self.issue_session_using(
            tx,
            tenant,
            account,
            now,
            device_id,
            None,
            now,
            session_id,
            |session, access_expiry| {
                self.tokens.issue_session_tokens_with_access_expiry(
                    tenant,
                    &session.id,
                    account,
                    &session.client_id,
                    1,
                    now,
                    access_expiry,
                )
            },
        )
    }
    fn issue_session_using(
        &self,
        tx: &mut impl TenantAuthTransaction,
        tenant: &str,
        account: &str,
        now: SystemTime,
        device_id: Option<String>,
        scope: Option<String>,
        authenticated_at: SystemTime,
        session_id: String,
        issue: impl FnOnce(&TenantSession, SystemTime) -> Result<IssuedTokenBundle, TokenError>,
    ) -> Result<TenantLoginSession, TenantAuthError> {
        self.issue_session_using_status(
            tx,
            tenant,
            account,
            now,
            device_id,
            scope,
            authenticated_at,
            session_id,
            SessionStatus::Active,
            issue,
        )
    }
    fn issue_session_using_status(
        &self,
        tx: &mut impl TenantAuthTransaction,
        tenant: &str,
        account: &str,
        now: SystemTime,
        device_id: Option<String>,
        scope: Option<String>,
        authenticated_at: SystemTime,
        session_id: String,
        status: SessionStatus,
        issue: impl FnOnce(&TenantSession, SystemTime) -> Result<IssuedTokenBundle, TokenError>,
    ) -> Result<TenantLoginSession, TenantAuthError> {
        if self.entry.require_device_proof && device_id.is_none() {
            return Err(TenantAuthError::DeviceProofRequired);
        }
        let session = TenantSession {
            purpose: self.purpose,
            tenant_id: tenant.into(),
            id: session_id,
            account_id: account.into(),
            client_id: self.entry.client_id.clone(),
            device_id,
            scope,
            authenticated_at,
            status,
            created_at: now,
            expires_at: now
                .checked_add(Duration::from_secs(self.config.session_ttl_secs))
                .ok_or(AccessError::InvalidInput("session_expiry"))?,
            refresh_token_version: 1,
        };
        let access_expiry = now
            .checked_add(Duration::from_secs(self.config.access_token_ttl_secs))
            .ok_or(AccessError::InvalidInput("access_expiry"))?
            .min(session.expires_at);
        let mut tokens = issue(&session, access_expiry)?;
        tokens.access_expires_at = self.validate_issued_access(
            &tokens.access_token,
            &session,
            tokens.access_expires_at,
            access_expiry,
        )?;
        if tokens.refresh_token_version != 1
            || tokens.access_token.expose_secret().is_empty()
            || tokens.access_expires_at <= now
            || tokens.refresh_expires_at <= tokens.access_expires_at
            || tokens.refresh_expires_at > session.expires_at
        {
            return Err(TenantAuthError::Token(TokenError::IssuerRejected(
                "invalid tenant session token bundle".into(),
            )));
        }
        let digest = self
            .digester
            .digest_refresh_token(tokens.refresh_token.expose_secret())?;
        let checked_at = self.clock.now();
        if tokens.access_expires_at <= checked_at || tokens.refresh_expires_at <= checked_at {
            return Err(TenantAuthError::InvalidSession);
        }
        tx.insert_session(
            &session,
            &self.ids.next_id("rtok"),
            &digest,
            tokens.refresh_expires_at,
        )?;
        Ok(TenantLoginSession { session, tokens })
    }

    /// Only the scan coordinator can create a recoverable, unusable pending session.
    pub(super) fn issue_pending_scan_session(
        &self,
        tx: &mut impl TenantAuthTransaction,
        tenant: &str,
        account: &str,
        device: &str,
        scope: Option<String>,
        authenticated_at: SystemTime,
        session_id: String,
    ) -> Result<TenantLoginSession, TenantAuthError> {
        let now = self.clock.now();
        if self.purpose != AccessTokenPurpose::Business
            || !self.require_member(tx, tenant, account)?
        {
            return Err(TenantAuthError::InvalidSession);
        }
        self.issue_session_using_status(
            tx,
            tenant,
            account,
            now,
            Some(device.into()),
            scope.clone(),
            authenticated_at,
            session_id,
            SessionStatus::Pending,
            |session, access_expiry| {
                let mut tokens = self.tokens.issue_session_tokens_with_access_expiry(
                    tenant,
                    &session.id,
                    account,
                    &session.client_id,
                    1,
                    now,
                    access_expiry,
                )?;
                if let Some(scope) = scope {
                    let access = self.tokens.issue_scoped_access_token_with_expiry(
                        tenant,
                        &session.id,
                        account,
                        &session.client_id,
                        now,
                        &scope,
                        access_expiry,
                    )?;
                    tokens.access_token = access.token;
                    tokens.access_expires_at = access.expires_at;
                }
                Ok(tokens)
            },
        )
    }
    fn issue_selection(
        &self,
        tx: &mut impl TenantAuthTransaction,
        account: &str,
        source: Option<SelectionSource>,
        now: SystemTime,
    ) -> Result<TenantSelectionTicket, TenantAuthError> {
        if !tx.client_allows_tenant_selection(&self.entry.client_id)? {
            return Err(TenantAuthError::InvalidSelection);
        }
        let ticket = self.generator.generate_refresh_token()?;
        let digest = self.digester.digest_refresh_token(ticket.expose_secret())?;
        let expires_at = now
            .checked_add(Duration::from_secs(SELECTION_TTL_SECS))
            .ok_or(AccessError::InvalidInput("selection_expiry"))?;
        tx.insert_selection(&TenantSelectionRecord {
            id: self.ids.next_id("selection"),
            ticket_digest: digest,
            account_id: account.into(),
            client_id: self.entry.client_id.clone(),
            login_entry: self.entry.login_entry.clone(),
            purpose: self.selection_purpose().into(),
            authenticated_at: now,
            expires_at,
            consumed_at: None,
            revoked_at: None,
            source,
        })?;
        Ok(TenantSelectionTicket {
            ticket,
            issued_at: now,
            expires_at,
        })
    }
    fn require_choose(&self) -> Result<(), TenantAuthError> {
        if self.entry.policy != LoginTenantPolicy::ChooseAfterAuthentication {
            return Err(TenantAuthError::InvalidSelection);
        }
        Ok(())
    }
    fn read_selection_tenants(
        &self,
        tx: &mut impl TenantAuthTransaction,
        account_id: &str,
        page: AccessPageRequest,
    ) -> Result<AccessPage<SubjectTenant>, TenantAuthError> {
        let scope = AccessListScope::tenant_selection(account_id, self.purpose);
        page.validate(&scope)?;
        let rows = tx.list_tenants(account_id, self.purpose, &page)?;
        if rows.iter().any(|r| {
            r.tenant.id == SYSTEM_TENANT_ID
                || r.membership.subject_id != account_id
                || r.membership.tenant_id != r.tenant.id
                || r.membership.status == MembershipStatus::Removed
                || (self.purpose == AccessTokenPurpose::Management
                    && (r.membership.status != MembershipStatus::Active
                        || r.tenant.status != TenantStatus::Active))
        }) {
            return Err(AccessError::InvalidStoreResponse.into());
        }
        Ok(finish_page(rows, page, scope, |r| {
            vec![r.tenant.id.clone()]
        })?)
    }
    fn is_allowed_source_client(
        &self,
        client_id: &str,
        allowed_source_client_ids: &[String],
    ) -> bool {
        if client_id == self.entry.client_id {
            return true;
        }
        self.purpose == AccessTokenPurpose::Business
            && allowed_source_client_ids
                .iter()
                .any(|allowed| !allowed.is_empty() && allowed == client_id)
    }
    fn require_session_identity(
        &self,
        tx: &mut impl TenantAuthTransaction,
        session: &TenantSession,
        tenant: &str,
        session_id: &str,
        account: &str,
        now: SystemTime,
    ) -> Result<(), TenantAuthError> {
        self.require_session_identity_for_clients(
            tx,
            session,
            tenant,
            session_id,
            account,
            now,
            &[],
        )
    }
    pub(super) fn require_session_identity_for_clients(
        &self,
        tx: &mut impl TenantAuthTransaction,
        session: &TenantSession,
        tenant: &str,
        session_id: &str,
        account: &str,
        now: SystemTime,
        allowed_source_client_ids: &[String],
    ) -> Result<(), TenantAuthError> {
        if !self.require_member(tx, tenant, account)? {
            return Err(TenantAuthError::InvalidSession);
        }
        if session.purpose != self.purpose
            || (self.purpose == AccessTokenPurpose::Management && session.device_id.is_some())
            || session.tenant_id != tenant
            || session.id != session_id
            || session.account_id != account
            || !self.is_allowed_source_client(&session.client_id, allowed_source_client_ids)
            || session.status != SessionStatus::Active
            || session.authenticated_at > session.created_at
            || session.created_at > now
            || session.expires_at <= now
        {
            return Err(TenantAuthError::InvalidSession);
        }
        Ok(())
    }
    fn active_session(
        &self,
        tx: &mut impl TenantAuthTransaction,
        tenant: &str,
        session_id: &str,
        account: &str,
        now: SystemTime,
    ) -> Result<TenantSession, TenantAuthError> {
        self.active_session_for_clients(tx, tenant, session_id, account, now, &[])
    }
    pub(super) fn active_session_for_clients(
        &self,
        tx: &mut impl TenantAuthTransaction,
        tenant: &str,
        session_id: &str,
        account: &str,
        now: SystemTime,
        allowed_source_client_ids: &[String],
    ) -> Result<TenantSession, TenantAuthError> {
        let session = tx
            .session(tenant, session_id)?
            .ok_or(TenantAuthError::InvalidSession)?;
        self.require_session_identity_for_clients(
            tx,
            &session,
            tenant,
            session_id,
            account,
            now,
            allowed_source_client_ids,
        )?;
        if let Some(device) = &session.device_id {
            let authority = tx
                .session_device(tenant, account, device)?
                .ok_or(TenantAuthError::InvalidSession)?;
            authority.validate(tenant, account, device, &self.entry.client_id)?;
        } else if self.entry.require_device_proof {
            return Err(TenantAuthError::DeviceProofRequired);
        }
        let checked_at = self.clock.now();
        if session.created_at > checked_at || session.expires_at <= checked_at {
            return Err(TenantAuthError::InvalidSession);
        }
        Ok(session)
    }
    fn selection(
        &self,
        tx: &mut impl TenantAuthTransaction,
        digest: &[u8; 32],
        target: Option<&str>,
    ) -> Result<TenantSelectionRecord, TenantAuthError> {
        if !tx.client_allows_tenant_selection(&self.entry.client_id)? {
            return Err(TenantAuthError::InvalidSelection);
        }
        let hint = tx
            .find_selection(digest)?
            .ok_or(TenantAuthError::InvalidSelection)?;
        let mut domains: Vec<String> = target.map(str::to_owned).into_iter().collect();
        if let Some(source) = &hint.source {
            self.validate_login_tenant(&source.tenant_id)?;
            domains.push(source.tenant_id.clone());
        }
        tx.lock_tenants(&domains)?;
        let account = tx
            .lock_account(&hint.account_id)?
            .ok_or(TenantAuthError::InvalidSelection)?;
        let record = tx
            .lock_selection(digest)?
            .ok_or(TenantAuthError::InvalidSelection)?;
        let now = self.clock.now();
        if !account.active
            || account.id != record.account_id
            || record.account_id != hint.account_id
            || record.source != hint.source
            || record.ticket_digest != *digest
            || record.client_id != self.entry.client_id
            || record.login_entry != self.entry.login_entry
            || (record.purpose != self.selection_purpose()
                // Listing is shared by browser and token clients, but must never
                // consume a ticket from the other issuance channel.
                && !(target.is_none()
                    && self.restricted_browser_isolation_secs.is_some()
                    && record.purpose == self.restricted_selection_purpose()))
            || record.authenticated_at > now
            || record.expires_at <= now
            || record.consumed_at.is_some()
            || record.revoked_at.is_some()
            || !tx.client_exists(&self.entry.client_id)?
        {
            return Err(TenantAuthError::InvalidSelection);
        }
        if let Some(source) = &record.source {
            let session = self
                .active_session(tx, &source.tenant_id, &source.session_id, &account.id, now)
                .map_err(|e| match e {
                    TenantAuthError::InvalidSession => TenantAuthError::InvalidSelection,
                    other => other,
                })?;
            if session.created_at > record.authenticated_at {
                return Err(TenantAuthError::InvalidSelection);
            }
        }
        Ok(record)
    }
    fn validate_token(&self, raw: &SecretString) -> Result<ValidatedAccessToken, TenantAuthError> {
        self.validate_token_for_clients(raw, &[])
    }
    fn validate_token_for_clients(
        &self,
        raw: &SecretString,
        allowed_source_client_ids: &[String],
    ) -> Result<ValidatedAccessToken, TenantAuthError> {
        let now = self.clock.now();
        let token = self
            .tokens
            .validate_access_token(raw.expose_secret(), now)?
            .ok_or(TenantAuthError::InvalidSession)?;
        if self.validate_login_tenant(&token.tenant_id).is_err()
            || token.purpose != self.purpose
            || !self.is_allowed_source_client(&token.client_id, allowed_source_client_ids)
            || token.issued_at > now
            || token.expires_at <= now
        {
            return Err(TenantAuthError::InvalidSession);
        }
        Ok(token)
    }
    fn validate_issued_access(
        &self,
        raw: &SecretString,
        session: &TenantSession,
        reported_expiry: SystemTime,
        expiry_limit: SystemTime,
    ) -> Result<SystemTime, TenantAuthError> {
        let token = self.validate_token(raw)?;
        if token.tenant_id != session.tenant_id
            || token.session_id != session.id
            || token.subject_account_id != session.account_id
            || token.expires_at > session.expires_at
        {
            return Err(TenantAuthError::InvalidSession);
        }
        if token.expires_at > expiry_limit
            || reported_expiry > expiry_limit
            || token
                .expires_at
                .duration_since(SystemTime::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs())
                != reported_expiry
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .ok()
                    .map(|d| d.as_secs())
            || session
                .scope
                .as_ref()
                .is_some_and(|scope| token.scope.as_ref() != Some(scope))
        {
            return Err(TokenError::IssuerRejected(
                "invalid issued access token expiry or scope".into(),
            )
            .into());
        }
        Ok(token.expires_at)
    }
    fn locked_token_session(
        &self,
        tx: &mut impl TenantAuthTransaction,
        token: &ValidatedAccessToken,
    ) -> Result<(AccessActor, TenantSession), TenantAuthError> {
        self.locked_token_session_for_clients(tx, token, &[])
    }
    fn locked_token_session_for_clients(
        &self,
        tx: &mut impl TenantAuthTransaction,
        token: &ValidatedAccessToken,
        allowed_source_client_ids: &[String],
    ) -> Result<(AccessActor, TenantSession), TenantAuthError> {
        tx.lock_tenants(&[token.tenant_id.clone()])?;
        let account = tx
            .lock_account(&token.subject_account_id)?
            .ok_or(TenantAuthError::InvalidSession)?;
        let now = self.clock.now();
        if !account.active
            || account.id != token.subject_account_id
            || token.expires_at <= now
            || !tx.client_exists(&self.entry.client_id)?
            || !tx.client_exists(&token.client_id)?
        {
            return Err(TenantAuthError::InvalidSession);
        }
        let session = self.active_session_for_clients(
            tx,
            &token.tenant_id,
            &token.session_id,
            &account.id,
            now,
            allowed_source_client_ids,
        )?;
        if session.client_id != token.client_id
            || token.issued_at < session.created_at
            || token.expires_at > session.expires_at
            || session
                .scope
                .as_ref()
                .is_some_and(|scope| token.scope.as_ref() != Some(scope))
        {
            return Err(TenantAuthError::InvalidSession);
        }
        Ok((
            AccessActor {
                tenant_id: token.tenant_id.clone(),
                subject_id: account.id,
                session_id: session.id.clone(),
            },
            session,
        ))
    }
    pub(super) fn authenticate_for_clients(
        &self,
        access_token: SecretString,
        allowed_source_client_ids: &[String],
    ) -> Result<AccessActor, TenantAuthError> {
        let token = self.validate_token_for_clients(&access_token, allowed_source_client_ids)?;
        self.store.auth_transaction(self.mode, |tx| {
            self.locked_token_session_for_clients(tx, &token, allowed_source_client_ids)
                .map(|(actor, _)| actor)
        })
    }
    fn locked_token(
        &self,
        tx: &mut impl TenantAuthTransaction,
        token: &ValidatedAccessToken,
    ) -> Result<AccessActor, TenantAuthError> {
        self.locked_token_session(tx, token).map(|(actor, _)| actor)
    }
    pub(crate) fn authenticate_device(
        &self,
        access_token: SecretString,
    ) -> Result<AuthenticatedDeviceSession, TenantAuthError> {
        let token = self.validate_token(&access_token)?;
        self.store.auth_transaction(self.mode, |tx| {
            let (actor, session) = self.locked_token_session(tx, &token)?;
            Ok(AuthenticatedDeviceSession {
                tenant_id: actor.tenant_id,
                subject_id: actor.subject_id,
                session_id: actor.session_id,
                device_id: session
                    .device_id
                    .ok_or(TenantAuthError::DeviceProofRequired)?,
                session_expires_at: session.expires_at,
            })
        })
    }
}
impl<S, T, G, D, C, I> TenantAuthenticationService
    for CoreTenantAuthenticationService<S, T, G, D, C, I>
where
    S: TenantAuthStore,
    T: TokenIssuer + AccessTokenValidator + crate::ScopedAccessTokenIssuer + Send + Sync,
    G: RefreshTokenGenerator + Send + Sync,
    D: RefreshTokenDigester + Send + Sync,
    C: Clock + Send + Sync,
    I: IdGenerator + Send + Sync,
{
    fn login_capabilities(&self) -> TenantLoginCapabilities {
        TenantLoginCapabilities {
            mode: self.mode,
            policy: self.entry.policy.clone(),
        }
    }
    fn login(&self, command: TenantPasswordLogin) -> Result<TenantLoginOutcome, TenantAuthError> {
        self.login_with_device_step(command, |_, _, _, _| Ok(None))
    }
    fn list_tenants(
        &self,
        ticket: SecretString,
        page: AccessPageRequest,
    ) -> Result<AccessPage<SubjectTenant>, TenantAuthError> {
        self.require_choose()?;
        let digest = self
            .digester
            .digest_refresh_token(ticket.expose_secret())
            .map_err(|_| TenantAuthError::InvalidSelection)?;
        self.store.auth_transaction(self.mode, |tx| {
            let record = self.selection(tx, &digest, None)?;
            self.read_selection_tenants(tx, &record.account_id, page)
        })
    }
    fn select_tenant(
        &self,
        ticket: SecretString,
        tenant_id: String,
    ) -> Result<TenantLoginSession, TenantAuthError> {
        self.select_with_device_step(ticket, tenant_id, |_, _, _, _| Ok(None))
    }
    fn authenticate(&self, access_token: SecretString) -> Result<AccessActor, TenantAuthError> {
        let token = self.validate_token(&access_token)?;
        self.store
            .auth_transaction(self.mode, |tx| self.locked_token(tx, &token))
    }
    fn authenticate_business_subject(
        &self,
        access_token: SecretString,
    ) -> Result<BusinessSubjectAuthorization, TenantAuthError> {
        let token = self.validate_token(&access_token)?;
        if self.purpose != AccessTokenPurpose::Business {
            return Err(TenantAuthError::InvalidSession);
        }
        self.store.auth_transaction(self.mode, |tx| {
            let actor = self.locked_token(tx, &token)?;
            let session = tx
                .session(&actor.tenant_id, &actor.session_id)?
                .ok_or(TenantAuthError::InvalidSession)?;
            let persisted = session.scope.as_deref().unwrap_or("");
            let scopes = token
                .scope
                .as_deref()
                .unwrap_or("")
                .split_ascii_whitespace()
                .filter(|scope| {
                    persisted
                        .split_ascii_whitespace()
                        .any(|granted| &granted == scope)
                })
                .map(str::to_owned)
                .collect();
            Ok(BusinessSubjectAuthorization { actor, scopes })
        })
    }
    fn begin_switch(
        &self,
        access_token: SecretString,
    ) -> Result<TenantSelectionTicket, TenantAuthError> {
        self.require_choose()?;
        let token = self.validate_token(&access_token)?;
        self.store.auth_transaction(self.mode, |tx| {
            let actor = self.locked_token(tx, &token)?;
            if self.restricted_browser_isolation_secs.is_some() {
                let session = tx
                    .session(&actor.tenant_id, &actor.session_id)?
                    .ok_or(TenantAuthError::InvalidSession)?;
                self.require_switch_lifetime(&session)?;
            }
            self.issue_selection(
                tx,
                &actor.subject_id,
                Some(SelectionSource {
                    tenant_id: actor.tenant_id,
                    session_id: actor.session_id,
                }),
                self.clock.now(),
            )
        })
    }
}
