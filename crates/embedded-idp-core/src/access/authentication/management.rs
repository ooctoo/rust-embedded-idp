use super::*;

pub struct ManagementSessionInfo {
    pub actor: AccessActor,
    pub account_name: Option<String>,
    pub tenant_workspace: Option<ManagementTenantWorkspace>,
}

pub struct ManagementTenantWorkspace {
    pub tenant_name: String,
    pub can_switch_tenant: bool,
}

/// Independently mounted management entry. Hosts supply a dedicated token
/// issuer/validator with management purpose and audience, plus a trusted client
/// and login policy. This service is deliberately not a TenantAuthenticationService.
pub trait ManagementAuthenticationService: Send + Sync {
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
        tenant: String,
    ) -> Result<TenantLoginSession, TenantAuthError>;
    fn authenticate(
        &self,
        token: SecretString,
        request_id: String,
    ) -> Result<AccessAdminContext, TenantAuthError>;
    /// Verify the management session and return display information when available.
    fn session_info(&self, token: SecretString) -> Result<ManagementSessionInfo, TenantAuthError> {
        Ok(ManagementSessionInfo {
            actor: self
                .authenticate(token, crate::UuidV7IdGenerator.next_id("request"))?
                .actor,
            account_name: None,
            tenant_workspace: None,
        })
    }
    fn begin_switch(&self, token: SecretString) -> Result<TenantSelectionTicket, TenantAuthError>;
    fn rotate_refresh(&self, token: SecretString) -> Result<TenantRefreshOutcome, TenantAuthError>;
    fn logout(&self, token: SecretString) -> Result<(), TenantAuthError>;
}

pub struct CoreManagementAuthenticationService<S, T, G, D, C, I> {
    pub(crate) auth: CoreTenantAuthenticationService<S, T, G, D, C, I>,
}

impl<S, T, G, D, C, I> CoreManagementAuthenticationService<S, T, G, D, C, I> {
    /// Apply the same opt-in ticket isolation as ordinary business authentication.
    pub fn with_restricted_browser_isolation(
        mut self,
        lifetime_secs: u64,
    ) -> Result<Self, TenantAuthError> {
        self.auth = self.auth.with_restricted_browser_isolation(lifetime_secs)?;
        Ok(self)
    }

    /// Fixed `0` explicitly selects platform management in either mode. Other
    /// policies follow ordinary tenant rules; selection never includes `0`.
    /// The initial management entry supports bearer sessions only. Reject a
    /// proof-required configuration rather than silently weakening it.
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
        if entry.require_device_proof {
            return Err(AccessError::InvalidInput("management_device_proof_unsupported").into());
        }
        Ok(Self {
            auth: CoreTenantAuthenticationService::new_with_purpose(
                mode,
                config,
                entry,
                store,
                tokens,
                generator,
                digester,
                clock,
                ids,
                AccessTokenPurpose::Management,
            )?,
        })
    }

    /// Trusted Host composition can share one bounded password budget across
    /// management and business login entries.
    pub fn with_password_work_budget(mut self, budget: crate::PasswordWorkBudget) -> Self {
        self.auth = self.auth.with_password_work_budget(budget);
        self
    }
}

impl<S, T, G, D, C, I> ManagementAuthenticationService
    for CoreManagementAuthenticationService<S, T, G, D, C, I>
where
    S: TenantAuthStore,
    for<'a> S::Transaction<'a>: TenantRefreshTransaction,
    T: TokenIssuer + AccessTokenValidator + crate::ScopedAccessTokenIssuer + Send + Sync,
    G: RefreshTokenGenerator + Send + Sync,
    D: RefreshTokenDigester + Send + Sync,
    C: Clock + Send + Sync,
    I: IdGenerator + Send + Sync,
{
    fn login_capabilities(&self) -> TenantLoginCapabilities {
        self.auth.login_capabilities()
    }
    fn login(&self, command: TenantPasswordLogin) -> Result<TenantLoginOutcome, TenantAuthError> {
        self.auth.login(command)
    }
    fn list_tenants(
        &self,
        ticket: SecretString,
        page: AccessPageRequest,
    ) -> Result<AccessPage<SubjectTenant>, TenantAuthError> {
        self.auth.list_tenants(ticket, page)
    }
    fn select_tenant(
        &self,
        ticket: SecretString,
        tenant: String,
    ) -> Result<TenantLoginSession, TenantAuthError> {
        self.auth.select_tenant(ticket, tenant)
    }
    fn authenticate(
        &self,
        token: SecretString,
        request_id: String,
    ) -> Result<AccessAdminContext, TenantAuthError> {
        validate_id(&request_id, 128, "request_id")?;
        Ok(AccessAdminContext {
            actor: self.auth.authenticate(token)?,
            authentication_source: "management_access".into(),
            request_id,
        })
    }
    fn session_info(&self, token: SecretString) -> Result<ManagementSessionInfo, TenantAuthError> {
        let token = self.auth.validate_token(&token)?;
        self.auth.store.auth_transaction(self.auth.mode, |tx| {
            let (actor, session) = self.auth.locked_token_session(tx, &token)?;
            let tenant_workspace = if actor.tenant_id == SYSTEM_TENANT_ID {
                None
            } else {
                let tenant = tx
                    .tenant(&actor.tenant_id)?
                    .ok_or(TenantAuthError::InvalidSession)?;
                let can_switch_tenant = if self.auth.require_choose().is_ok()
                    && self.auth.require_switch_lifetime(&session).is_ok()
                    && tx.client_allows_tenant_selection(&self.auth.entry.client_id)?
                {
                    let page = self.auth.read_selection_tenants(
                        tx,
                        &actor.subject_id,
                        AccessPageRequest {
                            limit: 1,
                            ..Default::default()
                        },
                    )?;
                    page.has_more
                        || page
                            .items
                            .iter()
                            .any(|row| row.tenant.id != actor.tenant_id)
                } else {
                    false
                };
                Some(ManagementTenantWorkspace {
                    tenant_name: tenant.name,
                    can_switch_tenant,
                })
            };
            let account_name =
                match tx.management_account_profile(&actor.tenant_id, &actor.subject_id)? {
                    None => None,
                    Some(profile) if profile.subject_account_id == actor.subject_id => Some(
                        profile
                            .display_name
                            .filter(|name| !name.trim().is_empty())
                            .unwrap_or(profile.email),
                    ),
                    Some(_) => return Err(AccessError::InvalidStoreResponse.into()),
                };
            Ok(ManagementSessionInfo {
                actor,
                account_name,
                tenant_workspace,
            })
        })
    }
    fn begin_switch(&self, token: SecretString) -> Result<TenantSelectionTicket, TenantAuthError> {
        self.auth.begin_switch(token)
    }
    fn rotate_refresh(&self, token: SecretString) -> Result<TenantRefreshOutcome, TenantAuthError> {
        self.auth.rotate_refresh(token)
    }
    fn logout(&self, token: SecretString) -> Result<(), TenantAuthError> {
        let token = self.auth.validate_token(&token)?;
        self.auth.store.auth_transaction(self.auth.mode, |tx| {
            let actor = self.auth.locked_token(tx, &token)?;
            let session = tx
                .lock_refresh_session(&actor.tenant_id, &actor.session_id)?
                .ok_or(TenantAuthError::InvalidSession)?;
            let now = self.auth.clock.now();
            self.auth.require_session_identity(
                tx,
                &session,
                &actor.tenant_id,
                &actor.session_id,
                &actor.subject_id,
                now,
            )?;
            if token.expires_at <= now || session.device_id.is_some() {
                return Err(TenantAuthError::InvalidSession);
            }
            tx.revoke_refresh_family(&session, crate::RefreshTokenRevocationReason::Logout, now)?;
            Ok(())
        })
    }
}
