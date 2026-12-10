use super::*;
use crate::OidcLoginProfile;

pub trait OidcLoginProfileTransaction: AccessAdminTransaction {
    fn login_profile(&mut self, client: &str) -> Result<Option<OidcLoginProfile>, StoreError>;
    fn save_login_profile(
        &mut self,
        profile: &OidcLoginProfile,
        expected_version: u64,
    ) -> Result<(), StoreError>;
    fn audit_login_profile(
        &mut self,
        profile: &OidcLoginProfile,
        actor: &AccessAdminContext,
        at: SystemTime,
    ) -> Result<(), StoreError>;
}

pub struct DelegatedLoginSettings {
    pub expected_version: u64,
    pub enabled: bool,
    pub redirect_uris: Vec<String>,
    pub browser_origins: Vec<String>,
}

pub trait OidcLoginProfileAdmin: Send + Sync {
    fn platform_profile(
        &self,
        ctx: AccessAdminContext,
        client: String,
    ) -> Result<Option<OidcLoginProfile>, AccessError>;

    fn approve_profile(
        &self,
        ctx: AccessAdminContext,
        profile: OidcLoginProfile,
        expected_version: u64,
    ) -> Result<OidcLoginProfile, AccessError>;
    fn tenant_profile(
        &self,
        ctx: AccessAdminContext,
        client: String,
    ) -> Result<OidcLoginProfile, AccessError>;
    fn narrow_profile(
        &self,
        ctx: AccessAdminContext,
        client: String,
        settings: DelegatedLoginSettings,
    ) -> Result<OidcLoginProfile, AccessError>;
}
impl<S, C, I> OidcLoginProfileAdmin for CoreAccessAdminService<S, C, I>
where
    S: AccessAdminStore,
    for<'a> S::Transaction<'a>: OidcLoginProfileTransaction,
    C: Clock + Send + Sync,
    I: IdGenerator + Send + Sync,
{
    fn platform_profile(
        &self,
        ctx: AccessAdminContext,
        client: String,
    ) -> Result<Option<OidcLoginProfile>, AccessError> {
        if ctx.actor.tenant_id != SYSTEM_TENANT_ID {
            return Err(AccessError::Forbidden);
        }
        self.store.admin_transaction(|tx| {
            self.authorize_management_read(
                tx,
                &ctx,
                SYSTEM_TENANT_ID,
                AccessAdminOperation::ManageClients,
            )?;
            let base = tx
                .admin_client(&client)?
                .ok_or(AccessError::NotFound("client"))?;
            if !base.client_type.requires_profile() {
                return Err(AccessError::InvalidInput("profile_client_required"));
            }
            tx.login_profile(&client).map_err(AccessError::from)
        })
    }
    fn approve_profile(
        &self,
        ctx: AccessAdminContext,
        mut profile: OidcLoginProfile,
        expected: u64,
    ) -> Result<OidcLoginProfile, AccessError> {
        if ctx.actor.tenant_id != SYSTEM_TENANT_ID {
            return Err(AccessError::Forbidden);
        }
        self.mode.validate_business_tenant(&profile.tenant_id)?;
        self.store.admin_transaction(|tx| {
            let now = self.authorize_management(
                tx,
                &ctx,
                SYSTEM_TENANT_ID,
                AccessAdminOperation::ManageClients,
                true,
                None,
            )?;
            tx.tenant(&profile.tenant_id)?
                .ok_or(AccessError::NotFound("tenant"))?;
            let base = tx
                .admin_client(&profile.client_id)?
                .ok_or(AccessError::NotFound("client"))?;
            let before = tx.login_profile(&profile.client_id)?;
            if before.as_ref().map_or(0, |p| p.version) != expected
                || before.as_ref().is_some_and(|p| {
                    p.tenant_id != profile.tenant_id
                        || p.login_entry != profile.login_entry
                        || p.issuer != profile.issuer
                        || p.channel != profile.channel
                })
            {
                return Err(AccessError::Conflict("login_profile.version_or_binding"));
            }
            profile.version = expected
                .checked_add(1)
                .filter(|v| *v <= i64::MAX as u64)
                .ok_or(AccessError::InvalidInput("expected_version"))?;
            profile
                .validate(&base)
                .map_err(|_| AccessError::InvalidInput("login_profile"))?;
            tx.save_login_profile(&profile, expected)?;
            tx.audit_login_profile(&profile, &ctx, now)?;
            Ok(profile)
        })
    }
    fn tenant_profile(
        &self,
        ctx: AccessAdminContext,
        client: String,
    ) -> Result<OidcLoginProfile, AccessError> {
        self.store.admin_transaction(|tx| {
            self.authorize_management_read(
                tx,
                &ctx,
                &ctx.actor.tenant_id,
                AccessAdminOperation::ManageMembers,
            )?;
            delegated_profile(tx, &ctx, &client)
        })
    }
    fn narrow_profile(
        &self,
        ctx: AccessAdminContext,
        client: String,
        settings: DelegatedLoginSettings,
    ) -> Result<OidcLoginProfile, AccessError> {
        self.store.admin_transaction(|tx| {
            let now = self.authorize_management(
                tx,
                &ctx,
                &ctx.actor.tenant_id,
                AccessAdminOperation::ManageMembers,
                true,
                None,
            )?;
            let mut profile = delegated_profile(tx, &ctx, &client)?;
            if profile.version != settings.expected_version {
                return Err(AccessError::Conflict("login_profile.version"));
            }
            let base = tx
                .admin_client(&client)?
                .ok_or(AccessError::NotFound("client"))?;
            profile.enabled = settings.enabled;
            profile.redirect_uris = settings.redirect_uris;
            profile.browser_origins = settings.browser_origins;
            profile.version = profile
                .version
                .checked_add(1)
                .filter(|v| *v <= i64::MAX as u64)
                .ok_or(AccessError::InvalidInput("expected_version"))?;
            profile
                .validate(&base)
                .map_err(|_| AccessError::InvalidInput("login_profile"))?;
            tx.save_login_profile(&profile, settings.expected_version)?;
            tx.audit_login_profile(&profile, &ctx, now)?;
            Ok(profile)
        })
    }
}
fn delegated_profile(
    tx: &mut impl OidcLoginProfileTransaction,
    ctx: &AccessAdminContext,
    client: &str,
) -> Result<OidcLoginProfile, AccessError> {
    let tenant = &ctx.actor.tenant_id;
    if tenant == SYSTEM_TENANT_ID {
        return Err(AccessError::Forbidden);
    }
    let admin = tx
        .security_role(tenant, RoleKind::TenantSecurityAdmin)?
        .ok_or(AccessError::Forbidden)?;
    let binding = tx
        .security_binding(tenant, &ctx.actor.subject_id, &admin.role.id)?
        .ok_or(AccessError::Forbidden)?;
    if admin.role.status != RoleStatus::Active
        || binding.tenant_id != *tenant
        || binding.subject_id != ctx.actor.subject_id
        || binding.role_id != admin.role.id
        || binding.business_id != super::super::IDP_BUSINESS_ID
        || binding.scope
            != (RoleBindingScope::Resource {
                resource_type: "idp.tenant".into(),
                scope: ResourceScope::Type,
            })
    {
        return Err(AccessError::Forbidden);
    }
    tx.login_profile(client)?
        .filter(|p| p.client_id == client && p.tenant_id == *tenant)
        .ok_or(AccessError::NotFound("login_profile"))
}
