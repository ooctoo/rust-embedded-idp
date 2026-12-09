use super::*;
use crate::access::{
    join_link_digest, IssuedJoinLink, JoinError, RegistrationPolicyPatch, RegistrationSettings,
    TenantRegistrationPolicy, TenantRegistrationPolicyAdmin,
};
use crate::{AccountSecurityCrypto, SecretString};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

pub trait RegistrationAdminTransaction: AccessAdminTransaction {
    fn registration_settings(
        &mut self,
        tenant: &str,
    ) -> Result<Option<RegistrationSettings>, StoreError>;
    fn write_policy(
        &mut self,
        ctx: &AccessAdminContext,
        tenant: &str,
        policy: &TenantRegistrationPolicy,
        previous: u64,
        admission_changed: bool,
        at: SystemTime,
    ) -> Result<(), StoreError>;
    fn link_receipt(
        &mut self,
        actor: &str,
        id: Uuid,
    ) -> Result<Option<(String, u64, u64, SystemTime)>, StoreError>;
    fn rotate_join_link(
        &mut self,
        ctx: &AccessAdminContext,
        tenant: &str,
        request: Uuid,
        previous: u64,
        digest: &[u8; 32],
        now: SystemTime,
        expires: SystemTime,
    ) -> Result<u64, StoreError>;
}
impl From<AccessError> for JoinError {
    fn from(e: AccessError) -> Self {
        match e {
            AccessError::Forbidden => Self::Forbidden,
            AccessError::NotFound(_) => Self::NotFound,
            AccessError::InvalidInput(f) => Self::Invalid(f),
            AccessError::Conflict(f) => Self::Conflict(f),
            AccessError::Store(e) => e.into(),
            _ => Self::Unavailable,
        }
    }
}
pub struct CoreRegistrationPolicyAdmin<S, C, I> {
    admin: CoreAccessAdminService<S, C, I>,
    crypto: Arc<dyn AccountSecurityCrypto>,
    link_ttl: Duration,
}
impl<S, C, I> CoreRegistrationPolicyAdmin<S, C, I> {
    pub fn new(
        admin: CoreAccessAdminService<S, C, I>,
        crypto: Arc<dyn AccountSecurityCrypto>,
        link_ttl: Duration,
    ) -> Result<Self, JoinError> {
        if link_ttl.is_zero() {
            return Err(JoinError::Invalid("link_ttl"));
        }
        Ok(Self {
            admin,
            crypto,
            link_ttl,
        })
    }
}
impl<S: AccessAdminStore, C: Clock + Send + Sync, I: IdGenerator + Send + Sync>
    CoreRegistrationPolicyAdmin<S, C, I>
where
    for<'a> S::Transaction<'a>: RegistrationAdminTransaction,
{
    fn run<R>(
        &self,
        ctx: &AccessAdminContext,
        tenant: &str,
        write: bool,
        f: impl FnOnce(
            &mut S::Transaction<'_>,
            RegistrationSettings,
            SystemTime,
        ) -> Result<R, AccessError>,
    ) -> Result<R, JoinError> {
        if tenant == SYSTEM_TENANT_ID {
            return Err(JoinError::Forbidden);
        }
        self.admin
            .store
            .admin_transaction(|tx| {
                let now = self.admin.authorize_management(
                    tx,
                    ctx,
                    tenant,
                    AccessAdminOperation::ManageMembers,
                    write,
                    None,
                )?;
                let domain = &ctx.actor.tenant_id;
                let platform = domain == SYSTEM_TENANT_ID;
                let kind = if platform {
                    RoleKind::SystemAdmin
                } else {
                    RoleKind::TenantSecurityAdmin
                };
                let role = tx
                    .security_role(domain, kind)?
                    .ok_or(AccessError::Forbidden)?;
                let binding = tx
                    .security_binding(domain, &ctx.actor.subject_id, &role.role.id)?
                    .ok_or(AccessError::Forbidden)?;
                let scope = RoleBindingScope::Resource {
                    resource_type: if platform {
                        "idp.platform"
                    } else {
                        "idp.tenant"
                    }
                    .into(),
                    scope: ResourceScope::Type,
                };
                if role.role.status != RoleStatus::Active
                    || role.role.kind != kind
                    || binding.scope != scope
                    || binding.tenant_id != *domain
                    || binding.subject_id != ctx.actor.subject_id
                    || binding.business_id != super::super::IDP_BUSINESS_ID
                    || binding.role_id != role.role.id
                {
                    return Err(AccessError::Forbidden);
                }
                if write
                    && tx
                        .tenant(tenant)?
                        .is_none_or(|t| t.status != TenantStatus::Active)
                {
                    return Err(AccessError::Conflict("inactive_tenant"));
                }
                let settings = tx
                    .registration_settings(tenant)?
                    .ok_or(AccessError::NotFound("registration_policy"))?;
                f(tx, settings, now)
            })
            .map_err(Into::into)
    }
}
impl<S: AccessAdminStore, C: Clock + Send + Sync, I: IdGenerator + Send + Sync>
    TenantRegistrationPolicyAdmin for CoreRegistrationPolicyAdmin<S, C, I>
where
    for<'a> S::Transaction<'a>: RegistrationAdminTransaction,
{
    fn settings(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
    ) -> Result<RegistrationSettings, JoinError> {
        self.run(&ctx, &tenant, false, |_, s, _| Ok(s))
    }
    fn update_settings(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        expected: u64,
        policy: TenantRegistrationPolicy,
    ) -> Result<RegistrationSettings, JoinError> {
        self.patch_settings(
            ctx,
            tenant,
            expected,
            RegistrationPolicyPatch {
                member_self_service: policy.member_self_service,
                allow_registration: Some(policy.allow_registration),
                channels: Some((policy.join_link, policy.fixed_signup_entries)),
                email_proof: Some(policy.email_proof),
                email_domains: Some(policy.email_domains),
                username_mode: Some(policy.username_mode),
            },
        )
    }
    fn patch_settings(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        expected: u64,
        patch: RegistrationPolicyPatch,
    ) -> Result<RegistrationSettings, JoinError> {
        if patch.is_empty() {
            return Err(JoinError::Invalid("policy"));
        }
        self.run(&ctx, &tenant, true, |tx, s, now| {
            if expected != s.version {
                return Err(AccessError::Conflict("policy_version"));
            }
            let mut policy = s.policy.clone();
            policy.member_self_service = patch.member_self_service.or(policy.member_self_service);
            policy.allow_registration = patch
                .allow_registration
                .unwrap_or(policy.allow_registration);
            if let Some((join_link, fixed_entries)) = patch.channels {
                policy.join_link = join_link;
                policy.fixed_signup_entries = fixed_entries;
            }
            policy.email_proof = patch.email_proof.unwrap_or(policy.email_proof);
            policy.email_domains = patch.email_domains.unwrap_or(policy.email_domains);
            policy.username_mode = patch.username_mode.unwrap_or(policy.username_mode);
            policy
                .normalize(&s.allowed_fixed_entries)
                .map_err(|e| match e {
                    JoinError::Invalid(f) => AccessError::InvalidInput(f),
                    _ => AccessError::InvalidInput("policy"),
                })?;
            if policy == s.policy {
                return Ok(s);
            }
            let mut previous = s.policy;
            previous.member_self_service = policy.member_self_service;
            let admission_changed = previous != policy;
            tx.write_policy(&ctx, &tenant, &policy, expected, admission_changed, now)?;
            tx.registration_settings(&s.tenant_id)?
                .ok_or(AccessError::InvalidStoreResponse)
        })
    }
    fn rotate_link(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        expected: u64,
        request: Uuid,
    ) -> Result<IssuedJoinLink, JoinError> {
        if request.is_nil() {
            return Err(JoinError::Invalid("request_id"));
        }
        self.run(&ctx, &tenant, true, |tx, s, now| {
            if !s.policy.allow_registration || !s.policy.join_link {
                return Err(AccessError::Conflict("registration_closed"));
            }
            if let Some((tenant, version, generation, expires)) =
                tx.link_receipt(&ctx.actor.subject_id, request)?
            {
                if tenant != s.tenant_id || version != expected {
                    return Err(AccessError::Conflict("request_conflict"));
                }
                return Ok(IssuedJoinLink {
                    generation,
                    expires_at: expires,
                    link: None,
                });
            }
            if expected != s.version {
                return Err(AccessError::Conflict("policy_version"));
            }
            let token: SecretString = self
                .crypto
                .random_token()
                .map_err(|_| StoreError::Backend("link entropy unavailable".into()))?;
            let expires = now
                .checked_add(self.link_ttl)
                .ok_or(AccessError::InvalidInput("link_ttl"))?;
            let generation = tx.rotate_join_link(
                &ctx,
                &tenant,
                request,
                expected,
                &join_link_digest(&token),
                now,
                expires,
            )?;
            Ok(IssuedJoinLink {
                generation,
                expires_at: expires,
                link: Some(token),
            })
        })
    }
}
