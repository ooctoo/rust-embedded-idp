use super::{
    AccessError, AccessRoleRecord, AccessTenantRecord, MembershipStatus, PermissionCatalog,
    PermissionCategory, PermissionDefinition, PersonalActor, ResourceScope, Role, RoleBinding,
    RoleBindingScope, RoleKind, RoleStatus, TenancyMode, Tenant, TenantGovernanceRecord,
    TenantMembership,
};
use crate::{Clock, IdGenerator, StoreError};
use sha2::Digest;
use std::time::SystemTime;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalTenantCreation {
    pub tenant: AccessTenantRecord,
    pub governance: TenantGovernanceRecord,
    pub membership: TenantMembership,
    pub role: Role,
    pub audit_id: String,
    pub replayed: bool,
}

pub struct PersonalTenantInsert {
    pub tenant: AccessTenantRecord,
    pub membership: TenantMembership,
    pub permissions: Vec<PermissionDefinition>,
    pub role: AccessRoleRecord,
    pub binding: RoleBinding,
    pub audit_id: String,
}

pub fn personal_tenant_name_digest(name: &str) -> [u8; 32] {
    let mut digest = sha2::Sha256::new();
    digest.update(b"embedded-idp-personal-tenant-create-v1");
    digest.update((name.len() as u64).to_be_bytes());
    digest.update(name.as_bytes());
    digest.finalize().into()
}

pub trait PersonalTenantOnboardingStore: Send + Sync {
    /// The adapter must revalidate the active personal session in the write
    /// transaction. `parameter_digest` binds the request key to the tenant name.
    fn create_personal_tenant(
        &self,
        actor: &PersonalActor,
        request_id: &str,
        name: &str,
        now: SystemTime,
        prepare: &mut dyn FnMut() -> Result<PersonalTenantInsert, AccessError>,
    ) -> Result<PersonalTenantCreation, AccessError>;

    /// Revalidate the session and target visibility in the same transaction,
    /// protect owners and administrators, and revoke domain state on leave.
    fn leave_personal_tenant(
        &self,
        actor: &PersonalActor,
        tenant_id: &str,
        audit_id: &str,
        now: SystemTime,
    ) -> Result<(), StoreError>;
}

pub trait PersonalTenantOnboardingService: Send + Sync {
    fn create_tenant(
        &self,
        actor: &PersonalActor,
        name: String,
        request_id: String,
    ) -> Result<PersonalTenantCreation, AccessError>;
    fn leave_tenant(&self, actor: &PersonalActor, tenant_id: String) -> Result<(), AccessError>;
}

pub trait PersonalTenantCreationBudget: Send + Sync {
    fn admit(&self, actor: &PersonalActor, now: SystemTime) -> Result<(), AccessError>;
}

pub struct CorePersonalTenantOnboardingService<S, C, I, Q> {
    mode: TenancyMode,
    catalog: PermissionCatalog,
    store: S,
    clock: C,
    ids: I,
    budget: Q,
}

impl<S, C, I, Q> CorePersonalTenantOnboardingService<S, C, I, Q> {
    pub fn new(
        mode: TenancyMode,
        catalog: PermissionCatalog,
        store: S,
        clock: C,
        ids: I,
        budget: Q,
    ) -> Self {
        Self {
            mode,
            catalog,
            store,
            clock,
            ids,
            budget,
        }
    }
}

impl<S, C, I: IdGenerator, Q> CorePersonalTenantOnboardingService<S, C, I, Q> {
    fn next_uuid(&self, prefix: &str) -> Result<String, AccessError> {
        let value = self.ids.next_id(prefix);
        if Uuid::parse_str(&value).map_or(true, |id| id.to_string() != value) {
            return Err(AccessError::InvalidStoreResponse);
        }
        Ok(value)
    }
}

impl<S, C, I, Q> PersonalTenantOnboardingService for CorePersonalTenantOnboardingService<S, C, I, Q>
where
    S: PersonalTenantOnboardingStore,
    C: Clock + Send + Sync,
    I: IdGenerator + Send + Sync,
    Q: PersonalTenantCreationBudget,
{
    fn create_tenant(
        &self,
        actor: &PersonalActor,
        name: String,
        request_id: String,
    ) -> Result<PersonalTenantCreation, AccessError> {
        if self.mode != TenancyMode::Enabled {
            return Err(AccessError::FeatureDisabled);
        }
        if Uuid::parse_str(&request_id).map_or(true, |id| id.to_string() != request_id) {
            return Err(AccessError::InvalidInput("request_id"));
        }
        if Uuid::parse_str(&actor.account_id).map_or(true, |id| id.to_string() != actor.account_id)
            || Uuid::parse_str(&actor.session_id)
                .map_or(true, |id| id.to_string() != actor.session_id)
            || actor.entry_id.trim().is_empty()
        {
            return Err(AccessError::InvalidInput("personal_actor"));
        }
        let now = self.clock.now();
        let name = name.trim();
        if name.is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
            return Err(AccessError::InvalidInput("tenant_name"));
        }
        self.store
            .create_personal_tenant(actor, &request_id, name, now, &mut || {
                self.budget.admit(actor, now)?;
                let tenant_id = self.next_uuid("tenant")?;
                self.mode.validate_business_tenant(&tenant_id)?;
                let tenant = AccessTenantRecord {
                    tenant: Tenant {
                        id: tenant_id.clone(),
                        name: name.to_owned(),
                        status: super::TenantStatus::Active,
                        allow_registration: false,
                    },
                    version: 1,
                    created_at: now,
                };
                let membership = TenantMembership {
                    tenant_id: tenant_id.clone(),
                    subject_id: actor.account_id.clone(),
                    status: MembershipStatus::Active,
                    joined_at: now,
                    version: 1,
                };
                let mut permissions = Vec::new();
                let mut permission_definitions = Vec::new();
                for definition in self.catalog.definitions().filter(|p| {
                    matches!(
                        p.category,
                        PermissionCategory::Tenant | PermissionCategory::Business
                    )
                }) {
                    let mut scoped = definition.clone();
                    scoped.tenant_id = tenant_id.clone();
                    scoped.created_at = Some(now);
                    if definition.category == PermissionCategory::Tenant {
                        permissions.push(definition.key.clone());
                    }
                    permission_definitions.push(scoped);
                }
                let role = Role {
                    id: self.next_uuid("role")?,
                    tenant_id: tenant_id.clone(),
                    business_id: super::IDP_BUSINESS_ID.into(),
                    key: "idp_tenant_security_admin".into(),
                    name: "IDP租户管理员".into(),
                    status: RoleStatus::Active,
                    kind: RoleKind::TenantSecurityAdmin,
                    version: 1,
                    created_at: now,
                };
                let binding = RoleBinding {
                    id: self.next_uuid("binding")?,
                    tenant_id: tenant_id.clone(),
                    business_id: super::IDP_BUSINESS_ID.into(),
                    subject_id: actor.account_id.clone(),
                    role_id: role.id.clone(),
                    scope: RoleBindingScope::Resource {
                        resource_type: "idp.tenant".into(),
                        scope: ResourceScope::Type,
                    },
                    created_at: now,
                };
                let role_record = super::AccessRoleRecord {
                    role: role.clone(),
                    permissions,
                };
                Ok(PersonalTenantInsert {
                    tenant,
                    membership,
                    permissions: permission_definitions,
                    role: role_record,
                    binding,
                    audit_id: self.next_uuid("audit")?,
                })
            })
    }

    fn leave_tenant(&self, actor: &PersonalActor, tenant_id: String) -> Result<(), AccessError> {
        if self.mode != TenancyMode::Enabled {
            return Err(AccessError::FeatureDisabled);
        }
        self.mode.validate_business_tenant(&tenant_id)?;
        if Uuid::parse_str(&actor.account_id).map_or(true, |id| id.to_string() != actor.account_id)
            || Uuid::parse_str(&actor.session_id)
                .map_or(true, |id| id.to_string() != actor.session_id)
        {
            return Err(AccessError::InvalidInput("personal_actor"));
        }
        self.store.leave_personal_tenant(
            actor,
            &tenant_id,
            &self.next_uuid("audit")?,
            self.clock.now(),
        )?;
        Ok(())
    }
}
