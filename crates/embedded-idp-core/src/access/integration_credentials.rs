//! Independently managed, tenant-bound service credentials.
use super::{
    integration_oauth::{
        EnterpriseMaterial, EnterpriseMaterialInput, OAuthModeChange, OAuthServiceMode,
    },
    *,
};
use crate::{ClientSecretHasher, ClientSecretVerifier, Clock, SecretString, StoreError};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::UNIX_EPOCH};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ServiceBinding {
    pub business_id: String,
    pub token_profile: String,
    pub client_id: String,
    pub issuer: String,
    pub audience: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IntegrationScope {
    DecisionsCheck,
    UserInfoProfile,
    UserInfoEmail,
    UserInfoEntitlements,
}

impl IntegrationScope {
    pub const USER_INFO: [Self; 3] = [
        Self::UserInfoProfile,
        Self::UserInfoEmail,
        Self::UserInfoEntitlements,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::DecisionsCheck => "decisions.check",
            Self::UserInfoProfile => "userinfo.profile",
            Self::UserInfoEmail => "userinfo.email",
            Self::UserInfoEntitlements => "userinfo.entitlements",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "decisions.check" => Some(Self::DecisionsCheck),
            "userinfo.profile" => Some(Self::UserInfoProfile),
            "userinfo.email" => Some(Self::UserInfoEmail),
            "userinfo.entitlements" => Some(Self::UserInfoEntitlements),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingGrant {
    pub business_id: String,
    pub token_profile: String,
    pub scopes: Vec<IntegrationScope>,
}

impl BindingGrant {
    pub fn for_legacy_binding(binding: &ServiceBinding, read_user_info: bool) -> Self {
        let mut scopes = vec![IntegrationScope::DecisionsCheck];
        if read_user_info {
            scopes.extend(IntegrationScope::USER_INFO);
        }
        Self {
            business_id: binding.business_id.clone(),
            token_profile: binding.token_profile.clone(),
            scopes,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceIdentity {
    pub read_user_info: bool,
    pub grant_version: u64,
    pub requires_user_grants: bool,
    pub grants: Vec<BindingGrant>,
    pub service_id: String,
    pub tenant_id: String,
    pub bindings: Vec<ServiceBinding>,
}
impl ServiceIdentity {
    pub fn binding_scopes(&self, business: &str, profile: &str) -> &[IntegrationScope] {
        self.grants
            .iter()
            .find(|grant| grant.business_id == business && grant.token_profile == profile)
            .map(|grant| grant.scopes.as_slice())
            .unwrap_or_default()
    }
}
#[derive(Clone, Debug)]
pub struct CredentialMetadata {
    pub credential_id: String,
    pub issued_at_unix_secs: u64,
    pub expires_at_unix_secs: u64,
    pub old_valid_until_unix_secs: Option<u64>,
    pub revoked_at_unix_secs: Option<u64>,
}
impl CredentialMetadata {
    pub fn status(&self, now: u64) -> &'static str {
        if self.revoked_at_unix_secs.is_some() {
            "revoked"
        } else if self.old_valid_until_unix_secs.is_some_and(|end| now >= end) {
            "retired"
        } else if now >= self.expires_at_unix_secs {
            "expired"
        } else if self.old_valid_until_unix_secs.is_some() {
            "retiring"
        } else {
            "current"
        }
    }
    pub fn usable(&self, now: u64) -> bool {
        matches!(self.status(now), "current" | "retiring")
    }
}
#[derive(Clone, Debug)]
pub struct ServiceDetails {
    pub identity: ServiceIdentity,
    pub name: String,
    pub disabled: bool,
    pub created_at_unix_secs: u64,
    pub credentials: Vec<CredentialMetadata>,
    pub observed_at_unix_secs: u64,
}
pub struct ServicePage {
    pub items: Vec<ServiceDetails>,
    pub next_cursor: Option<String>,
}
pub struct IssuedCredential {
    pub credential_id: String,
    pub credential_secret: SecretString,
    pub expires_at_unix_secs: u64,
    pub old_credential_id: Option<String>,
    pub old_valid_until_unix_secs: Option<u64>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantUpdate {
    pub expected_version: u64,
    pub grants: Vec<BindingGrant>,
    pub confirmed_additions: Vec<BindingGrant>,
    pub reason: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantReceipt {
    pub service_id: String,
    pub grant_version: u64,
}

pub struct MutationResult {
    pub service: ServiceDetails,
    pub issued: Option<IssuedCredential>,
}
#[derive(Debug, Clone)]
pub enum CredentialMutation {
    Register {
        read_user_info: bool,
        grants: Option<Vec<BindingGrant>>,
        name: String,
        bindings: Vec<ServiceBinding>,
        ttl_seconds: Option<u64>,
    },
    Issue {
        service_id: String,
        ttl_seconds: Option<u64>,
    },
    Rotate {
        service_id: String,
        credential_id: String,
        ttl_seconds: Option<u64>,
        overlap_seconds: Option<u64>,
    },
    Revoke {
        service_id: String,
        credential_id: String,
    },
    Disable {
        service_id: String,
    },
}
#[derive(Debug, PartialEq, Eq)]
pub enum CredentialError {
    InvalidRequest,
    Forbidden,
    NotFound,
    Unavailable,
    InvalidServiceCredential,
    Conflict(&'static str),
    SecretAlreadyIssued {
        service_id: String,
        credential_id: String,
    },
}
impl From<StoreError> for CredentialError {
    fn from(_: StoreError) -> Self {
        Self::Unavailable
    }
}
impl From<AccessError> for CredentialError {
    fn from(e: AccessError) -> Self {
        match e {
            AccessError::InvalidInput(_) | AccessError::ModeMismatch => Self::InvalidRequest,
            AccessError::Forbidden => Self::Forbidden,
            AccessError::NotFound(_) => Self::NotFound,
            _ => Self::Unavailable,
        }
    }
}
pub struct CredentialUsageEvent {
    pub service_id: String,
    pub credential_id: String,
    pub mode: &'static str,
    pub endpoint: &'static str,
    pub outcome: &'static str,
    pub successful: bool,
    pub observed_at: u64,
}

pub struct CredentialUsageBucket {
    pub hour: u64,
    pub mode: String,
    pub endpoint: String,
    pub outcome: String,
    pub count: u64,
}

pub struct CredentialUsage {
    pub last_authenticated_at: Option<u64>,
    pub last_success_at: Option<u64>,
    pub buckets: Vec<CredentialUsageBucket>,
}

pub trait CredentialUsageStore: Send + Sync {
    fn record(&self, event: &CredentialUsageEvent) -> Result<(), StoreError>;
    fn read(
        &self,
        service_id: &str,
        credential_id: &str,
        from: u64,
        to: u64,
    ) -> Result<CredentialUsage, StoreError>;
}

pub struct AuthenticatedIntegrationService {
    pub identity: ServiceIdentity,
    pub credential_id: Option<String>,
    pub expires_at: Option<u64>,
}
pub trait CredentialService: Send + Sync {
    fn authenticate(&self, bearer: &SecretString) -> Result<ServiceIdentity, CredentialError>;
    fn authenticate_with_evidence(
        &self,
        bearer: &SecretString,
    ) -> Result<AuthenticatedIntegrationService, CredentialError> {
        Ok(AuthenticatedIntegrationService {
            identity: self.authenticate(bearer)?,
            credential_id: None,
            expires_at: None,
        })
    }
    fn mutate(
        &self,
        context: AccessAdminContext,
        tenant: String,
        request_id: String,
        op: CredentialMutation,
    ) -> Result<MutationResult, CredentialError>;
    fn enterprise_materials(
        &self,
        _ctx: AccessAdminContext,
        _tenant: String,
        _service: String,
    ) -> Result<Vec<EnterpriseMaterial>, CredentialError> {
        Err(CredentialError::Forbidden)
    }
    fn add_enterprise_material(
        &self,
        _ctx: AccessAdminContext,
        _tenant: String,
        _service: String,
        _input: EnterpriseMaterialInput,
        _key_id: String,
    ) -> Result<EnterpriseMaterial, CredentialError> {
        Err(CredentialError::Forbidden)
    }
    fn revoke_enterprise_material(
        &self,
        _ctx: AccessAdminContext,
        _tenant: String,
        _service: String,
        _material: String,
        _request: String,
    ) -> Result<EnterpriseMaterial, CredentialError> {
        Err(CredentialError::Forbidden)
    }
    fn change_oauth_mode(
        &self,
        _context: AccessAdminContext,
        _tenant: String,
        _service: String,
        _change: OAuthModeChange,
    ) -> Result<OAuthServiceMode, CredentialError> {
        Err(CredentialError::Forbidden)
    }
    fn update_grants(
        &self,
        _context: AccessAdminContext,
        _tenant: String,
        _id: String,
        _request_id: String,
        _update: GrantUpdate,
    ) -> Result<GrantReceipt, CredentialError> {
        Err(CredentialError::Forbidden)
    }
    fn get(
        &self,
        context: AccessAdminContext,
        tenant: String,
        id: String,
    ) -> Result<ServiceDetails, CredentialError>;
    fn binding_businesses(
        &self,
        context: AccessAdminContext,
        tenant: &str,
    ) -> Result<Option<Vec<String>>, CredentialError> {
        self.authorize_binding_preview(context, tenant)?;
        Ok(None)
    }
    fn authorize_binding_preview(
        &self,
        _context: AccessAdminContext,
        _tenant: &str,
    ) -> Result<(), CredentialError> {
        Err(CredentialError::Forbidden)
    }
    fn list(
        &self,
        context: AccessAdminContext,
        tenant: String,
        after: Option<String>,
        limit: usize,
    ) -> Result<ServicePage, CredentialError>;
}
#[derive(Clone, Copy, Debug)]
pub struct CredentialPolicy {
    pub default_ttl: u64,
    pub max_ttl: u64,
    pub default_overlap: u64,
    pub max_overlap: u64,
}
impl Default for CredentialPolicy {
    fn default() -> Self {
        Self {
            default_ttl: 30 * 86400,
            max_ttl: 90 * 86400,
            default_overlap: 3600,
            max_overlap: 86400,
        }
    }
}
pub trait CredentialGenerator: Send + Sync {
    fn new_id(&self) -> String;
    fn new_secret(&self) -> Result<SecretString, CredentialError>;
}
pub struct CredentialCandidate {
    pub identity: ServiceIdentity,
    pub disabled: bool,
    pub metadata: CredentialMetadata,
    pub digest: SecretString,
}
pub struct CredentialReceipt {
    pub actor_id: String,
    pub actor_tenant: String,
    pub fingerprint: String,
    pub service_id: String,
    pub issued_id: Option<String>,
}
pub trait IntegrationCredentialTransaction: AccessAdminTransaction {
    fn registered_businesses(&mut self, _tenant: &str) -> Result<Vec<String>, StoreError> {
        Ok(Vec::new())
    }
    fn mode(&self) -> TenancyMode;
    fn lookup_service(
        &mut self,
        tenant: &str,
        id: &str,
    ) -> Result<Option<ServiceDetails>, StoreError>;
    fn list_service_ids(
        &mut self,
        tenant: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, StoreError>;
    fn lookup_receipt(
        &mut self,
        tenant: &str,
        request: &str,
    ) -> Result<Option<CredentialReceipt>, StoreError>;
    fn record_receipt(
        &mut self,
        tenant: &str,
        request: &str,
        kind: &str,
        target_key: Option<&str>,
        at: u64,
        receipt: &CredentialReceipt,
    ) -> Result<(), StoreError>;
    fn insert_service(&mut self, service: &ServiceDetails) -> Result<(), StoreError>;
    fn enterprise_materials(
        &mut self,
        _service: &ServiceIdentity,
    ) -> Result<Vec<EnterpriseMaterial>, StoreError> {
        Ok(Vec::new())
    }
    fn add_enterprise_material(
        &mut self,
        _context: &AccessAdminContext,
        _material: &EnterpriseMaterial,
        _input: &EnterpriseMaterialInput,
        _at: u64,
    ) -> Result<EnterpriseMaterial, CredentialError> {
        Err(CredentialError::Unavailable)
    }
    fn revoke_enterprise_material(
        &mut self,
        _context: &AccessAdminContext,
        _service: &ServiceIdentity,
        _material: &str,
        _request: &str,
        _at: u64,
    ) -> Result<EnterpriseMaterial, CredentialError> {
        Err(CredentialError::Unavailable)
    }
    fn change_oauth_mode(
        &mut self,
        _tenant: &str,
        _service: &str,
        _context: &AccessAdminContext,
        _change: &OAuthModeChange,
        _now: u64,
    ) -> Result<OAuthServiceMode, CredentialError> {
        Err(CredentialError::Unavailable)
    }
    fn write_grants(
        &mut self,
        _service: &ServiceIdentity,
        _previous: u64,
    ) -> Result<(), StoreError> {
        Err(StoreError::Backend("grant updates unsupported".into()))
    }
    fn grant_receipt_version(
        &mut self,
        _tenant: &str,
        _request_id: &str,
    ) -> Result<u64, StoreError> {
        Err(StoreError::Backend("grant receipts unsupported".into()))
    }
    fn record_grant_change(
        &mut self,
        _tenant: &str,
        _request_id: &str,
        _before: &ServiceIdentity,
        _after: &ServiceIdentity,
        _reason: Option<&str>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Backend("grant audit unsupported".into()))
    }
    fn insert_key(
        &mut self,
        id: &str,
        meta: &CredentialMetadata,
        digest: &SecretString,
    ) -> Result<(), StoreError>;
    fn mark_retiring(&mut self, id: &str, kid: &str, until: u64) -> Result<(), StoreError>;
    fn revoke_key(&mut self, id: &str, kid: &str, at: u64) -> Result<(), StoreError>;
    fn disable_service(&mut self, tenant: &str, id: &str) -> Result<(), StoreError>;
}
pub trait IntegrationCredentialStore: Send + Sync {
    type Tx<'a>: IntegrationCredentialTransaction
    where
        Self: 'a;
    fn credential_transaction<T>(
        &self,
        run: impl FnOnce(&mut Self::Tx<'_>) -> Result<T, CredentialError>,
    ) -> Result<T, CredentialError>;
    fn candidate(&self, kid: &str) -> Result<Option<CredentialCandidate>, StoreError>;
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CredentialAction {
    Read,
    Manage,
    Rotate,
}
type AdminPolicy = dyn Fn(&AccessAdminContext, &str, CredentialAction) -> bool + Send + Sync;
pub struct CoreCredentialService<S, H, C, G> {
    store: S,
    codec: H,
    clock: C,
    generator: G,
    policy: CredentialPolicy,
    permit: Arc<AdminPolicy>,
    binding_directory_enabled: bool,
}
impl<S, H, C, G> CoreCredentialService<S, H, C, G> {
    pub fn new(store: S, codec: H, clock: C, generator: G, policy: CredentialPolicy) -> Self {
        Self {
            store,
            codec,
            clock,
            generator,
            policy,
            permit: Arc::new(|_, _, _| true),
            binding_directory_enabled: false,
        }
    }
    /// Further restrict an existing protected administrator by operation and target.
    pub fn with_binding_directory(mut self, enabled: bool) -> Self {
        self.binding_directory_enabled = enabled;
        self
    }

    pub fn with_admin_policy(
        mut self,
        permit: impl Fn(&AccessAdminContext, &str, CredentialAction) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.permit = Arc::new(permit);
        self
    }
}

impl CredentialMutation {
    fn service_id(&self) -> Option<&str> {
        match self {
            Self::Register { .. } => None,
            Self::Issue { service_id, .. }
            | Self::Rotate { service_id, .. }
            | Self::Revoke { service_id, .. }
            | Self::Disable { service_id } => Some(service_id),
        }
    }
    fn key(&self) -> Option<&str> {
        match self {
            Self::Rotate { credential_id, .. } | Self::Revoke { credential_id, .. } => {
                Some(credential_id)
            }
            _ => None,
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            Self::Register { .. } => "register",
            Self::Issue { .. } => "issue",
            Self::Rotate { .. } => "rotate",
            Self::Revoke { .. } => "revoke",
            Self::Disable { .. } => "disable",
        }
    }
    fn parameters(
        &mut self,
        policy: CredentialPolicy,
    ) -> Result<(String, Option<u64>, u64), CredentialError> {
        let mut fields = vec![self.kind().to_owned()];
        for id in [self.service_id(), self.key()].into_iter().flatten() {
            valid_uuid(id)?;
            fields.push(id.into());
        }
        let ttl = match self {
            Self::Register { ttl_seconds, .. }
            | Self::Issue { ttl_seconds, .. }
            | Self::Rotate { ttl_seconds, .. } => Some(ttl_seconds.unwrap_or(policy.default_ttl)),
            _ => None,
        };
        if ttl.is_some_and(|ttl| ttl == 0 || ttl > policy.max_ttl.min(90 * 86400)) {
            return Err(CredentialError::InvalidRequest);
        }
        let overlap = if let Self::Rotate {
            overlap_seconds, ..
        } = self
        {
            overlap_seconds.unwrap_or(policy.default_overlap)
        } else {
            0
        };
        if overlap > policy.max_overlap.min(86400) {
            return Err(CredentialError::InvalidRequest);
        }
        if let Some(ttl) = ttl {
            fields.push(ttl.to_string());
        }
        fields.push(overlap.to_string());
        if let Self::Register {
            name,
            bindings,
            read_user_info,
            ..
        } = self
        {
            // Preserve request fingerprints of services registered before this opt-in existed.
            if *read_user_info {
                fields.push("read_user_info".into());
            }
            if name.trim().is_empty()
                || name.len() > 256
                || name.chars().any(char::is_control)
                || bindings.is_empty()
                || bindings.len() > 100
            {
                return Err(CredentialError::InvalidRequest);
            }
            fields.push(name.clone());
            bindings.sort();
            if bindings.windows(2).any(|b| {
                b[0].business_id == b[1].business_id && b[0].token_profile == b[1].token_profile
            }) {
                return Err(CredentialError::InvalidRequest);
            }
            for b in bindings {
                validate_business_id(&b.business_id)?;
                super::query::validate_id(&b.token_profile, 128, "token_profile")?;
                if [&b.client_id, &b.issuer, &b.audience].iter().any(|v| {
                    v.trim().is_empty() || v.len() > 1024 || v.chars().any(char::is_control)
                }) {
                    return Err(CredentialError::InvalidRequest);
                }
                fields.extend([
                    b.business_id.clone(),
                    b.token_profile.clone(),
                    b.client_id.clone(),
                    b.issuer.clone(),
                    b.audience.clone(),
                ]);
            }
        }
        if let Self::Register {
            bindings,
            grants: Some(grants),
            read_user_info,
            ..
        } = self
        {
            if *read_user_info || grants.len() != bindings.len() {
                return Err(CredentialError::InvalidRequest);
            }
            normalize_grants(grants)?;
            if !grants.iter().zip(bindings).all(|(grant, binding)| {
                grant.business_id == binding.business_id
                    && grant.token_profile == binding.token_profile
            }) {
                return Err(CredentialError::InvalidRequest);
            }
            fields.push("integration-register-grants-v1".into());
        }
        let mut digest = Sha256::new();
        for field in fields {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field.as_bytes());
        }
        if let Self::Register {
            grants: Some(grants),
            ..
        } = self
        {
            write_grant_fingerprint(&mut digest, grants);
        }
        Ok((format!("{:x}", digest.finalize()), ttl, overlap))
    }
}
fn normalize_grants(grants: &mut [BindingGrant]) -> Result<(), CredentialError> {
    if grants.len() > 100 {
        return Err(CredentialError::InvalidRequest);
    }
    grants.sort_by(|a, b| {
        (&a.business_id, &a.token_profile).cmp(&(&b.business_id, &b.token_profile))
    });
    if grants
        .windows(2)
        .any(|pair| same_binding(&pair[0], &pair[1]))
    {
        return Err(CredentialError::InvalidRequest);
    }
    for grant in grants {
        validate_business_id(&grant.business_id)?;
        super::query::validate_id(&grant.token_profile, 128, "token_profile")?;
        grant.scopes.sort_unstable();
        if grant.scopes.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(CredentialError::InvalidRequest);
        }
    }
    Ok(())
}

fn same_binding(a: &BindingGrant, b: &BindingGrant) -> bool {
    a.business_id == b.business_id && a.token_profile == b.token_profile
}

fn write_grant_fingerprint(digest: &mut Sha256, grants: &[BindingGrant]) {
    digest.update((grants.len() as u64).to_be_bytes());
    for grant in grants {
        for field in [&grant.business_id, &grant.token_profile] {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field.as_bytes());
        }
        digest.update((grant.scopes.len() as u64).to_be_bytes());
        for scope in &grant.scopes {
            digest.update([*scope as u8]);
        }
    }
}

fn valid_uuid(value: &str) -> Result<(), CredentialError> {
    if Uuid::parse_str(value).is_ok_and(|id| id.to_string() == value) {
        Ok(())
    } else {
        Err(CredentialError::InvalidRequest)
    }
}
fn clock_secs(clock: &impl Clock) -> Result<u64, CredentialError> {
    clock
        .now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| CredentialError::Unavailable)
}
fn authorize(
    tx: &mut impl IntegrationCredentialTransaction,
    context: &AccessAdminContext,
    tenant: &str,
    clock: &impl Clock,
) -> Result<u64, CredentialError> {
    let mode = tx.mode();
    let actor = &context.actor;
    mode.validate_business_tenant(tenant)?;
    let query = super::service::admin_permission_query(
        mode,
        actor,
        tenant,
        AccessAdminOperation::ManageGrants,
    )?;
    let mut tenant_ids = vec![actor.tenant_id.clone(), tenant.to_owned()];
    tenant_ids.sort();
    tenant_ids.dedup();
    tx.lock_scope(&AccessWriteScope {
        mode,
        exclusive_state: false,
        tenant_ids,
        subject_ids: vec![actor.subject_id.clone()],
    })?;
    let now = clock.now();
    if !tx.actor_is_active(actor, now)? || !tx.check_permission(&query)? {
        return Err(CredentialError::Forbidden);
    }
    let role_kind = if actor.tenant_id == SYSTEM_TENANT_ID {
        RoleKind::SystemAdmin
    } else {
        RoleKind::TenantSecurityAdmin
    };
    let protected_role = tx
        .security_role(&actor.tenant_id, role_kind)?
        .ok_or(CredentialError::Forbidden)?
        .role;
    let binding = tx
        .security_binding(&actor.tenant_id, &actor.subject_id, &protected_role.id)?
        .ok_or(CredentialError::Forbidden)?;
    if protected_role.status != RoleStatus::Active
        || protected_role.kind != role_kind
        || binding.scope
            != (RoleBindingScope::Resource {
                resource_type: query.resource_type,
                scope: ResourceScope::Type,
            })
    {
        return Err(CredentialError::Forbidden);
    }
    let target = tx.tenant(tenant)?.ok_or(CredentialError::NotFound)?;
    if target.status != TenantStatus::Active && actor.tenant_id != SYSTEM_TENANT_ID {
        return Err(CredentialError::Forbidden);
    }
    now.duration_since(UNIX_EPOCH)
        .map(|v| v.as_secs())
        .map_err(|_| CredentialError::Unavailable)
}
fn details(
    tx: &mut impl IntegrationCredentialTransaction,
    tenant: &str,
    id: &str,
    now: u64,
) -> Result<ServiceDetails, CredentialError> {
    let mut item = tx
        .lookup_service(tenant, id)?
        .ok_or(CredentialError::NotFound)?;
    item.observed_at_unix_secs = now;
    Ok(item)
}
impl<S, H, C, G> CredentialService for CoreCredentialService<S, H, C, G>
where
    S: IntegrationCredentialStore,
    H: ClientSecretHasher + ClientSecretVerifier + Send + Sync,
    C: Clock + Send + Sync,
    G: CredentialGenerator,
{
    fn authenticate(&self, bearer: &SecretString) -> Result<ServiceIdentity, CredentialError> {
        Ok(self.authenticate_with_evidence(bearer)?.identity)
    }
    fn authenticate_with_evidence(
        &self,
        bearer: &SecretString,
    ) -> Result<AuthenticatedIntegrationService, CredentialError> {
        let invalid = CredentialError::InvalidServiceCredential;
        let (kid, secret) = bearer
            .expose_secret()
            .strip_prefix("idps1.")
            .and_then(|s| s.split_once('.'))
            .ok_or(CredentialError::InvalidServiceCredential)?;
        if valid_uuid(kid).is_err()
            || secret.len() != 64
            || !secret.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(invalid);
        }
        let row = self
            .store
            .candidate(kid)?
            .ok_or(CredentialError::InvalidServiceCredential)?;
        if row.disabled || !row.metadata.usable(clock_secs(&self.clock)?) {
            return Err(invalid);
        }
        if !self
            .codec
            .verify_client_secret(secret, row.digest.expose_secret())
            .map_err(|_| CredentialError::Unavailable)?
        {
            return Err(invalid);
        }
        if !row.metadata.usable(clock_secs(&self.clock)?) {
            return Err(invalid);
        }
        let verified = self
            .store
            .candidate(kid)?
            .ok_or(CredentialError::InvalidServiceCredential)?;
        if verified.disabled
            || !verified.metadata.usable(clock_secs(&self.clock)?)
            || verified.identity.service_id != row.identity.service_id
        {
            return Err(invalid);
        }
        Ok(AuthenticatedIntegrationService {
            identity: verified.identity,
            credential_id: Some(verified.metadata.credential_id),
            expires_at: Some(
                verified.metadata.expires_at_unix_secs.min(
                    verified
                        .metadata
                        .old_valid_until_unix_secs
                        .unwrap_or(u64::MAX),
                ),
            ),
        })
    }
    fn mutate(
        &self,
        context: AccessAdminContext,
        tenant: String,
        request_id: String,
        mut op: CredentialMutation,
    ) -> Result<MutationResult, CredentialError> {
        let request_id = Uuid::parse_str(&request_id)
            .map_err(|_| CredentialError::InvalidRequest)?
            .to_string();
        let (fingerprint, ttl, overlap) = op.parameters(self.policy)?;
        self.store.credential_transaction(|tx| {
            let now = authorize(tx, &context, &tenant, &self.clock)?;
            let manage = (self.permit)(&context, &tenant, CredentialAction::Manage);
            let rotate = (self.permit)(&context, &tenant, CredentialAction::Rotate);
            if !match &op {
                CredentialMutation::Rotate { .. } => rotate,
                CredentialMutation::Revoke { .. } => manage || rotate,
                _ => manage,
            } {
                return Err(CredentialError::Forbidden);
            }
            if let Some(receipt) = tx.lookup_receipt(&tenant, &request_id)? {
                if receipt.actor_id != context.actor.subject_id
                    || receipt.actor_tenant != context.actor.tenant_id
                    || receipt.fingerprint != fingerprint
                {
                    return Err(CredentialError::Conflict("request_conflict"));
                }
                if let Some(credential_id) = receipt.issued_id {
                    return Err(CredentialError::SecretAlreadyIssued {
                        service_id: receipt.service_id,
                        credential_id,
                    });
                }
                let service = details(tx, &tenant, &receipt.service_id, now)?;
                if !manage
                    && matches!(op, CredentialMutation::Revoke { .. })
                    && !service.credentials.iter().any(|c| {
                        Some(c.credential_id.as_str()) == op.key()
                            && c.old_valid_until_unix_secs.is_some()
                    })
                {
                    return Err(CredentialError::Forbidden);
                }
                return Ok(MutationResult {
                    service,
                    issued: None,
                });
            }
            if self.binding_directory_enabled {
                if let CredentialMutation::Register { bindings, .. } = &op {
                    let businesses = tx.registered_businesses(&tenant)?;
                    if bindings
                        .iter()
                        .any(|binding| !businesses.contains(&binding.business_id))
                    {
                        return Err(CredentialError::Forbidden);
                    }
                }
            }
            let id = op
                .service_id()
                .map(str::to_owned)
                .unwrap_or_else(|| self.generator.new_id());
            valid_uuid(&id)?;
            let old = if let CredentialMutation::Register {
                name,
                bindings,
                read_user_info,
                grants,
                ..
            } = &op
            {
                let grants = grants.clone().unwrap_or_else(|| {
                    bindings
                        .iter()
                        .map(|binding| BindingGrant::for_legacy_binding(binding, *read_user_info))
                        .collect()
                });
                let item = ServiceDetails {
                    identity: ServiceIdentity {
                        read_user_info: grants.iter().all(|grant| {
                            IntegrationScope::USER_INFO
                                .iter()
                                .all(|scope| grant.scopes.contains(scope))
                        }),
                        grant_version: 1,
                        requires_user_grants: matches!(
                            &op,
                            CredentialMutation::Register {
                                grants: Some(_),
                                ..
                            }
                        ),
                        grants,
                        service_id: id.clone(),
                        tenant_id: tenant.clone(),
                        bindings: bindings.clone(),
                    },
                    name: name.clone(),
                    disabled: false,
                    created_at_unix_secs: now,
                    observed_at_unix_secs: now,
                    credentials: vec![],
                };
                tx.insert_service(&item)?;
                item
            } else {
                details(tx, &tenant, &id, now)?
            };
            let mut old_end = None;
            match &op {
                CredentialMutation::Disable { .. } => tx.disable_service(&tenant, &id)?,
                CredentialMutation::Revoke { credential_id, .. } => {
                    let c = old
                        .credentials
                        .iter()
                        .find(|c| &c.credential_id == credential_id)
                        .ok_or(CredentialError::NotFound)?;
                    if !manage
                        && c.status(now) != "retiring"
                        && !(c.revoked_at_unix_secs.is_some()
                            && c.old_valid_until_unix_secs.is_some())
                    {
                        return Err(CredentialError::Forbidden);
                    }
                    if c.revoked_at_unix_secs.is_none() {
                        tx.revoke_key(&id, credential_id, now)?;
                    }
                }
                _ if old.disabled => return Err(CredentialError::Conflict("service_disabled")),
                CredentialMutation::Issue { .. }
                    if old.credentials.iter().any(|c| c.usable(now)) =>
                {
                    return Err(CredentialError::Conflict("credential_in_use"))
                }
                CredentialMutation::Rotate { credential_id, .. } => {
                    if old.credentials.iter().any(|c| c.status(now) == "retiring") {
                        return Err(CredentialError::Conflict("rotation_in_progress"));
                    }
                    let c = old
                        .credentials
                        .iter()
                        .find(|c| &c.credential_id == credential_id)
                        .ok_or(CredentialError::NotFound)?;
                    if c.status(now) != "current" {
                        return Err(CredentialError::Conflict("credential_not_current"));
                    }
                    let until = now.saturating_add(overlap).min(c.expires_at_unix_secs);
                    tx.mark_retiring(&id, credential_id, until)?;
                    old_end = Some(until);
                }
                _ => {}
            }
            let issued = if let Some(ttl) = ttl {
                let credential_id = self.generator.new_id();
                valid_uuid(&credential_id)?;
                let secret = self.generator.new_secret()?;
                if secret.expose_secret().len() != 64
                    || !secret
                        .expose_secret()
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit())
                {
                    return Err(CredentialError::Unavailable);
                }
                let digest = self
                    .codec
                    .hash_client_secret(secret.expose_secret())
                    .map_err(|_| CredentialError::Unavailable)?;
                let expires = now.checked_add(ttl).ok_or(CredentialError::Unavailable)?;
                tx.insert_key(
                    &id,
                    &CredentialMetadata {
                        credential_id: credential_id.clone(),
                        issued_at_unix_secs: now,
                        expires_at_unix_secs: expires,
                        old_valid_until_unix_secs: None,
                        revoked_at_unix_secs: None,
                    },
                    &SecretString::new(digest),
                )?;
                Some(IssuedCredential {
                    credential_secret: SecretString::new(format!(
                        "idps1.{credential_id}.{}",
                        secret.expose_secret()
                    )),
                    credential_id,
                    expires_at_unix_secs: expires,
                    old_credential_id: op.key().map(str::to_owned),
                    old_valid_until_unix_secs: old_end,
                })
            } else {
                None
            };
            tx.record_receipt(
                &tenant,
                &request_id,
                op.kind(),
                op.key(),
                now,
                &CredentialReceipt {
                    actor_id: context.actor.subject_id.clone(),
                    actor_tenant: context.actor.tenant_id.clone(),
                    fingerprint,
                    service_id: id.clone(),
                    issued_id: issued.as_ref().map(|i| i.credential_id.clone()),
                },
            )?;
            Ok(MutationResult {
                service: details(tx, &tenant, &id, now)?,
                issued,
            })
        })
    }
    fn enterprise_materials(
        &self,
        context: AccessAdminContext,
        tenant: String,
        service: String,
    ) -> Result<Vec<EnterpriseMaterial>, CredentialError> {
        valid_uuid(&service)?;
        self.store.credential_transaction(|tx| {
            let now = authorize(tx, &context, &tenant, &self.clock)?;
            if !(self.permit)(&context, &tenant, CredentialAction::Read) {
                return Err(CredentialError::Forbidden);
            }
            let service = details(tx, &tenant, &service, now)?;
            Ok(tx.enterprise_materials(&service.identity)?)
        })
    }

    fn add_enterprise_material(
        &self,
        context: AccessAdminContext,
        tenant: String,
        service: String,
        input: EnterpriseMaterialInput,
        key_id: String,
    ) -> Result<EnterpriseMaterial, CredentialError> {
        valid_uuid(&input.request_id)?;
        valid_uuid(&service)?;
        if let Some(replacing) = &input.replacing {
            valid_uuid(replacing)?;
        }
        self.store.credential_transaction(|tx| {
            let now = authorize(tx, &context, &tenant, &self.clock)?;
            if !(self.permit)(&context, &tenant, CredentialAction::Manage)
                && !(input.replacing.is_some()
                    && (self.permit)(&context, &tenant, CredentialAction::Rotate))
            {
                return Err(CredentialError::Forbidden);
            }
            if details(tx, &tenant, &service, now)?.disabled {
                return Err(CredentialError::Conflict("service_disabled"));
            }
            if input.expires_at <= now
                || input.expires_at > now.saturating_add(self.policy.max_ttl)
                || input.overlap_seconds > self.policy.max_overlap
                || (input.replacing.is_none() && input.overlap_seconds != 0)
            {
                return Err(CredentialError::InvalidRequest);
            }
            let material = EnterpriseMaterial {
                material_id: self.generator.new_id(),
                tenant_id: tenant,
                service_id: service,
                method: input.method,
                key_id,
                public_material: input.public_material.clone(),
                expires_at: input.expires_at,
                retire_at: None,
                revoked: false,
            };
            tx.add_enterprise_material(&context, &material, &input, now)
        })
    }

    fn revoke_enterprise_material(
        &self,
        context: AccessAdminContext,
        tenant: String,
        service: String,
        material: String,
        request: String,
    ) -> Result<EnterpriseMaterial, CredentialError> {
        valid_uuid(&request)?;
        valid_uuid(&service)?;
        valid_uuid(&material)?;
        self.store.credential_transaction(|tx| {
            let now = authorize(tx, &context, &tenant, &self.clock)?;
            if !(self.permit)(&context, &tenant, CredentialAction::Manage) {
                return Err(CredentialError::Forbidden);
            }
            let service = details(tx, &tenant, &service, now)?;
            tx.revoke_enterprise_material(&context, &service.identity, &material, &request, now)
        })
    }

    fn change_oauth_mode(
        &self,
        context: AccessAdminContext,
        tenant: String,
        service: String,
        change: OAuthModeChange,
    ) -> Result<OAuthServiceMode, CredentialError> {
        valid_uuid(&service)?;
        valid_uuid(&change.request_id)?;
        self.store.credential_transaction(|tx| {
            let now = authorize(tx, &context, &tenant, &self.clock)?;
            if !(self.permit)(&context, &tenant, CredentialAction::Manage) {
                return Err(CredentialError::Forbidden);
            }
            if details(tx, &tenant, &service, now)?.disabled {
                return Err(CredentialError::Conflict("service_disabled"));
            }
            tx.change_oauth_mode(&tenant, &service, &context, &change, now)
        })
    }

    fn update_grants(
        &self,
        context: AccessAdminContext,
        tenant: String,
        id: String,
        request_id: String,
        mut update: GrantUpdate,
    ) -> Result<GrantReceipt, CredentialError> {
        valid_uuid(&id)?;
        valid_uuid(&request_id)?;
        normalize_grants(&mut update.grants)?;
        normalize_grants(&mut update.confirmed_additions)?;
        let reason = update.reason.as_deref().map(str::trim);
        if reason.is_some_and(|r| r.is_empty() || r.len() > 512 || r.chars().any(char::is_control))
        {
            return Err(CredentialError::InvalidRequest);
        }
        let mut digest = Sha256::new();
        digest.update(b"integration-update-grants-v1");
        digest.update(id.as_bytes());
        digest.update(update.expected_version.to_be_bytes());
        write_grant_fingerprint(&mut digest, &update.grants);
        write_grant_fingerprint(&mut digest, &update.confirmed_additions);
        digest.update(reason.unwrap_or_default().as_bytes());
        let fingerprint = format!("{:x}", digest.finalize());
        self.store.credential_transaction(|tx| {
            let now = authorize(tx, &context, &tenant, &self.clock)?;
            if !(self.permit)(&context, &tenant, CredentialAction::Manage) {
                return Err(CredentialError::Forbidden);
            }
            let current = details(tx, &tenant, &id, now)?;
            if current.disabled {
                return Err(CredentialError::Conflict("service_disabled"));
            }
            if let Some(receipt) = tx.lookup_receipt(&tenant, &request_id)? {
                if receipt.service_id != id
                    || receipt.fingerprint != fingerprint
                    || receipt.actor_id != context.actor.subject_id
                    || receipt.actor_tenant != context.actor.tenant_id
                {
                    return Err(CredentialError::Conflict("request_conflict"));
                }
                return Ok(GrantReceipt {
                    service_id: id,
                    grant_version: tx.grant_receipt_version(&tenant, &request_id)?,
                });
            }
            let previous = current.identity;
            let version = previous.grant_version;
            if version != update.expected_version {
                return Err(CredentialError::Conflict("grant_version"));
            }
            if update.grants.len() != previous.grants.len()
                || !update
                    .grants
                    .iter()
                    .zip(&previous.grants)
                    .all(|(next, old)| same_binding(next, old))
            {
                return Err(CredentialError::InvalidRequest);
            }
            let mut additions = update.grants.clone();
            for (next, old) in additions.iter_mut().zip(&previous.grants) {
                next.scopes.retain(|scope| !old.scopes.contains(scope));
            }
            additions.retain(|grant| !grant.scopes.is_empty());
            if additions != update.confirmed_additions
                || (!additions.is_empty() && reason.is_none())
            {
                return Err(CredentialError::Conflict("grant_confirmation_required"));
            }
            let mut next = previous.clone();
            if previous.grants != update.grants {
                next.grants = update.grants;
                next.requires_user_grants = true;
                next.grant_version = version.checked_add(1).ok_or(CredentialError::Unavailable)?;
                next.read_user_info = next.grants.iter().all(|grant| {
                    IntegrationScope::USER_INFO
                        .iter()
                        .all(|scope| grant.scopes.contains(scope))
                });
                tx.write_grants(&next, version)?;
            }
            tx.record_receipt(
                &tenant,
                &request_id,
                "update_grants",
                None,
                now,
                &CredentialReceipt {
                    actor_id: context.actor.subject_id,
                    actor_tenant: context.actor.tenant_id,
                    fingerprint,
                    service_id: id.clone(),
                    issued_id: None,
                },
            )?;
            tx.record_grant_change(&tenant, &request_id, &previous, &next, reason)?;
            Ok(GrantReceipt {
                service_id: id,
                grant_version: next.grant_version,
            })
        })
    }

    fn get(
        &self,
        context: AccessAdminContext,
        tenant: String,
        id: String,
    ) -> Result<ServiceDetails, CredentialError> {
        valid_uuid(&id)?;
        self.store.credential_transaction(|tx| {
            let now = authorize(tx, &context, &tenant, &self.clock)?;
            if !(self.permit)(&context, &tenant, CredentialAction::Read) {
                return Err(CredentialError::Forbidden);
            }
            details(tx, &tenant, &id, now)
        })
    }
    fn binding_businesses(
        &self,
        context: AccessAdminContext,
        tenant: &str,
    ) -> Result<Option<Vec<String>>, CredentialError> {
        self.store.credential_transaction(|tx| {
            authorize(tx, &context, tenant, &self.clock)?;
            if !(self.permit)(&context, tenant, CredentialAction::Manage) {
                return Err(CredentialError::Forbidden);
            }
            if self.binding_directory_enabled {
                Ok(Some(tx.registered_businesses(tenant)?))
            } else {
                Ok(None)
            }
        })
    }

    fn authorize_binding_preview(
        &self,
        context: AccessAdminContext,
        tenant: &str,
    ) -> Result<(), CredentialError> {
        self.store.credential_transaction(|tx| {
            authorize(tx, &context, tenant, &self.clock)?;
            if !(self.permit)(&context, tenant, CredentialAction::Manage) {
                return Err(CredentialError::Forbidden);
            }
            Ok(())
        })
    }
    fn list(
        &self,
        context: AccessAdminContext,
        tenant: String,
        after: Option<String>,
        limit: usize,
    ) -> Result<ServicePage, CredentialError> {
        if !(1..=100).contains(&limit) {
            return Err(CredentialError::InvalidRequest);
        }
        let cursor = after
            .as_deref()
            .map(|s| {
                let (scope, id) = s.split_once(':').ok_or(CredentialError::InvalidRequest)?;
                if scope != tenant {
                    return Err(CredentialError::InvalidRequest);
                }
                valid_uuid(id)?;
                Ok(id)
            })
            .transpose()?;
        self.store.credential_transaction(|tx| {
            let now = authorize(tx, &context, &tenant, &self.clock)?;
            if !(self.permit)(&context, &tenant, CredentialAction::Read) {
                return Err(CredentialError::Forbidden);
            }
            let mut ids = tx.list_service_ids(&tenant, cursor, limit + 1)?;
            let more = ids.len() > limit;
            ids.truncate(limit);
            let next_cursor = if more {
                ids.last().map(|id| format!("{tenant}:{id}"))
            } else {
                None
            };
            let items = ids
                .iter()
                .map(|id| details(tx, &tenant, id, now))
                .collect::<Result<_, _>>()?;
            Ok(ServicePage { items, next_cursor })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn meta() -> CredentialMetadata {
        CredentialMetadata {
            credential_id: "test".into(),
            issued_at_unix_secs: 10,
            expires_at_unix_secs: 30,
            old_valid_until_unix_secs: None,
            revoked_at_unix_secs: None,
        }
    }
    #[test]
    fn integration_credentials_deadlines_are_exclusive() {
        let mut key = meta();
        assert!(key.usable(29));
        assert_eq!(key.status(30), "expired");
        key.old_valid_until_unix_secs = Some(20);
        assert_eq!(key.status(19), "retiring");
        assert_eq!(key.status(20), "retired");
        key.revoked_at_unix_secs = Some(18);
        assert_eq!(key.status(18), "revoked");
    }
    #[test]
    fn integration_credentials_policy_caps_and_pair_uniqueness() {
        let binding = ServiceBinding {
            business_id: "reports".into(),
            token_profile: "web".into(),
            client_id: "c".into(),
            issuer: "iss".into(),
            audience: "api".into(),
        };
        let register = |items, ttl| CredentialMutation::Register {
            read_user_info: false,
            grants: None,
            name: "report".into(),
            bindings: items,
            ttl_seconds: ttl,
        };
        let policy = CredentialPolicy::default();
        assert!(register(vec![binding.clone()], Some(0))
            .parameters(policy)
            .is_err());
        assert!(register(vec![binding.clone()], Some(90 * 86400 + 1))
            .parameters(policy)
            .is_err());
        assert!(register(vec![binding.clone(), binding.clone()], None)
            .parameters(policy)
            .is_err());
        let mut other = binding.clone();
        other.token_profile = "desktop".into();
        let a = register(vec![binding.clone(), other.clone()], None)
            .parameters(policy)
            .unwrap();
        let b = register(vec![other, binding], Some(30 * 86400))
            .parameters(policy)
            .unwrap();
        assert_eq!(a, b);
    }
}
