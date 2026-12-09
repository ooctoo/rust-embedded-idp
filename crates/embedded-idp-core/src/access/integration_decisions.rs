//! Decision services bind a trusted business authentication entry to its exact
//! client/issuer/audience configuration. Profiles are supplied by the host.
use super::integration_credentials::{
    AuthenticatedIntegrationService, CredentialError, CredentialService, IntegrationScope,
    ServiceBinding, ServiceIdentity,
};
use super::integration_oauth::{
    ApplicationOAuthError, CoreIntegrationOAuth, VerifiedMutualTlsPeer,
};
use super::*;
use crate::SecretString;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// The host must only register entries that support bearer delegation with no
/// additional proof or unimplemented delegated resource-scope restrictions.
pub struct IntegrationProfile {
    pub token_profile: String,
    pub client_id: String,
    pub issuer: String,
    pub audience: String,
    pub authentication: Arc<dyn TenantAuthenticationService>,
}

pub struct IntegrationProfiles {
    profiles: BTreeMap<String, IntegrationProfile>,
    registration: Option<BTreeMap<String, BTreeSet<ServiceBinding>>>,
    user_grants: Option<BTreeMap<(String, String, String), BTreeSet<String>>>,
}

impl IntegrationProfiles {
    pub fn new(profiles: Vec<IntegrationProfile>) -> Result<Self, AccessError> {
        let mut entries = BTreeMap::new();
        for profile in profiles {
            query::validate_id(&profile.token_profile, 128, "token_profile")?;
            for value in [&profile.client_id, &profile.issuer, &profile.audience] {
                if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
                    return Err(AccessError::InvalidInput("profile_identity"));
                }
            }
            if entries
                .insert(profile.token_profile.clone(), profile)
                .is_some()
            {
                return Err(AccessError::InvalidInput("duplicate_token_profile"));
            }
        }
        Ok(Self {
            profiles: entries,
            registration: None,
            user_grants: None,
        })
    }

    pub fn binding(
        &self,
        business: &str,
        profile_name: &str,
    ) -> Result<ServiceBinding, AccessError> {
        validate_business_id(business)?;
        let profile = self
            .profiles
            .get(profile_name)
            .ok_or(AccessError::InvalidInput("token_profile"))?;
        Ok(ServiceBinding {
            business_id: business.to_owned(),
            token_profile: profile_name.to_owned(),
            client_id: profile.client_id.clone(),
            issuer: profile.issuer.clone(),
            audience: profile.audience.clone(),
        })
    }
    pub fn with_registration_options(
        mut self,
        options: impl IntoIterator<Item = (String, String, String)>,
    ) -> Result<Self, AccessError> {
        let mut registration = BTreeMap::<_, BTreeSet<_>>::new();
        for (tenant, business, profile) in options {
            let binding = self.binding(&business, &profile)?;
            registration.entry(tenant).or_default().insert(binding);
        }
        self.registration = Some(registration);
        Ok(self)
    }

    pub fn with_user_preauthorization(
        mut self,
        grants: impl IntoIterator<Item = ((String, String, String), BTreeSet<String>)>,
    ) -> Self {
        self.user_grants = Some(grants.into_iter().collect());
        self
    }

    pub fn registration_page(
        &self,
        tenant: &str,
        allowed_businesses: Option<&[String]>,
        after: Option<usize>,
        limit: usize,
    ) -> Result<(Vec<ServiceBinding>, Option<usize>), AccessError> {
        let options = self.registration.as_ref().ok_or(AccessError::Forbidden)?;
        if !(1..=100).contains(&limit) {
            return Err(AccessError::InvalidInput("limit"));
        }
        let start = after.unwrap_or(0);
        let items: Vec<_> = options
            .get(tenant)
            .into_iter()
            .flatten()
            .filter(|binding| {
                allowed_businesses.map_or(true, |allowed| allowed.contains(&binding.business_id))
            })
            .collect();
        let total = items.len();
        if start > total {
            return Err(AccessError::InvalidInput("cursor"));
        }
        let page = items
            .into_iter()
            .skip(start)
            .take(limit)
            .cloned()
            .collect::<Vec<_>>();
        let end = start + page.len();
        Ok((page, (end < total).then_some(end)))
    }

    pub fn registration_binding(
        &self,
        tenant: &str,
        business: &str,
        profile: &str,
        preview: bool,
    ) -> Result<ServiceBinding, AccessError> {
        let binding = self.binding(business, profile)?;
        match &self.registration {
            Some(options)
                if !options
                    .get(tenant)
                    .is_some_and(|items| items.contains(&binding)) =>
            {
                Err(AccessError::Forbidden)
            }
            None if preview => Err(AccessError::Forbidden),
            _ => Ok(binding),
        }
    }

    pub(super) fn authenticate_bound(
        &self,
        service: &ServiceIdentity,
        business: &str,
        profile_name: &str,
        token: SecretString,
    ) -> Result<AccessActor, DecisionError> {
        Ok(self
            .authenticate_bound_subject(service, business, profile_name, token)?
            .actor)
    }

    fn authenticate_bound_subject(
        &self,
        service: &ServiceIdentity,
        business: &str,
        profile_name: &str,
        token: SecretString,
    ) -> Result<BusinessSubjectAuthorization, DecisionError> {
        let binding = self
            .binding(business, profile_name)
            .map_err(|_| DecisionError::ScopeDenied)?;
        if !service.bindings.contains(&binding) {
            return Err(DecisionError::ScopeDenied);
        }
        // The exact profile (including its validator's audience) matched the
        // persisted binding before the subject token ever reaches an entry.
        let profile = &self.profiles[profile_name];
        let mut subject = profile
            .authentication
            .authenticate_business_subject(token)
            .map_err(|error| match error {
                TenantAuthError::InvalidSession
                | TenantAuthError::InvalidCredentials
                | TenantAuthError::DeviceProofRequired
                | TenantAuthError::Access(AccessError::Forbidden | AccessError::NotFound(_)) => {
                    DecisionError::InvalidSubject
                }
                _ => DecisionError::Unavailable,
            })?;
        if subject.actor.tenant_id != service.tenant_id {
            return Err(DecisionError::ScopeDenied);
        }
        if let Some(preauthorized) = &self.user_grants {
            let key = (
                subject.actor.tenant_id.clone(),
                subject.actor.subject_id.clone(),
                profile_name.to_owned(),
            );
            subject.scopes.retain(|scope| {
                scope == "openid"
                    || preauthorized
                        .get(&key)
                        .is_some_and(|allowed| allowed.contains(scope))
            });
        }
        Ok(subject)
    }
}

pub struct IntegrationCheck {
    pub resource_type: String,
    pub action: String,
    pub resource_id: String,
}

/// The subject always comes from authentication under the registered token profile.
pub struct UserInfoRequest {
    pub business_id: String,
    pub token_profile: String,
    pub subject_token: SecretString,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserInfoField {
    Profile,
    Email,
    Entitlements,
}

impl UserInfoField {
    pub const ALL: [Self; 3] = [Self::Profile, Self::Email, Self::Entitlements];

    fn integration_scope(self) -> IntegrationScope {
        match self {
            Self::Profile => IntegrationScope::UserInfoProfile,
            Self::Email => IntegrationScope::UserInfoEmail,
            Self::Entitlements => IntegrationScope::UserInfoEntitlements,
        }
    }

    fn user_scope(self) -> &'static str {
        match self {
            Self::Profile => "profile",
            Self::Email => "email",
            Self::Entitlements => "integration.entitlements",
        }
    }
}
pub struct IntegrationRoleGrant {
    pub role_id: String,
    pub key: String,
    pub name: String,
    pub scope: RoleBindingScope,
    /// Each permission applies only within this binding's scope.
    pub permissions: Vec<PermissionKey>,
}

pub struct IntegrationUserInfo {
    pub display_name: Option<String>,
    pub email: String,
    pub roles: Vec<IntegrationRoleGrant>,
}

pub trait IntegrationUserInfoStore: Send + Sync {
    fn user_info(
        &self,
        actor: &AccessActor,
        business_id: &str,
    ) -> Result<Option<IntegrationUserInfo>, crate::StoreError>;
    fn user_info_fields(
        &self,
        actor: &AccessActor,
        business_id: &str,
        fields: &[UserInfoField],
    ) -> Result<Option<IntegrationUserInfo>, crate::StoreError> {
        if fields.len() != UserInfoField::ALL.len() {
            return Err(crate::StoreError::Backend(
                "selective information lookup is unavailable".into(),
            ));
        }
        self.user_info(actor, business_id)
    }
}

pub struct IntegrationUserInfoResult {
    pub service_id: String,
    pub credential_id: Option<String>,
    pub tenant_id: String,
    pub account_id: String,
    pub business_id: String,
    pub profile: IntegrationUserInfo,
}

pub struct DecisionRequest {
    pub business_id: String,
    pub token_profile: String,
    pub subject_token: SecretString,
    pub checks: Vec<IntegrationCheck>,
}

pub struct IntegrationDecisionResult {
    pub service_id: String,
    pub credential_id: Option<String>,
    pub tenant_id: String,
    pub business_id: String,
    pub decisions: Vec<AccessDecision>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionError {
    InvalidRequest,
    InvalidCredential,
    InvalidApplicationToken,
    ScopeDenied,
    InsufficientUserScope,
    InvalidSubject,
    Unavailable,
}

/// The service identifier is present only after its credential was verified.
#[derive(Debug)]
pub struct DecisionFailure {
    pub reason: DecisionError,
    pub service_id: Option<String>,
    pub credential_id: Option<String>,
}

impl From<DecisionError> for DecisionFailure {
    fn from(reason: DecisionError) -> Self {
        Self {
            reason,
            service_id: None,
            credential_id: None,
        }
    }
}

pub struct CoreIntegrationDecisions {
    credentials: Arc<dyn CredentialService>,
    profiles: Arc<IntegrationProfiles>,
    authorization: Arc<dyn AuthorizationService>,
    user_info: Option<Arc<dyn IntegrationUserInfoStore>>,
    enforce_user_grants: bool,
    oauth: Option<Arc<CoreIntegrationOAuth>>,
}

impl CoreIntegrationDecisions {
    pub fn new(
        credentials: Arc<dyn CredentialService>,
        profiles: Arc<IntegrationProfiles>,
        authorization: Arc<dyn AuthorizationService>,
    ) -> Self {
        Self {
            credentials,
            profiles,
            authorization,
            user_info: None,
            enforce_user_grants: false,
            oauth: None,
        }
    }

    pub fn with_user_info(mut self, store: Arc<dyn IntegrationUserInfoStore>) -> Self {
        self.user_info = Some(store);
        self
    }

    pub fn with_user_grants(mut self) -> Self {
        self.enforce_user_grants = true;
        self
    }

    pub fn user_grants_enabled(&self) -> bool {
        self.enforce_user_grants
    }

    pub fn with_application_oauth(mut self, oauth: Arc<CoreIntegrationOAuth>) -> Self {
        self.oauth = Some(oauth);
        self
    }

    pub fn application_oauth_enabled(&self) -> bool {
        self.oauth.is_some()
    }

    fn authenticate_service(
        &self,
        credential: &SecretString,
        peer: Option<&VerifiedMutualTlsPeer>,
    ) -> Result<AuthenticatedIntegrationService, DecisionFailure> {
        if let Some(oauth) = &self.oauth {
            return oauth
                .authenticate_resource_with_peer(credential, peer)
                .map_err(|error| {
                    match error {
                        ApplicationOAuthError::InvalidToken => {
                            DecisionError::InvalidApplicationToken
                        }
                        ApplicationOAuthError::InvalidClient => DecisionError::InvalidCredential,
                        _ => DecisionError::Unavailable,
                    }
                    .into()
                });
        }
        self.credentials
            .authenticate_with_evidence(credential)
            .map_err(|e| match e {
                CredentialError::InvalidServiceCredential => {
                    DecisionError::InvalidCredential.into()
                }
                _ => DecisionError::Unavailable.into(),
            })
    }

    pub fn user_info(
        &self,
        credential: SecretString,
        request: UserInfoRequest,
    ) -> Result<IntegrationUserInfoResult, DecisionFailure> {
        self.user_info_with_peer(credential, request, None)
    }

    pub fn user_info_with_peer(
        &self,
        credential: SecretString,
        request: UserInfoRequest,
        peer: Option<&VerifiedMutualTlsPeer>,
    ) -> Result<IntegrationUserInfoResult, DecisionFailure> {
        self.read_user_info(credential, request, &UserInfoField::ALL, true, peer)
    }
    pub fn user_info_fields(
        &self,
        credential: SecretString,
        request: UserInfoRequest,
        fields: &[UserInfoField],
    ) -> Result<IntegrationUserInfoResult, DecisionFailure> {
        self.user_info_fields_with_peer(credential, request, fields, None)
    }

    pub fn user_info_fields_with_peer(
        &self,
        credential: SecretString,
        request: UserInfoRequest,
        fields: &[UserInfoField],
        peer: Option<&VerifiedMutualTlsPeer>,
    ) -> Result<IntegrationUserInfoResult, DecisionFailure> {
        if !self.enforce_user_grants
            || fields.is_empty()
            || fields.len() > UserInfoField::ALL.len()
            || fields
                .iter()
                .enumerate()
                .any(|(index, field)| fields[..index].contains(field))
        {
            return Err(DecisionError::InvalidRequest.into());
        }
        self.read_user_info(credential, request, fields, false, peer)
    }

    fn read_user_info(
        &self,
        credential: SecretString,
        request: UserInfoRequest,
        fields: &[UserInfoField],
        legacy: bool,
        peer: Option<&VerifiedMutualTlsPeer>,
    ) -> Result<IntegrationUserInfoResult, DecisionFailure> {
        validate_subject_request(
            &request.business_id,
            &request.token_profile,
            &request.subject_token,
        )?;
        let authenticated = self.authenticate_service(&credential, peer)?;
        let service = authenticated.identity;
        let credential_id = authenticated.credential_id;
        let fail = |reason| DecisionFailure {
            reason,
            service_id: Some(service.service_id.clone()),
            credential_id: credential_id.clone(),
        };
        let scopes = service.binding_scopes(&request.business_id, &request.token_profile);
        let strict = self.enforce_user_grants || service.requires_user_grants;
        if if strict {
            fields
                .iter()
                .any(|field| !scopes.contains(&field.integration_scope()))
        } else {
            !service.read_user_info
        } {
            return Err(fail(DecisionError::ScopeDenied));
        }
        let subject = self
            .profiles
            .authenticate_bound_subject(
                &service,
                &request.business_id,
                &request.token_profile,
                request.subject_token,
            )
            .map_err(fail)?;
        if strict
            && (!subject.scopes.iter().any(|scope| scope == "openid")
                || fields.iter().any(|field| {
                    !subject
                        .scopes
                        .iter()
                        .any(|scope| scope == field.user_scope())
                }))
        {
            return Err(fail(if legacy {
                DecisionError::ScopeDenied
            } else {
                DecisionError::InsufficientUserScope
            }));
        }
        let actor = subject.actor;
        let profile = self
            .user_info
            .as_ref()
            .ok_or_else(|| fail(DecisionError::Unavailable))?
            .user_info_fields(&actor, &request.business_id, fields)
            .map_err(|_| fail(DecisionError::Unavailable))?
            .ok_or_else(|| fail(DecisionError::InvalidSubject))?;
        Ok(IntegrationUserInfoResult {
            service_id: service.service_id,
            credential_id,
            tenant_id: actor.tenant_id,
            account_id: actor.subject_id,
            business_id: request.business_id,
            profile,
        })
    }

    pub fn decide(
        &self,
        credential: SecretString,
        request: DecisionRequest,
    ) -> Result<IntegrationDecisionResult, DecisionFailure> {
        self.decide_with_peer(credential, request, None)
    }

    pub fn decide_with_peer(
        &self,
        credential: SecretString,
        request: DecisionRequest,
        peer: Option<&VerifiedMutualTlsPeer>,
    ) -> Result<IntegrationDecisionResult, DecisionFailure> {
        validate_subject_request(
            &request.business_id,
            &request.token_profile,
            &request.subject_token,
        )?;
        if request.checks.is_empty() || request.checks.len() > MAX_ACCESS_BATCH_SIZE {
            return Err(DecisionError::InvalidRequest.into());
        }
        for check in &request.checks {
            query::validate_name(&check.resource_type, "resource_type")
                .and_then(|_| query::validate_name(&check.action, "action"))
                .and_then(|_| query::validate_id(&check.resource_id, 256, "resource_id"))
                .map_err(|_| DecisionError::InvalidRequest)?;
        }
        let authenticated = self.authenticate_service(&credential, peer)?;
        let service = authenticated.identity;
        let credential_id = authenticated.credential_id;
        self.decide_for(&service, request)
            .map(|mut result| {
                result.credential_id = credential_id.clone();
                result
            })
            .map_err(|reason| DecisionFailure {
                reason,
                service_id: Some(service.service_id),
                credential_id,
            })
    }

    fn decide_for(
        &self,
        service: &ServiceIdentity,
        request: DecisionRequest,
    ) -> Result<IntegrationDecisionResult, DecisionError> {
        if (self.enforce_user_grants || service.requires_user_grants)
            && !service
                .binding_scopes(&request.business_id, &request.token_profile)
                .contains(&IntegrationScope::DecisionsCheck)
        {
            return Err(DecisionError::ScopeDenied);
        }
        let actor = self.profiles.authenticate_bound(
            service,
            &request.business_id,
            &request.token_profile,
            request.subject_token,
        )?;
        let count = request.checks.len();
        let queries = request
            .checks
            .into_iter()
            .map(|check| AccessQuery {
                tenant_id: actor.tenant_id.clone(),
                subject_id: actor.subject_id.clone(),
                business_id: request.business_id.clone(),
                resource_type: check.resource_type,
                action: check.action,
                resource_id: Some(check.resource_id),
            })
            .collect();
        let decisions = self
            .authorization
            .check_many(BatchAccessQuery { queries })
            .map_err(|_| DecisionError::Unavailable)?;
        if decisions.len() != count {
            return Err(DecisionError::Unavailable);
        }
        Ok(IntegrationDecisionResult {
            service_id: service.service_id.clone(),
            credential_id: None,
            tenant_id: actor.tenant_id,
            business_id: request.business_id,
            decisions,
        })
    }
}

fn validate_subject_request(
    business: &str,
    token_profile: &str,
    subject: &SecretString,
) -> Result<(), DecisionError> {
    validate_business_id(business).map_err(|_| DecisionError::InvalidRequest)?;
    query::validate_id(token_profile, 128, "token_profile")
        .map_err(|_| DecisionError::InvalidRequest)?;
    if subject.expose_secret().is_empty() || subject.expose_secret().len() > 16384 {
        return Err(DecisionError::InvalidRequest);
    }
    Ok(())
}
