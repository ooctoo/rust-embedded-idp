//! Authorization server for confidential product backends. User authentication
//! remains in the independent business token supplied to the resource API.
use super::integration_credentials::*;
use crate::{Clock, SecretString, StoreError};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::UNIX_EPOCH};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IntegrationAuthenticationMode {
    #[default]
    Direct,
    Dual,
    OAuthOnly,
}
impl IntegrationAuthenticationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Dual => "dual",
            Self::OAuthOnly => "oauth_only",
        }
    }
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "direct" => Some(Self::Direct),
            "dual" => Some(Self::Dual),
            "oauth_only" => Some(Self::OAuthOnly),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ClientAuthenticationMethod {
    #[default]
    SecretBasic,
    PrivateKeyJwt,
    MutualTls,
}
impl ClientAuthenticationMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SecretBasic => "client_secret_basic",
            Self::PrivateKeyJwt => "private_key_jwt",
            Self::MutualTls => "tls_client_auth",
        }
    }
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "client_secret_basic" => Some(Self::SecretBasic),
            "private_key_jwt" => Some(Self::PrivateKeyJwt),
            "tls_client_auth" => Some(Self::MutualTls),
            _ => None,
        }
    }
}

pub struct EnterpriseMaterial {
    pub material_id: String,
    pub tenant_id: String,
    pub service_id: String,
    pub method: ClientAuthenticationMethod,
    pub key_id: String,
    pub public_material: String,
    pub expires_at: u64,
    pub retire_at: Option<u64>,
    pub revoked: bool,
}

pub struct EnterpriseMaterialInput {
    pub request_id: String,
    pub method: ClientAuthenticationMethod,
    pub public_material: String,
    pub expires_at: u64,
    pub replacing: Option<String>,
    pub overlap_seconds: u64,
}

pub struct ClientAssertion {
    pub client_id: String,
    pub key_id: String,
    pub assertion_id: String,
    pub expires_at: u64,
}

pub trait ClientAssertionVerifier: Send + Sync {
    fn validate_public_key(&self, document: &str) -> Option<String>;
    fn parse(&self, raw: &SecretString, issuer: &str, now: u64) -> Option<ClientAssertion>;
    fn verify(&self, raw: &SecretString, public_key: &str) -> bool;
}

#[derive(Clone)]
pub struct VerifiedMutualTlsPeer {
    pub certificate_sha256: String,
    pub dns_names: Vec<String>,
}

pub struct ApplicationTokenSource {
    pub material_id: String,
    pub method: ClientAuthenticationMethod,
    pub certificate_sha256: Option<String>,
    pub assertion: Option<(String, u64)>,
}

pub struct IntegrationApplicationToken {
    pub digest: String,
    pub tenant_id: String,
    pub service_id: String,
    pub source: ApplicationTokenSource,
    pub grant_version: u64,
    pub scopes: Vec<IntegrationScope>,
    pub audience: String,
    pub expires_at: u64,
}

pub struct ApplicationTokenResult {
    pub service_id: String,
    pub material_id: String,
    pub access_token: SecretString,
    pub expires_in: u64,
    pub scopes: Vec<IntegrationScope>,
}

#[derive(Debug)]
pub enum ApplicationOAuthError {
    InvalidClient,
    InvalidToken,
    InvalidScope,
    Unavailable,
}

pub struct OAuthServiceMode {
    pub mode: IntegrationAuthenticationMode,
    pub method: ClientAuthenticationMethod,
    pub version: u64,
}

pub struct OAuthModeChange {
    pub method: ClientAuthenticationMethod,
    pub mode: IntegrationAuthenticationMode,
    pub expected_version: u64,
    pub request_id: String,
    pub reason: String,
}

pub trait IntegrationOAuthStore: Send + Sync {
    fn material(
        &self,
        service: &str,
        method: ClientAuthenticationMethod,
        key_id: &str,
        now: u64,
    ) -> Result<Option<(EnterpriseMaterial, ServiceIdentity)>, StoreError>;
    fn mode(&self, tenant: &str, service: &str) -> Result<OAuthServiceMode, StoreError>;
    fn issue(&self, token: &IntegrationApplicationToken, now: u64) -> Result<bool, StoreError>;
    fn token(
        &self,
        digest: &str,
        now: u64,
    ) -> Result<Option<IntegrationApplicationToken>, StoreError>;
    fn verify_source(
        &self,
        token: &IntegrationApplicationToken,
        now: u64,
    ) -> Result<Option<ServiceIdentity>, StoreError>;
}

pub struct CoreIntegrationOAuth {
    credentials: Arc<dyn CredentialService>,
    store: Arc<dyn IntegrationOAuthStore>,
    generator: Arc<dyn CredentialGenerator>,
    clock: Arc<dyn Clock + Send + Sync>,
    audience: String,
    issuer: Option<String>,
    assertions: Option<Arc<dyn ClientAssertionVerifier>>,
    mtls: bool,
}

impl CoreIntegrationOAuth {
    pub fn new(
        credentials: Arc<dyn CredentialService>,
        store: Arc<dyn IntegrationOAuthStore>,
        generator: Arc<dyn CredentialGenerator>,
        clock: Arc<dyn Clock + Send + Sync>,
        audience: String,
    ) -> Self {
        Self {
            credentials,
            store,
            generator,
            clock,
            audience,
            issuer: None,
            assertions: None,
            mtls: false,
        }
    }

    pub fn with_client_assertions(
        mut self,
        issuer: String,
        verifier: Arc<dyn ClientAssertionVerifier>,
    ) -> Self {
        self.issuer = Some(issuer);
        self.assertions = Some(verifier);
        self
    }

    pub fn with_mutual_tls(mut self) -> Self {
        self.mtls = true;
        self
    }

    pub fn uses_private_key_jwt(&self) -> bool {
        self.assertions.is_some()
    }
    pub fn uses_mutual_tls(&self) -> bool {
        self.mtls
    }

    pub fn issue_with_assertion(
        &self,
        raw: &SecretString,
        client: Option<&str>,
        scope: Option<&str>,
    ) -> Result<ApplicationTokenResult, ApplicationOAuthError> {
        let verifier = self
            .assertions
            .as_ref()
            .ok_or(ApplicationOAuthError::InvalidClient)?;
        let now = self.now()?;
        let assertion = verifier
            .parse(
                raw,
                self.issuer
                    .as_deref()
                    .ok_or(ApplicationOAuthError::Unavailable)?,
                now,
            )
            .ok_or(ApplicationOAuthError::InvalidClient)?;
        if client.is_some_and(|client| client != assertion.client_id) {
            return Err(ApplicationOAuthError::InvalidClient);
        }
        let (material, identity) = self
            .store
            .material(
                &assertion.client_id,
                ClientAuthenticationMethod::PrivateKeyJwt,
                &assertion.key_id,
                now,
            )
            .map_err(|_| ApplicationOAuthError::Unavailable)?
            .ok_or(ApplicationOAuthError::InvalidClient)?;
        if !verifier.verify(raw, &material.public_material) {
            return Err(ApplicationOAuthError::InvalidClient);
        }
        self.issue_authorized(
            identity,
            ApplicationTokenSource {
                material_id: material.material_id,
                method: material.method,
                certificate_sha256: None,
                assertion: Some((assertion.assertion_id, assertion.expires_at)),
            },
            material
                .expires_at
                .min(material.retire_at.unwrap_or(u64::MAX)),
            scope,
            now,
        )
    }

    pub fn issue_with_peer(
        &self,
        client: &str,
        peer: &VerifiedMutualTlsPeer,
        scope: Option<&str>,
    ) -> Result<ApplicationTokenResult, ApplicationOAuthError> {
        if !self.mtls {
            return Err(ApplicationOAuthError::InvalidClient);
        }
        let now = self.now()?;
        let (material, identity) = self
            .store
            .material(
                client,
                ClientAuthenticationMethod::MutualTls,
                &peer.certificate_sha256,
                now,
            )
            .map_err(|_| ApplicationOAuthError::Unavailable)?
            .ok_or(ApplicationOAuthError::InvalidClient)?;
        if !peer
            .dns_names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&material.public_material))
        {
            return Err(ApplicationOAuthError::InvalidClient);
        }
        self.issue_authorized(
            identity,
            ApplicationTokenSource {
                material_id: material.material_id,
                method: material.method,
                certificate_sha256: Some(peer.certificate_sha256.clone()),
                assertion: None,
            },
            material
                .expires_at
                .min(material.retire_at.unwrap_or(u64::MAX)),
            scope,
            now,
        )
    }

    fn now(&self) -> Result<u64, ApplicationOAuthError> {
        self.clock
            .now()
            .duration_since(UNIX_EPOCH)
            .map(|at| at.as_secs())
            .map_err(|_| ApplicationOAuthError::Unavailable)
    }

    pub fn issue_with_secret(
        &self,
        client_id: &str,
        secret: &SecretString,
        scope: Option<&str>,
    ) -> Result<ApplicationTokenResult, ApplicationOAuthError> {
        let identity = self
            .credentials
            .authenticate_with_evidence(secret)
            .map_err(|e| match e {
                CredentialError::InvalidServiceCredential => ApplicationOAuthError::InvalidClient,
                _ => ApplicationOAuthError::Unavailable,
            })?;
        let authenticated = identity.identity;
        if authenticated.service_id != client_id {
            return Err(ApplicationOAuthError::InvalidClient);
        }
        let credential_id = identity
            .credential_id
            .ok_or(ApplicationOAuthError::InvalidClient)?;
        let deadline = identity
            .expires_at
            .ok_or(ApplicationOAuthError::InvalidClient)?;
        self.issue_authorized(
            authenticated,
            ApplicationTokenSource {
                material_id: credential_id,
                method: ClientAuthenticationMethod::SecretBasic,
                certificate_sha256: None,
                assertion: None,
            },
            deadline,
            scope,
            self.now()?,
        )
    }

    fn issue_authorized(
        &self,
        authenticated: ServiceIdentity,
        source: ApplicationTokenSource,
        deadline: u64,
        scope: Option<&str>,
        now: u64,
    ) -> Result<ApplicationTokenResult, ApplicationOAuthError> {
        let mode = self
            .store
            .mode(&authenticated.tenant_id, &authenticated.service_id)
            .map_err(|_| ApplicationOAuthError::Unavailable)?;
        if mode.mode == IntegrationAuthenticationMode::Direct || mode.method != source.method {
            return Err(ApplicationOAuthError::InvalidClient);
        }
        let mut scopes = Vec::new();
        for value in scope.unwrap_or("decisions.check").split_ascii_whitespace() {
            let value =
                IntegrationScope::parse(value).ok_or(ApplicationOAuthError::InvalidScope)?;
            if scopes.contains(&value)
                || !authenticated
                    .grants
                    .iter()
                    .any(|grant| grant.scopes.contains(&value))
            {
                return Err(ApplicationOAuthError::InvalidScope);
            }
            scopes.push(value);
        }
        if scopes.is_empty() {
            return Err(ApplicationOAuthError::InvalidScope);
        }
        let expires_at = now.saturating_add(300).min(deadline);
        if expires_at <= now {
            return Err(ApplicationOAuthError::InvalidClient);
        }
        let secret = self
            .generator
            .new_secret()
            .map_err(|_| ApplicationOAuthError::Unavailable)?;
        let raw = SecretString::new(format!("idpa1.{}", secret.expose_secret()));
        let row = IntegrationApplicationToken {
            digest: token_digest(&raw),
            tenant_id: authenticated.tenant_id,
            service_id: authenticated.service_id,
            source,
            grant_version: authenticated.grant_version,
            scopes: scopes.clone(),
            audience: self.audience.clone(),
            expires_at,
        };
        if !self
            .store
            .issue(&row, now)
            .map_err(|_| ApplicationOAuthError::Unavailable)?
        {
            return Err(ApplicationOAuthError::InvalidClient);
        }
        Ok(ApplicationTokenResult {
            service_id: row.service_id,
            material_id: row.source.material_id,
            access_token: raw,
            expires_in: expires_at - now,
            scopes,
        })
    }

    pub fn authenticate_resource(
        &self,
        bearer: &SecretString,
    ) -> Result<AuthenticatedIntegrationService, ApplicationOAuthError> {
        self.authenticate_resource_with_peer(bearer, None)
    }

    pub fn authenticate_resource_with_peer(
        &self,
        bearer: &SecretString,
        peer: Option<&VerifiedMutualTlsPeer>,
    ) -> Result<AuthenticatedIntegrationService, ApplicationOAuthError> {
        if let Some(secret) = bearer.expose_secret().strip_prefix("idpa1.") {
            if secret.len() != 64 || !secret.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(ApplicationOAuthError::InvalidToken);
            }
            let now = self.now()?;
            let token = self
                .store
                .token(&token_digest(bearer), now)
                .map_err(|_| ApplicationOAuthError::Unavailable)?
                .ok_or(ApplicationOAuthError::InvalidToken)?;
            if token.audience != self.audience
                || token.source.method == ClientAuthenticationMethod::PrivateKeyJwt
                    && self.assertions.is_none()
                || token.source.method == ClientAuthenticationMethod::MutualTls
                    && (!self.mtls
                        || token.source.certificate_sha256.as_deref()
                            != peer.map(|p| p.certificate_sha256.as_str()))
            {
                return Err(ApplicationOAuthError::InvalidToken);
            }
            let mut identity = self
                .store
                .verify_source(&token, now)
                .map_err(|_| ApplicationOAuthError::Unavailable)?
                .ok_or(ApplicationOAuthError::InvalidToken)?;
            identity.requires_user_grants = true;
            for grant in &mut identity.grants {
                grant.scopes.retain(|scope| token.scopes.contains(scope));
            }
            return Ok(AuthenticatedIntegrationService {
                identity,
                credential_id: Some(token.source.material_id),
                expires_at: Some(token.expires_at),
            });
        }
        let direct = self
            .credentials
            .authenticate_with_evidence(bearer)
            .map_err(|e| match e {
                CredentialError::InvalidServiceCredential => ApplicationOAuthError::InvalidClient,
                _ => ApplicationOAuthError::Unavailable,
            })?;
        let mode = self
            .store
            .mode(&direct.identity.tenant_id, &direct.identity.service_id)
            .map_err(|_| ApplicationOAuthError::Unavailable)?;
        if mode.mode == IntegrationAuthenticationMode::OAuthOnly {
            return Err(ApplicationOAuthError::InvalidClient);
        }
        Ok(direct)
    }

    pub fn materials(
        &self,
        context: super::AccessAdminContext,
        tenant: String,
        service: String,
    ) -> Result<Vec<EnterpriseMaterial>, CredentialError> {
        self.credentials
            .enterprise_materials(context, tenant, service)
    }
    pub fn add_material(
        &self,
        context: super::AccessAdminContext,
        tenant: String,
        service: String,
        mut input: EnterpriseMaterialInput,
    ) -> Result<EnterpriseMaterial, CredentialError> {
        let key_id = match input.method {
            ClientAuthenticationMethod::PrivateKeyJwt => self
                .assertions
                .as_ref()
                .and_then(|v| v.validate_public_key(&input.public_material)),
            ClientAuthenticationMethod::MutualTls if self.mtls => {
                let (fingerprint, san) = input
                    .public_material
                    .split_once(' ')
                    .ok_or(CredentialError::InvalidRequest)?;
                if fingerprint.len() != 64
                    || !fingerprint.bytes().all(|value| value.is_ascii_hexdigit())
                    || san.is_empty()
                    || san.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(CredentialError::InvalidRequest);
                }
                let key_id = fingerprint.to_ascii_lowercase();
                input.public_material = san.to_owned();
                Some(key_id)
            }
            _ => None,
        }
        .ok_or(CredentialError::InvalidRequest)?;
        self.credentials
            .add_enterprise_material(context, tenant, service, input, key_id)
    }

    pub fn revoke_material(
        &self,
        context: super::AccessAdminContext,
        tenant: String,
        service: String,
        material: String,
        request: String,
    ) -> Result<EnterpriseMaterial, CredentialError> {
        self.credentials
            .revoke_enterprise_material(context, tenant, service, material, request)
    }

    pub fn read_mode(
        &self,
        context: super::AccessAdminContext,
        tenant: String,
        id: String,
    ) -> Result<OAuthServiceMode, CredentialError> {
        self.credentials.get(context, tenant.clone(), id.clone())?;
        self.mode(&tenant, &id)
    }

    pub fn mode(&self, tenant: &str, service: &str) -> Result<OAuthServiceMode, CredentialError> {
        Ok(self.store.mode(tenant, service)?)
    }

    pub fn change_mode(
        &self,
        context: super::AccessAdminContext,
        tenant: String,
        service: String,
        change: OAuthModeChange,
    ) -> Result<OAuthServiceMode, CredentialError> {
        if change.method != ClientAuthenticationMethod::SecretBasic
            && (change.mode != IntegrationAuthenticationMode::OAuthOnly
                || (change.method == ClientAuthenticationMethod::PrivateKeyJwt
                    && self.assertions.is_none())
                || (change.method == ClientAuthenticationMethod::MutualTls && !self.mtls))
        {
            return Err(CredentialError::InvalidRequest);
        }
        let reason = change.reason.trim();
        if reason.is_empty()
            || reason.len() > 512
            || reason.chars().any(char::is_control)
            || uuid::Uuid::parse_str(&change.request_id)
                .map_or(true, |value| value.to_string() != change.request_id)
        {
            return Err(CredentialError::InvalidRequest);
        }
        self.credentials
            .change_oauth_mode(context, tenant, service, change)
    }
}

fn token_digest(raw: &SecretString) -> String {
    let mut digest = Sha256::new();
    digest.update(b"embedded-idp-integration-application-token-v1");
    digest.update(raw.expose_secret().as_bytes());
    format!("{:x}", digest.finalize())
}
