use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use embedded_idp_core::access::validate_tenant_id;
use embedded_idp_core::{
    normalize_oauth_scope, AccessTokenIssuer, AccessTokenPurpose, AccessTokenValidator,
    IdTokenClaims, IdTokenIssuer, IssuedAccessToken, IssuedTokenBundle, JsonWebKey, JwksDocument,
    OidcMetadataService, RefreshTokenGenerator, ScopedAccessTokenIssuer, SecretString,
    ServiceError, TokenError, TokenIssuer, ValidatedAccessToken,
};
use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa44, Signature, Signer, SigningKey, Verifier, VerifyingKey,
};
use rand_core::{OsRng, RngCore};
use ring::rand::SystemRandom;
use ring::rsa::{KeyPair as RsaKeyPair, PublicKeyComponents};
use ring::signature::{self, KeyPair};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_JWT_BYTES: usize = 16 * 1024;
const MAX_JWT_PART_BYTES: usize = 8 * 1024;
const MIN_RSA_MODULUS_BYTES: usize = 384;
const MAX_RSA_MODULUS_BYTES: usize = 1_024;

#[derive(Clone, PartialEq, Eq)]
pub struct RsaSigningKeyConfig {
    pub key_id: String,
    pub private_key_der: Vec<u8>,
}

impl std::fmt::Debug for RsaSigningKeyConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RsaSigningKeyConfig")
            .field("key_id", &self.key_id)
            .field("private_key_der", &"<redacted>")
            .finish()
    }
}

impl RsaSigningKeyConfig {
    pub fn from_private_key_der(private_key_der: Vec<u8>) -> Result<Self, JwtConfigurationError> {
        let key = parse_private_key(&private_key_der)?;
        let components: PublicKeyComponents<Vec<u8>> = key.public_key().into();
        validate_rsa_components(&components.n, &components.e)?;
        let modulus = Base64UrlUnpadded::encode_string(&components.n);
        let exponent = Base64UrlUnpadded::encode_string(&components.e);
        Ok(Self {
            key_id: rsa_thumbprint(&modulus, &exponent),
            private_key_der,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicKeyConfig {
    pub key_id: String,
    pub modulus: String,
    pub exponent: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductionJwtConfig {
    pub issuer: String,
    pub audience: String,
    pub scope: String,
    pub access_token_ttl_secs: u64,
    pub refresh_token_ttl_secs: u64,
    pub clock_skew_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtConfigurationError {
    InvalidIssuer,
    InvalidAudience,
    InvalidScope,
    InvalidTtl,
    InvalidPrivateKey,
    RsaKeyTooSmall,
    InvalidPublicKey,
    KeyIdMismatch,
    DuplicateKeyId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedIdToken {
    pub tenant_id: String,
    pub subject_account_id: String,
    pub audience: String,
    pub nonce: Option<String>,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
    pub auth_time: SystemTime,
}

/// Host policy; never inferred from a key file or an untrusted JWT header.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum JwtSigningAlgorithm {
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    #[default]
    #[serde(rename = "RS256")]
    Rs256,
}

impl JwtSigningAlgorithm {
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::Rs256 => "RS256",
        }
    }
}

/// The selector was not an explicitly supported JWT algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedJwtSigningAlgorithm;

impl std::str::FromStr for JwtSigningAlgorithm {
    type Err = UnsupportedJwtSigningAlgorithm;
    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "ML-DSA-44" => Ok(Self::MlDsa44),
            "RS256" => Ok(Self::Rs256),
            _ => Err(UnsupportedJwtSigningAlgorithm),
        }
    }
}

/// RS256 uses a PKCS#8 DER RSA key. ML-DSA-44 uses one 32-byte seed.
/// The selected policy, never the shape of the file, determines the format.
#[derive(Clone)]
pub struct JwtSigningKey {
    material: SigningMaterial,
}

#[derive(Clone)]
enum SigningMaterial {
    MlDsa44(Arc<SigningKey<MlDsa44>>),
    Rs256(RsaSigningKeyConfig),
}

impl JwtSigningKey {
    pub fn from_bytes(
        algorithm: JwtSigningAlgorithm,
        mut bytes: Vec<u8>,
    ) -> Result<Self, JwtConfigurationError> {
        use zeroize::Zeroize;
        let material = match algorithm {
            JwtSigningAlgorithm::MlDsa44 => {
                let seed = ml_dsa::Seed::try_from(bytes.as_slice());
                bytes.zeroize();
                let mut seed = seed.map_err(|_| JwtConfigurationError::InvalidPrivateKey)?;
                let key = SigningKey::from_seed(&seed);
                seed.zeroize();
                SigningMaterial::MlDsa44(Arc::new(key))
            }
            JwtSigningAlgorithm::Rs256 => {
                SigningMaterial::Rs256(RsaSigningKeyConfig::from_private_key_der(bytes)?)
            }
        };
        Ok(Self { material })
    }
}

#[derive(Clone)]
pub struct MlDsaPublicKeyConfig {
    pub key_id: String,
    /// RFC 9964 JWK "pub": unpadded base64url of the FIPS 204 public key.
    pub public_key: String,
}

enum SigningBackend {
    MlDsa44(Arc<SigningKey<MlDsa44>>),
    Rs256(Arc<RsaKeyPair>),
}

enum VerificationBackend {
    MlDsa44(Vec<(String, VerifyingKey<MlDsa44>)>),
    Rs256(Vec<RsaPublicKey>),
}

impl VerificationBackend {
    fn len(&self) -> usize {
        match self {
            Self::MlDsa44(keys) => keys.len(),
            Self::Rs256(keys) => keys.len(),
        }
    }
}

#[derive(Clone)]
struct RsaPublicKey {
    key_id: String,
    modulus: Vec<u8>,
    exponent: Vec<u8>,
}

pub struct JwtService {
    purpose: AccessTokenPurpose,
    config: ProductionJwtConfig,
    allowed_scope: String,
    active_key: SigningBackend,
    active_key_id: String,
    verification_keys: VerificationBackend,
    jwks: JwksDocument,
    jwks_etag: String,
}

impl std::fmt::Debug for JwtService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("JwtService")
            .field("config", &self.config)
            .field("purpose", &self.purpose)
            .field("active_key_id", &self.active_key_id)
            .field("verification_key_count", &self.verification_keys.len())
            .field("jwks_etag", &self.jwks_etag)
            .finish()
    }
}

/// Explicit compatibility alias for callers selecting RSA with typed RSA keys.
pub type Rs256JwtService = JwtService;

impl JwtService {
    fn configured_access_expiry(&self, issued_at: SystemTime) -> Result<SystemTime, TokenError> {
        issued_at
            .checked_add(Duration::from_secs(self.config.access_token_ttl_secs))
            .ok_or_else(|| TokenError::IssuerRejected("access expiry overflow".into()))
    }

    fn access_token_use(&self) -> &'static str {
        match self.purpose {
            AccessTokenPurpose::Business => "access",
            AccessTokenPurpose::Management => "management_access",
        }
    }
    /// Separate management credential purpose. Supply a dedicated management
    /// audience; sharing signing keys does not make business tokens acceptable.
    pub fn new_management(
        config: ProductionJwtConfig,
        active: RsaSigningKeyConfig,
        overlap: Vec<RsaPublicKeyConfig>,
    ) -> Result<Self, JwtConfigurationError> {
        let mut service = Self::new(config, active, overlap)?;
        service.purpose = AccessTokenPurpose::Management;
        Ok(service)
    }

    pub fn new(
        config: ProductionJwtConfig,
        active: RsaSigningKeyConfig,
        overlap: Vec<RsaPublicKeyConfig>,
    ) -> Result<Self, JwtConfigurationError> {
        validate_config(&config)?;
        let active_key = parse_private_key(&active.private_key_der)?;
        let active_components: PublicKeyComponents<Vec<u8>> = active_key.public_key().into();
        validate_rsa_components(&active_components.n, &active_components.e)?;
        let active_public = validated_public_key(
            active.key_id,
            Base64UrlUnpadded::encode_string(&active_components.n),
            Base64UrlUnpadded::encode_string(&active_components.e),
        )?;

        let mut verification_keys = vec![active_public.clone()];
        for key in overlap {
            verification_keys.push(validated_public_key(key.key_id, key.modulus, key.exponent)?);
        }
        let mut unique_ids = HashSet::new();
        if verification_keys
            .iter()
            .any(|key| !unique_ids.insert(key.key_id.clone()))
        {
            return Err(JwtConfigurationError::DuplicateKeyId);
        }
        verification_keys.sort_by(|left, right| left.key_id.cmp(&right.key_id));
        let jwks = JwksDocument {
            keys: verification_keys.iter().map(public_jwk).collect(),
        };
        let jwks_etag = jwks_etag(&verification_keys);

        Ok(Self {
            purpose: AccessTokenPurpose::Business,
            allowed_scope: config.scope.clone(),
            config,
            active_key: SigningBackend::Rs256(Arc::new(active_key)),
            active_key_id: active_public.key_id,
            verification_keys: VerificationBackend::Rs256(verification_keys),
            jwks,
            jwks_etag,
        })
    }

    /// Normal host entry point; defaults are chosen by JwtSigningAlgorithm, not by key shape.
    pub fn from_signing_key(
        config: ProductionJwtConfig,
        key: JwtSigningKey,
        purpose: AccessTokenPurpose,
    ) -> Result<Self, JwtConfigurationError> {
        let mut service = match key.material {
            SigningMaterial::MlDsa44(key) => Self::from_ml_dsa(config, key, vec![])?,
            SigningMaterial::Rs256(key) => Self::new(config, key, vec![])?,
        };
        service.purpose = purpose;
        Ok(service)
    }

    pub fn new_ml_dsa(
        config: ProductionJwtConfig,
        key: JwtSigningKey,
        overlap: Vec<MlDsaPublicKeyConfig>,
        purpose: AccessTokenPurpose,
    ) -> Result<Self, JwtConfigurationError> {
        let SigningMaterial::MlDsa44(key) = key.material else {
            return Err(JwtConfigurationError::InvalidPrivateKey);
        };
        let mut service = Self::from_ml_dsa(config, key, overlap)?;
        service.purpose = purpose;
        Ok(service)
    }

    fn from_ml_dsa(
        config: ProductionJwtConfig,
        key: Arc<SigningKey<MlDsa44>>,
        overlap: Vec<MlDsaPublicKeyConfig>,
    ) -> Result<Self, JwtConfigurationError> {
        validate_config(&config)?;
        let public = key.verifying_key().clone();
        let active_key_id = ml_dsa_thumbprint(&Base64UrlUnpadded::encode_string(&public.encode()));
        let mut keys = vec![(active_key_id.clone(), public)];
        for old in overlap {
            let bytes =
                decode_canonical(&old.public_key).ok_or(JwtConfigurationError::InvalidPublicKey)?;
            let encoded = EncodedVerifyingKey::<MlDsa44>::try_from(bytes.as_slice())
                .map_err(|_| JwtConfigurationError::InvalidPublicKey)?;
            if old.key_id != ml_dsa_thumbprint(&old.public_key) {
                return Err(JwtConfigurationError::KeyIdMismatch);
            }
            if keys.iter().any(|(kid, _)| kid == &old.key_id) {
                return Err(JwtConfigurationError::DuplicateKeyId);
            }
            keys.push((old.key_id, VerifyingKey::decode(&encoded)));
        }
        keys.sort_by(|a, b| a.0.cmp(&b.0));
        let jwks = JwksDocument {
            keys: keys
                .iter()
                .map(|(kid, key)| JsonWebKey {
                    key_id: kid.clone(),
                    key_type: "AKP".into(),
                    algorithm: JwtSigningAlgorithm::MlDsa44.name().into(),
                    public_key_use: "sig".into(),
                    curve: None,
                    modulus: None,
                    exponent: None,
                    x: Some(Base64UrlUnpadded::encode_string(&key.encode())),
                    y: None,
                })
                .collect(),
        };
        let jwks_etag = ml_dsa_etag(&jwks);
        Ok(Self {
            purpose: AccessTokenPurpose::Business,
            allowed_scope: config.scope.clone(),
            config,
            active_key: SigningBackend::MlDsa44(key),
            active_key_id,
            verification_keys: VerificationBackend::MlDsa44(keys),
            jwks,
            jwks_etag,
        })
    }

    /// Widen the scoped issuer and verifier together. Password and other
    /// default issuance continue to use the configured default scope.
    pub fn with_additional_scopes(mut self, scopes: &str) -> Result<Self, JwtConfigurationError> {
        self.allowed_scope = normalize_oauth_scope(&format!("{} {scopes}", self.allowed_scope))
            .map_err(|_| JwtConfigurationError::InvalidScope)?;
        Ok(self)
    }

    pub fn algorithm(&self) -> JwtSigningAlgorithm {
        match &self.active_key {
            SigningBackend::MlDsa44(_) => JwtSigningAlgorithm::MlDsa44,
            SigningBackend::Rs256(_) => JwtSigningAlgorithm::Rs256,
        }
    }

    pub fn validate_id_token(
        &self,
        token: &str,
        observed_at: SystemTime,
        expected_audience: &str,
        expected_nonce: Option<&str>,
    ) -> Option<ValidatedIdToken> {
        let claims: IdClaims = self.verify_and_decode(token)?;
        let observed = unix_secs(observed_at).ok()?;
        if claims.iss != self.config.issuer
            || claims.aud != expected_audience
            || claims.token_use != "id"
            || claims.sub.is_empty()
            || validate_tenant_id(&claims.tenant_id).is_err()
            || claims.exp <= observed.saturating_sub(self.config.clock_skew_secs)
            || claims.iat > observed.saturating_add(self.config.clock_skew_secs)
            || claims.exp <= claims.iat
            || claims.auth_time > claims.iat
            || claims.nonce.as_deref() != expected_nonce
        {
            return None;
        }
        Some(ValidatedIdToken {
            tenant_id: claims.tenant_id,
            subject_account_id: claims.sub,
            audience: claims.aud,
            nonce: claims.nonce,
            issued_at: from_unix_secs(claims.iat)?,
            expires_at: from_unix_secs(claims.exp)?,
            auth_time: from_unix_secs(claims.auth_time)?,
        })
    }

    pub fn jwks_etag_value(&self) -> &str {
        &self.jwks_etag
    }

    /// Legacy RSA accessor. For a service with configurable algorithms, use
    /// the algorithm-specific optional accessors instead.
    pub fn active_public_key_config(&self) -> RsaPublicKeyConfig {
        self.active_rsa_public_key_config()
            .expect("active_public_key_config is the legacy RSA accessor")
    }

    pub fn active_rsa_public_key_config(&self) -> Option<RsaPublicKeyConfig> {
        let VerificationBackend::Rs256(keys) = &self.verification_keys else {
            return None;
        };
        let key = keys.iter().find(|key| key.key_id == self.active_key_id)?;
        Some(RsaPublicKeyConfig {
            key_id: key.key_id.clone(),
            modulus: Base64UrlUnpadded::encode_string(&key.modulus),
            exponent: Base64UrlUnpadded::encode_string(&key.exponent),
        })
    }

    pub fn active_ml_dsa_public_key_config(&self) -> Option<MlDsaPublicKeyConfig> {
        let VerificationBackend::MlDsa44(keys) = &self.verification_keys else {
            return None;
        };
        let (key_id, key) = keys.iter().find(|(kid, _)| kid == &self.active_key_id)?;
        Some(MlDsaPublicKeyConfig {
            key_id: key_id.clone(),
            public_key: Base64UrlUnpadded::encode_string(&key.encode()),
        })
    }

    fn sign<T: Serialize>(&self, claims: &T) -> Result<SecretString, TokenError> {
        let header = JwtHeader {
            alg: self.algorithm().name(),
            typ: "JWT",
            kid: &self.active_key_id,
        };
        let header = serde_json::to_vec(&header)
            .map_err(|_| TokenError::IssuerRejected("serialize JWT header failed".to_string()))?;
        let claims = serde_json::to_vec(claims)
            .map_err(|_| TokenError::IssuerRejected("serialize JWT claims failed".to_string()))?;
        let header = Base64UrlUnpadded::encode_string(&header);
        let claims = Base64UrlUnpadded::encode_string(&claims);
        if header.len() > MAX_JWT_PART_BYTES || claims.len() > MAX_JWT_PART_BYTES {
            return Err(TokenError::IssuerRejected(
                "JWT claims exceed size limit".into(),
            ));
        }
        let signing_input = format!("{header}.{claims}");
        let signature = match &self.active_key {
            SigningBackend::MlDsa44(key) => {
                let signature: Signature<MlDsa44> = key
                    .try_sign(signing_input.as_bytes())
                    .map_err(|_| TokenError::IssuerRejected("sign JWT failed".to_string()))?;
                signature.encode().to_vec()
            }
            SigningBackend::Rs256(key) => {
                let mut signature = vec![0_u8; key.public().modulus_len()];
                key.sign(
                    &signature::RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    signing_input.as_bytes(),
                    &mut signature,
                )
                .map_err(|_| TokenError::IssuerRejected("sign JWT failed".to_string()))?;
                signature
            }
        };
        Ok(SecretString::new(format!(
            "{signing_input}.{}",
            Base64UrlUnpadded::encode_string(&signature)
        )))
    }

    fn verify_and_decode<T: DeserializeOwned>(&self, token: &str) -> Option<T> {
        if token.is_empty() || token.len() > MAX_JWT_BYTES || !token.is_ascii() {
            return None;
        }
        let mut parts = token.split('.');
        let header_part = parts.next()?;
        let claims_part = parts.next()?;
        let signature_part = parts.next()?;
        if parts.next().is_some()
            || header_part.len() > MAX_JWT_PART_BYTES
            || claims_part.len() > MAX_JWT_PART_BYTES
            || signature_part.len() > MAX_JWT_PART_BYTES
        {
            return None;
        }
        let header: OwnedJwtHeader = decode_json_part(header_part)?;
        if header.alg != self.algorithm().name() || header.typ != "JWT" || header.kid.is_empty() {
            return None;
        }
        let signature = decode_canonical(signature_part)?;
        let signing_input = format!("{header_part}.{claims_part}");
        match &self.verification_keys {
            VerificationBackend::MlDsa44(keys) => {
                let (_, key) = keys.iter().find(|(kid, _)| kid == &header.kid)?;
                let signature = Signature::<MlDsa44>::try_from(signature.as_slice()).ok()?;
                key.verify(signing_input.as_bytes(), &signature).ok()?;
            }
            VerificationBackend::Rs256(keys) => {
                let key = keys.iter().find(|key| key.key_id == header.kid)?;
                if signature.len() != key.modulus.len() {
                    return None;
                }
                PublicKeyComponents {
                    n: key.modulus.as_slice(),
                    e: key.exponent.as_slice(),
                }
                .verify(
                    &signature::RSA_PKCS1_2048_8192_SHA256,
                    signing_input.as_bytes(),
                    &signature,
                )
                .ok()?;
            }
        }
        decode_json_part(claims_part)
    }
}

fn scope_allowed(requested: &str, allowed: &str) -> bool {
    let (Ok(requested), Ok(allowed)) = (
        normalize_oauth_scope(requested),
        normalize_oauth_scope(allowed),
    ) else {
        return false;
    };
    requested
        .split_whitespace()
        .all(|scope| allowed.split_whitespace().any(|a| a == scope))
}

impl AccessTokenIssuer for JwtService {
    fn issue_access_token(
        &self,
        tenant_id: &str,
        session_id: &str,
        account_id: &str,
        client_id: &str,
        issued_at: SystemTime,
    ) -> Result<IssuedAccessToken, TokenError> {
        self.issue_scoped_access_token(
            tenant_id,
            session_id,
            account_id,
            client_id,
            issued_at,
            &self.config.scope,
        )
    }

    fn issue_access_token_with_expiry(
        &self,
        tenant_id: &str,
        session_id: &str,
        account_id: &str,
        client_id: &str,
        issued_at: SystemTime,
        expires_at: SystemTime,
    ) -> Result<IssuedAccessToken, TokenError> {
        self.issue_scoped_access_token_with_expiry(
            tenant_id,
            session_id,
            account_id,
            client_id,
            issued_at,
            &self.config.scope,
            expires_at,
        )
    }
}
impl ScopedAccessTokenIssuer for JwtService {
    fn issue_scoped_access_token(
        &self,
        tenant_id: &str,
        session_id: &str,
        account_id: &str,
        client_id: &str,
        issued_at: SystemTime,
        scope: &str,
    ) -> Result<IssuedAccessToken, TokenError> {
        self.issue_scoped_access_token_with_expiry(
            tenant_id,
            session_id,
            account_id,
            client_id,
            issued_at,
            scope,
            self.configured_access_expiry(issued_at)?,
        )
    }

    fn issue_scoped_access_token_with_expiry(
        &self,
        tenant_id: &str,
        session_id: &str,
        account_id: &str,
        client_id: &str,
        issued_at: SystemTime,
        scope: &str,
        expires_at: SystemTime,
    ) -> Result<IssuedAccessToken, TokenError> {
        if !scope_allowed(scope, &self.allowed_scope) {
            return Err(TokenError::IssuerRejected(
                "scope exceeds issuer policy".into(),
            ));
        }
        if validate_tenant_id(tenant_id).is_err()
            || !valid_claim_value(session_id, 256)
            || !valid_claim_value(account_id, 256)
            || !valid_claim_value(client_id, 256)
        {
            return Err(TokenError::IssuerRejected(
                "access token identity claims are invalid".to_string(),
            ));
        }
        let iat = unix_secs(issued_at)?;
        let exp = unix_secs(expires_at.min(self.configured_access_expiry(issued_at)?))?;
        let expires_at = from_unix_secs(exp)
            .ok_or_else(|| TokenError::IssuerRejected("access expiry overflow".into()))?;
        if exp <= iat || expires_at <= issued_at {
            return Err(TokenError::IssuerRejected(
                "access expiry is not in the future".into(),
            ));
        }
        let claims = AccessClaims {
            tenant_id: tenant_id.to_string(),
            iss: self.config.issuer.clone(),
            sub: account_id.to_string(),
            aud: self.config.audience.clone(),
            exp,
            iat,
            nbf: iat,
            jti: random_jti()?,
            sid: session_id.to_string(),
            client_id: client_id.to_string(),
            scope: scope.to_owned(),
            token_use: self.access_token_use().to_string(),
        };
        Ok(IssuedAccessToken {
            token: self.sign(&claims)?,
            expires_at,
        })
    }
}

impl AccessTokenValidator for JwtService {
    fn validate_access_token(
        &self,
        token: &str,
        observed_at: SystemTime,
    ) -> Result<Option<ValidatedAccessToken>, TokenError> {
        let Some(claims) = self.verify_and_decode::<AccessClaims>(token) else {
            return Ok(None);
        };
        let observed = unix_secs(observed_at)?;
        if claims.iss != self.config.issuer
            || claims.aud != self.config.audience
            || !scope_allowed(&claims.scope, &self.allowed_scope)
            || claims.token_use != self.access_token_use()
            || claims.exp <= observed.saturating_sub(self.config.clock_skew_secs)
            || claims.nbf > observed.saturating_add(self.config.clock_skew_secs)
            || claims.iat > observed.saturating_add(self.config.clock_skew_secs)
            || claims.nbf < claims.iat
            || claims.exp <= claims.iat
            || claims.jti.is_empty()
            || claims.sid.is_empty()
            || claims.client_id.is_empty()
            || claims.sub.is_empty()
            || validate_tenant_id(&claims.tenant_id).is_err()
        {
            return Ok(None);
        }
        Ok(Some(ValidatedAccessToken {
            purpose: self.purpose,
            tenant_id: claims.tenant_id,
            token: SecretString::new(token),
            subject_account_id: claims.sub,
            session_id: claims.sid,
            client_id: claims.client_id,
            scope: Some(claims.scope),
            issued_at: from_unix_secs(claims.iat)
                .ok_or_else(|| TokenError::IssuerRejected("invalid JWT iat".to_string()))?,
            expires_at: from_unix_secs(claims.exp)
                .ok_or_else(|| TokenError::IssuerRejected("invalid JWT exp".to_string()))?,
        }))
    }
}

impl IdTokenIssuer for JwtService {
    fn issue_id_token(&self, claims: &IdTokenClaims) -> Result<SecretString, TokenError> {
        let issued_at = unix_secs(claims.issued_at)?;
        let expires_at = unix_secs(claims.expires_at)?;
        let auth_time = unix_secs(claims.auth_time)?;
        if claims.issuer != self.config.issuer
            || validate_tenant_id(&claims.tenant_id).is_err()
            || !valid_claim_value(&claims.subject_account_id, 256)
            || !valid_claim_value(&claims.audience, 256)
            || claims
                .nonce
                .as_deref()
                .is_some_and(|nonce| !valid_claim_value(nonce, 512))
            || expires_at <= issued_at
            || auth_time > issued_at
        {
            return Err(TokenError::IssuerRejected(
                "ID token claims are invalid".to_string(),
            ));
        }
        self.sign(&IdClaims {
            tenant_id: claims.tenant_id.clone(),
            iss: claims.issuer.clone(),
            sub: claims.subject_account_id.clone(),
            aud: claims.audience.clone(),
            exp: expires_at,
            iat: issued_at,
            auth_time,
            nonce: claims.nonce.clone(),
            token_use: "id".to_string(),
        })
    }
}

impl TokenIssuer for JwtService {
    fn issue_session_tokens(
        &self,
        tenant_id: &str,
        session_id: &str,
        account_id: &str,
        client_id: &str,
        refresh_token_version: u64,
        issued_at: SystemTime,
    ) -> Result<IssuedTokenBundle, TokenError> {
        self.issue_session_tokens_with_access_expiry(
            tenant_id,
            session_id,
            account_id,
            client_id,
            refresh_token_version,
            issued_at,
            self.configured_access_expiry(issued_at)?,
        )
    }

    fn issue_session_tokens_with_access_expiry(
        &self,
        tenant_id: &str,
        session_id: &str,
        account_id: &str,
        client_id: &str,
        refresh_token_version: u64,
        issued_at: SystemTime,
        access_expires_at: SystemTime,
    ) -> Result<IssuedTokenBundle, TokenError> {
        let access = self.issue_access_token_with_expiry(
            tenant_id,
            session_id,
            account_id,
            client_id,
            issued_at,
            access_expires_at,
        )?;
        let refresh = crate::SecureRefreshTokenGenerator.generate_refresh_token()?;
        let refresh_expires_at = issued_at
            .checked_add(Duration::from_secs(self.config.refresh_token_ttl_secs))
            .ok_or_else(|| TokenError::IssuerRejected("refresh expiry overflow".to_string()))?;
        Ok(IssuedTokenBundle {
            access_token: access.token,
            refresh_token: refresh,
            access_expires_at: access.expires_at,
            refresh_expires_at,
            refresh_token_version,
        })
    }
}

impl OidcMetadataService for JwtService {
    fn jwks_document(&self) -> Result<JwksDocument, ServiceError> {
        Ok(self.jwks.clone())
    }

    fn jwks_etag(&self) -> Option<String> {
        Some(self.jwks_etag.clone())
    }
}

#[derive(Serialize)]
struct JwtHeader<'a> {
    alg: &'static str,
    typ: &'static str,
    kid: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedJwtHeader {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessClaims {
    tenant_id: String,
    iss: String,
    sub: String,
    aud: String,
    exp: u64,
    iat: u64,
    nbf: u64,
    jti: String,
    sid: String,
    client_id: String,
    scope: String,
    token_use: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdClaims {
    tenant_id: String,
    iss: String,
    sub: String,
    aud: String,
    exp: u64,
    iat: u64,
    auth_time: u64,
    nonce: Option<String>,
    token_use: String,
}

fn validate_config(config: &ProductionJwtConfig) -> Result<(), JwtConfigurationError> {
    if !valid_claim_value(&config.issuer, 512) {
        return Err(JwtConfigurationError::InvalidIssuer);
    }
    if !valid_claim_value(&config.audience, 256) {
        return Err(JwtConfigurationError::InvalidAudience);
    }
    if !valid_claim_value(&config.scope, 1024) || normalize_oauth_scope(&config.scope).is_err() {
        return Err(JwtConfigurationError::InvalidScope);
    }
    if config.access_token_ttl_secs == 0
        || config.refresh_token_ttl_secs <= config.access_token_ttl_secs
        || config.clock_skew_secs >= config.access_token_ttl_secs
    {
        return Err(JwtConfigurationError::InvalidTtl);
    }
    Ok(())
}

fn parse_private_key(private_key_der: &[u8]) -> Result<RsaKeyPair, JwtConfigurationError> {
    RsaKeyPair::from_pkcs8(private_key_der)
        .or_else(|_| RsaKeyPair::from_der(private_key_der))
        .map_err(|_| JwtConfigurationError::InvalidPrivateKey)
}

fn validated_public_key(
    key_id: String,
    modulus: String,
    exponent: String,
) -> Result<RsaPublicKey, JwtConfigurationError> {
    let modulus_bytes =
        decode_canonical(&modulus).ok_or(JwtConfigurationError::InvalidPublicKey)?;
    let exponent_bytes =
        decode_canonical(&exponent).ok_or(JwtConfigurationError::InvalidPublicKey)?;
    validate_rsa_components(&modulus_bytes, &exponent_bytes)?;
    let expected_key_id = rsa_thumbprint(&modulus, &exponent);
    if key_id != expected_key_id {
        return Err(JwtConfigurationError::KeyIdMismatch);
    }
    Ok(RsaPublicKey {
        key_id,
        modulus: modulus_bytes,
        exponent: exponent_bytes,
    })
}

fn validate_rsa_components(modulus: &[u8], exponent: &[u8]) -> Result<(), JwtConfigurationError> {
    if modulus.len() < MIN_RSA_MODULUS_BYTES
        || (modulus.len() == MIN_RSA_MODULUS_BYTES && modulus.first() < Some(&0x80))
    {
        return Err(JwtConfigurationError::RsaKeyTooSmall);
    }
    if modulus.len() > MAX_RSA_MODULUS_BYTES
        || modulus.first() == Some(&0)
        || exponent.is_empty()
        || exponent.len() > 5
        || exponent.first() == Some(&0)
        || exponent.last().is_none_or(|last| last & 1 == 0)
        || exponent
            .iter()
            .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte))
            < 3
    {
        return Err(JwtConfigurationError::InvalidPublicKey);
    }
    Ok(())
}

fn rsa_thumbprint(modulus: &str, exponent: &str) -> String {
    let canonical = format!("{{\"e\":\"{exponent}\",\"kty\":\"RSA\",\"n\":\"{modulus}\"}}");
    Base64UrlUnpadded::encode_string(&Sha256::digest(canonical.as_bytes()))
}

fn public_jwk(key: &RsaPublicKey) -> JsonWebKey {
    JsonWebKey {
        key_id: key.key_id.clone(),
        key_type: "RSA".to_string(),
        algorithm: "RS256".to_string(),
        public_key_use: "sig".to_string(),
        curve: None,
        modulus: Some(Base64UrlUnpadded::encode_string(&key.modulus)),
        exponent: Some(Base64UrlUnpadded::encode_string(&key.exponent)),
        x: None,
        y: None,
    }
}

pub(crate) fn ml_dsa_thumbprint(public: &str) -> String {
    let canonical = serde_json::json!({"alg":"ML-DSA-44","kty":"AKP","pub":public});
    // Explicit member order for RFC 7638, independent of serde_json feature unification.
    let canonical = format!(
        r#"{{"alg":"ML-DSA-44","kty":"AKP","pub":{}}}"#,
        canonical["pub"]
    );
    Base64UrlUnpadded::encode_string(&Sha256::digest(canonical.as_bytes()))
}

fn ml_dsa_etag(jwks: &JwksDocument) -> String {
    let mut hash = Sha256::new();
    hash.update(b"embedded-idp-jwks-ml-dsa-44-v1");
    for key in &jwks.keys {
        hash.update(key.key_id.as_bytes());
    }
    format!(
        "\"sha256-{}\"",
        Base64UrlUnpadded::encode_string(&hash.finalize())
    )
}

fn jwks_etag(keys: &[RsaPublicKey]) -> String {
    let canonical = keys
        .iter()
        .map(|key| {
            format!(
                "{{\"alg\":\"RS256\",\"e\":\"{}\",\"kid\":\"{}\",\"kty\":\"RSA\",\"n\":\"{}\",\"use\":\"sig\"}}",
                Base64UrlUnpadded::encode_string(&key.exponent),
                key.key_id,
                Base64UrlUnpadded::encode_string(&key.modulus),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let digest = Base64UrlUnpadded::encode_string(&Sha256::digest(
        format!("{{\"keys\":[{canonical}]}}").as_bytes(),
    ));
    format!("\"sha256-{digest}\"")
}

fn decode_json_part<T: DeserializeOwned>(part: &str) -> Option<T> {
    let bytes = decode_canonical(part)?;
    if bytes.len() > MAX_JWT_PART_BYTES {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

fn decode_canonical(value: &str) -> Option<Vec<u8>> {
    if value.is_empty() || !value.is_ascii() {
        return None;
    }
    let decoded = Base64UrlUnpadded::decode_vec(value).ok()?;
    if Base64UrlUnpadded::encode_string(&decoded) != value {
        return None;
    }
    Some(decoded)
}

fn valid_claim_value(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && !value.chars().any(char::is_control)
        && value.trim() == value
}

fn random_jti() -> Result<String, TokenError> {
    let mut bytes = [0_u8; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| TokenError::IssuerRejected("generate JWT ID failed".to_string()))?;
    Ok(Base64UrlUnpadded::encode_string(&bytes))
}

fn unix_secs(value: SystemTime) -> Result<u64, TokenError> {
    value
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| TokenError::IssuerRejected("time is before Unix epoch".to_string()))
}

fn from_unix_secs(value: u64) -> Option<SystemTime> {
    UNIX_EPOCH.checked_add(Duration::from_secs(value))
}

#[cfg(test)]
mod tests {
    use base64ct::Base64;

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn service() -> JwtService {
        let private_key_der =
            Base64::decode_vec(include_str!("../tests/fixtures/rsa_3072_key_1.pk8.b64").trim())
                .unwrap();
        JwtService::new(
            ProductionJwtConfig {
                issuer: "https://idp.example.test".to_string(),
                audience: "embedded-api".to_string(),
                scope: "openid profile".to_string(),
                access_token_ttl_secs: 300,
                refresh_token_ttl_secs: 86_400,
                clock_skew_secs: 30,
            },
            RsaSigningKeyConfig::from_private_key_der(private_key_der).unwrap(),
            Vec::new(),
        )
        .unwrap()
    }

    fn claims() -> AccessClaims {
        AccessClaims {
            tenant_id: "t1".to_string(),
            iss: "https://idp.example.test".to_string(),
            sub: "account-1".to_string(),
            aud: "embedded-api".to_string(),
            exp: NOW + 300,
            iat: NOW,
            nbf: NOW,
            jti: "jti-1".to_string(),
            sid: "session-1".to_string(),
            client_id: "desktop-app".to_string(),
            scope: "openid profile".to_string(),
            token_use: "access".to_string(),
        }
    }

    fn id_claims() -> IdClaims {
        IdClaims {
            tenant_id: "t1".to_string(),
            iss: "https://idp.example.test".to_string(),
            sub: "account-1".to_string(),
            aud: "desktop-app".to_string(),
            exp: NOW + 300,
            iat: NOW,
            auth_time: NOW - 1,
            nonce: Some("nonce-1".to_string()),
            token_use: "id".to_string(),
        }
    }

    #[test]
    fn rejects_validly_signed_wrong_token_use_and_future_nbf() {
        let service = service();
        let mut wrong_use = claims();
        wrong_use.token_use = "id".to_string();
        let wrong_use = service.sign(&wrong_use).unwrap();
        assert!(service
            .validate_access_token(
                wrong_use.expose_secret(),
                UNIX_EPOCH + Duration::from_secs(NOW),
            )
            .unwrap()
            .is_none());

        let mut future_nbf = claims();
        future_nbf.nbf = NOW + 60;
        let future_nbf = service.sign(&future_nbf).unwrap();
        assert!(service
            .validate_access_token(
                future_nbf.expose_secret(),
                UNIX_EPOCH + Duration::from_secs(NOW),
            )
            .unwrap()
            .is_none());
    }

    #[test]
    fn rejects_unknown_kid_even_when_signature_matches_the_active_key() {
        let service = service();
        let header = serde_json::to_vec(&JwtHeader {
            alg: "RS256",
            typ: "JWT",
            kid: "unknown-key-id",
        })
        .unwrap();
        let claims = serde_json::to_vec(&claims()).unwrap();
        let signing_input = format!(
            "{}.{}",
            Base64UrlUnpadded::encode_string(&header),
            Base64UrlUnpadded::encode_string(&claims),
        );
        let SigningBackend::Rs256(key) = &service.active_key else {
            panic!("expected explicit RSA fixture")
        };
        let mut signature_bytes = vec![0_u8; key.public().modulus_len()];
        key.sign(
            &signature::RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            signing_input.as_bytes(),
            &mut signature_bytes,
        )
        .unwrap();
        let token = format!(
            "{signing_input}.{}",
            Base64UrlUnpadded::encode_string(&signature_bytes)
        );

        assert!(service
            .validate_access_token(&token, UNIX_EPOCH + Duration::from_secs(NOW))
            .unwrap()
            .is_none());
    }

    #[test]
    fn validly_signed_access_and_id_tokens_require_a_valid_tenant_id() {
        let service = service();
        for value in [
            None,
            Some(serde_json::Value::String("".to_string())),
            Some(serde_json::Value::String("bad tenant".to_string())),
            Some(serde_json::Value::Null),
            Some(serde_json::json!(7)),
        ] {
            let mut access = serde_json::to_value(claims()).unwrap();
            let mut id = serde_json::to_value(id_claims()).unwrap();
            if let Some(value) = value {
                access["tenant_id"] = value.clone();
                id["tenant_id"] = value;
            } else {
                access.as_object_mut().unwrap().remove("tenant_id");
                id.as_object_mut().unwrap().remove("tenant_id");
            }
            let access = service.sign(&access).unwrap();
            let id = service.sign(&id).unwrap();
            assert!(service
                .validate_access_token(
                    access.expose_secret(),
                    UNIX_EPOCH + Duration::from_secs(NOW)
                )
                .unwrap()
                .is_none());
            assert!(service
                .validate_id_token(
                    id.expose_secret(),
                    UNIX_EPOCH + Duration::from_secs(NOW),
                    "desktop-app",
                    Some("nonce-1")
                )
                .is_none());
        }
    }
}

/// RS256 OAuth client assertions use a separate claim profile and verifier from
/// the IDP's user access and identity tokens.
#[derive(Clone, Copy)]
pub struct Rs256ClientAssertionVerifier;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientAssertionJwk {
    kty: String,
    kid: String,
    n: String,
    e: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientAssertionHeader {
    alg: String,
    kid: String,
    typ: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum AssertionAudience {
    Single(String),
    Multiple(Vec<String>),
}
#[derive(serde::Deserialize)]
struct ClientAssertionClaims {
    iss: String,
    sub: String,
    aud: AssertionAudience,
    exp: u64,
    iat: u64,
    nbf: Option<u64>,
    jti: String,
}

impl Rs256ClientAssertionVerifier {
    fn public_key(document: &str) -> Option<RsaPublicKey> {
        if document.len() > 4096 {
            return None;
        }
        let jwk: ClientAssertionJwk = serde_json::from_str(document).ok()?;
        if jwk.kty != "RSA"
            || jwk.alg.as_deref().is_some_and(|s| s != "RS256")
            || jwk.usage.as_deref().is_some_and(|s| s != "sig")
            || jwk.kid.is_empty()
            || jwk.kid.len() > 128
            || jwk.kid.chars().any(char::is_control)
        {
            return None;
        }
        let modulus = decode_canonical(&jwk.n)?;
        let exponent = decode_canonical(&jwk.e)?;
        validate_rsa_components(&modulus, &exponent).ok()?;
        Some(RsaPublicKey {
            key_id: jwk.kid,
            modulus,
            exponent,
        })
    }
}

impl embedded_idp_core::access::integration_oauth::ClientAssertionVerifier
    for Rs256ClientAssertionVerifier
{
    fn validate_public_key(&self, document: &str) -> Option<String> {
        Some(Self::public_key(document)?.key_id)
    }

    fn parse(
        &self,
        raw: &embedded_idp_core::SecretString,
        issuer: &str,
        now: u64,
    ) -> Option<embedded_idp_core::access::integration_oauth::ClientAssertion> {
        let token = raw.expose_secret();
        if token.len() > 8192 {
            return None;
        }
        let mut parts = token.split('.');
        let header: ClientAssertionHeader =
            serde_json::from_slice(&decode_canonical(parts.next()?)?).ok()?;
        let claims: ClientAssertionClaims =
            serde_json::from_slice(&decode_canonical(parts.next()?)?).ok()?;
        if parts.next()?.is_empty()
            || parts.next().is_some()
            || header.alg != "RS256"
            || header
                .typ
                .as_deref()
                .is_some_and(|value| !value.eq_ignore_ascii_case("client-authentication+jwt"))
            || header.kid.is_empty()
            || header.kid.len() > 128
            || header.kid.chars().any(char::is_control)
            || claims.iss != claims.sub
            || embedded_idp_core::access::Uuid::parse_str(&claims.sub)
                .map_or(true, |id| id.to_string() != claims.sub)
            || claims.exp <= now
            || claims.exp <= claims.iat
            || claims.exp.saturating_sub(claims.iat) > 120
            || claims.iat > now.saturating_add(5)
            || claims.nbf.is_some_and(|nbf| nbf > now)
            || claims.jti.is_empty()
            || claims.jti.len() > 128
            || claims.jti.chars().any(char::is_control)
        {
            return None;
        }
        let allowed = match claims.aud {
            AssertionAudience::Single(value) => value == issuer,
            AssertionAudience::Multiple(values) => values.as_slice() == [issuer],
        };
        allowed.then_some(
            embedded_idp_core::access::integration_oauth::ClientAssertion {
                client_id: claims.sub,
                key_id: header.kid,
                assertion_id: claims.jti,
                expires_at: claims.exp,
            },
        )
    }

    fn verify(&self, raw: &embedded_idp_core::SecretString, document: &str) -> bool {
        let Some(key) = Self::public_key(document) else {
            return false;
        };
        let Some((input, encoded)) = raw.expose_secret().rsplit_once('.') else {
            return false;
        };
        let Some(signature) = decode_canonical(encoded) else {
            return false;
        };
        ring::signature::RsaPublicKeyComponents {
            n: &key.modulus,
            e: &key.exponent,
        }
        .verify(
            &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            input.as_bytes(),
            &signature,
        )
        .is_ok()
    }
}
