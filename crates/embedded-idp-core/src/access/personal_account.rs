//! Account-scoped identity for users who have not joined a business tenant.
//!
//! Personal sessions are opaque host credentials. They carry no tenant and
//! must never be translated into an access-management context.
use super::{AccessError, AccessPageRequest, RegistrationEmailPolicy, SubjectTenant, TenancyMode};
use crate::{
    service::password::{hash_password, validate_registration_password, verify_password_or_dummy},
    AccountSecurityCrypto, AuthConfig, Clock, ConfigValidationError, IdGenerator,
    PasswordWorkBudget, SecretString, SecurityCryptoContext, SecurityCryptoError, SecurityDigest,
    SecurityDigestPurpose, SecurityEnvelopePurpose, StoreError,
};
use std::time::{Duration, SystemTime};
use uuid::Uuid;

const PERSONAL_ENTRY: &str = "personal";
const VERIFICATION_TTL: Duration = Duration::from_secs(900);
const SESSION_TTL: Duration = Duration::from_secs(28_800);
const MAIL_LEASE: Duration = Duration::from_secs(30);
const MAIL_RETRY: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalActor {
    pub account_id: String,
    pub session_id: String,
    pub entry_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalAccount {
    pub account_id: String,
    pub email: String,
    pub display_name: Option<String>,
    pub email_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalTenantSummary {
    pub subject_tenant: SubjectTenant,
    pub can_set_username: bool,
    pub can_leave: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersonalAccountError {
    InvalidRequest,
    InvalidCredentials,
    InvalidSession,
    VerificationRequired,
    VerificationInvalid,
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct PersonalRegistrationCommand {
    pub email: String,
    pub password: SecretString,
    pub display_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PersonalRegistrationChallenge {
    pub id: Uuid,
    pub account_id: Uuid,
    pub entry_id: String,
    pub digest: SecurityDigest,
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
}

#[derive(Debug, Clone)]
pub struct PersonalEmailOutbox {
    pub id: Uuid,
    pub challenge_id: Uuid,
    pub key_id: String,
    pub payload: Vec<u8>,
    pub created_at: SystemTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonalMailOutcome {
    Accepted,
    Rejected,
    NotStarted,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonalMailPurpose {
    RegistrationVerification,
    EmailReverification,
    PasswordRecovery,
    TenantJoin,
}

impl PersonalMailPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RegistrationVerification => "registration",
            Self::EmailReverification => "email_reverification",
            Self::PasswordRecovery => "password_recovery",
            Self::TenantJoin => "tenant_join",
        }
    }
}

/// Create the keyed digest and encrypted mail payload shared by personal
/// verification, recovery, and join-link flows.
pub fn make_personal_mail_challenge(
    crypto: &dyn AccountSecurityCrypto,
    purpose: PersonalMailPurpose,
    challenge_id: Uuid,
    outbox_id: Uuid,
    email: &str,
) -> Result<(SecurityDigest, crate::SecurityEnvelope), SecurityCryptoError> {
    let code = crypto.random_code()?;
    let digest = crypto.digest(
        SecurityDigestPurpose::RecoveryCode,
        &SecurityCryptoContext {
            reference_id: challenge_id,
            related_id: None,
        },
        code.expose_secret().as_bytes(),
    )?;
    let payload = SecretString::new(format!(
        "personal-mail-v1\n{}\n{}\n{}",
        purpose.as_str(),
        email,
        code.expose_secret()
    ));
    let envelope = crypto.seal(
        SecurityEnvelopePurpose::RecoveryEmail,
        &SecurityCryptoContext {
            reference_id: outbox_id,
            related_id: Some(challenge_id),
        },
        &payload,
    )?;
    Ok((digest, envelope))
}

pub struct PersonalMailClaim {
    pub outbox_id: Uuid,
    pub challenge_id: Uuid,
    pub purpose: PersonalMailPurpose,
    pub lease_token: Uuid,
    pub lease_until: SystemTime,
    pub expires_at: SystemTime,
    pub recipient: SecretString,
    pub code: SecretString,
}

pub struct PersonalMailRecord {
    pub outbox_id: Uuid,
    pub challenge_id: Uuid,
    pub purpose: PersonalMailPurpose,
    pub lease_token: Uuid,
    pub lease_until: SystemTime,
    pub expires_at: SystemTime,
    pub expected_email: String,
    pub tenant_email_domains: Option<Vec<super::EmailDomainRule>>,
    pub envelope: crate::SecurityEnvelope,
    pub code_digest: SecurityDigest,
}

#[derive(Debug, Clone)]
pub struct PersonalCredentialSnapshot {
    pub account_id: Uuid,
    pub email: String,
    pub display_name: Option<String>,
    pub password_hash: SecretString,
    pub account_kind: String,
    pub status: String,
    pub email_verified_at: Option<SystemTime>,
    pub credentials_version: u64,
    pub authentication_frozen: bool,
}

#[derive(Debug, Clone)]
pub struct PersonalSession {
    pub id: Uuid,
    pub account_id: Uuid,
    pub entry_id: String,
    pub token_digest: SecurityDigest,
    pub credentials_version: u64,
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
}

/// Persistence must use account-level rows and transactions. Registration
/// creates a pending personal account with no tenant membership.
pub trait PersonalAccountStore: Send + Sync {
    fn create_personal_account(
        &self,
        account_id: Uuid,
        email: &str,
        password_hash: &str,
        display_name: Option<&str>,
        created_at: SystemTime,
        challenge: &PersonalRegistrationChallenge,
        outbox: &PersonalEmailOutbox,
    ) -> Result<bool, StoreError>;
    fn rotate_personal_challenge(
        &self,
        email: &str,
        entry_id: &str,
        now: SystemTime,
        challenge: &PersonalRegistrationChallenge,
        outbox: &PersonalEmailOutbox,
        resend_after_secs: i64,
    ) -> Result<(), StoreError>;
    fn start_email_reverification(
        &self,
        snapshot: &PersonalCredentialSnapshot,
        challenge: &PersonalRegistrationChallenge,
        outbox: &PersonalEmailOutbox,
        resend_after_secs: i64,
    ) -> Result<(), StoreError>;
    fn verify_personal_challenge(
        &self,
        email: &str,
        entry_id: &str,
        challenge_id: Uuid,
        code: &str,
        now: SystemTime,
        max_attempts: u32,
        crypto: &dyn AccountSecurityCrypto,
    ) -> Result<Option<PersonalAccount>, StoreError>;
    fn personal_credential(
        &self,
        email: &str,
    ) -> Result<Option<PersonalCredentialSnapshot>, StoreError>;
    fn create_personal_session(&self, session: &PersonalSession) -> Result<(), StoreError>;
    fn revoke_personal_session(
        &self,
        entry_id: &str,
        session_id: Uuid,
        now: SystemTime,
    ) -> Result<(), StoreError>;
    fn personal_session_digest(
        &self,
        entry_id: &str,
        session_id: Uuid,
        now: SystemTime,
    ) -> Result<Option<SecurityDigest>, StoreError>;
    fn personal_session(
        &self,
        entry_id: &str,
        session_id: Uuid,
        now: SystemTime,
    ) -> Result<Option<(PersonalActor, PersonalAccount)>, StoreError>;
    fn list_personal_tenants(
        &self,
        actor: &PersonalActor,
        page: &AccessPageRequest,
        now: SystemTime,
    ) -> Result<Vec<PersonalTenantSummary>, StoreError>;
    fn claim_personal_email(
        &self,
        lease_token: Uuid,
        now: SystemTime,
        lease_until: SystemTime,
    ) -> Result<Option<PersonalMailRecord>, StoreError>;
    fn finish_personal_email(
        &self,
        outbox_id: Uuid,
        lease_token: Uuid,
        outcome: PersonalMailOutcome,
        now: SystemTime,
        retry_at: SystemTime,
    ) -> Result<bool, StoreError>;
}

pub trait PersonalEmailOutboxService: Send + Sync {
    fn claim(&self) -> Result<Option<PersonalMailClaim>, PersonalAccountError>;
    fn finish(
        &self,
        claim: PersonalMailClaim,
        outcome: PersonalMailOutcome,
    ) -> Result<bool, PersonalAccountError>;
}

pub trait PersonalAccountService: Send + Sync {
    fn register(&self, command: PersonalRegistrationCommand) -> Result<(), PersonalAccountError>;
    fn resend_verification(&self, email: &str) -> Result<(), PersonalAccountError>;
    fn verify_email(
        &self,
        email: &str,
        challenge_id: Uuid,
        code: &str,
    ) -> Result<PersonalAccount, PersonalAccountError>;
    fn login(
        &self,
        email: &str,
        password: SecretString,
    ) -> Result<SecretString, PersonalAccountError>;
    fn logout(&self, cookie: &SecretString) -> Result<(), PersonalAccountError>;
    fn authenticate(
        &self,
        cookie: &SecretString,
    ) -> Result<(PersonalActor, PersonalAccount), PersonalAccountError>;
    fn list_tenants(
        &self,
        actor: &PersonalActor,
        page: AccessPageRequest,
    ) -> Result<Vec<PersonalTenantSummary>, PersonalAccountError>;
}

pub struct CorePersonalAccountService<S, C, K, I> {
    mode: TenancyMode,
    entry_id: String,
    store: S,
    clock: C,
    crypto: K,
    ids: I,
    config: AuthConfig,
    password_work: PasswordWorkBudget,
    registration_email_policy: RegistrationEmailPolicy,
}

impl<S, C, K, I> CorePersonalAccountService<S, C, K, I> {
    pub fn new(
        mode: TenancyMode,
        store: S,
        clock: C,
        crypto: K,
        ids: I,
        config: AuthConfig,
    ) -> Result<Self, ConfigValidationError> {
        config.validate()?;
        Ok(Self {
            mode,
            entry_id: PERSONAL_ENTRY.into(),
            store,
            clock,
            crypto,
            ids,
            config,
            password_work: PasswordWorkBudget::default(),
            registration_email_policy: RegistrationEmailPolicy::default(),
        })
    }

    pub fn with_entry_id(mut self, entry_id: impl Into<String>) -> Result<Self, AccessError> {
        let entry_id = entry_id.into();
        super::query::validate_id(&entry_id, 128, "personal_entry_id")?;
        self.entry_id = entry_id;
        Ok(self)
    }

    pub fn with_password_work_budget(mut self, budget: PasswordWorkBudget) -> Self {
        self.password_work = budget;
        self
    }

    pub fn with_registration_email_policy(
        mut self,
        policy: RegistrationEmailPolicy,
    ) -> Result<Self, AccessError> {
        policy
            .validate()
            .map_err(|_| AccessError::InvalidInput("registration_email_policy"))?;
        self.registration_email_policy = policy;
        Ok(self)
    }
}

impl<S, C, K, I> CorePersonalAccountService<S, C, K, I>
where
    S: PersonalAccountStore,
    C: Clock + Send + Sync,
    K: AccountSecurityCrypto,
    I: IdGenerator + Send + Sync,
{
    fn make_challenge(
        &self,
        account_id: Uuid,
        email: &str,
        now: SystemTime,
        purpose: PersonalMailPurpose,
    ) -> Result<(PersonalRegistrationChallenge, PersonalEmailOutbox), PersonalAccountError> {
        let id = self.uuid("personal_challenge")?;
        let outbox_id = self.uuid("personal_email")?;
        let expires_at = now
            .checked_add(VERIFICATION_TTL)
            .ok_or(PersonalAccountError::Unavailable)?;
        let (digest, envelope) =
            make_personal_mail_challenge(&self.crypto, purpose, id, outbox_id, email)
                .map_err(map_crypto)?;
        Ok((
            PersonalRegistrationChallenge {
                id,
                account_id,
                entry_id: self.entry_id.clone(),
                digest,
                created_at: now,
                expires_at,
            },
            PersonalEmailOutbox {
                id: outbox_id,
                challenge_id: id,
                key_id: envelope.key_id,
                payload: envelope.ciphertext,
                created_at: now,
            },
        ))
    }

    fn uuid(&self, purpose: &str) -> Result<Uuid, PersonalAccountError> {
        Uuid::parse_str(&self.ids.next_id(purpose)).map_err(|_| PersonalAccountError::Unavailable)
    }

    fn token_digest(
        &self,
        session_id: Uuid,
        token: &SecretString,
    ) -> Result<SecurityDigest, PersonalAccountError> {
        self.crypto
            .digest(
                SecurityDigestPurpose::PersonalSession,
                &SecurityCryptoContext {
                    reference_id: session_id,
                    related_id: None,
                },
                token.expose_secret().as_bytes(),
            )
            .map_err(map_crypto)
    }
}

impl<S, C, K, I> PersonalAccountService for CorePersonalAccountService<S, C, K, I>
where
    S: PersonalAccountStore,
    C: Clock + Send + Sync,
    K: AccountSecurityCrypto,
    I: IdGenerator + Send + Sync,
{
    fn register(&self, command: PersonalRegistrationCommand) -> Result<(), PersonalAccountError> {
        if self.mode != TenancyMode::Enabled || !self.config.allow_local_registration {
            return Err(PersonalAccountError::Unavailable);
        }
        if !crate::service::contracts::is_valid_email(&command.email) {
            return Err(PersonalAccountError::InvalidRequest);
        }
        validate_registration_password(&self.config, command.password.expose_secret())
            .map_err(|_| PersonalAccountError::InvalidRequest)?;
        let _permit = self
            .password_work
            .try_registration()
            .map_err(|_| PersonalAccountError::Unavailable)?;
        let password_hash = hash_password(command.password.expose_secret())
            .map_err(|_| PersonalAccountError::Unavailable)?;
        let account_id = self
            .uuid("account")
            .map_err(|_| PersonalAccountError::Unavailable)?;
        let now = self.clock.now();
        let (challenge, outbox) = self.make_challenge(
            account_id,
            &command.email,
            now,
            PersonalMailPurpose::RegistrationVerification,
        )?;
        self.store
            .create_personal_account(
                account_id,
                &command.email,
                &password_hash,
                command.display_name.as_deref(),
                now,
                &challenge,
                &outbox,
            )
            .map_err(map_store)?;
        Ok(())
    }

    fn resend_verification(&self, email: &str) -> Result<(), PersonalAccountError> {
        if !crate::service::contracts::is_valid_email(email) {
            return Err(PersonalAccountError::InvalidRequest);
        }
        let now = self.clock.now();
        // The store resolves and locks the pending account by email.
        let (challenge, outbox) = self.make_challenge(
            Uuid::nil(),
            email,
            now,
            PersonalMailPurpose::RegistrationVerification,
        )?;
        self.store
            .rotate_personal_challenge(
                email,
                &self.entry_id,
                now,
                &challenge,
                &outbox,
                self.registration_email_policy.product_email_send_gap_secs,
            )
            .map_err(map_store)?;
        Ok(())
    }

    fn verify_email(
        &self,
        email: &str,
        challenge_id: Uuid,
        code: &str,
    ) -> Result<PersonalAccount, PersonalAccountError> {
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PersonalAccountError::VerificationInvalid);
        }
        // Store returns the actual account ID only if digest, purpose, entry and
        // expiry match; the challenge digest is never exposed through HTTP.
        let candidate = self
            .store
            .verify_personal_challenge(
                email,
                &self.entry_id,
                challenge_id,
                code,
                self.clock.now(),
                self.registration_email_policy.context_wrong_limit,
                &self.crypto,
            )
            .map_err(map_store)?;
        candidate.ok_or(PersonalAccountError::VerificationInvalid)
    }

    fn login(
        &self,
        email: &str,
        password: SecretString,
    ) -> Result<SecretString, PersonalAccountError> {
        let snapshot = self.store.personal_credential(email).map_err(map_store)?;
        let hash = snapshot.as_ref().map(|s| s.password_hash.expose_secret());
        let matches =
            verify_password_or_dummy(hash, password.expose_secret()).map_err(map_store)?;
        let Some(snapshot) = snapshot else {
            return Err(PersonalAccountError::InvalidCredentials);
        };
        if !matches
            || snapshot.account_kind != "personal"
            || snapshot.status != "active"
            || snapshot.authentication_frozen
        {
            return Err(PersonalAccountError::InvalidCredentials);
        }
        if snapshot.email_verified_at.is_none() {
            let (challenge, outbox) = self.make_challenge(
                snapshot.account_id,
                &snapshot.email,
                self.clock.now(),
                PersonalMailPurpose::EmailReverification,
            )?;
            self.store
                .start_email_reverification(
                    &snapshot,
                    &challenge,
                    &outbox,
                    self.registration_email_policy.product_email_send_gap_secs,
                )
                .map_err(map_store)?;
            return Err(PersonalAccountError::VerificationRequired);
        }
        let session_id = self.uuid("personal_session")?;
        let token = self.crypto.random_token().map_err(map_crypto)?;
        let token_digest = self.token_digest(session_id, &token)?;
        let now = self.clock.now();
        let expires_at = now
            .checked_add(SESSION_TTL)
            .ok_or(PersonalAccountError::Unavailable)?;
        self.store
            .create_personal_session(&PersonalSession {
                id: session_id,
                account_id: snapshot.account_id,
                entry_id: self.entry_id.clone(),
                token_digest,
                credentials_version: snapshot.credentials_version,
                created_at: now,
                expires_at,
            })
            .map_err(map_store)?;
        Ok(SecretString::new(format!(
            "{session_id}.{}",
            token.expose_secret()
        )))
    }

    fn logout(&self, cookie: &SecretString) -> Result<(), PersonalAccountError> {
        let (session_id, token) = parse_token(cookie)?;
        let Some(stored) = self
            .store
            .personal_session_digest(&self.entry_id, session_id, self.clock.now())
            .map_err(map_store)?
        else {
            return Err(PersonalAccountError::InvalidSession);
        };
        let verified = self
            .crypto
            .verify_digest(
                SecurityDigestPurpose::PersonalSession,
                &SecurityCryptoContext {
                    reference_id: session_id,
                    related_id: None,
                },
                token.as_bytes(),
                &stored,
            )
            .map_err(map_crypto)?;
        if !verified {
            return Err(PersonalAccountError::InvalidSession);
        }
        self.store
            .revoke_personal_session(&self.entry_id, session_id, self.clock.now())
            .map_err(map_store)
    }

    fn authenticate(
        &self,
        cookie: &SecretString,
    ) -> Result<(PersonalActor, PersonalAccount), PersonalAccountError> {
        let (session_id, token) = parse_token(cookie)?;
        let Some(stored) = self
            .store
            .personal_session_digest(&self.entry_id, session_id, self.clock.now())
            .map_err(map_store)?
        else {
            return Err(PersonalAccountError::InvalidSession);
        };
        let verified = self
            .crypto
            .verify_digest(
                SecurityDigestPurpose::PersonalSession,
                &SecurityCryptoContext {
                    reference_id: session_id,
                    related_id: None,
                },
                token.as_bytes(),
                &stored,
            )
            .map_err(map_crypto)?;
        if !verified {
            return Err(PersonalAccountError::InvalidSession);
        }
        let candidate = self
            .store
            .personal_session(&self.entry_id, session_id, self.clock.now())
            .map_err(map_store)?;
        candidate.ok_or(PersonalAccountError::InvalidSession)
    }

    fn list_tenants(
        &self,
        actor: &PersonalActor,
        page: AccessPageRequest,
    ) -> Result<Vec<PersonalTenantSummary>, PersonalAccountError> {
        page.validate(&super::AccessListScope::SubjectTenants {
            subject_id: actor.account_id.clone(),
        })
        .map_err(|_| PersonalAccountError::InvalidRequest)?;
        let rows = self
            .store
            .list_personal_tenants(actor, &page, self.clock.now())
            .map_err(map_store)?;
        if rows.iter().any(|row| {
            let membership = &row.subject_tenant.membership;
            row.subject_tenant.tenant.id == super::SYSTEM_TENANT_ID
                || membership.subject_id != actor.account_id
                || membership.tenant_id != row.subject_tenant.tenant.id
                || membership.status != super::MembershipStatus::Active
        }) {
            return Err(PersonalAccountError::Unavailable);
        }
        Ok(rows)
    }
}

pub struct CorePersonalEmailOutboxService<S, C, K, I> {
    store: S,
    clock: C,
    crypto: K,
    ids: I,
}

impl<S, C, K, I> CorePersonalEmailOutboxService<S, C, K, I> {
    pub fn new(store: S, clock: C, crypto: K, ids: I) -> Self {
        Self {
            store,
            clock,
            crypto,
            ids,
        }
    }
}

impl<S, C, K, I> PersonalEmailOutboxService for CorePersonalEmailOutboxService<S, C, K, I>
where
    S: PersonalAccountStore,
    C: Clock + Send + Sync,
    K: AccountSecurityCrypto,
    I: IdGenerator + Send + Sync,
{
    fn claim(&self) -> Result<Option<PersonalMailClaim>, PersonalAccountError> {
        let now = self.clock.now();
        let lease_until = now
            .checked_add(MAIL_LEASE)
            .ok_or(PersonalAccountError::Unavailable)?;
        let lease_token = Uuid::parse_str(&self.ids.next_id("personal_mail_lease"))
            .map_err(|_| PersonalAccountError::Unavailable)?;
        let Some(record) = self
            .store
            .claim_personal_email(lease_token, now, lease_until)
            .map_err(map_store)?
        else {
            return Ok(None);
        };
        if record.expires_at <= now || record.lease_until <= now {
            let _ = self.store.finish_personal_email(
                record.outbox_id,
                record.lease_token,
                PersonalMailOutcome::Rejected,
                now,
                now,
            );
            return Ok(None);
        }
        let context = SecurityCryptoContext {
            reference_id: record.outbox_id,
            related_id: Some(record.challenge_id),
        };
        let plaintext = self
            .crypto
            .open(
                SecurityEnvelopePurpose::RecoveryEmail,
                &context,
                &record.envelope,
            )
            .map_err(map_crypto)?;
        let mut lines = plaintext.expose_secret().split('\n');
        let parsed = match (
            lines.next(),
            lines.next(),
            lines.next(),
            lines.next(),
            lines.next(),
        ) {
            (Some("personal-mail-v1"), Some(purpose), Some(email), Some(code), None)
                if crate::service::contracts::is_valid_email(email)
                    && code.len() == 6
                    && code.bytes().all(|b| b.is_ascii_digit()) =>
            {
                Some((purpose, email, code))
            }
            _ => None,
        };
        let Some((purpose, email, code)) = parsed else {
            let _ = self.store.finish_personal_email(
                record.outbox_id,
                record.lease_token,
                PersonalMailOutcome::Rejected,
                now,
                now,
            );
            return Ok(None);
        };
        if purpose != record.purpose.as_str() {
            let _ = self.store.finish_personal_email(
                record.outbox_id,
                record.lease_token,
                PersonalMailOutcome::Rejected,
                now,
                now,
            );
            return Ok(None);
        }
        if email != record.expected_email {
            let _ = self.store.finish_personal_email(
                record.outbox_id,
                record.lease_token,
                PersonalMailOutcome::Rejected,
                now,
                now,
            );
            return Ok(None);
        }
        if record.purpose == PersonalMailPurpose::TenantJoin {
            let permitted = record
                .tenant_email_domains
                .as_ref()
                .is_some_and(|email_domains| {
                    super::TenantRegistrationPolicy {
                        member_self_service: None,
                        allow_registration: true,
                        join_link: true,
                        fixed_signup_entries: Vec::new(),
                        email_proof: super::JoinEmailProof::FreshChallenge,
                        email_domains: email_domains.clone(),
                        username_mode: super::UsernameMode::Off,
                    }
                    .permits_email(email)
                });
            if !permitted {
                let _ = self.store.finish_personal_email(
                    record.outbox_id,
                    record.lease_token,
                    PersonalMailOutcome::Rejected,
                    now,
                    now,
                );
                return Ok(None);
            }
        }
        let valid = self
            .crypto
            .verify_digest(
                SecurityDigestPurpose::RecoveryCode,
                &SecurityCryptoContext {
                    reference_id: record.challenge_id,
                    related_id: None,
                },
                code.as_bytes(),
                &record.code_digest,
            )
            .map_err(map_crypto)?;
        if !valid {
            let _ = self.store.finish_personal_email(
                record.outbox_id,
                record.lease_token,
                PersonalMailOutcome::Rejected,
                now,
                now,
            );
            return Ok(None);
        }
        Ok(Some(PersonalMailClaim {
            outbox_id: record.outbox_id,
            challenge_id: record.challenge_id,
            purpose: record.purpose,
            lease_token: record.lease_token,
            lease_until: record.lease_until,
            expires_at: record.expires_at,
            recipient: SecretString::new(email),
            code: SecretString::new(code),
        }))
    }

    fn finish(
        &self,
        claim: PersonalMailClaim,
        outcome: PersonalMailOutcome,
    ) -> Result<bool, PersonalAccountError> {
        let now = self.clock.now();
        let retry_at = now
            .checked_add(MAIL_RETRY)
            .ok_or(PersonalAccountError::Unavailable)?;
        self.store
            .finish_personal_email(claim.outbox_id, claim.lease_token, outcome, now, retry_at)
            .map_err(map_store)
    }
}

fn parse_token(cookie: &SecretString) -> Result<(Uuid, &str), PersonalAccountError> {
    let token = cookie.expose_secret();
    let Some((id, secret)) = token.split_once('.') else {
        return Err(PersonalAccountError::InvalidSession);
    };
    let session_id = Uuid::parse_str(id).map_err(|_| PersonalAccountError::InvalidSession)?;
    if session_id.to_string() != id
        || secret.len() != 43
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(PersonalAccountError::InvalidSession);
    }
    Ok((session_id, secret))
}

fn map_crypto(error: SecurityCryptoError) -> PersonalAccountError {
    match error {
        SecurityCryptoError::InvalidInput => PersonalAccountError::InvalidRequest,
        SecurityCryptoError::UnknownKey
        | SecurityCryptoError::InvalidCiphertext
        | SecurityCryptoError::Unavailable => PersonalAccountError::Unavailable,
    }
}

fn map_store(error: StoreError) -> PersonalAccountError {
    match error {
        StoreError::Conflict(_) | StoreError::NotFound(_) => {
            PersonalAccountError::InvalidCredentials
        }
        _ => PersonalAccountError::Unavailable,
    }
}
