use super::{AccessAdminContext, MembershipStatus, PersonalActor};
use crate::{
    AccountSecurityCrypto, Clock, IdGenerator, SecretString, SecurityCryptoContext, SecurityDigest,
    SecurityDigestPurpose, StoreError,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, SystemTime},
};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinError {
    Unauthorized,
    Forbidden,
    NotFound,
    Invalid(&'static str),
    RateLimited,
    Conflict(&'static str),
    Unavailable,
}
impl From<StoreError> for JoinError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Conflict(f) => Self::Conflict(f),
            StoreError::NotFound(_) => Self::NotFound,
            StoreError::Backend(_) => Self::Unavailable,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsernameMode {
    Off,
    Optional,
    Required,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinEmailProof {
    VerifiedAccount,
    FreshChallenge,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailDomainRule {
    pub domain: String,
    pub include_subdomains: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantRegistrationPolicy {
    /// A missing value in an update preserves the existing discovery policy.
    pub member_self_service: Option<bool>,
    pub allow_registration: bool,
    pub join_link: bool,
    pub fixed_signup_entries: Vec<String>,
    pub email_proof: JoinEmailProof,
    pub email_domains: Vec<EmailDomainRule>,
    pub username_mode: UsernameMode,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixedSignupForm {
    pub tenant_name: String,
    pub username_mode: UsernameMode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationSettings {
    pub tenant_id: String,
    /// Version for optimistic concurrency on the whole settings form.
    pub version: u64,
    /// Version bound to a signup or invitation in progress.
    pub admission_version: u64,
    pub allowed_fixed_entries: Vec<String>,
    pub policy: TenantRegistrationPolicy,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinPreview {
    pub intent_id: Uuid,
    pub expires_at: SystemTime,
    pub policy_version: u64,
    pub tenant_display_name: String,
    pub username_mode: UsernameMode,
    pub email_proof: JoinEmailProof,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinConfirmation {
    pub tenant_id: String,
    pub created: bool,
}
#[derive(Debug)]
pub struct IssuedJoinLink {
    pub generation: u64,
    pub expires_at: SystemTime,
    pub link: Option<SecretString>,
}

pub fn normalize_registration_domain(raw: &str) -> Result<String, JoinError> {
    let bad = || JoinError::Invalid("email_domain");
    if raw.is_empty()
        || raw.trim() != raw
        || raw.ends_with('.')
        || raw.contains(['*', '/', '\\', '%', '@', ':', '#', '?'])
    {
        return Err(bad());
    }
    let url::Host::Domain(domain) = url::Host::parse(raw).map_err(|_| bad())? else {
        return Err(bad());
    };
    let valid = domain.len() <= 253
        && domain.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !valid || psl::domain_str(&domain).is_none() {
        return Err(bad());
    }
    Ok(domain)
}
pub fn normalized_tenant_username(input: &str) -> Result<String, JoinError> {
    let v = input.to_ascii_lowercase();
    if !(3..=32).contains(&v.len())
        || !v.as_bytes()[0].is_ascii_alphanumeric()
        || !v.as_bytes()[v.len() - 1].is_ascii_alphanumeric()
        || !v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || [
            "admin",
            "administrator",
            "root",
            "system",
            "support",
            "security",
            "postmaster",
            "idp",
        ]
        .contains(&v.as_str())
    {
        return Err(JoinError::Invalid("username"));
    }
    Ok(v)
}
impl TenantRegistrationPolicy {
    pub fn normalize(&mut self, allowed: &[String]) -> Result<(), JoinError> {
        if self.email_domains.len() > 64 || self.fixed_signup_entries.len() > 32 {
            return Err(JoinError::Invalid("registration_policy"));
        }
        let mut seen = BTreeSet::new();
        for rule in &mut self.email_domains {
            rule.domain = normalize_registration_domain(&rule.domain)?;
            if !seen.insert(rule.domain.clone()) {
                return Err(JoinError::Invalid("duplicate_domain"));
            }
        }
        self.email_domains.sort_by(|a, b| a.domain.cmp(&b.domain));
        self.fixed_signup_entries.sort();
        if self.fixed_signup_entries.windows(2).any(|v| v[0] == v[1])
            || self
                .fixed_signup_entries
                .iter()
                .any(|v| !allowed.contains(v))
        {
            return Err(JoinError::Invalid("fixed_signup_entries"));
        }
        Ok(())
    }
    pub fn permits_email(&self, email: &str) -> bool {
        if self.email_domains.is_empty() {
            return true;
        }
        let Some((_, domain)) = email.rsplit_once('@') else {
            return false;
        };
        let Ok(domain) = normalize_registration_domain(domain) else {
            return false;
        };
        self.email_domains.iter().any(|rule| {
            domain == rule.domain
                || rule.include_subdomains
                    && domain
                        .strip_suffix(&rule.domain)
                        .is_some_and(|prefix| prefix.ends_with('.'))
        })
    }
    pub fn username(&self, input: Option<&str>) -> Result<Option<String>, JoinError> {
        match (self.username_mode, input) {
            (UsernameMode::Required, None) => Err(JoinError::Invalid("username_required")),
            (UsernameMode::Off, Some(_)) => Err(JoinError::Invalid("username_disabled")),
            (_, Some(v)) => normalized_tenant_username(v).map(Some),
            (_, None) => Ok(None),
        }
    }
}
pub trait TenantJoinService: Send + Sync {
    fn set_username(
        &self,
        actor: PersonalActor,
        tenant: String,
        username: String,
    ) -> Result<(), JoinError>;
    fn preview(&self, actor: PersonalActor, link: SecretString) -> Result<JoinPreview, JoinError>;
    fn start_challenge(
        &self,
        actor: PersonalActor,
        intent: Uuid,
        request: Uuid,
    ) -> Result<(), JoinError>;
    fn verify_challenge(
        &self,
        actor: PersonalActor,
        intent: Uuid,
        request: Uuid,
        code: SecretString,
    ) -> Result<(), JoinError>;
    fn confirm(
        &self,
        actor: PersonalActor,
        intent: Uuid,
        request: Uuid,
        username: Option<String>,
    ) -> Result<JoinConfirmation, JoinError>;
}
#[derive(Default)]
pub struct RegistrationPolicyPatch {
    pub member_self_service: Option<bool>,
    pub allow_registration: Option<bool>,
    pub channels: Option<(bool, Vec<String>)>,
    pub email_proof: Option<JoinEmailProof>,
    pub email_domains: Option<Vec<EmailDomainRule>>,
    pub username_mode: Option<UsernameMode>,
}

impl RegistrationPolicyPatch {
    pub fn is_empty(&self) -> bool {
        self.member_self_service.is_none()
            && self.allow_registration.is_none()
            && self.channels.is_none()
            && self.email_proof.is_none()
            && self.email_domains.is_none()
            && self.username_mode.is_none()
    }
}
pub trait TenantRegistrationPolicyAdmin: Send + Sync {
    fn settings(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
    ) -> Result<RegistrationSettings, JoinError>;
    fn update_settings(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        expected_version: u64,
        policy: TenantRegistrationPolicy,
    ) -> Result<RegistrationSettings, JoinError>;
    fn patch_settings(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        expected_version: u64,
        patch: RegistrationPolicyPatch,
    ) -> Result<RegistrationSettings, JoinError>;
    fn rotate_link(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        expected_version: u64,
        request: Uuid,
    ) -> Result<IssuedJoinLink, JoinError>;
}

pub enum JoinLocator {
    Link([u8; 32]),
    Intent(Uuid),
}
pub struct JoinContext {
    pub settings: RegistrationSettings,
    pub tenant_name: String,
    pub account_id: Uuid,
    pub session_id: Uuid,
    pub entry_id: String,
    pub email: String,
    pub generation: i64,
    pub tenant_active: bool,
    pub open: bool,
    pub session_expires: SystemTime,
    pub link_expires: SystemTime,
    pub membership: Option<MembershipStatus>,
    pub voluntary_leave: bool,
    pub intent: Option<JoinIntent>,
}
pub struct JoinIntent {
    pub id: Uuid,
    pub email: String,
    pub policy_version: u64,
    pub expires: SystemTime,
    pub consumed: bool,
    pub proved: bool,
    pub last_sent: Option<SystemTime>,
    pub challenge: Option<(Uuid, SecurityDigest, i32)>,
}
pub struct JoinMail {
    pub challenge_id: Uuid,
    pub outbox_id: Uuid,
    pub digest: SecurityDigest,
    pub envelope: crate::SecurityEnvelope,
}
#[derive(Clone)]
pub struct JoinReceipt {
    pub intent: Uuid,
    pub parameter_digest: SecurityDigest,
    pub result: bool,
}

pub trait JoinTransaction {
    fn member_username_policy(
        &mut self,
        actor: &PersonalActor,
        tenant: &str,
        now: SystemTime,
    ) -> Result<UsernameMode, JoinError>;
    fn set_member_username(
        &mut self,
        actor: &PersonalActor,
        tenant: &str,
        alias: &str,
        event: Uuid,
        now: SystemTime,
    ) -> Result<(), JoinError>;
    fn context(
        &mut self,
        actor: &PersonalActor,
        locator: JoinLocator,
        now: SystemTime,
    ) -> Result<Option<JoinContext>, JoinError>;
    fn insert_intent(
        &mut self,
        ctx: &JoinContext,
        id: Uuid,
        expires: SystemTime,
    ) -> Result<(), JoinError>;
    fn receipt(
        &mut self,
        actor: Uuid,
        operation: &str,
        request: Uuid,
    ) -> Result<Option<JoinReceipt>, JoinError>;
    fn record(
        &mut self,
        actor: Uuid,
        operation: &str,
        request: Uuid,
        receipt: &JoinReceipt,
    ) -> Result<(), JoinError>;
    fn send_challenge(
        &mut self,
        ctx: &JoinContext,
        mail: &JoinMail,
        now: SystemTime,
    ) -> Result<(), JoinError>;
    fn record_verification(
        &mut self,
        intent: Uuid,
        challenge: Uuid,
        correct: bool,
        now: SystemTime,
    ) -> Result<(), JoinError>;
    fn accept(
        &mut self,
        ctx: &JoinContext,
        username: Option<&str>,
        now: SystemTime,
    ) -> Result<(), JoinError>;
}
pub trait JoinStore: Send + Sync {
    type Tx<'a>: JoinTransaction
    where
        Self: 'a;
    fn join_transaction<R>(
        &self,
        f: impl FnOnce(&mut Self::Tx<'_>) -> Result<R, JoinError>,
    ) -> Result<R, JoinError>;
}
pub struct CoreTenantJoinService<S, C, I> {
    store: S,
    crypto: Arc<dyn AccountSecurityCrypto>,
    clock: C,
    ids: I,
}
impl<S, C, I> CoreTenantJoinService<S, C, I> {
    pub fn new(store: S, crypto: Arc<dyn AccountSecurityCrypto>, clock: C, ids: I) -> Self {
        Self {
            store,
            crypto,
            clock,
            ids,
        }
    }
}
pub fn join_link_digest(link: &SecretString) -> [u8; 32] {
    Sha256::digest(link.expose_secret().as_bytes()).into()
}
fn admissible(c: &JoinContext, now: SystemTime) -> Result<(), JoinError> {
    if !c.open
        || !c.settings.policy.allow_registration
        || !c.settings.policy.join_link
        || c.link_expires <= now
    {
        return Err(JoinError::NotFound);
    }
    if c.membership == Some(MembershipStatus::Suspended)
        || c.membership == Some(MembershipStatus::Removed) && !c.voluntary_leave
    {
        return Err(JoinError::NotFound);
    }
    if c.membership != Some(MembershipStatus::Active) && !c.settings.policy.permits_email(&c.email)
    {
        return Err(JoinError::NotFound);
    }
    Ok(())
}
impl<S: JoinStore, C: Clock, I: IdGenerator> CoreTenantJoinService<S, C, I> {
    fn uuid(&self, kind: &str) -> Result<Uuid, JoinError> {
        Uuid::parse_str(&self.ids.next_id(kind)).map_err(|_| JoinError::Unavailable)
    }
    fn command<R>(
        &self,
        actor: PersonalActor,
        intent: Uuid,
        req: Uuid,
        operation: &str,
        param: &[u8],
        run: impl FnOnce(
            &mut S::Tx<'_>,
            &JoinContext,
            &JoinIntent,
            Option<bool>,
            SystemTime,
        ) -> Result<(R, bool), JoinError>,
    ) -> Result<R, JoinError> {
        if intent.is_nil() || req.is_nil() {
            return Err(JoinError::Invalid("request_id"));
        }
        self.store.join_transaction(|tx| {
            let c = tx
                .context(&actor, JoinLocator::Intent(intent), self.clock.now())?
                .ok_or(JoinError::NotFound)?;
            let now = self.clock.now();
            if c.session_expires <= now {
                return Err(JoinError::Unauthorized);
            }
            let i = c.intent.as_ref().ok_or(JoinError::NotFound)?;
            let key = SecurityCryptoContext {
                reference_id: req,
                related_id: Some(intent),
            };
            let prior = tx.receipt(c.account_id, operation, req)?;
            if let Some(r) = &prior {
                if r.intent != intent
                    || !self
                        .crypto
                        .verify_digest(
                            SecurityDigestPurpose::Command,
                            &key,
                            param,
                            &r.parameter_digest,
                        )
                        .map_err(|_| JoinError::Unavailable)?
                {
                    return Err(JoinError::Conflict("request_conflict"));
                }
            }
            if operation == "confirm" && prior.is_some() {
                if !c.tenant_active || c.membership != Some(MembershipStatus::Active) {
                    return Err(JoinError::NotFound);
                }
                // A closed link may still have a committed receipt for a current member.
            } else {
                admissible(&c, now)?;
                if i.email != c.email
                    || i.policy_version != c.settings.admission_version
                    || i.expires <= now
                {
                    return Err(JoinError::Conflict("intent_changed_or_expired"));
                }
                if i.consumed
                    && prior.is_none()
                    && !(operation == "confirm" && c.membership == Some(MembershipStatus::Active))
                {
                    return Err(JoinError::Conflict("intent_consumed"));
                }
            }
            let (result, value) = run(tx, &c, i, prior.as_ref().map(|r| r.result), now)?;
            if prior.is_none() {
                let digest = self
                    .crypto
                    .digest(SecurityDigestPurpose::Command, &key, param)
                    .map_err(|_| JoinError::Unavailable)?;
                tx.record(
                    c.account_id,
                    operation,
                    req,
                    &JoinReceipt {
                        intent,
                        parameter_digest: digest,
                        result: value,
                    },
                )?;
            }
            Ok(result)
        })
    }
}
impl<S: JoinStore, C: Clock + Send + Sync, I: IdGenerator + Send + Sync> TenantJoinService
    for CoreTenantJoinService<S, C, I>
{
    fn set_username(
        &self,
        actor: PersonalActor,
        tenant: String,
        username: String,
    ) -> Result<(), JoinError> {
        self.store.join_transaction(|tx| {
            let mode = tx.member_username_policy(&actor, &tenant, self.clock.now())?;
            if mode == UsernameMode::Off {
                return Err(JoinError::Conflict("username_disabled"));
            }
            let alias = normalized_tenant_username(&username)?;
            tx.set_member_username(
                &actor,
                &tenant,
                &alias,
                self.uuid("member_alias_audit")?,
                self.clock.now(),
            )
        })
    }
    fn preview(&self, actor: PersonalActor, link: SecretString) -> Result<JoinPreview, JoinError> {
        if link.expose_secret().len() != 43 {
            return Err(JoinError::NotFound);
        }
        self.store.join_transaction(|tx| {
            let c = tx
                .context(
                    &actor,
                    JoinLocator::Link(join_link_digest(&link)),
                    self.clock.now(),
                )?
                .ok_or(JoinError::NotFound)?;
            let now = self.clock.now();
            admissible(&c, now)?;
            if c.session_expires <= now {
                return Err(JoinError::Unauthorized);
            }
            let expires = (now + Duration::from_secs(600))
                .min(c.session_expires)
                .min(c.link_expires);
            let id = self.uuid("join_intent")?;
            tx.insert_intent(&c, id, expires)?;
            Ok(JoinPreview {
                intent_id: id,
                expires_at: expires,
                policy_version: c.settings.admission_version,
                tenant_display_name: c.tenant_name,
                username_mode: c.settings.policy.username_mode,
                email_proof: c.settings.policy.email_proof,
            })
        })
    }
    fn start_challenge(
        &self,
        actor: PersonalActor,
        intent: Uuid,
        request: Uuid,
    ) -> Result<(), JoinError> {
        self.command(
            actor,
            intent,
            request,
            "challenge",
            b"",
            |tx, c, i, prior, now| {
                if prior.is_some() {
                    return Ok(((), true));
                }
                if c.settings.policy.email_proof != JoinEmailProof::FreshChallenge || i.proved {
                    return Err(JoinError::Conflict("challenge_not_required"));
                }
                if i.last_sent
                    .is_some_and(|t| t + Duration::from_secs(60) > now)
                {
                    return Err(JoinError::RateLimited);
                }
                let challenge_id = self.uuid("join_challenge")?;
                let outbox_id = self.uuid("join_outbox")?;
                let (digest, envelope) = super::make_personal_mail_challenge(
                    &*self.crypto,
                    super::PersonalMailPurpose::TenantJoin,
                    challenge_id,
                    outbox_id,
                    &c.email,
                )
                .map_err(|_| JoinError::Unavailable)?;
                tx.send_challenge(
                    c,
                    &JoinMail {
                        challenge_id,
                        outbox_id,
                        digest,
                        envelope,
                    },
                    now,
                )?;
                Ok(((), true))
            },
        )
    }
    fn verify_challenge(
        &self,
        actor: PersonalActor,
        intent: Uuid,
        request: Uuid,
        code: SecretString,
    ) -> Result<(), JoinError> {
        if code.expose_secret().len() != 6
            || !code.expose_secret().bytes().all(|b| b.is_ascii_digit())
        {
            return Err(JoinError::Invalid("code"));
        }
        let valid = self.command(
            actor,
            intent,
            request,
            "verify",
            code.expose_secret().as_bytes(),
            |tx, _, i, prior, now| {
                if let Some(result) = prior {
                    return Ok((result, result));
                }
                if i.proved {
                    return Err(JoinError::Conflict("challenge_already_verified"));
                }
                let (id, digest, attempts) =
                    i.challenge.as_ref().ok_or(JoinError::Invalid("code"))?;
                if *attempts >= 5 {
                    return Err(JoinError::RateLimited);
                }
                let ok = self
                    .crypto
                    .verify_digest(
                        SecurityDigestPurpose::RecoveryCode,
                        &SecurityCryptoContext {
                            reference_id: *id,
                            related_id: None,
                        },
                        code.expose_secret().as_bytes(),
                        digest,
                    )
                    .map_err(|_| JoinError::Unavailable)?;
                tx.record_verification(i.id, *id, ok, now)?;
                Ok((ok, ok))
            },
        )?;
        if valid {
            Ok(())
        } else {
            Err(JoinError::Invalid("code"))
        }
    }
    fn confirm(
        &self,
        actor: PersonalActor,
        intent: Uuid,
        request: Uuid,
        username: Option<String>,
    ) -> Result<JoinConfirmation, JoinError> {
        let mut param = vec![u8::from(username.is_some())];
        if let Some(name) = &username {
            param.extend_from_slice(name.as_bytes());
        }
        self.command(
            actor,
            intent,
            request,
            "confirm",
            &param,
            |tx, c, i, prior, now| {
                let created = if let Some(result) = prior {
                    result
                } else if c.membership == Some(MembershipStatus::Active) {
                    if !i.consumed {
                        tx.accept(c, None, now)?;
                    }
                    false
                } else {
                    if c.settings.policy.email_proof == JoinEmailProof::FreshChallenge && !i.proved
                    {
                        return Err(JoinError::Conflict("email_proof_required"));
                    }
                    let alias = c.settings.policy.username(username.as_deref())?;
                    tx.accept(c, alias.as_deref(), now)?;
                    true
                };
                Ok((
                    JoinConfirmation {
                        tenant_id: c.settings.tenant_id.clone(),
                        created,
                    },
                    created,
                ))
            },
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tenant_registration_policy_validates_psl_idna_and_full_dns_labels() {
        for invalid in [
            "com",
            "co.uk",
            "github.io",
            "*.school.test",
            "127.0.0.1",
            "https://a.test",
            "school.test.",
        ] {
            assert!(normalize_registration_domain(invalid).is_err(), "{invalid}");
        }
        assert_eq!(
            normalize_registration_domain("BÜCHER.example").unwrap(),
            "xn--bcher-kva.example"
        );
        let mut p = TenantRegistrationPolicy {
            member_self_service: None,
            allow_registration: true,
            join_link: true,
            fixed_signup_entries: vec![],
            email_proof: JoinEmailProof::VerifiedAccount,
            email_domains: vec![EmailDomainRule {
                domain: "School.Example".into(),
                include_subdomains: false,
            }],
            username_mode: UsernameMode::Required,
        };
        p.normalize(&[]).unwrap();
        assert!(p.permits_email("m@school.example"));
        assert!(!p.permits_email("m@grad.school.example"));
        p.email_domains[0].include_subdomains = true;
        assert!(p.permits_email("m@grad.school.example"));
        assert!(!p.permits_email("m@fakeschool.example"));
        assert_eq!(
            p.username(Some("Jane.Doe")).unwrap().as_deref(),
            Some("jane.doe")
        );
        assert!(p.username(None).is_err());
    }
}
