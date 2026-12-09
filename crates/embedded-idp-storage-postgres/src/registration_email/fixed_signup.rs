use super::{support::db, *};
use crate::access::onboarding::fixed_signup;
use embedded_idp_core::{SecretString, StoreError};

/// The header is authenticated inside the existing candidate envelope and bound by AEAD to the
/// immutable product, tenant and registration context. Existing v7 envelopes have no header.
const HEADER: &[u8; 4] = b"V4FP";
pub(super) struct SignupCandidate {
    pub hash: SecretString,
    pub name: Option<String>,
    pub policy: Option<(i64, Option<String>)>,
}
impl<C: RegistrationEmailCrypto> PostgresRegistrationEmailStore<C> {
    pub(super) fn fixed_mode(
        &self,
        tx: &mut transport::Transaction<'_>,
    ) -> Result<bool, RegistrationEmailError> {
        if self.scope.mode != TenancyMode::Enabled {
            return Ok(false);
        }
        let s = self.adapter.schema_name();
        let version: String = tx
            .query_one(
                &format!("select module_version from {s}.access_state where singleton"),
                &[],
            )
            .map_err(db)?
            .get(0);
        Ok(version == crate::ACCESS_V4_SCHEMA_VERSION)
    }
    pub(super) fn bind_fixed_candidate(
        &self,
        tx: &mut transport::Transaction<'_>,
        p: &PreparedRegistrationEmail,
    ) -> Result<Vec<u8>, RegistrationEmailError> {
        if !self.fixed_mode(tx)? {
            if p.username().is_some() {
                return Err(RegistrationEmailError::InvalidInput("username_disabled"));
            }
            return Ok(p.password_cipher().to_vec());
        }
        let id = p.context();
        let email = self
            .crypto
            .open("email", &self.scope, &id, p.email_cipher())?;
        let email = std::str::from_utf8(&email).map_err(|_| RegistrationEmailError::Unavailable)?;
        let (version, alias) = fixed_signup(
            tx,
            self.adapter.schema_name(),
            &self.scope.tenant,
            &self.scope.product,
            email,
            p.username(),
        )
        .map_err(policy_error)?;
        let candidate = self
            .crypto
            .open("candidate", &self.scope, &id, p.password_cipher())?;
        let mut bound = HEADER.to_vec();
        bound.extend(version.to_be_bytes());
        let alias = alias.as_deref().unwrap_or("").as_bytes();
        bound.push(
            u8::try_from(alias.len())
                .map_err(|_| RegistrationEmailError::InvalidInput("username"))?,
        );
        bound.extend(alias);
        bound.extend(candidate);
        self.crypto.seal("candidate", &self.scope, &id, &bound)
    }
    pub(super) fn signup_candidate(
        &self,
        id: Uuid,
        cipher: &[u8],
    ) -> Result<SignupCandidate, RegistrationEmailError> {
        let raw = self.crypto.open("candidate", &self.scope, &id, cipher)?;
        let (binding, data) = if let Some(body) = raw.strip_prefix(HEADER) {
            let version = i64::from_be_bytes(
                body.get(..8)
                    .and_then(|v| v.try_into().ok())
                    .ok_or(RegistrationEmailError::Unavailable)?,
            );
            let alias_len = usize::from(*body.get(8).ok_or(RegistrationEmailError::Unavailable)?);
            let alias = std::str::from_utf8(
                body.get(9..9 + alias_len)
                    .ok_or(RegistrationEmailError::Unavailable)?,
            )
            .map_err(|_| RegistrationEmailError::Unavailable)?;
            (
                Some((version, (!alias.is_empty()).then(|| alias.to_string()))),
                &body[9 + alias_len..],
            )
        } else {
            (None, raw.as_slice())
        };
        let (hash, name) = decode_registration_candidate(data)?;
        Ok(SignupCandidate {
            hash,
            name,
            policy: binding,
        })
    }
    pub(super) fn candidate_allowed(
        &self,
        tx: &mut transport::Transaction<'_>,
        candidate: &SignupCandidate,
        email: &str,
    ) -> Result<bool, RegistrationEmailError> {
        if !self.fixed_mode(tx)? {
            return Ok(candidate.policy.is_none());
        }
        let Some((bound, alias)) = &candidate.policy else {
            return Ok(false);
        };
        match fixed_signup(
            tx,
            self.adapter.schema_name(),
            &self.scope.tenant,
            &self.scope.product,
            email,
            alias.as_deref(),
        ) {
            Ok((version, _)) => Ok(version == *bound),
            Err(StoreError::Conflict(_)) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}
fn policy_error(error: StoreError) -> RegistrationEmailError {
    match error {
        StoreError::Conflict("tenant.registration_closed") => {
            RegistrationEmailError::RegistrationClosed
        }
        StoreError::Conflict(field @ ("username" | "username_required" | "username_disabled")) => {
            RegistrationEmailError::InvalidInput(field)
        }
        other => RegistrationEmailError::Store(other),
    }
}
