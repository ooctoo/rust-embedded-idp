use super::{access_db_error, decode_tenant, epoch, time, PostgresAccessStore};
use crate::PgExecutor;
use embedded_idp_core::{
    access::{
        AccessPageRequest, MembershipStatus, PersonalAccount, PersonalAccountStore, PersonalActor,
        PersonalCredentialSnapshot, PersonalEmailOutbox, PersonalMailOutcome, PersonalMailPurpose,
        PersonalMailRecord, PersonalRegistrationChallenge, PersonalSession, PersonalTenantSummary,
        SubjectTenant, TenancyMode, TenantMembership,
    },
    AccountSecurityCrypto, SecurityCryptoContext, SecurityDigest, SecurityDigestPurpose,
    StoreError,
};
use std::time::SystemTime;
use tokio_postgres::IsolationLevel;
use uuid::Uuid;

fn invalid() -> StoreError {
    StoreError::Backend("invalid personal account storage projection".into())
}

const ACCOUNT_EMAIL_ELIGIBLE: &str = "a.account_kind='personal' and not a.authentication_frozen
    and a.email_verified_at_epoch is null and (
        (c.purpose='registration' and a.status='pending_verification') or
        (c.purpose='email_reverification' and a.status='active'
            and c.credentials_version=a.credentials_version)
    )";

impl PostgresAccessStore {
    fn personal_mode(&self) -> Result<(), StoreError> {
        if self.mode != TenancyMode::Enabled {
            return Err(StoreError::Conflict("personal.enabled_mode_required"));
        }
        Ok(())
    }

    fn personal_schema(&self) -> &str {
        self.adapter.schema_name()
    }
}

impl PersonalAccountStore for PostgresAccessStore {
    fn create_personal_account(
        &self,
        account_id: Uuid,
        email: &str,
        password_hash: &str,
        display_name: Option<&str>,
        created_at: SystemTime,
        challenge: &PersonalRegistrationChallenge,
        outbox: &PersonalEmailOutbox,
    ) -> Result<bool, StoreError> {
        self.personal_mode()?;
        let mut client = self.adapter.connect()?;
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(access_db_error)?;
        let s = self.personal_schema();
        tx.query_one(
            &format!("select singleton from {s}.access_state where singleton for share"),
            &[],
        )
        .map_err(access_db_error)?;
        let inserted = tx.execute(
            &format!("insert into {s}.accounts(id,registration_tenant_id,account_kind,email,password_hash,display_name,status,created_at_epoch,credentials_version) values($1,null,'personal',$2,$3,$4,'pending_verification',$5,1) on conflict(email) do nothing"),
            &[&account_id, &email, &password_hash, &display_name, &epoch(created_at)?],
        ).map_err(access_db_error)?;
        if inserted == 0 {
            tx.commit().map_err(access_db_error)?;
            return Ok(false);
        }
        insert_challenge(&mut tx, s, account_id, challenge, outbox, None)?;
        tx.commit().map_err(access_db_error)?;
        Ok(true)
    }

    fn rotate_personal_challenge(
        &self,
        email: &str,
        entry_id: &str,
        now: SystemTime,
        challenge: &PersonalRegistrationChallenge,
        outbox: &PersonalEmailOutbox,
        resend_after_secs: i64,
    ) -> Result<(), StoreError> {
        self.personal_mode()?;
        let mut client = self.adapter.connect()?;
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(access_db_error)?;
        let s = self.personal_schema();
        let now_epoch = epoch(now)?;
        let account = tx.query_opt(
            &format!("select id from {s}.accounts where email=$1 and account_kind='personal' and status='pending_verification' and email_verified_at_epoch is null for update"),
            &[&email],
        ).map_err(access_db_error)?;
        if let Some(account) = account {
            let account_id: Uuid = account.get(0);
            let cutoff = now_epoch.saturating_sub(resend_after_secs);
            let last_sent: Option<i64> = tx.query_one(&format!("select max(created_at_epoch) from {s}.personal_challenges where account_id=$1 and purpose='registration' and entry_id=$2"), &[&account_id,&entry_id]).map_err(access_db_error)?.get(0);
            if last_sent.is_none_or(|sent| sent <= cutoff) {
                tx.execute(&format!("update {s}.personal_challenges set consumed_at_epoch=$3 where account_id=$1 and purpose='registration' and entry_id=$2 and consumed_at_epoch is null"), &[&account_id,&entry_id,&now_epoch]).map_err(access_db_error)?;
                insert_challenge(&mut tx, s, account_id, challenge, outbox, None)?;
            }
        }
        tx.commit().map_err(access_db_error)?;
        Ok(())
    }

    fn start_email_reverification(
        &self,
        snapshot: &PersonalCredentialSnapshot,
        challenge: &PersonalRegistrationChallenge,
        outbox: &PersonalEmailOutbox,
        resend_after_secs: i64,
    ) -> Result<(), StoreError> {
        self.personal_mode()?;
        let mut client = self.adapter.connect()?;
        let mut tx = client.transaction().map_err(access_db_error)?;
        let s = self.personal_schema();
        let account = snapshot.account_id;
        let version = i64::try_from(snapshot.credentials_version).map_err(|_| invalid())?;
        let now = epoch(challenge.created_at)?;
        if tx
            .query_opt(
                &format!(
                    "select id from {s}.accounts where id=$1 and email=$2
            and credentials_version=$3 and account_kind='personal' and status='active'
            and not authentication_frozen and email_verified_at_epoch is null for update"
                ),
                &[&account, &snapshot.email, &version],
            )
            .map_err(access_db_error)?
            .is_none()
        {
            return Err(StoreError::Conflict("personal.account_unavailable"));
        }
        let entry = &challenge.entry_id;
        let last_sent: Option<i64> = tx
            .query_one(
                &format!(
                    "select max(created_at_epoch)
            from {s}.personal_challenges where account_id=$1 and entry_id=$2
            and purpose='email_reverification' and credentials_version=$3"
                ),
                &[&account, &entry, &version],
            )
            .map_err(access_db_error)?
            .get(0);
        if last_sent.is_none_or(|sent| sent <= now.saturating_sub(resend_after_secs)) {
            tx.execute(
                &format!(
                    "update {s}.personal_challenges set consumed_at_epoch=$3
                where account_id=$1 and entry_id=$2 and purpose='email_reverification'
                and consumed_at_epoch is null"
                ),
                &[&account, &entry, &now],
            )
            .map_err(access_db_error)?;
            insert_challenge(&mut tx, s, account, challenge, outbox, Some(version))?;
        }
        tx.commit().map_err(access_db_error)
    }

    fn verify_personal_challenge(
        &self,
        email: &str,
        entry_id: &str,
        challenge_id: Uuid,
        code: &str,
        now: SystemTime,
        max_attempts: u32,
        crypto: &dyn AccountSecurityCrypto,
    ) -> Result<Option<PersonalAccount>, StoreError> {
        self.personal_mode()?;
        let mut client = self.adapter.connect()?;
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(access_db_error)?;
        let s = self.personal_schema();
        let row = tx
            .query_opt(
                &format!(
                    "select a.id,a.email,a.display_name,c.purpose,c.code_key_id,
            c.code_digest,c.attempts,c.expires_at_epoch,c.consumed_at_epoch
            from {s}.personal_challenges c join {s}.accounts a on a.id=c.account_id
            where a.email=$1 and c.id=$2 and c.entry_id=$3 and {ACCOUNT_EMAIL_ELIGIBLE}
            for update of a,c"
                ),
                &[&email, &challenge_id, &entry_id],
            )
            .map_err(access_db_error)?;
        let Some(row) = row else {
            tx.commit().map_err(access_db_error)?;
            return Ok(None);
        };
        let account_id: Uuid = row.get(0);
        let expires_at: i64 = row.get(7);
        let consumed: Option<i64> = row.get(8);
        let attempts: i32 = row.get(6);
        let digest = SecurityDigest {
            key_id: row.get(4),
            bytes: row.get::<_, Vec<u8>>(5).try_into().map_err(|_| invalid())?,
        };
        let attempt_limit = i32::try_from(max_attempts).map_err(|_| invalid())?;
        let verified = consumed.is_none()
            && expires_at > epoch(now)?
            && attempts < attempt_limit
            && crypto
                .verify_digest(
                    SecurityDigestPurpose::RecoveryCode,
                    &SecurityCryptoContext {
                        reference_id: challenge_id,
                        related_id: None,
                    },
                    code.as_bytes(),
                    &digest,
                )
                .map_err(|_| invalid())?;
        if !verified {
            if consumed.is_none() && attempts < attempt_limit {
                tx.execute(
                    &format!("update {s}.personal_challenges set attempts=attempts+1 where id=$1"),
                    &[&challenge_id],
                )
                .map_err(access_db_error)?;
            }
            tx.commit().map_err(access_db_error)?;
            return Ok(None);
        }
        let now_epoch = epoch(now)?;
        tx.execute(&format!("update {s}.personal_challenges set consumed_at_epoch=$2 where id=$1 and consumed_at_epoch is null"), &[&challenge_id,&now_epoch]).map_err(access_db_error)?;
        let source = if row.get::<_, &str>(3) == "registration" {
            "personal_registration"
        } else {
            "authenticated_reverification"
        };
        tx.execute(
            &format!(
                "update {s}.accounts set status='active',email_verified_at_epoch=$2,
            email_verification_source=$3 where id=$1"
            ),
            &[&account_id, &now_epoch, &source],
        )
        .map_err(access_db_error)?;
        let result = PersonalAccount {
            account_id: account_id.to_string(),
            email: row.get(1),
            display_name: row.get(2),
            email_verified: true,
        };
        tx.commit().map_err(access_db_error)?;
        Ok(Some(result))
    }

    fn personal_credential(
        &self,
        email: &str,
    ) -> Result<Option<PersonalCredentialSnapshot>, StoreError> {
        self.personal_mode()?;
        let mut client = self.adapter.connect()?;
        let s = self.personal_schema();
        let row = client.query_opt(&format!("select id,email,display_name,password_hash,account_kind,status,email_verified_at_epoch,credentials_version,authentication_frozen from {s}.accounts where email=$1"), &[&email]).map_err(access_db_error)?;
        row.map(|row| {
            let version: i64 = row.get(7);
            if version <= 0 {
                return Err(invalid());
            }
            Ok(PersonalCredentialSnapshot {
                account_id: row.get(0),
                email: row.get(1),
                display_name: row.get(2),
                password_hash: embedded_idp_core::SecretString::new(row.get::<_, String>(3)),
                account_kind: row.get(4),
                status: row.get(5),
                email_verified_at: row.get::<_, Option<i64>>(6).map(time).transpose()?,
                credentials_version: version as u64,
                authentication_frozen: row.get(8),
            })
        })
        .transpose()
    }

    fn create_personal_session(&self, session: &PersonalSession) -> Result<(), StoreError> {
        self.personal_mode()?;
        let mut client = self.adapter.connect()?;
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(access_db_error)?;
        let s = self.personal_schema();
        let inserted = tx.execute(&format!("insert into {s}.personal_sessions(id,account_id,entry_id,token_key_id,token_digest,credentials_version,created_at_epoch,expires_at_epoch) select $1,id,$2,$3,$4,$5,$6,$7 from {s}.accounts where id=$8 and account_kind='personal' and status='active' and email_verified_at_epoch is not null and authentication_frozen=false and credentials_version=$5"), &[&session.id,&session.entry_id,&session.token_digest.key_id,&session.token_digest.bytes.as_slice(),&(session.credentials_version as i64),&epoch(session.created_at)?,&epoch(session.expires_at)?,&session.account_id]).map_err(access_db_error)?;
        if inserted != 1 {
            return Err(StoreError::Conflict("personal.account_unavailable"));
        }
        tx.commit().map_err(access_db_error)
    }

    fn revoke_personal_session(
        &self,
        entry_id: &str,
        session_id: Uuid,
        now: SystemTime,
    ) -> Result<(), StoreError> {
        self.personal_mode()?;
        let mut client = self.adapter.connect()?;
        let s = self.personal_schema();
        client.execute(&format!("update {s}.personal_sessions set revoked_at_epoch=$3 where entry_id=$1 and id=$2 and revoked_at_epoch is null"), &[&entry_id,&session_id,&epoch(now)?]).map_err(access_db_error)?;
        Ok(())
    }

    fn personal_session_digest(
        &self,
        entry_id: &str,
        session_id: Uuid,
        now: SystemTime,
    ) -> Result<Option<SecurityDigest>, StoreError> {
        self.personal_mode()?;
        let mut client = self.adapter.connect()?;
        let s = self.personal_schema();
        let row = client.query_opt(&format!("select token_key_id,token_digest from {s}.personal_sessions where entry_id=$1 and id=$2 and revoked_at_epoch is null and expires_at_epoch>$3"), &[&entry_id,&session_id,&epoch(now)?]).map_err(access_db_error)?;
        row.map(|row| {
            Ok(SecurityDigest {
                key_id: row.get(0),
                bytes: row.get::<_, Vec<u8>>(1).try_into().map_err(|_| invalid())?,
            })
        })
        .transpose()
    }

    fn personal_session(
        &self,
        entry_id: &str,
        session_id: Uuid,
        now: SystemTime,
    ) -> Result<Option<(PersonalActor, PersonalAccount)>, StoreError> {
        self.personal_mode()?;
        let mut client = self.adapter.connect()?;
        let s = self.personal_schema();
        let row = client.query_opt(&format!("select s.id,s.account_id,a.email,a.display_name,a.email_verified_at_epoch from {s}.personal_sessions s join {s}.accounts a on a.id=s.account_id where s.entry_id=$1 and s.id=$2 and s.revoked_at_epoch is null and s.expires_at_epoch>$3 and s.credentials_version=a.credentials_version and a.account_kind='personal' and a.status='active' and a.email_verified_at_epoch is not null and a.authentication_frozen=false"), &[&entry_id,&session_id,&epoch(now)?]).map_err(access_db_error)?;
        row.map(|row| {
            let account_id: Uuid = row.get(1);
            let verified: Option<i64> = row.get(4);
            if verified.is_none() {
                return Err(invalid());
            }
            Ok((
                PersonalActor {
                    account_id: account_id.to_string(),
                    session_id: row.get::<_, Uuid>(0).to_string(),
                    entry_id: entry_id.to_owned(),
                },
                PersonalAccount {
                    account_id: account_id.to_string(),
                    email: row.get(2),
                    display_name: row.get(3),
                    email_verified: true,
                },
            ))
        })
        .transpose()
    }

    fn list_personal_tenants(
        &self,
        actor: &PersonalActor,
        page: &AccessPageRequest,
        now: SystemTime,
    ) -> Result<Vec<PersonalTenantSummary>, StoreError> {
        self.personal_mode()?;
        let account_id = Uuid::parse_str(&actor.account_id).map_err(|_| invalid())?;
        let session_id = Uuid::parse_str(&actor.session_id).map_err(|_| invalid())?;
        let after = page
            .cursor
            .as_ref()
            .and_then(|cursor| cursor.after.first().cloned())
            .unwrap_or_default();
        let mut client = self.adapter.connect()?;
        let s = self.personal_schema();
        let rows = client.query(&format!("select t.id,t.name,t.status,t.allow_registration,m.status,m.joined_at_epoch,m.version,(pol.username_mode<>'off' and not exists(select 1 from {s}.tenant_member_aliases ua where ua.tenant_id=t.id and ua.account_id=a.id and ua.active)),(g.owner_account_id is distinct from a.id and not exists(select 1 from {s}.access_role_bindings b join {s}.access_roles r on r.tenant_id=b.tenant_id and r.id=b.role_id where b.tenant_id=t.id and b.business_id='idp' and b.account_id=a.id and b.scope_kind='type' and b.resource_type='idp.tenant' and b.resource_id is null and r.status='active' and r.kind='tenant_security_admin')) from {s}.access_memberships m join {s}.access_tenants t on t.id=m.tenant_id join {s}.accounts a on a.id=m.account_id join {s}.personal_sessions p on p.account_id=a.id join {s}.tenant_registration_policies pol on pol.tenant_id=t.id join {s}.tenant_governance g on g.tenant_id=t.id where m.account_id=$1 and p.id=$2 and p.entry_id=$3 and p.revoked_at_epoch is null and p.expires_at_epoch>$4 and p.credentials_version=a.credentials_version and a.account_kind='personal' and a.status='active' and a.email_verified_at_epoch is not null and a.authentication_frozen=false and m.status='active' and t.status='active' and {s}.access_visible_personal_tenant(a.id,t.id) and t.id<>'0' and t.id>$5 order by t.id collate \"C\" limit $6"), &[&account_id,&session_id,&actor.entry_id,&epoch(now)?,&after,&(page.fetch_limit() as i64)]).map_err(access_db_error)?;
        rows.into_iter()
            .map(|row| {
                let tenant_id: String = row.get(0);
                let tenant = decode_tenant(&row)?;
                Ok(PersonalTenantSummary {
                    subject_tenant: SubjectTenant {
                        tenant,
                        membership: TenantMembership {
                            tenant_id,
                            subject_id: actor.account_id.clone(),
                            status: MembershipStatus::Active,
                            joined_at: time(row.get(5))?,
                            version: u64::try_from(row.get::<_, i64>(6)).map_err(|_| invalid())?,
                        },
                    },
                    can_set_username: row.get(7),
                    can_leave: row.get(8),
                })
            })
            .collect()
    }

    fn claim_personal_email(
        &self,
        lease_token: Uuid,
        now: SystemTime,
        lease_until: SystemTime,
    ) -> Result<Option<PersonalMailRecord>, StoreError> {
        self.personal_mode()?;
        let mut client = self.adapter.connect()?;
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(access_db_error)?;
        let s = self.personal_schema();
        let now_epoch = epoch(now)?;
        tx.execute(&format!("update {s}.personal_email_outbox o set state=case when o.attempts<3 and c.expires_at_epoch>$1 then 'pending' else 'expired' end,next_attempt_at_epoch=$1,lease_token=null,lease_until_epoch=null,last_outcome='not_started',key_id=case when o.attempts<3 and c.expires_at_epoch>$1 then o.key_id else null end,protected_payload=case when o.attempts<3 and c.expires_at_epoch>$1 then o.protected_payload else null end from {s}.personal_challenges c where c.id=o.challenge_id and o.state='sending' and o.lease_until_epoch<=$1"), &[&now_epoch]).map_err(access_db_error)?;
        tx.execute(&format!("update {s}.personal_email_outbox o set state='expired',key_id=null,protected_payload=null where o.state='pending' and exists(select 1 from {s}.personal_challenges c where c.id=o.challenge_id and c.expires_at_epoch<=$1)"), &[&now_epoch]).map_err(access_db_error)?;
        tx.execute(&format!("update {s}.personal_email_outbox o set state='cancelled',key_id=null,protected_payload=null where o.state='pending' and exists(select 1 from {s}.personal_challenges c join {s}.accounts a on a.id=c.account_id where c.id=o.challenge_id and ((c.purpose in ('registration','email_reverification') and (c.consumed_at_epoch is not null or not coalesce(({ACCOUNT_EMAIL_ELIGIBLE}),false))) or (c.purpose='tenant_join' and not exists(select 1 from {s}.tenant_join_intents i join {s}.personal_sessions p on p.id=i.session_id and p.account_id=i.account_id join {s}.access_tenants t on t.id=i.tenant_id join {s}.tenant_registration_policies pol on pol.tenant_id=i.tenant_id join {s}.tenant_join_links l on l.tenant_id=i.tenant_id and l.generation=i.link_generation where i.challenge_id=c.id and i.account_id=a.id and i.email=a.email and i.expires_at_epoch>$1 and i.consumed_at_epoch is null and i.proved_at_epoch is null and p.revoked_at_epoch is null and p.expires_at_epoch>$1 and p.credentials_version=a.credentials_version and pol.version=i.policy_version and pol.join_link and pol.email_proof='fresh_challenge' and l.revoked_at_epoch is null and l.expires_at_epoch>$1 and t.status='active' and t.allow_registration and a.account_kind='personal' and a.status='active' and a.email_verified_at_epoch is not null and not a.authentication_frozen)) ))"), &[&now_epoch]).map_err(access_db_error)?;
        let row = tx.query_opt(&format!("select o.id,o.challenge_id,o.key_id,o.protected_payload,c.expires_at_epoch,c.code_key_id,c.code_digest,c.purpose,a.email,coalesce((select pol.email_domains::text from {s}.tenant_join_intents i join {s}.tenant_registration_policies pol on pol.tenant_id=i.tenant_id where i.challenge_id=c.id),'[]') from {s}.personal_email_outbox o join {s}.personal_challenges c on c.id=o.challenge_id join {s}.accounts a on a.id=c.account_id where o.state='pending' and o.next_attempt_at_epoch<=$1 and o.attempts<3 and c.expires_at_epoch>$1 and c.consumed_at_epoch is null and ((({ACCOUNT_EMAIL_ELIGIBLE})) or (c.purpose='tenant_join' and exists(select 1 from {s}.tenant_join_intents i join {s}.personal_sessions p on p.id=i.session_id and p.account_id=i.account_id join {s}.access_tenants t on t.id=i.tenant_id join {s}.tenant_registration_policies pol on pol.tenant_id=i.tenant_id join {s}.tenant_join_links l on l.tenant_id=i.tenant_id and l.generation=i.link_generation where i.challenge_id=c.id and i.account_id=a.id and i.email=a.email and i.expires_at_epoch>$1 and i.consumed_at_epoch is null and i.proved_at_epoch is null and p.revoked_at_epoch is null and p.expires_at_epoch>$1 and p.credentials_version=a.credentials_version and pol.version=i.policy_version and pol.join_link and pol.email_proof='fresh_challenge' and l.revoked_at_epoch is null and l.expires_at_epoch>$1 and t.status='active' and t.allow_registration and a.account_kind='personal' and a.status='active' and a.email_verified_at_epoch is not null and not a.authentication_frozen))) order by o.next_attempt_at_epoch,o.created_at_epoch,o.id limit 1 for update of o skip locked"), &[&now_epoch]).map_err(access_db_error)?;
        let Some(row) = row else {
            tx.commit().map_err(access_db_error)?;
            return Ok(None);
        };
        let outbox_id: Uuid = row.get(0);
        let challenge_id: Uuid = row.get(1);
        let changed = tx.execute(&format!("update {s}.personal_email_outbox set state='sending',attempts=attempts+1,lease_token=$2,lease_until_epoch=$3 where id=$1 and state='pending'"), &[&outbox_id,&lease_token,&epoch(lease_until)?]).map_err(access_db_error)?;
        if changed != 1 {
            tx.rollback().map_err(access_db_error)?;
            return Ok(None);
        }
        let record = PersonalMailRecord {
            outbox_id,
            challenge_id,
            purpose: match row.get::<_, String>(7).as_str() {
                "registration" => PersonalMailPurpose::RegistrationVerification,
                "email_reverification" => PersonalMailPurpose::EmailReverification,
                "tenant_join" => PersonalMailPurpose::TenantJoin,
                "password_recovery" => PersonalMailPurpose::PasswordRecovery,
                _ => return Err(invalid()),
            },
            expected_email: row.get(8),
            tenant_email_domains: if row.get::<_, String>(7) == "tenant_join" {
                let rules: Vec<serde_json::Value> =
                    serde_json::from_str(row.get(9)).map_err(|_| invalid())?;
                Some(
                    rules
                        .into_iter()
                        .map(|rule| {
                            Ok(embedded_idp_core::access::EmailDomainRule {
                                domain: rule
                                    .get("domain")
                                    .and_then(serde_json::Value::as_str)
                                    .ok_or_else(invalid)?
                                    .to_owned(),
                                include_subdomains: rule
                                    .get("include_subdomains")
                                    .and_then(serde_json::Value::as_bool)
                                    .ok_or_else(invalid)?,
                            })
                        })
                        .collect::<Result<Vec<_>, StoreError>>()?,
                )
            } else {
                None
            },
            lease_token,
            lease_until,
            expires_at: time(row.get(4))?,
            envelope: embedded_idp_core::SecurityEnvelope {
                key_id: row.get(2),
                ciphertext: row.get(3),
            },
            code_digest: SecurityDigest {
                key_id: row.get(5),
                bytes: row.get::<_, Vec<u8>>(6).try_into().map_err(|_| invalid())?,
            },
        };
        tx.commit().map_err(access_db_error)?;
        Ok(Some(record))
    }

    fn finish_personal_email(
        &self,
        outbox_id: Uuid,
        lease_token: Uuid,
        outcome: PersonalMailOutcome,
        now: SystemTime,
        retry_at: SystemTime,
    ) -> Result<bool, StoreError> {
        self.personal_mode()?;
        let mut client = self.adapter.connect()?;
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(access_db_error)?;
        let s = self.personal_schema();
        let result = match outcome {
            PersonalMailOutcome::NotStarted => tx.execute(&format!("update {s}.personal_email_outbox set state=case when attempts<3 and (select c.expires_at_epoch from {s}.personal_challenges c where c.id=challenge_id)>$3 then 'pending' else 'expired' end,next_attempt_at_epoch=$4,lease_token=null,lease_until_epoch=null,last_outcome='not_started',key_id=case when attempts<3 then key_id else null end,protected_payload=case when attempts<3 then protected_payload else null end where id=$1 and lease_token=$2 and state='sending'"), &[&outbox_id,&lease_token,&epoch(now)?,&epoch(retry_at)?]),
            PersonalMailOutcome::Accepted | PersonalMailOutcome::Rejected | PersonalMailOutcome::Unknown => {
                let state = match outcome { PersonalMailOutcome::Accepted => "accepted", PersonalMailOutcome::Rejected => "rejected", _ => "unknown" };
                tx.execute(&format!("update {s}.personal_email_outbox set state=$3,delivered_at_epoch=case when $3='accepted' then $4 else delivered_at_epoch end,lease_token=null,lease_until_epoch=null,last_outcome=$3,key_id=null,protected_payload=null where id=$1 and lease_token=$2 and state='sending'"), &[&outbox_id,&lease_token,&state,&epoch(now)?])
            }
        }.map_err(access_db_error)?;
        tx.commit().map_err(access_db_error)?;
        Ok(result == 1)
    }
}

fn insert_challenge(
    tx: &mut impl PgExecutor,
    schema: &str,
    account_id: Uuid,
    challenge: &PersonalRegistrationChallenge,
    outbox: &PersonalEmailOutbox,
    credentials_version: Option<i64>,
) -> Result<(), StoreError> {
    let purpose = if credentials_version.is_some() {
        PersonalMailPurpose::EmailReverification
    } else {
        PersonalMailPurpose::RegistrationVerification
    };
    tx.execute(
        &format!(
            "insert into {schema}.personal_challenges(id,account_id,purpose,entry_id,
        code_key_id,code_digest,created_at_epoch,expires_at_epoch,credentials_version)
        values($1,$2,$3,$4,$5,$6,$7,$8,$9)"
        ),
        &[
            &challenge.id,
            &account_id,
            &purpose.as_str(),
            &challenge.entry_id,
            &challenge.digest.key_id,
            &challenge.digest.bytes.as_slice(),
            &epoch(challenge.created_at)?,
            &epoch(challenge.expires_at)?,
            &credentials_version,
        ],
    )
    .map_err(access_db_error)?;
    tx.execute(&format!("insert into {schema}.personal_email_outbox(id,challenge_id,key_id,protected_payload,created_at_epoch) values($1,$2,$3,$4,$5)"),
        &[&outbox.id,&challenge.id,&outbox.key_id,&outbox.payload,&epoch(outbox.created_at)?]).map_err(access_db_error)?;
    Ok(())
}
