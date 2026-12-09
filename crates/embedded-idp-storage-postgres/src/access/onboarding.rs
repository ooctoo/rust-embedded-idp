use super::*;
use crate::PgTransaction;
use embedded_idp_core::{access::*, SecurityDigest};
use serde_json::{json, Value};
use tokio_postgres::IsolationLevel;

pub(super) fn settings(
    tx: &mut impl PgExecutor,
    s: &str,
    tenant: &str,
) -> Result<Option<RegistrationSettings>, StoreError> {
    let row=tx.query_opt(&format!("select p.version,p.join_link,p.email_proof,p.email_domains::text,p.username_mode,t.allow_registration,p.member_self_service,p.self_service_revision
        from {s}.tenant_registration_policies p join {s}.access_tenants t on t.id=p.tenant_id where t.id=$1"),&[&tenant]).map_err(access_db_error)?;
    let Some(r) = row else { return Ok(None) };
    let entries=tx.query(&format!("select entry_id,enabled from {s}.tenant_fixed_signup_entries where tenant_id=$1 order by entry_id"),&[&tenant]).map_err(access_db_error)?;
    let rules: Vec<Value> = serde_json::from_str(r.get(3)).map_err(|_| invalid())?;
    let domains = rules
        .iter()
        .map(|rule| {
            Ok(EmailDomainRule {
                domain: rule["domain"].as_str().ok_or_else(invalid)?.into(),
                include_subdomains: rule["include_subdomains"].as_bool().ok_or_else(invalid)?,
            })
        })
        .collect::<Result<_, StoreError>>()?;
    Ok(Some(RegistrationSettings {
        tenant_id: tenant.into(),
        admission_version: r.get::<_, i64>(0) as u64,
        version: (r.get::<_, i64>(0) as u64) + (r.get::<_, i64>(7) as u64),
        allowed_fixed_entries: entries.iter().map(|e| e.get(0)).collect(),
        policy: TenantRegistrationPolicy {
            member_self_service: Some(r.get(6)),
            allow_registration: r.get(5),
            join_link: r.get(1),
            fixed_signup_entries: entries
                .iter()
                .filter(|e| e.get::<_, bool>(1))
                .map(|e| e.get(0))
                .collect(),
            email_proof: match r.get::<_, &str>(2) {
                "verified_account" => JoinEmailProof::VerifiedAccount,
                "fresh_challenge" => JoinEmailProof::FreshChallenge,
                _ => return Err(invalid()),
            },
            username_mode: match r.get::<_, &str>(4) {
                "off" => UsernameMode::Off,
                "optional" => UsernameMode::Optional,
                "required" => UsernameMode::Required,
                _ => return Err(invalid()),
            },
            email_domains: domains,
        },
    }))
}

impl PostgresStorageAdapter {
    pub fn register_fixed_signup_entry(
        &self,
        mode: TenancyMode,
        tenant: &str,
        entry: &str,
    ) -> Result<(), StoreError> {
        if mode != TenancyMode::Enabled
            || tenant == "0"
            || entry.is_empty()
            || entry.len() > 128
            || !entry
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(StoreError::Conflict("fixed_signup_entry"));
        }
        let s = self.schema_name();
        let mut client = self.connect()?;
        let mut tx = client.transaction().map_err(access_db_error)?;
        tx.query_one(
            &format!("select singleton from {s}.access_state where singleton for update"),
            &[],
        )
        .map_err(access_db_error)?;
        if schema_facts(&mut tx, s, mode)?.version != ACCESS_V4_SCHEMA_VERSION {
            return Err(StoreError::Conflict("v4_required"));
        }
        let prior = tx
            .query_opt(
                &format!("select tenant_id from {s}.tenant_fixed_signup_entries where entry_id=$1"),
                &[&entry],
            )
            .map_err(access_db_error)?;
        if let Some(prior) = prior {
            if prior.get::<_, &str>(0) != tenant {
                return Err(StoreError::Conflict("entry_already_bound"));
            }
        } else {
            if tx.execute(&format!("update {s}.tenant_registration_policies set version=version+1 where tenant_id=$1"),&[&tenant]).map_err(access_db_error)?!=1{return Err(StoreError::NotFound("tenant"));}
            tx.execute(
                &format!(
                    "insert into {s}.tenant_fixed_signup_entries(tenant_id,entry_id) values($1,$2)"
                ),
                &[&tenant, &entry],
            )
            .map_err(access_db_error)?;
        }
        tx.commit().map_err(access_db_error)
    }
}

impl RegistrationAdminTransaction for PostgresAccessAdminTransaction<'_> {
    fn registration_settings(
        &mut self,
        tenant: &str,
    ) -> Result<Option<RegistrationSettings>, StoreError> {
        settings(&mut self.tx, self.schema, tenant)
    }
    fn write_policy(
        &mut self,
        ctx: &AccessAdminContext,
        tenant: &str,
        p: &TenantRegistrationPolicy,
        previous: u64,
        admission_changed: bool,
        now: SystemTime,
    ) -> Result<(), StoreError> {
        let s = self.schema;
        let actor = Uuid::parse_str(&ctx.actor.subject_id).map_err(|_| invalid())?;
        let next = i64::try_from(previous)
            .ok()
            .and_then(|v| v.checked_add(1))
            .ok_or_else(invalid)?;
        let proof = match p.email_proof {
            JoinEmailProof::VerifiedAccount => "verified_account",
            JoinEmailProof::FreshChallenge => "fresh_challenge",
        };
        let username = match p.username_mode {
            UsernameMode::Off => "off",
            UsernameMode::Optional => "optional",
            UsernameMode::Required => "required",
        };
        let domains: Vec<_> = p
            .email_domains
            .iter()
            .map(|r| json!({"domain":r.domain,"include_subdomains":r.include_subdomains}))
            .collect();
        self.tx.execute(&format!("update {s}.access_tenants set allow_registration=$2,version=version+1 where id=$1 and allow_registration<>$2"),
            &[&tenant,&p.allow_registration]).map_err(access_db_error)?;
        self.tx.execute(&format!("update {s}.tenant_registration_policies set
            version=case when $8 then $2::bigint-self_service_revision else version end,
            self_service_revision=self_service_revision + case when $8 then 0 else 1 end,
            join_link=$3,email_proof=$4,email_domains=$5::text::jsonb,username_mode=$6,member_self_service=coalesce($7,member_self_service) where tenant_id=$1"),
            &[&tenant,&next,&p.join_link,&proof,&Value::Array(domains).to_string(),&username,&p.member_self_service,&admission_changed]).map_err(access_db_error)?;
        self.tx.execute(&format!("update {s}.tenant_fixed_signup_entries set enabled=(entry_id=any($2::text[])) where tenant_id=$1"),
            &[&tenant,&p.fixed_signup_entries]).map_err(access_db_error)?;
        if !p.join_link {
            revoke_links(&mut self.tx, s, tenant, now)?;
        }
        self.tx.execute(&format!("insert into {s}.tenant_registration_policy_events(tenant_id,version,actor_id,occurred_at_epoch) values($1,$2,$3,$4)"),
            &[&tenant,&next,&actor,&epoch(now)?]).map_err(access_db_error)?;
        Ok(())
    }
    fn link_receipt(
        &mut self,
        actor: &str,
        id: Uuid,
    ) -> Result<Option<(String, u64, u64, SystemTime)>, StoreError> {
        let s = self.schema;
        let actor = Uuid::parse_str(actor).map_err(|_| invalid())?;
        self.tx.query_opt(&format!("select tenant_id,expected_version,generation,expires_at_epoch from {s}.tenant_join_link_events where actor_id=$1 and request_id=$2"),
            &[&actor,&id]).map_err(access_db_error)?.map(|r|Ok((r.get(0),r.get::<_,i64>(1) as u64,r.get::<_,i64>(2) as u64,time(r.get(3))?))).transpose()
    }
    fn rotate_join_link(
        &mut self,
        ctx: &AccessAdminContext,
        tenant: &str,
        request: Uuid,
        previous: u64,
        digest: &[u8; 32],
        now: SystemTime,
        expires: SystemTime,
    ) -> Result<u64, StoreError> {
        let s = self.schema;
        let actor = Uuid::parse_str(&ctx.actor.subject_id).map_err(|_| invalid())?;
        revoke_links(&mut self.tx, s, tenant, now)?;
        let generation:i64=self.tx.query_one(&format!("insert into {s}.tenant_join_links(tenant_id,generation,token_digest,created_at_epoch,expires_at_epoch)
            select $1,coalesce(max(generation),0)+1,$2,$3,$4 from {s}.tenant_join_links where tenant_id=$1 returning generation"),
            &[&tenant,&digest.as_slice(),&epoch(now)?,&epoch(expires)?]).map_err(access_db_error)?.get(0);
        self.tx.execute(&format!("update {s}.tenant_registration_policies set version=version+1 where tenant_id=$1"),&[&tenant]).map_err(access_db_error)?;
        self.tx.execute(&format!("insert into {s}.tenant_join_link_events(tenant_id,actor_id,request_id,expected_version,generation,expires_at_epoch)
            values($1,$2,$3,$4,$5,$6)"),&[&tenant,&actor,&request,&(previous as i64),&generation,&epoch(expires)?]).map_err(access_db_error)?;
        Ok(generation as u64)
    }
}
fn revoke_links(
    tx: &mut impl PgExecutor,
    s: &str,
    tenant: &str,
    now: SystemTime,
) -> Result<(), StoreError> {
    tx.execute(&format!("update {s}.tenant_join_links set revoked_at_epoch=$2 where tenant_id=$1 and revoked_at_epoch is null"),
        &[&tenant,&epoch(now)?]).map_err(access_db_error)?;
    Ok(())
}

pub struct PostgresJoinTransaction<'a> {
    tx: PgTransaction<'a>,
    schema: &'a str,
}
impl JoinStore for PostgresAccessStore {
    type Tx<'a> = PostgresJoinTransaction<'a>;
    fn join_transaction<R>(
        &self,
        f: impl FnOnce(&mut Self::Tx<'_>) -> Result<R, JoinError>,
    ) -> Result<R, JoinError> {
        if self.mode != TenancyMode::Enabled || !self.has_v4_governance() {
            return Err(JoinError::Forbidden);
        }
        let mut client = self.adapter.connect()?;
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(access_db_error)?;
        let schema = self.adapter.schema_name();
        tx.query_one(
            &format!("select singleton from {schema}.access_state where singleton for share"),
            &[],
        )
        .map_err(access_db_error)?;
        self.verify(&mut tx)?;
        let mut join = PostgresJoinTransaction { tx, schema };
        let value = f(&mut join)?;
        join.tx.commit().map_err(access_db_error)?;
        Ok(value)
    }
}
impl PostgresJoinTransaction<'_> {
    fn lock_personal(
        &mut self,
        actor: &PersonalActor,
        account_id: Uuid,
        session_id: Uuid,
        now: SystemTime,
        target: Option<&str>,
    ) -> Result<Row, JoinError> {
        let s = self.schema;
        let account=self.tx.query_opt(&format!("select a.email,p.expires_at_epoch,($5::text is null or {s}.access_visible_personal_tenant(a.id,$5)) from {s}.accounts a join {s}.personal_sessions p on p.account_id=a.id
            where a.id=$1 and p.id=$2 and p.entry_id=$3 and a.status='active' and a.account_kind='personal' and not a.authentication_frozen and a.email_verified_at_epoch is not null
            and p.revoked_at_epoch is null and p.credentials_version=a.credentials_version and p.expires_at_epoch>$4 for update of a,p"),
            &[&account_id,&session_id,&actor.entry_id,&epoch(now)?,&target]).map_err(access_db_error)?.ok_or(JoinError::Unauthorized)?;
        if !account.get::<_, bool>(2) {
            return Err(JoinError::NotFound);
        }
        Ok(account)
    }
}
impl JoinTransaction for PostgresJoinTransaction<'_> {
    fn member_username_policy(
        &mut self,
        actor: &PersonalActor,
        tenant: &str,
        now: SystemTime,
    ) -> Result<UsernameMode, JoinError> {
        let s = self.schema;
        let account = Uuid::parse_str(&actor.account_id).map_err(|_| JoinError::Unauthorized)?;
        let session = Uuid::parse_str(&actor.session_id).map_err(|_| JoinError::Unauthorized)?;
        if self.tx.query_opt(&format!("select 1 from {s}.access_tenants where id=$1 and id<>'0' and status='active' for update"),&[&tenant]).map_err(access_db_error)?.is_none(){
            return Err(JoinError::NotFound);
        }
        self.lock_personal(actor, account, session, now, Some(tenant))?;
        if self.tx.query_opt(&format!("select 1 from {s}.access_memberships where tenant_id=$1 and account_id=$2 and status='active' for update"),&[&tenant,&account]).map_err(access_db_error)?.is_none(){
            return Err(JoinError::NotFound);
        }
        Ok(settings(&mut self.tx, s, tenant)?
            .ok_or(JoinError::NotFound)?
            .policy
            .username_mode)
    }
    fn set_member_username(
        &mut self,
        actor: &PersonalActor,
        tenant: &str,
        alias: &str,
        event: Uuid,
        now: SystemTime,
    ) -> Result<(), JoinError> {
        let s = self.schema;
        let account = Uuid::parse_str(&actor.account_id).map_err(|_| JoinError::Unauthorized)?;
        let session = Uuid::parse_str(&actor.session_id).map_err(|_| JoinError::Unauthorized)?;
        self.lock_personal(actor, account, session, now, Some(tenant))?;
        if let Some(r)=self.tx.query_opt(&format!("select normalized_username from {s}.tenant_member_aliases where tenant_id=$1 and account_id=$2 and active"),&[&tenant,&account]).map_err(access_db_error)?{
            return if r.get::<_,&str>(0)==alias {Ok(())}else{Err(JoinError::Conflict("username_already_set"))};
        }
        claim_alias(&mut self.tx, s, tenant, account, alias)?;
        self.tx.execute(&format!("insert into {s}.personal_audit_events(id,account_id,session_id,tenant_id,operation,outcome,occurred_at_epoch)
            values($1,$2,$3,$4,'set_member_username','assigned',$5)"),&[&event,&account,&session,&tenant,&epoch(now)?]).map_err(access_db_error)?;
        Ok(())
    }
    fn context(
        &mut self,
        actor: &PersonalActor,
        locator: JoinLocator,
        now: SystemTime,
    ) -> Result<Option<JoinContext>, JoinError> {
        let s = self.schema;
        let account_id = Uuid::parse_str(&actor.account_id).map_err(|_| JoinError::Unauthorized)?;
        let session_id = Uuid::parse_str(&actor.session_id).map_err(|_| JoinError::Unauthorized)?;
        let hint=match &locator{
            JoinLocator::Link(digest)=>self.tx.query_opt(&format!("select tenant_id,generation from {s}.tenant_join_links where token_digest=$1"),&[&digest.as_slice()]),
            JoinLocator::Intent(id)=>self.tx.query_opt(&format!("select tenant_id,link_generation from {s}.tenant_join_intents where id=$1 and account_id=$2 and session_id=$3"),&[id,&account_id,&session_id]),
        }.map_err(access_db_error)?;
        let Some(hint) = hint else { return Ok(None) };
        let tenant: &str = hint.get(0);
        let generation: i64 = hint.get(1);
        let target = self
            .tx
            .query_one(
                &format!("select name,status from {s}.access_tenants where id=$1 for update"),
                &[&tenant],
            )
            .map_err(access_db_error)?;
        let account = self.lock_personal(actor, account_id, session_id, now, None)?;
        let policy = settings(&mut self.tx, s, tenant)?.ok_or(JoinError::NotFound)?;
        let link=self.tx.query_one(&format!("select revoked_at_epoch is null,expires_at_epoch from {s}.tenant_join_links where tenant_id=$1 and generation=$2"),&[&tenant,&generation]).map_err(access_db_error)?;
        let member=self.tx.query_opt(&format!("select status,voluntary_leave from {s}.access_memberships where tenant_id=$1 and account_id=$2 for update"),
            &[&tenant,&account_id]).map_err(access_db_error)?;
        let membership = member
            .as_ref()
            .map(|r| match r.get::<_, &str>(0) {
                "active" => Ok(MembershipStatus::Active),
                "suspended" => Ok(MembershipStatus::Suspended),
                "removed" => Ok(MembershipStatus::Removed),
                _ => Err(invalid()),
            })
            .transpose()?;
        let intent = match locator {
            JoinLocator::Intent(id) => {
                let r=self.tx.query_one(&format!("select i.email,i.policy_version,i.expires_at_epoch,i.consumed_at_epoch is not null,i.proved_at_epoch is not null,
                    c.created_at_epoch,c.id,c.code_key_id,c.code_digest,c.attempts,c.consumed_at_epoch is null and c.expires_at_epoch>$2
                    from {s}.tenant_join_intents i left join {s}.personal_challenges c on c.id=i.challenge_id where i.id=$1 for update of i"),
                    &[&id,&epoch(now)?]).map_err(access_db_error)?;
                let challenge = if r.get::<_, Option<bool>>(10) == Some(true) {
                    Some((r.get(6), decode_digest(&r, 7, 8)?, r.get(9)))
                } else {
                    None
                };
                Some(JoinIntent {
                    id,
                    email: r.get(0),
                    policy_version: r.get::<_, i64>(1) as u64,
                    expires: time(r.get(2))?,
                    consumed: r.get(3),
                    proved: r.get(4),
                    last_sent: r.get::<_, Option<i64>>(5).map(time).transpose()?,
                    challenge,
                })
            }
            JoinLocator::Link(_) => None,
        };
        Ok(Some(JoinContext {
            settings: policy,
            tenant_name: target.get(0),
            account_id,
            session_id,
            entry_id: actor.entry_id.clone(),
            email: account.get(0),
            generation,
            tenant_active: target.get::<_, &str>(1) == "active",
            open: target.get::<_, &str>(1) == "active" && link.get::<_, bool>(0),
            session_expires: time(account.get(1))?,
            link_expires: time(link.get(1))?,
            membership,
            voluntary_leave: member.is_some_and(|r| r.get(1)),
            intent,
        }))
    }
    fn insert_intent(
        &mut self,
        c: &JoinContext,
        id: Uuid,
        expires: SystemTime,
    ) -> Result<(), JoinError> {
        let s = self.schema;
        self.tx.execute(&format!("insert into {s}.tenant_join_intents(id,account_id,session_id,email,tenant_id,link_generation,policy_version,expires_at_epoch)
            values($1,$2,$3,$4,$5,$6,$7,$8)"),&[&id,&c.account_id,&c.session_id,&c.email,&c.settings.tenant_id,&c.generation,&(c.settings.admission_version as i64),&epoch(expires)?]).map_err(access_db_error)?;
        Ok(())
    }
    fn receipt(
        &mut self,
        actor: Uuid,
        op: &str,
        request: Uuid,
    ) -> Result<Option<JoinReceipt>, JoinError> {
        let s = self.schema;
        self.tx.query_opt(&format!("select intent_id,parameter_key_id,parameter_digest,result from {s}.tenant_join_receipts where account_id=$1 and operation=$2 and request_id=$3"),
            &[&actor,&op,&request]).map_err(access_db_error)?.map(|r|Ok(JoinReceipt{intent:r.get(0),parameter_digest:decode_digest(&r,1,2)?,result:r.get(3)})).transpose()
    }
    fn record(
        &mut self,
        actor: Uuid,
        op: &str,
        request: Uuid,
        r: &JoinReceipt,
    ) -> Result<(), JoinError> {
        let s = self.schema;
        self.tx.execute(&format!("insert into {s}.tenant_join_receipts(account_id,operation,request_id,intent_id,parameter_key_id,parameter_digest,result) values($1,$2,$3,$4,$5,$6,$7)"),
            &[&actor,&op,&request,&r.intent,&r.parameter_digest.key_id,&r.parameter_digest.bytes.as_slice(),&r.result]).map_err(access_db_error)?;
        Ok(())
    }
    fn send_challenge(
        &mut self,
        c: &JoinContext,
        mail: &JoinMail,
        now: SystemTime,
    ) -> Result<(), JoinError> {
        let s = self.schema;
        let i = c.intent.as_ref().ok_or(JoinError::NotFound)?;
        let at = epoch(now)?;
        if self.tx.query_one(&format!("select exists(select 1 from {s}.personal_challenges where account_id=$1 and purpose='tenant_join' and created_at_epoch>$2)"),
            &[&c.account_id,&(at-60)]).map_err(access_db_error)?.get(0){return Err(JoinError::RateLimited);}
        if let Some((id, _, _)) = &i.challenge {
            self.tx
                .execute(
                    &format!("update {s}.personal_challenges set consumed_at_epoch=$2 where id=$1"),
                    &[id, &at],
                )
                .map_err(access_db_error)?;
        }
        self.tx.execute(&format!("insert into {s}.personal_challenges(id,account_id,purpose,entry_id,code_key_id,code_digest,created_at_epoch,expires_at_epoch)
            values($1,$2,'tenant_join',$3,$4,$5,$6,$7)"),&[&mail.challenge_id,&c.account_id,&c.entry_id,&mail.digest.key_id,&mail.digest.bytes.as_slice(),&at,&epoch(i.expires)?]).map_err(access_db_error)?;
        self.tx
            .execute(
                &format!("update {s}.tenant_join_intents set challenge_id=$2 where id=$1"),
                &[&i.id, &mail.challenge_id],
            )
            .map_err(access_db_error)?;
        self.tx.execute(&format!("insert into {s}.personal_email_outbox(id,challenge_id,key_id,protected_payload,created_at_epoch)
            values($1,$2,$3,$4,$5)"),&[&mail.outbox_id,&mail.challenge_id,&mail.envelope.key_id,&mail.envelope.ciphertext,&at]).map_err(access_db_error)?;
        Ok(())
    }
    fn record_verification(
        &mut self,
        intent: Uuid,
        id: Uuid,
        correct: bool,
        now: SystemTime,
    ) -> Result<(), JoinError> {
        let s = self.schema;
        let at = epoch(now)?;
        self.tx.execute(&format!("update {s}.personal_challenges set attempts=attempts+1,consumed_at_epoch=case when $2 then $3::bigint else null end where id=$1"),
            &[&id,&correct,&at]).map_err(access_db_error)?;
        if correct {
            self.tx
                .execute(
                    &format!("update {s}.tenant_join_intents set proved_at_epoch=$2 where id=$1"),
                    &[&intent, &at],
                )
                .map_err(access_db_error)?;
        }
        Ok(())
    }
    fn accept(
        &mut self,
        c: &JoinContext,
        username: Option<&str>,
        now: SystemTime,
    ) -> Result<(), JoinError> {
        let s = self.schema;
        let tenant = &c.settings.tenant_id;
        let at = epoch(now)?;
        let i = c.intent.as_ref().ok_or(JoinError::NotFound)?;
        let created = c.membership != Some(MembershipStatus::Active);
        if created {
            let count=self.tx.execute(&format!("insert into {s}.access_memberships(tenant_id,account_id,status,joined_at_epoch)
                values($1,$2,'active',$3) on conflict(tenant_id,account_id) do update set status='active',voluntary_leave=false,
                joined_at_epoch=excluded.joined_at_epoch,removed_at_epoch=null,version=access_memberships.version+1
                where access_memberships.status='removed' and access_memberships.voluntary_leave"),&[&tenant,&c.account_id,&at]).map_err(access_db_error)?;
            if count != 1 {
                return Err(JoinError::Forbidden);
            }
            if let Some(alias) = username {
                claim_alias(&mut self.tx, s, tenant, c.account_id, alias)?;
            }
        }
        self.tx
            .execute(
                &format!("update {s}.tenant_join_intents set consumed_at_epoch=$2 where id=$1"),
                &[&i.id, &at],
            )
            .map_err(access_db_error)?;
        self.tx.execute(&format!("insert into {s}.personal_audit_events(id,account_id,session_id,tenant_id,operation,outcome,occurred_at_epoch)
            values($1,$2,$3,$4,'join_tenant',$5,$6)"),&[&i.id,&c.account_id,&c.session_id,tenant,&if created{"joined"}else{"already_member"},&at]).map_err(access_db_error)?;
        Ok(())
    }
}
pub(crate) fn claim_alias(
    tx: &mut impl PgExecutor,
    s: &str,
    tenant: &str,
    account: Uuid,
    alias: &str,
) -> Result<(), StoreError> {
    let count=tx.execute(&format!("insert into {s}.tenant_member_aliases(tenant_id,account_id,normalized_username,active) values($1,$2,$3,true)
        on conflict(tenant_id,normalized_username) do update set active=true where tenant_member_aliases.account_id=excluded.account_id"),
        &[&tenant,&account,&alias]).map_err(access_db_error)?;
    if count != 1 {
        return Err(StoreError::Conflict("username_unavailable"));
    }
    Ok(())
}
fn decode_digest(r: &Row, key: usize, bytes: usize) -> Result<SecurityDigest, StoreError> {
    Ok(SecurityDigest {
        key_id: r.get(key),
        bytes: r
            .get::<_, Vec<u8>>(bytes)
            .try_into()
            .map_err(|_| invalid())?,
    })
}

pub(crate) fn fixed_signup(
    tx: &mut impl PgExecutor,
    s: &str,
    tenant: &str,
    entry: &str,
    email: &str,
    username: Option<&str>,
) -> Result<(i64, Option<String>), StoreError> {
    let settings =
        settings(tx, s, tenant)?.ok_or(StoreError::Conflict("tenant.registration_closed"))?;
    if !settings.policy.allow_registration
        || !settings
            .policy
            .fixed_signup_entries
            .iter()
            .any(|e| e == entry)
        || !settings.policy.permits_email(email)
    {
        return Err(StoreError::Conflict("tenant.registration_closed"));
    }
    let alias = settings.policy.username(username).map_err(|e| match e {
        JoinError::Invalid(field) => StoreError::Conflict(field),
        _ => invalid(),
    })?;
    Ok((settings.admission_version as i64, alias))
}
