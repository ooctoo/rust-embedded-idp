use super::{support::*, *};
use tokio_postgres::Row;
impl<C: RegistrationEmailCrypto> PostgresRegistrationEmailStore<C> {
    pub(super) fn activate(
        &self,
        tx: &mut transport::Transaction<'_>,
        ctx: &Row,
        id: Uuid,
        _at: i64,
    ) -> Result<bool, RegistrationEmailError> {
        let email = String::from_utf8(self.crypto.open(
            "email",
            &self.scope,
            &id,
            &ctx.get::<_, Vec<u8>>("email_cipher"),
        )?)
        .map_err(|_| RegistrationEmailError::Unavailable)?;
        let candidate = self.signup_candidate(id, &ctx.get::<_, Vec<u8>>("password_cipher"))?;
        if !self.candidate_allowed(tx, &candidate, &email)? {
            return Ok(false);
        }
        let hash = &candidate.hash;
        let name = &candidate.name;
        let s = self.adapter.schema_name();
        let account = tx
            .query_opt(
                &format!("select * from {s}.accounts where email=$1 for update"),
                &[&email],
            )
            .map_err(db)?;
        let checked_at = now(tx)?;
        if checked_at >= ctx.get::<_, i64>("expires_at") {
            return Ok(false);
        }
        let accepted_at = ctx.get("accepted_at");
        let expected: Option<Uuid> = ctx.get("bound_account");
        if let Some(a) = account {
            if candidate.policy.is_some() {
                return Ok(false);
            }
            let aid: Uuid = a.get("id");
            let snapshot = registration_account_snapshot(
                &a.get::<_, String>("status"),
                a.get::<_, Option<String>>("registration_tenant_id"),
                a.get("registration_invalidated_at"),
            );
            if expected != Some(aid)
                || !snapshot.permits_registration(&self.scope.tenant, accepted_at)
                || ctx.get::<_, Option<i64>>("bound_revision")
                    != Some(a.get("registration_security_revision"))
            {
                return Ok(false);
            }
            let member=tx.query_opt(&format!("select status,version,registration_invalidated_at from {s}.access_memberships where tenant_id=$1 and account_id=$2 for share"),&[&self.scope.tenant,&aid]).map_err(db)?;
            if member.is_none_or(|m| {
                let snapshot = registration_membership_snapshot(
                    Some(&m.get::<_, String>("status")),
                    Some(m.get("registration_invalidated_at")),
                );
                !snapshot.permits_registration(accepted_at)
                    || Some(m.get::<_, i64>("version"))
                        != ctx.get::<_, Option<i64>>("bound_member_version")
            }) {
                return Ok(false);
            }
            let deleted = tx
                .query_opt(
                    &format!(
                        "select invalidated_at from {} where tenant=$1 and account_id=$2",
                        self.table("member_tombstones")
                    ),
                    &[&self.scope.tenant, &aid],
                )
                .map_err(db)?;
            if !registration_email_is_fresh(accepted_at, deleted.as_ref().map(|t| t.get(0))) {
                return Ok(false);
            }
            tx.execute(&format!("update {s}.accounts set password_hash=$2,display_name=$3,status='active' where id=$1"),&[&aid,&hash.expose_secret(),&name]).map_err(db)?;
        } else {
            if expected.is_some() {
                return Ok(false);
            }
            tx.batch_execute("savepoint registration_new_identity")
                .map_err(db)?;
            let aid = Uuid::now_v7();
            let inserted=tx.execute(&format!("insert into {s}.accounts(id,registration_tenant_id,email,password_hash,display_name,status,created_at_epoch) values($1,$2,$3,$4,$5,'active',$6) on conflict(email) do nothing"),&[&aid,&self.scope.tenant,&email,&hash.expose_secret(),&name,&checked_at]).map_err(db)?;
            if inserted == 0 {
                return Ok(false);
            }
            let tomb = tx
                .query_opt(
                    &format!(
                        "select invalidated_at from {} where email=$1",
                        self.table("tombstones")
                    ),
                    &[&email],
                )
                .map_err(db)?;
            if !registration_email_is_fresh(accepted_at, tomb.as_ref().map(|t| t.get(0))) {
                tx.batch_execute("rollback to savepoint registration_new_identity; release savepoint registration_new_identity").map_err(db)?;
                return Ok(false);
            }
            tx.execute(&format!("insert into {s}.access_memberships(tenant_id,account_id,status,joined_at_epoch) values($1,$2,'active',$3)"),&[&self.scope.tenant,&aid,&checked_at]).map_err(db)?;
            if let Some((_, alias)) = candidate.policy {
                if let Some(alias) = alias {
                    match crate::access::onboarding::claim_alias(
                        tx,
                        s,
                        &self.scope.tenant,
                        aid,
                        &alias,
                    ) {
                        Ok(()) => {}
                        Err(embedded_idp_core::StoreError::Conflict("username_unavailable")) => {
                            tx.batch_execute("rollback to savepoint registration_new_identity; release savepoint registration_new_identity").map_err(db)?;
                            return Ok(false);
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                tx.execute(&format!("update {s}.accounts set email_verified_at_epoch=$2,email_verification_source='fixed_signup' where id=$1"),&[&aid,&checked_at]).map_err(db)?;
            }
            tx.batch_execute("release savepoint registration_new_identity")
                .map_err(db)?;
        }
        Ok(true)
    }
}
