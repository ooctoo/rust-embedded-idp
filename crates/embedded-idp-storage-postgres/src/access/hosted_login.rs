use super::{access_db_error, epoch, invalid, time, PostgresTenantAuthTransaction};
use embedded_idp_core::{access::*, PkceChallengeMethod, StoreError};
use std::time::SystemTime;
use uuid::Uuid;

impl HostedLoginTransaction for PostgresTenantAuthTransaction<'_> {
    fn save_hosted(
        &mut self,
        record: &HostedLoginRecord,
        cookie: &[u8; 32],
        csrf: &[u8; 32],
        now: SystemTime,
    ) -> Result<(), StoreError> {
        let schema = self.schema;
        let cleanup = format!(
            "delete from {schema}.hosted_login_transactions where id in
            (select id from {schema}.hosted_login_transactions
             where expires_at_epoch<=$1 order by expires_at_epoch limit 64 for update skip locked)"
        );
        self.tx
            .execute(&cleanup, &[&epoch(now)?])
            .map_err(access_db_error)?;
        let insert = format!(
            "insert into {schema}.hosted_login_transactions
            (id,tenant_id,client_id,login_entry,issuer,profile_version,cookie_digest,csrf_digest,
             redirect_uri,scope,state,nonce,pkce_challenge,expires_at_epoch)
            values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)"
        );
        let request = &record.request;
        let version = i64::try_from(record.profile_version).map_err(|_| invalid())?;
        self.tx
            .execute(
                &insert,
                &[
                    &record.id,
                    &record.tenant_id,
                    &request.client_id,
                    &record.login_entry,
                    &record.issuer,
                    &version,
                    &cookie.as_slice(),
                    &csrf.as_slice(),
                    &request.redirect_uri,
                    &request.scope,
                    &request.state,
                    &request.nonce,
                    &request.code_challenge,
                    &epoch(record.expires)?,
                ],
            )
            .map_err(access_db_error)?;
        Ok(())
    }

    fn lock_hosted(
        &mut self,
        id: Uuid,
        cookie: &[u8; 32],
        csrf: &[u8; 32],
    ) -> Result<Option<HostedLoginRecord>, StoreError> {
        let schema = self.schema;
        let select = format!(
            "select tenant_id, issuer, login_entry, profile_version, expires_at_epoch,
            attempts, client_id, redirect_uri, scope, state, nonce, pkce_challenge
            from {schema}.hosted_login_transactions
            where id=$1 and cookie_digest=$2 and csrf_digest=$3 for update"
        );
        let Some(row) = self
            .tx
            .query_opt(&select, &[&id, &cookie.as_slice(), &csrf.as_slice()])
            .map_err(access_db_error)?
        else {
            return Ok(None);
        };
        let request = TenantAuthorizationRequest {
            response_type: "code".into(),
            client_id: row.get("client_id"),
            redirect_uri: row.get("redirect_uri"),
            scope: row.get("scope"),
            state: row.get("state"),
            nonce: row.get("nonce"),
            code_challenge: row.get("pkce_challenge"),
            code_challenge_method: Some(PkceChallengeMethod::S256),
        };
        Ok(Some(HostedLoginRecord {
            id,
            request,
            tenant_id: row.get("tenant_id"),
            issuer: row.get("issuer"),
            login_entry: row.get("login_entry"),
            profile_version: u64::try_from(row.get::<_, i64>("profile_version"))
                .map_err(|_| invalid())?,
            expires: time(row.get("expires_at_epoch"))?,
            attempts: u32::try_from(row.get::<_, i16>("attempts")).map_err(|_| invalid())?,
        }))
    }

    fn charge_hosted_attempt(&mut self, id: Uuid) -> Result<(), StoreError> {
        let schema = self.schema;
        let update = format!(
            "update {schema}.hosted_login_transactions set attempts=attempts+1
            where id=$1 and attempts<5"
        );
        let changed = self.tx.execute(&update, &[&id]).map_err(access_db_error)?;
        if changed != 1 {
            return Err(StoreError::Conflict("hosted_login.attempts"));
        }
        Ok(())
    }

    fn consume_hosted(&mut self, id: Uuid) -> Result<(), StoreError> {
        let schema = self.schema;
        let remove = format!("delete from {schema}.hosted_login_transactions where id=$1");
        if self.tx.execute(&remove, &[&id]).map_err(access_db_error)? != 1 {
            return Err(StoreError::Conflict("hosted_login.consumed"));
        }
        Ok(())
    }

    fn hosted_aliases_enabled(&mut self, tenant: &str) -> Result<bool, StoreError> {
        let schema = self.schema;
        let select = format!(
            "select username_mode<>'off' from {schema}.tenant_registration_policies
            where tenant_id=$1"
        );
        let row = self
            .tx
            .query_one(&select, &[&tenant])
            .map_err(access_db_error)?;
        Ok(row.get(0))
    }
}
