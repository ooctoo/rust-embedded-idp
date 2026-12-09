use super::{access_db_error, category_name, epoch, time, PostgresAccessStore};
use crate::PgTransaction;
use embedded_idp_core::{access::*, StoreError};
use std::time::SystemTime;
use tokio_postgres::IsolationLevel;
use uuid::Uuid;

fn invalid() -> StoreError {
    StoreError::Backend("invalid personal tenant onboarding projection".into())
}

fn uuid(value: &str) -> Result<Uuid, StoreError> {
    Uuid::parse_str(value).map_err(|_| invalid())
}

fn version(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| invalid())
}

fn verify_actor(
    tx: &mut PgTransaction<'_>,
    schema: &str,
    actor: &PersonalActor,
    target: Option<&str>,
    now: SystemTime,
) -> Result<Uuid, StoreError> {
    let account = uuid(&actor.account_id)?;
    let session = uuid(&actor.session_id)?;
    let result = tx.query_opt(
        &format!("select ($5::text is null or {schema}.access_visible_personal_tenant(a.id,$5)) from {schema}.personal_sessions p join {schema}.accounts a on a.id=p.account_id where p.id=$1 and p.account_id=$2 and p.entry_id=$3 and p.revoked_at_epoch is null and p.expires_at_epoch>$4 and p.credentials_version=a.credentials_version and a.account_kind='personal' and a.status='active' and a.email_verified_at_epoch is not null and a.authentication_frozen=false for update of p,a"),
        &[&session, &account, &actor.entry_id, &epoch(now)?, &target],
    ).map_err(access_db_error)?.ok_or(StoreError::Conflict("personal.session_invalid"))?;
    if !result.get::<_, bool>(0) {
        return Err(StoreError::NotFound("tenant"));
    }
    Ok(account)
}

fn tenant_receipt(
    tx: &mut PgTransaction<'_>,
    schema: &str,
    account: Uuid,
    tenant_id: &str,
    audit_id: &str,
    replayed: bool,
) -> Result<PersonalTenantCreation, StoreError> {
    let row = tx.query_opt(&format!("select t.name,t.status,t.allow_registration,t.version,t.created_at_epoch,g.state,g.owner_account_id,g.version,m.status,m.version,m.joined_at_epoch,r.id,r.key,r.name,r.status,r.version,r.created_at_epoch from {schema}.access_tenants t join {schema}.tenant_governance g on g.tenant_id=t.id join {schema}.access_memberships m on m.tenant_id=t.id and m.account_id=$2 join {schema}.access_roles r on r.tenant_id=t.id and r.kind='tenant_security_admin' where t.id=$1"), &[&tenant_id, &account]).map_err(access_db_error)?
        .ok_or_else(|| invalid())?;
    let id: String = tenant_id.into();
    let owner: Option<Uuid> = row.get(6);
    Ok(PersonalTenantCreation {
        tenant: AccessTenantRecord {
            tenant: Tenant {
                id: id.clone(),
                name: row.get(0),
                status: match row.get::<_, &str>(1) {
                    "active" => TenantStatus::Active,
                    "suspended" => TenantStatus::Suspended,
                    "archived" => TenantStatus::Archived,
                    _ => return Err(invalid()),
                },
                allow_registration: row.get(2),
            },
            version: u64::try_from(row.get::<_, i64>(3)).map_err(|_| invalid())?,
            created_at: time(row.get(4))?,
        },
        governance: TenantGovernanceRecord {
            tenant_id: id.clone(),
            state: match row.get::<_, &str>(5) {
                "owned" => TenantGovernanceState::Owned,
                "legacy_unclaimed" => TenantGovernanceState::LegacyUnclaimed,
                _ => return Err(invalid()),
            },
            owner_subject_id: owner.map(|id| id.to_string()),
            version: u64::try_from(row.get::<_, i64>(7)).map_err(|_| invalid())?,
        },
        membership: TenantMembership {
            tenant_id: id,
            subject_id: account.to_string(),
            status: match row.get::<_, &str>(8) {
                "active" => MembershipStatus::Active,
                "suspended" => MembershipStatus::Suspended,
                "removed" => MembershipStatus::Removed,
                _ => return Err(invalid()),
            },
            version: u64::try_from(row.get::<_, i64>(9)).map_err(|_| invalid())?,
            joined_at: time(row.get(10))?,
        },
        role: Role {
            id: row.get::<_, Uuid>(11).to_string(),
            tenant_id: tenant_id.into(),
            business_id: "idp".into(),
            key: row.get(12),
            name: row.get(13),
            status: match row.get::<_, &str>(14) {
                "active" => RoleStatus::Active,
                "disabled" => RoleStatus::Disabled,
                _ => return Err(invalid()),
            },
            kind: RoleKind::TenantSecurityAdmin,
            version: u64::try_from(row.get::<_, i64>(15)).map_err(|_| invalid())?,
            created_at: time(row.get(16))?,
        },
        audit_id: audit_id.into(),
        replayed,
    })
}

impl PersonalTenantOnboardingStore for PostgresAccessStore {
    fn create_personal_tenant(
        &self,
        actor: &PersonalActor,
        request_id: &str,
        name: &str,
        now: SystemTime,
        prepare: &mut dyn FnMut() -> Result<PersonalTenantInsert, AccessError>,
    ) -> Result<PersonalTenantCreation, AccessError> {
        if self.mode != TenancyMode::Enabled || !self.has_v4_governance() {
            return Err(AccessError::FeatureDisabled);
        }
        let account = uuid(&actor.account_id)?;
        let request = uuid(request_id)?;
        let mut client = self.adapter.connect()?;
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(access_db_error)?;
        let schema = self.adapter.schema_name();
        tx.query_one(
            &format!("select singleton from {schema}.access_state where singleton for update"),
            &[],
        )
        .map_err(access_db_error)?;
        verify_actor(&mut tx, schema, actor, None, now)?;
        let parameter_digest = personal_tenant_name_digest(name);
        if let Some(receipt) = tx.query_opt(&format!("select parameter_digest,tenant_id,audit_id,version from {schema}.governance_request_receipts where actor_id=$1 and operation='personal.tenant.create' and request_id=$2"), &[&account, &request]).map_err(access_db_error)? {
            let saved_tenant: String = receipt.get(1);
            let saved_audit: Uuid = receipt.get(2);
            let eligible = tx.query_opt(&format!("select t.status,g.owner_account_id,m.status from {schema}.access_tenants t join {schema}.tenant_governance g on g.tenant_id=t.id join {schema}.access_memberships m on m.tenant_id=t.id and m.account_id=$2 where t.id=$1 for update of t,g,m"), &[&saved_tenant,&account]).map_err(access_db_error)?;
            if !eligible.is_some_and(|row| row.get::<_, &str>(0) == "active" && row.get::<_, Option<Uuid>>(1) == Some(account) && row.get::<_, &str>(2) == "active") {
                return Err(AccessError::Forbidden);
            }
            let mut result = tenant_receipt(&mut tx, schema, account, &saved_tenant, &saved_audit.to_string(), true)?;
            let digest: Vec<u8> = receipt.get(0);
            let saved_name = &result.tenant.tenant.name;
            if digest.as_slice() != parameter_digest
                && !(saved_name.trim() == name && digest.as_slice() == personal_tenant_name_digest(saved_name)) {
                return Err(AccessError::Conflict("governance.request_conflict"));
            }
            result.governance.version = u64::try_from(receipt.get::<_, i64>(3)).map_err(|_| invalid())?;
            tx.commit().map_err(access_db_error)?;
            return Ok(result);
        }
        let PersonalTenantInsert {
            tenant,
            membership,
            permissions,
            role,
            binding,
            audit_id,
        } = prepare()?;
        let tenant_id = &tenant.tenant.id;
        let audit = uuid(&audit_id)?;
        if tenant.tenant.name != name
            || membership.subject_id != actor.account_id
            || membership.tenant_id != *tenant_id
            || binding.subject_id != actor.account_id
            || binding.tenant_id != *tenant_id
            || role.role.tenant_id != *tenant_id
            || tenant.tenant.status != TenantStatus::Active
            || tenant.version != 1
        {
            return Err(invalid().into());
        }
        let at = epoch(now)?;
        tx.execute(&format!("insert into {schema}.access_tenants(id,kind,name,status,allow_registration,version,created_at_epoch) values($1,'tenant',$2,'active',false,1,$3)"), &[&tenant_id, &tenant.tenant.name, &at]).map_err(access_db_error)?;
        tx.execute(&format!("insert into {schema}.access_memberships(tenant_id,account_id,status,version,joined_at_epoch) values($1,$2,'active',1,$3)"), &[&tenant_id, &account, &at]).map_err(access_db_error)?;
        tx.execute(&format!("insert into {schema}.tenant_governance(tenant_id,state,owner_account_id,version) values($1,'owned',$2,1)"), &[&tenant_id, &account]).map_err(access_db_error)?;
        for definition in &permissions {
            tx.execute(&format!("insert into {schema}.access_permissions(tenant_id,business_id,resource_type,action,category,description,enabled,archived,version,created_at_epoch) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)"), &[&definition.tenant_id, &definition.key.business_id, &definition.key.resource_type, &definition.key.action, &category_name(definition.category), &definition.description, &definition.enabled, &definition.archived, &version(definition.version)?, &at]).map_err(access_db_error)?;
        }
        tx.execute(&format!("insert into {schema}.access_roles(tenant_id,business_id,id,key,name,status,kind,version,created_at_epoch) values($1,$2,$3,$4,$5,'active','tenant_security_admin',1,$6)"), &[&tenant_id, &role.role.business_id, &uuid(&role.role.id)?, &role.role.key, &role.role.name, &at]).map_err(access_db_error)?;
        for permission in &role.permissions {
            tx.execute(&format!("insert into {schema}.access_role_permissions(tenant_id,business_id,role_id,resource_type,action) values($1,$2,$3,$4,$5)"), &[&tenant_id, &permission.business_id, &uuid(&role.role.id)?, &permission.resource_type, &permission.action]).map_err(access_db_error)?;
        }
        tx.execute(&format!("insert into {schema}.access_role_bindings(id,tenant_id,business_id,account_id,role_id,scope_kind,resource_type,resource_id,created_at_epoch,created_by) values($1,$2,$3,$4,$5,'type','idp.tenant',null,$6,$4)"), &[&uuid(&binding.id)?, &tenant_id, &binding.business_id, &account, &uuid(&role.role.id)?, &at]).map_err(access_db_error)?;
        tx.execute(&format!("insert into {schema}.personal_audit_events(id,account_id,session_id,tenant_id,operation,outcome,occurred_at_epoch) values($1,$2,$3,$4,'tenant.create','created',$5)"), &[&audit, &account, &uuid(&actor.session_id)?, &tenant_id, &at]).map_err(access_db_error)?;
        tx.execute(&format!("insert into {schema}.governance_request_receipts(actor_id,operation,request_id,parameter_digest,tenant_id,version,audit_id) values($1,'personal.tenant.create',$2,$3,$4,1,$5)"), &[&account, &request, &parameter_digest.as_slice(), &tenant_id, &audit]).map_err(access_db_error)?;
        let result = tenant_receipt(&mut tx, schema, account, tenant_id, &audit_id, false)?;
        tx.commit().map_err(access_db_error)?;
        Ok(result)
    }

    fn leave_personal_tenant(
        &self,
        actor: &PersonalActor,
        tenant_id: &str,
        audit_id: &str,
        now: SystemTime,
    ) -> Result<(), StoreError> {
        if self.mode != TenancyMode::Enabled || !self.has_v4_governance() {
            return Err(StoreError::Conflict("personal.enabled_mode_required"));
        }
        let mut client = self.adapter.connect()?;
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(access_db_error)?;
        let schema = self.adapter.schema_name();
        tx.query_one(
            &format!("select singleton from {schema}.access_state where singleton for update"),
            &[],
        )
        .map_err(access_db_error)?;
        let tenant = tx
            .query_opt(
                &format!("select status from {schema}.access_tenants where id=$1 for update"),
                &[&tenant_id],
            )
            .map_err(access_db_error)?
            .ok_or(StoreError::NotFound("tenant"))?;
        let account = verify_actor(&mut tx, schema, actor, Some(tenant_id), now)?;
        let membership = tx.query_opt(&format!("select status,version from {schema}.access_memberships where tenant_id=$1 and account_id=$2 for update"), &[&tenant_id,&account]).map_err(access_db_error)?.ok_or(StoreError::NotFound("membership"))?;
        let status: &str = membership.get(0);
        if status != "active" {
            return Err(StoreError::Conflict("membership_not_active"));
        }
        let owner: Option<Uuid> = tx
            .query_opt(
                &format!(
                    "select owner_account_id from {schema}.tenant_governance where tenant_id=$1"
                ),
                &[&tenant_id],
            )
            .map_err(access_db_error)?
            .ok_or(StoreError::NotFound("tenant_governance"))?
            .get(0);
        if owner == Some(account) {
            return Err(StoreError::Conflict("tenant_owner_transfer_required"));
        }
        let administrator: bool = tx.query_one(&format!("select exists(select 1 from {schema}.access_role_bindings b join {schema}.access_roles r on r.tenant_id=b.tenant_id and r.id=b.role_id where b.tenant_id=$1 and b.account_id=$2 and r.kind='tenant_security_admin')"), &[&tenant_id,&account]).map_err(access_db_error)?.get(0);
        if administrator {
            return Err(StoreError::Conflict("tenant_admin_removal_required"));
        }
        let at = epoch(now)?;
        let previous_version: i64 = membership.get(1);
        let next_version = previous_version.checked_add(1).ok_or_else(invalid)?;
        if tx.execute(&format!("update {schema}.access_memberships set status='removed',version=$3,removed_at_epoch=$4,voluntary_leave=true where tenant_id=$1 and account_id=$2 and version=$5 and status='active'"), &[&tenant_id,&account,&next_version,&at,&previous_version]).map_err(access_db_error)? != 1 { return Err(StoreError::Conflict("access.concurrent_write")); }
        tx.execute(
            &format!(
                "delete from {schema}.access_role_bindings where tenant_id=$1 and account_id=$2"
            ),
            &[&tenant_id, &account],
        )
        .map_err(access_db_error)?;
        tx.execute(&format!("update {schema}.auth_sessions set status='revoked' where tenant_id=$1 and account_id=$2 and status<>'revoked'"), &[&tenant_id,&account]).map_err(access_db_error)?;
        tx.execute(&format!("update {schema}.refresh_tokens f set revoked_at_epoch=$3,revocation_reason='administrative' where f.tenant_id=$1 and f.revoked_at_epoch is null and exists(select 1 from {schema}.auth_sessions x where x.tenant_id=f.tenant_id and x.id=f.session_id and x.account_id=$2)"), &[&tenant_id,&account,&at]).map_err(access_db_error)?;
        tx.execute(
            &format!(
                "delete from {schema}.authorization_codes where tenant_id=$1 and account_id=$2"
            ),
            &[&tenant_id, &account],
        )
        .map_err(access_db_error)?;
        tx.execute(
            &format!(
                "delete from {schema}.email_verification_codes where tenant_id=$1 and account_id=$2"
            ),
            &[&tenant_id, &account],
        )
        .map_err(access_db_error)?;
        tx.execute(&format!("update {schema}.auth_tenant_selections set revoked_at_epoch=$3 where account_id=$2 and (source_tenant_id=$1 or source_tenant_id is null) and revoked_at_epoch is null"), &[&tenant_id,&account,&at]).map_err(access_db_error)?;
        tx.execute(&format!("update {schema}.account_device_bindings set status='unbound',unbound_at_epoch=$3,version=version+1 where tenant_id=$1 and account_id=$2 and status<>'unbound'"), &[&tenant_id,&account,&at]).map_err(access_db_error)?;
        tx.execute(&format!("insert into {schema}.personal_audit_events(id,account_id,session_id,tenant_id,operation,outcome,occurred_at_epoch) values($1,$2,$3,$4,'tenant.leave','left',$5)"), &[&uuid(audit_id)?,&account,&uuid(&actor.session_id)?,&tenant_id,&at]).map_err(access_db_error)?;
        let _ = tenant;
        tx.commit().map_err(access_db_error)
    }
}
