use super::*;

pub const ACCESS_V4_SCHEMA_VERSION: &str = "tenant_v8";
const DDL: &str = include_str!("../sql/tenant_v8_upgrade.sql");
const TABLES: &[&str] = &[
    "tenant_branding",
    "tenant_branding_assets",
    "tenant_registration_policies",
    "tenant_fixed_signup_entries",
    "tenant_member_aliases",
    "hosted_login_transactions",
    "tenant_join_intents",
    "tenant_join_receipts",
    "tenant_join_link_events",
    "tenant_registration_policy_events",
    "tenant_pending_signups",
    "oidc_login_profile_events",
    "oidc_login_profiles",
    "tenant_governance",
    "personal_sessions",
    "personal_challenges",
    "personal_email_outbox",
    "tenant_join_links",
    "personal_audit_events",
    "governance_request_receipts",
];
const FUNCTIONS: &[&str] = &[
    "access_visible_personal_tenant",
    "access_initialize_tenant_branding",
    "access_guard_tenant_branding",
    "access_initialize_registration_policy",
    "access_clear_left_membership",
    "access_registration_switch",
    "access_guard_profile_identity",
    "access_guard_account_kind",
    "access_guard_platform_member",
    "access_guard_governance",
    "access_require_initial_owner",
];
const COLUMNS: &[&str] = &[
    "account_kind",
    "credentials_version",
    "authentication_frozen",
    "email_verified_at_epoch",
    "email_verification_source",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovernanceMigrationFacts {
    pub version: String,
    pub tenants: i64,
    pub accounts: i64,
    pub platform_only: i64,
    pub mixed_platform_accounts: i64,
    pub legacy_unclaimed: i64,
    pub active_tenants: i64,
    pub suspended_tenants: i64,
    pub archived_tenants: i64,
    pub tenant_admins: i64,
    /// Client ID, callback position and classification. Never logs callback queries or credentials.
    pub legacy_callbacks: Vec<(String, usize, &'static str)>,
}

fn ensure_available(db: &mut impl PgExecutor, schema: &str) -> Result<(), StoreError> {
    let sql = "select exists(
           select 1 from pg_class c join pg_namespace n on n.oid=c.relnamespace
           where n.nspname=$1 and (c.relname=any($2::text[])
             or c.relname in (select name || '_pkey' from unnest($2::text[]) as t(name))
             or c.relname in ('personal_challenge_account','tenant_join_link_current','personal_outbox_claim','personal_outbox_lease',
                'personal_sessions_token_digest_key','personal_sessions_account_id_id_key','hosted_login_expiry',
                'hosted_login_transactions_cookie_digest_key','tenant_member_current_alias','tenant_join_intents_challenge_id_key',
                'tenant_branding_assets_public_asset_id_key','tenant_branding_assets_public_version',
                'tenant_branding_assets_tenant_id_created_by_request_id_key',
                'personal_email_outbox_challenge_id_key','tenant_join_links_token_digest_key'))
       ) or exists(
           select 1 from pg_proc p join pg_namespace n on n.oid=p.pronamespace
           where n.nspname=$1 and p.proname=any($3::text[])
       ) or exists(
           select 1 from information_schema.columns where table_schema=$1 and
             ((table_name='accounts' and column_name=any($4::text[]))
               or (table_name='access_state' and column_name='governance_layout') or
                (table_name='authorization_codes' and column_name='profile_version') or
                (table_name='access_memberships' and column_name='voluntary_leave'))
       ) or exists(
           select 1 from pg_trigger g join pg_class c on c.oid=g.tgrelid
           join pg_namespace n on n.oid=c.relnamespace where n.nspname=$1
           and (c.relname,g.tgname) in (('accounts','account_kind_guard'),
               ('access_memberships','platform_member_guard'),('access_tenants','tenant_requires_initial_owner'),('oidc_clients','login_profile_client_guard'),
               ('access_memberships','membership_leave_guard'),('access_tenants','registration_switch_guard'))
       ) or exists(
           select 1 from pg_constraint k join pg_class c on c.oid=k.conrelid
           join pg_namespace n on n.oid=c.relnamespace where n.nspname=$1 and (
              (c.relname='accounts' and k.conname in ('account_email_proof_pair','accounts_account_kind_check','accounts_credentials_version_check'))
              or (c.relname='access_memberships' and k.conname='membership_voluntary_leave_check')
              or (c.relname='authorization_codes' and k.conname='authorization_codes_profile_version_check'))
       )";
    let occupied: bool = db
        .query_one(sql, &[&schema, &TABLES, &FUNCTIONS, &COLUMNS])
        .map_err(access_db_error)?
        .get(0);
    if occupied {
        return Err(StoreError::Conflict("access.v4_object_conflict"));
    }
    Ok(())
}

fn check_source(db: &mut impl PgExecutor, schema: &str) -> Result<(), StoreError> {
    ensure_available(db, schema)?;
    // A version label alone does not prove the v7 device-key and membership contracts.
    let sql = format!(
        "with key_rules as materialized (
           select c.oid from pg_constraint c join pg_class t on t.oid=c.conrelid
           join pg_namespace n on n.oid=t.relnamespace
           where n.nspname=$1 and t.relname='device_proof_keys'
           and c.conname='device_proof_keys_algorithm_check' and c.convalidated
         ) select exists(select 1 from key_rules where pg_get_constraintdef(oid) like '%ml-dsa-44%'
                     and pg_get_constraintdef(oid) like '%ed25519%')
         and not exists(select 1 from {schema}.accounts a where a.registration_tenant_id is null
            or not exists(select 1 from {schema}.access_memberships m
                where (m.tenant_id,m.account_id)=(a.registration_tenant_id,a.id)))
         and not exists(select 1 from {schema}.access_memberships m
            left join {schema}.accounts a on a.id=m.account_id
            left join {schema}.access_tenants t on t.id=m.tenant_id where a.id is null or t.id is null)
         and not exists(select 1 from {schema}.access_role_bindings b
            left join {schema}.access_memberships m on (m.tenant_id,m.account_id)=(b.tenant_id,b.account_id)
            left join {schema}.access_roles r on (r.tenant_id,r.business_id,r.id)=(b.tenant_id,b.business_id,b.role_id)
            where m.account_id is null or r.id is null)"
    );
    if !db
        .query_one(&sql, &[&schema])
        .map_err(access_db_error)?
        .get::<_, bool>(0)
    {
        return Err(StoreError::Conflict("access.v4_source_incomplete"));
    }
    Ok(())
}

fn inventory(
    db: &mut impl PgExecutor,
    schema: &str,
    facts: &AccessSchemaFacts,
) -> Result<GovernanceMigrationFacts, StoreError> {
    let v8 = facts.version == ACCESS_V4_SCHEMA_VERSION;
    let platform_predicate = if v8 {
        "a.account_kind='platform_only'"
    } else {
        "platform_evidence"
    };
    let unclaimed = if v8 {
        format!("select count(*) from {schema}.tenant_governance where state='legacy_unclaimed'")
    } else {
        format!("select count(*) from {schema}.access_tenants where id<>'0'")
    };
    let sql = format!(
        "with account_scope as (
            select a.*, ($1 and (a.registration_tenant_id='0' or exists(
                 select 1 from {schema}.access_memberships m where m.tenant_id='0' and m.account_id=a.id
            ))) as platform_evidence
            from {schema}.accounts a
        ) select (select count(*) from account_scope),
            (select count(*) from account_scope a where {platform_predicate}),
            (select count(*) from account_scope a where platform_evidence and exists(
                select 1 from {schema}.access_memberships m where m.account_id=a.id and m.tenant_id<>'0'
            )), ({unclaimed}), count(*), count(*) filter(where status='active'),
            count(*) filter(where status='suspended'), count(*) filter(where status='archived'),
            (select count(distinct (b.tenant_id,b.account_id)) from {schema}.access_role_bindings b
              join {schema}.access_roles r on (r.tenant_id,r.business_id,r.id)=(b.tenant_id,b.business_id,b.role_id)
              join {schema}.access_memberships m on (m.tenant_id,m.account_id)=(b.tenant_id,b.account_id)
              join {schema}.accounts a on a.id=m.account_id
              where b.tenant_id<>'0' and r.kind='tenant_security_admin' and r.status='active'
              and m.status='active' and a.status='active')
          from {schema}.access_tenants where id<>'0'"
    );
    let row = db
        .query_one(&sql, &[&(facts.mode == TenancyMode::Enabled)])
        .map_err(access_db_error)?;
    let callback_query = format!(
        "select client_id,redirect_uris_json from {schema}.oidc_clients where client_type in ('public_desktop','confidential_web') order by client_id"
    );
    let mut legacy_callbacks = Vec::new();
    for item in db.query(&callback_query, &[]).map_err(access_db_error)? {
        let id: String = item.get(0);
        let uris: Vec<String> = serde_json::from_str(item.get(1))
            .map_err(|_| StoreError::Conflict("access.v4_invalid_callback_inventory"))?;
        for (index, uri) in uris.iter().enumerate() {
            legacy_callbacks.push((
                id.clone(),
                index,
                embedded_idp_core::classify_legacy_callback(uri),
            ));
        }
    }
    Ok(GovernanceMigrationFacts {
        legacy_callbacks,
        version: facts.version.clone(),
        accounts: row.get(0),
        platform_only: row.get(1),
        mixed_platform_accounts: row.get(2),
        legacy_unclaimed: row.get(3),
        tenants: row.get(4),
        active_tenants: row.get(5),
        suspended_tenants: row.get(6),
        archived_tenants: row.get(7),
        tenant_admins: row.get(8),
    })
}

// Include only V4 objects and the v7 objects whose definition is changed by
// this migration. Optional capabilities may independently add other columns.
fn layout(db: &mut impl PgExecutor, schema: &str) -> Result<String, StoreError> {
    let query = include_str!("../sql/tenant_v8_layout.sql");
    db.query_one(query, &[&schema, &TABLES, &COLUMNS, &FUNCTIONS])
        .map(|row| row.get(0))
        .map_err(access_db_error)
}

// Validate the recorded fingerprint before applying the additive upgrade.
fn personal_access_installed(db: &mut impl PgExecutor, schema: &str) -> Result<bool, StoreError> {
    db.query_one(
        "select exists(select 1 from information_schema.columns where table_schema=$1
        and table_name='tenant_registration_policies' and column_name='member_self_service')",
        &[&schema],
    )
    .map(|row| row.get(0))
    .map_err(access_db_error)
}

pub(super) fn validate(db: &mut impl PgExecutor, schema: &str) -> Result<(), StoreError> {
    validate_signature(db, schema)?;
    if !personal_access_installed(db, schema)? {
        return Err(StoreError::Conflict(
            "access.v4_personal_access_upgrade_required",
        ));
    }
    Ok(())
}

fn validate_signature(db: &mut impl PgExecutor, schema: &str) -> Result<(), StoreError> {
    let signature = layout(db, schema)?;
    let sql = format!(
        "select governance_layout=$1 and exists(
            select 1 from pg_attribute a join pg_class c on c.oid=a.attrelid
            join pg_namespace n on n.oid=c.relnamespace
            where n.nspname=$2 and c.relname='personal_challenges'
              and a.attname='credentials_version' and not a.attisdropped
         ) from {schema}.access_state where singleton"
    );
    let same: bool = db
        .query_one(&sql, &[&signature, &schema])
        .map_err(access_db_error)?
        .get(0);
    if !same {
        return Err(StoreError::Conflict("access.v4_layout_mismatch"));
    }
    Ok(())
}

pub(super) fn apply(db: &mut impl PgExecutor, schema: &str) -> Result<(), StoreError> {
    check_source(db, schema)?;
    db.batch_execute("set local search_path=pg_catalog")
        .map_err(access_db_error)?;
    db.batch_execute(&DDL.replace("__SCHEMA__", schema))
        .map_err(access_db_error)?;
    db.batch_execute(
        &include_str!("../sql/tenant_v8_login_profiles.sql").replace("__SCHEMA__", schema),
    )
    .map_err(access_db_error)?;
    db.batch_execute(
        &include_str!("../sql/tenant_v8_registration_policy.sql").replace("__SCHEMA__", schema),
    )
    .map_err(access_db_error)?;
    db.batch_execute(
        &include_str!("../sql/tenant_v8_hosted_login.sql").replace("__SCHEMA__", schema),
    )
    .map_err(access_db_error)?;
    db.batch_execute(&include_str!("../sql/tenant_v8_branding.sql").replace("__SCHEMA__", schema))
        .map_err(access_db_error)?;
    install_personal_access(db, schema)
}

fn install_personal_access(db: &mut impl PgExecutor, schema: &str) -> Result<(), StoreError> {
    db.batch_execute(
        &include_str!("../sql/tenant_v8_personal_access.sql")
            .replace("__SCHEMA__", schema)
            .replace(
                "__MANAGEMENT_GRANT__",
                &super::authentication::tenant_management_grant(schema),
            ),
    )
    .map_err(access_db_error)?;
    let signature = layout(db, schema)?;
    let save = format!("update {schema}.access_state set governance_layout=$1 where singleton");
    db.execute(&save, &[&signature]).map_err(access_db_error)?;
    validate(db, schema)
}

impl PostgresStorageAdapter {
    /// Installs V4 in one transaction. Existing v7 schemas require explicit upgrade.
    pub fn initialize_access_schema_v4(
        &self,
        mode: TenancyMode,
        catalog: &PermissionCatalog,
    ) -> Result<AccessSchemaFacts, StoreError> {
        self.initialize_access(mode, catalog, ACCESS_V4_SCHEMA_VERSION)
    }

    /// Reads a consistent inventory. Source data and the access-state marker are untouched.
    pub fn preflight_access_schema_v4(
        &self,
        mode: TenancyMode,
    ) -> Result<GovernanceMigrationFacts, StoreError> {
        let schema = self.schema_name();
        let mut db = self.connect()?;
        let mut tx = db
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .start()
            .map_err(access_db_error)?;
        tx.batch_execute("set transaction read only; set local search_path=pg_catalog")
            .map_err(access_db_error)?;
        validate_layout(&mut tx, schema)?;
        let facts = schema_facts(&mut tx, schema, mode)?;
        match facts.version.as_str() {
            ACCESS_PQC_SCHEMA_VERSION => check_source(&mut tx, schema)?,
            ACCESS_V4_SCHEMA_VERSION => validate_signature(&mut tx, schema)?,
            _ => return Err(StoreError::Conflict("access.v4_requires_tenant_v7")),
        }
        let report = inventory(&mut tx, schema, &facts)?;
        tx.commit().map_err(access_db_error)?;
        Ok(report)
    }

    pub fn upgrade_access_schema_v4(
        &self,
        mode: TenancyMode,
    ) -> Result<AccessSchemaFacts, StoreError> {
        let schema = self.schema_name();
        let mut db = self.connect_for_setup()?;
        let mut tx = db
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
            .start()
            .map_err(access_db_error)?;
        tx.query_one(
            "select pg_advisory_xact_lock(hashtext($1))",
            &[&format!("{schema}:embedded-idp-migration")],
        )
        .map_err(access_db_error)?;
        tx.batch_execute("set local search_path=pg_catalog")
            .map_err(access_db_error)?;
        validate_layout(&mut tx, schema)?;
        let facts = schema_facts(&mut tx, schema, mode)?;
        match facts.version.as_str() {
            ACCESS_PQC_SCHEMA_VERSION => apply(&mut tx, schema)?,
            ACCESS_V4_SCHEMA_VERSION => {
                validate_signature(&mut tx, schema)?;
                if !personal_access_installed(&mut tx, schema)? {
                    install_personal_access(&mut tx, schema)?;
                }
            }
            _ => return Err(StoreError::Conflict("access.v4_requires_tenant_v7")),
        }
        let facts = schema_facts(&mut tx, schema, mode)?;
        tx.commit().map_err(access_db_error)?;
        Ok(facts)
    }
}
