use super::*;
use crate::PgTransaction;
use embedded_idp_core::{
    access::{
        integration_credentials::*, integration_oauth::*, AccessActor, IntegrationRoleGrant,
        IntegrationUserInfo, ResourceScope, RoleBindingScope, UserInfoField,
    },
    SecretString,
};
use tokio_postgres::IsolationLevel;

const TABLES: &[&str] = &[
    "integration_services",
    "integration_service_bindings",
    "integration_credentials",
    "integration_credential_events",
    "integration_decision_state",
];
const PREVIOUS_VERSION: &str = "integration_decisions_v1";
const SCOPE_TABLE: &str = "integration_binding_grants";
const V2: &str = "integration_decisions_v2";
const VERSION: &str = "integration_decisions_v3";
const USAGE_VERSION: &str = "integration_usage_v1";
const USAGE_TABLES: &[&str] = &[
    "integration_credential_usage_latest",
    "integration_credential_usage_hours",
    "integration_usage_state",
];
const OAUTH_VERSION: &str = "integration_oauth_v1";
const OAUTH_TABLES: &[&str] = &[
    "integration_oauth_modes",
    "integration_oauth_mode_events",
    "integration_application_tokens",
    "integration_oauth_state",
    "integration_oauth_materials",
    "integration_oauth_material_events",
    "integration_oauth_assertions",
];
fn layout(db: &mut impl PgExecutor, s: &str, version: &str) -> Result<String, StoreError> {
    let mut tables = match version {
        USAGE_VERSION => USAGE_TABLES,
        OAUTH_VERSION => OAUTH_TABLES,
        _ => TABLES,
    }
    .to_vec();
    if version == VERSION {
        tables.push(SCOPE_TABLE);
    }
    // The initial receipt is derived immediately after executing the owned DDL.
    // Verify the columns, validated constraints and indexes again on restart.
    // Restrict each set of catalog OIDs before deparsing. Independent schema
    // migrations may concurrently drop objects outside this capability.
    let sql = "with rel as materialized (
        select c.oid, c.relname from pg_class c
        join pg_namespace n on n.oid = c.relnamespace
        where n.nspname = $1 and c.relkind = 'r' and c.relname = any($2::text[])
    ), cols as materialized (
        select r.relname, a.attname, a.atttypid, a.atttypmod, a.attnotnull,
               ad.adbin, ad.adrelid
        from rel r join pg_attribute a on a.attrelid = r.oid
        left join pg_attrdef ad on ad.adrelid = r.oid and ad.adnum = a.attnum
        where a.attnum > 0 and not a.attisdropped
    ), cons as materialized (
        select r.relname, c.oid, c.convalidated
        from rel r join pg_constraint c on c.conrelid = r.oid
    ), idx as materialized (
        select r.relname, i.indexrelid, i.indisvalid
        from rel r join pg_index i on i.indrelid = r.oid
    ), defs as (
        select concat_ws(':', relname, 'column', attname,
            format_type(atttypid, atttypmod), attnotnull, pg_get_expr(adbin, adrelid)) as d
        from cols
        union all
        select concat_ws(':', relname, 'constraint', pg_get_constraintdef(oid), convalidated)
        from cons
        union all
        select concat_ws(':', relname, 'index', pg_get_indexdef(indexrelid), indisvalid)
        from idx
    ) select md5(coalesce(string_agg(d,chr(10) order by d),'')) from defs";
    let row = db.query_one(sql, &[&s, &tables]).map_err(access_db_error)?;
    Ok(row.get(0))
}
fn verify(db: &mut impl PgExecutor, s: &str, version: &str) -> Result<(), StoreError> {
    let current = layout(db, s, version)?;
    let sql = format!(
        "select exists (
        select 1 from {s}.integration_decision_state
        where singleton and version=$1 and layout=$2
    )"
    );
    let valid: bool = db
        .query_one(&sql, &[&version, &current])
        .map_err(access_db_error)?
        .get(0);
    if !valid {
        return Err(StoreError::Conflict("integration.schema_version_or_layout"));
    }
    Ok(())
}
impl PostgresStorageAdapter {
    pub fn prepare_integration_decisions(&self, mode: TenancyMode) -> Result<(), StoreError> {
        let s = self.schema_name();
        let mut db = self.connect()?;
        let mut tx = db.transaction().map_err(access_db_error)?;
        tx.query_one(
            "select pg_advisory_xact_lock(hashtext($1))",
            &[&format!("{s}:embedded-idp-migration")],
        )
        .map_err(access_db_error)?;
        validate_layout(&mut tx, s)?;
        schema_facts(&mut tx, s, mode)?;
        tx.batch_execute("set local search_path=pg_catalog")
            .map_err(access_db_error)?;
        let count_sql = "select count(*) from pg_class c
            join pg_namespace n on n.oid=c.relnamespace
            where n.nspname=$1 and c.relname=any($2::text[])";
        let count: i64 = tx
            .query_one(count_sql, &[&s, &TABLES])
            .map_err(access_db_error)?
            .get(0);
        if count == 0 {
            tx.batch_execute(
                &include_str!("../sql/integration_decisions_v1.sql").replace("__SCHEMA__", s),
            )
            .map_err(access_db_error)?;
            let signature = layout(&mut tx, s, PREVIOUS_VERSION)?;
            let sql = format!(
                "insert into {s}.integration_decision_state(singleton,version,layout) values(true,$1,$2)"
            );
            tx.execute(&sql, &[&PREVIOUS_VERSION, &signature])
                .map_err(access_db_error)?;
        } else if count != TABLES.len() as i64 {
            return Err(StoreError::Conflict("integration.schema_object_conflict"));
        }
        let mut version: String = tx
            .query_one(
                &format!(
                    "select version from {s}.integration_decision_state where singleton for update"
                ),
                &[],
            )
            .map_err(access_db_error)?
            .get(0);
        if version == PREVIOUS_VERSION {
            verify(&mut tx, s, PREVIOUS_VERSION)?;
            tx.batch_execute(&format!("alter table {s}.integration_services add column read_user_info boolean not null default false"))
                .map_err(access_db_error)?;
            let signature = layout(&mut tx, s, V2)?;
            tx.execute(&format!("update {s}.integration_decision_state set version=$1,layout=$2 where singleton"),
                &[&V2, &signature]).map_err(access_db_error)?;
            version = V2.into();
        }
        if version == V2 {
            verify(&mut tx, s, V2)?;
            tx.batch_execute(
                &include_str!("../sql/integration_decisions_v3.sql").replace("__SCHEMA__", s),
            )
            .map_err(access_db_error)?;
            let signature = layout(&mut tx, s, VERSION)?;
            tx.execute(&format!("update {s}.integration_decision_state set version=$1,layout=$2 where singleton"),
                &[&VERSION, &signature]).map_err(access_db_error)?;
        }
        verify(&mut tx, s, VERSION)?;
        tx.commit().map_err(access_db_error)
    }
    pub fn inspect_integration_decisions(&self, mode: TenancyMode) -> Result<(), StoreError> {
        let mut db = self.connect()?;
        let s = self.schema_name();
        let mut tx = db.transaction().map_err(access_db_error)?;
        tx.batch_execute("set local search_path=pg_catalog")
            .map_err(access_db_error)?;
        schema_facts(&mut tx, s, mode)?;
        verify(&mut tx, s, VERSION)?;
        tx.commit().map_err(access_db_error)
    }
}
impl PostgresStorageAdapter {
    pub fn prepare_integration_usage(&self, mode: TenancyMode) -> Result<(), StoreError> {
        let mut db = self.connect()?;
        let s = self.schema_name();
        let mut tx = db.transaction().map_err(access_db_error)?;
        tx.query_one(
            "select pg_advisory_xact_lock(hashtext($1))",
            &[&format!("{s}:embedded-idp-migration")],
        )
        .map_err(access_db_error)?;
        tx.batch_execute("set local search_path=pg_catalog")
            .map_err(access_db_error)?;
        schema_facts(&mut tx, s, mode)?;
        verify(&mut tx, s, VERSION)?;
        let count: i64 = tx
            .query_one(
                "select count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace
            where n.nspname=$1 and c.relname=any($2::text[])",
                &[&s, &USAGE_TABLES],
            )
            .map_err(access_db_error)?
            .get(0);
        if count == 0 {
            tx.batch_execute(
                &include_str!("../sql/integration_usage_v1.sql").replace("__SCHEMA__", s),
            )
            .map_err(access_db_error)?;
            let signature = layout(&mut tx, s, USAGE_VERSION)?;
            tx.execute(
                &format!("insert into {s}.integration_usage_state values(true,$1,$2)"),
                &[&USAGE_VERSION, &signature],
            )
            .map_err(access_db_error)?;
        }
        verify_usage(&mut tx, s)?;
        tx.commit().map_err(access_db_error)
    }

    pub fn inspect_integration_usage(&self) -> Result<(), StoreError> {
        let mut db = self.connect()?;
        let mut tx = db.transaction().map_err(access_db_error)?;
        tx.batch_execute("set local search_path=pg_catalog")
            .map_err(access_db_error)?;
        verify_usage(&mut tx, self.schema_name())?;
        tx.commit().map_err(access_db_error)
    }
}

fn verify_usage(db: &mut impl PgExecutor, schema: &str) -> Result<(), StoreError> {
    let signature = layout(db, schema, USAGE_VERSION)?;
    let valid: bool = db
        .query_one(
            &format!(
                "select exists(select 1 from {schema}.integration_usage_state
        where singleton and version=$1 and layout=$2)"
            ),
            &[&USAGE_VERSION, &signature],
        )
        .map_err(access_db_error)?
        .get(0);
    if valid {
        Ok(())
    } else {
        Err(StoreError::Conflict(
            "integration.usage_schema_version_or_layout",
        ))
    }
}

impl CredentialUsageStore for PostgresAccessStore {
    fn record(&self, event: &CredentialUsageEvent) -> Result<(), StoreError> {
        let s = self.adapter.schema_name();
        let at = i64::try_from(event.observed_at).map_err(|_| invalid())?;
        let hour = at - at % 3600;
        let mut db = self.adapter.connect()?;
        let mut tx = db.transaction().map_err(access_db_error)?;
        tx.execute(&format!("insert into {s}.integration_credential_usage_latest as prev
            (service_id,credential_id,last_authenticated_at,last_success_at) values($2,$1,$3,$4)
            on conflict(service_id,credential_id) do update set last_authenticated_at=greatest(prev.last_authenticated_at,excluded.last_authenticated_at),
            last_success_at=greatest(prev.last_success_at,excluded.last_success_at)"),
            &[&event.credential_id,&event.service_id,&at,&event.successful.then_some(at)]).map_err(access_db_error)?;
        tx.execute(&format!("insert into {s}.integration_credential_usage_hours as bucket
            (service_id,credential_id,hour,endpoint,outcome,mode,calls) values($2,$1,$3,$4,$5,$6,1)
            on conflict(service_id,credential_id,hour,mode,endpoint,outcome) do update set calls=bucket.calls+1"),
            &[&event.credential_id,&event.service_id,&hour,&event.endpoint,&event.outcome,&event.mode]).map_err(access_db_error)?;
        tx.commit().map_err(access_db_error)
    }

    fn read(
        &self,
        service_id: &str,
        credential_id: &str,
        from: u64,
        to: u64,
    ) -> Result<CredentialUsage, StoreError> {
        let s = self.adapter.schema_name();
        let mut db = self.adapter.connect()?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .map_err(access_db_error)?;
        let latest = tx.query_opt(&format!("select last_authenticated_at,last_success_at from {s}.integration_credential_usage_latest
            where service_id=$1 and credential_id=$2"),
            &[&service_id,&credential_id]).map_err(access_db_error)?;
        let from = i64::try_from(from).map_err(|_| invalid())?;
        let to = i64::try_from(to).map_err(|_| invalid())?;
        let rows = tx.query(&format!("select hour,endpoint,outcome,calls,mode from {s}.integration_credential_usage_hours
            where service_id=$1 and credential_id=$2
            and hour >= $3 and hour < $4 order by hour,endpoint,outcome"), &[&service_id,&credential_id,&from,&to])
            .map_err(access_db_error)?;
        let convert = |value: i64| u64::try_from(value).map_err(|_| invalid());
        let usage = CredentialUsage {
            last_authenticated_at: latest.as_ref().map(|row| convert(row.get(0))).transpose()?,
            last_success_at: latest
                .and_then(|row| row.get::<_, Option<i64>>(1))
                .map(convert)
                .transpose()?,
            buckets: rows
                .iter()
                .map(|row| {
                    Ok(CredentialUsageBucket {
                        hour: convert(row.get(0))?,
                        mode: row.get(4),
                        endpoint: row.get(1),
                        outcome: row.get(2),
                        count: convert(row.get(3))?,
                    })
                })
                .collect::<Result<_, StoreError>>()?,
        };
        tx.commit().map_err(access_db_error)?;
        Ok(usage)
    }
}

impl PostgresAccessStore {
    pub fn purge_integration_usage(&self, before: u64) -> Result<(), StoreError> {
        let s = self.adapter.schema_name();
        let threshold = i64::try_from(before).map_err(|_| invalid())?;
        self.adapter
            .connect()?
            .execute(
                &format!("delete from {s}.integration_credential_usage_hours where hour < $1"),
                &[&threshold],
            )
            .map_err(access_db_error)?;
        Ok(())
    }
}

impl PostgresStorageAdapter {
    pub fn prepare_integration_oauth(&self, mode: TenancyMode) -> Result<(), StoreError> {
        let mut db = self.connect()?;
        let s = self.schema_name();
        let mut tx = db.transaction().map_err(access_db_error)?;
        tx.query_one(
            "select pg_advisory_xact_lock(hashtext($1))",
            &[&format!("{s}:embedded-idp-migration")],
        )
        .map_err(access_db_error)?;
        tx.batch_execute("set local search_path=pg_catalog")
            .map_err(access_db_error)?;
        schema_facts(&mut tx, s, mode)?;
        verify(&mut tx, s, VERSION)?;
        let count: i64 = tx
            .query_one(
                "select count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace
            where n.nspname=$1 and c.relname=any($2::text[])",
                &[&s, &OAUTH_TABLES],
            )
            .map_err(access_db_error)?
            .get(0);
        if count == 0 {
            tx.batch_execute(
                &include_str!("../sql/integration_oauth_v1.sql").replace("__SCHEMA__", s),
            )
            .map_err(access_db_error)?;
            let signature = layout(&mut tx, s, OAUTH_VERSION)?;
            tx.execute(
                &format!("insert into {s}.integration_oauth_state values(true,$1,$2)"),
                &[&OAUTH_VERSION, &signature],
            )
            .map_err(access_db_error)?;
        }
        verify_oauth(&mut tx, s)?;
        tx.commit().map_err(access_db_error)
    }
    pub fn inspect_integration_grants(&self, enabled: bool) -> Result<(), StoreError> {
        if enabled {
            return Ok(());
        }
        let s = self.schema_name();
        let exists: bool = self
            .connect()?
            .query_one(
                &format!(
                    "select exists(select 1 from {s}.integration_services
            where requires_user_grants and not disabled)"
                ),
                &[],
            )
            .map_err(access_db_error)?
            .get(0);
        if exists {
            Err(StoreError::Conflict("integration.user_grants_required"))
        } else {
            Ok(())
        }
    }
    pub fn inspect_integration_oauth(&self, enabled: bool) -> Result<(), StoreError> {
        let mut db = self.connect()?;
        let s = self.schema_name();
        let mut tx = db.transaction().map_err(access_db_error)?;
        tx.batch_execute("set local search_path=pg_catalog")
            .map_err(access_db_error)?;
        if enabled {
            verify_oauth(&mut tx, s)?;
        } else {
            let exists: bool = tx
                .query_one(
                    "select to_regclass($1) is not null",
                    &[&format!("{s}.integration_oauth_modes")],
                )
                .map_err(access_db_error)?
                .get(0);
            if exists && tx.query_one(&format!("select exists(select 1 from {s}.integration_oauth_modes where mode='oauth_only')"),
                &[]).map_err(access_db_error)?.get::<_, bool>(0) {
                return Err(StoreError::Conflict("integration.oauth_required"));
            }
        }
        tx.commit().map_err(access_db_error)
    }
}

fn verify_oauth(db: &mut impl PgExecutor, schema: &str) -> Result<(), StoreError> {
    let signature = layout(db, schema, OAUTH_VERSION)?;
    let valid: bool = db.query_one(&format!("select exists(select 1 from {schema}.integration_oauth_state where singleton and version=$1 and layout=$2)"),
        &[&OAUTH_VERSION,&signature]).map_err(access_db_error)?.get(0);
    if valid {
        Ok(())
    } else {
        Err(StoreError::Conflict(
            "integration.oauth_schema_version_or_layout",
        ))
    }
}

fn oauth_mode(
    db: &mut impl PgExecutor,
    s: &str,
    service: &str,
) -> Result<OAuthServiceMode, StoreError> {
    match db
        .query_opt(
            &format!(
                "select mode,version,method from {s}.integration_oauth_modes where service_id=$1"
            ),
            &[&service],
        )
        .map_err(access_db_error)?
    {
        Some(row) => Ok(OAuthServiceMode {
            mode: IntegrationAuthenticationMode::parse(row.get(0)).ok_or_else(invalid)?,
            method: ClientAuthenticationMethod::parse(row.get(2)).ok_or_else(invalid)?,
            version: u64::try_from(row.get::<_, i64>(1)).map_err(|_| invalid())?,
        }),
        None => Ok(OAuthServiceMode {
            mode: IntegrationAuthenticationMode::Direct,
            method: ClientAuthenticationMethod::SecretBasic,
            version: 1,
        }),
    }
}

fn decode_enterprise_material(row: &Row) -> Result<EnterpriseMaterial, StoreError> {
    let epoch = |at: i64| u64::try_from(at).map_err(|_| invalid());
    Ok(EnterpriseMaterial {
        material_id: row.get("material_id"),
        tenant_id: row.get("tenant_id"),
        service_id: row.get("service_id"),
        method: ClientAuthenticationMethod::parse(row.get("method")).ok_or_else(invalid)?,
        key_id: row.get("key_id"),
        public_material: row.get("public_material"),
        expires_at: epoch(row.get("expires_at"))?,
        retire_at: row
            .get::<_, Option<i64>>("retire_at")
            .map(epoch)
            .transpose()?,
        revoked: row.get("revoked"),
    })
}

fn oauth_service_identity(row: &Row, rows: &[Row]) -> Result<ServiceIdentity, StoreError> {
    Ok(ServiceIdentity {
        grant_version: u64::try_from(row.get::<_, i64>("grant_version")).map_err(|_| invalid())?,
        tenant_id: row.get("tenant_id"),
        service_id: row.get("service_id"),
        read_user_info: row.get("read_user_info"),
        requires_user_grants: true,
        bindings: rows.iter().map(decode_binding).collect(),
        grants: rows.iter().map(decode_grant).collect::<Result<_, _>>()?,
    })
}
impl IntegrationOAuthStore for PostgresAccessStore {
    fn material(
        &self,
        service: &str,
        method: ClientAuthenticationMethod,
        key_id: &str,
        now: u64,
    ) -> Result<Option<(EnterpriseMaterial, ServiceIdentity)>, StoreError> {
        let s = self.adapter.schema_name();
        let at = i64::try_from(now).map_err(|_| invalid())?;
        let scope_sql = BINDING_SCOPES.replace("{SCHEMA}", s);
        let rows = self.adapter.connect()?.query(&format!("select m.*,s.tenant_id,s.grant_version,s.read_user_info,
            b.business_id,b.token_profile,b.client_id,b.issuer,b.audience,{scope_sql}
            from {s}.integration_oauth_materials m join {s}.integration_services s using(service_id)
            join {s}.integration_oauth_modes a using(service_id) join {s}.integration_service_bindings b using(service_id)
            where m.service_id=$1 and m.method=$2 and m.key_id=$3 and a.method=m.method and a.mode='oauth_only'
            and not s.disabled and not m.revoked and m.expires_at>$4 and coalesce(m.retire_at,m.expires_at)>$4
            order by b.business_id,b.token_profile"), &[&service,&method.as_str(),&key_id,&at]).map_err(access_db_error)?;
        rows.first()
            .map(|row| {
                Ok((
                    decode_enterprise_material(row)?,
                    oauth_service_identity(row, &rows)?,
                ))
            })
            .transpose()
    }

    fn mode(&self, _: &str, service: &str) -> Result<OAuthServiceMode, StoreError> {
        oauth_mode(
            &mut self.adapter.connect()?,
            self.adapter.schema_name(),
            service,
        )
    }

    fn issue(&self, token: &IntegrationApplicationToken, now: u64) -> Result<bool, StoreError> {
        let s = self.adapter.schema_name();
        let at = i64::try_from(now).map_err(|_| invalid())?;
        let version = i64::try_from(token.grant_version).map_err(|_| invalid())?;
        let expiry = i64::try_from(token.expires_at).map_err(|_| invalid())?;
        let mut db = self.adapter.connect()?;
        let mut tx = db.transaction().map_err(access_db_error)?;
        let service = tx
            .query_opt(
                &format!(
                    "select grant_version,disabled from {s}.integration_services
            where tenant_id=$1 and service_id=$2 for update"
                ),
                &[&token.tenant_id, &token.service_id],
            )
            .map_err(access_db_error)?;
        let mode = oauth_mode(&mut tx, s, &token.service_id)?;
        if !service.is_some_and(|row| row.get::<_, i64>(0) == version && !row.get::<_, bool>(1))
            || mode.mode == IntegrationAuthenticationMode::Direct
            || mode.method != token.source.method
        {
            return Ok(false);
        }
        let method = token.source.method.as_str();
        let source = &token.source.material_id;
        let valid = if token.source.method == ClientAuthenticationMethod::SecretBasic {
            tx.query_one(&format!("select exists(select 1 from {s}.integration_credentials where service_id=$1
                and credential_id=$2 and revoked_at is null and expires_at >= $3 and coalesce(retire_at,expires_at) >= $3)"),
                &[&token.service_id,source,&expiry]).map_err(access_db_error)?.get::<_,bool>(0)
        } else {
            tx.query_one(&format!("select exists(select 1 from {s}.integration_oauth_materials where service_id=$1
                and material_id=$2 and method=$3 and not revoked and expires_at >= $4 and coalesce(retire_at,expires_at) >= $4)"),
                &[&token.service_id,source,&method,&expiry]).map_err(access_db_error)?.get::<_,bool>(0)
        };
        if !valid || expiry <= at {
            return Ok(false);
        }
        tx.execute(
            &format!("delete from {s}.integration_application_tokens where expires_at <= $1"),
            &[&at],
        )
        .map_err(access_db_error)?;
        if let Some((assertion, expires)) = &token.source.assertion {
            let expires = i64::try_from(*expires).map_err(|_| invalid())?;
            tx.execute(
                &format!("delete from {s}.integration_oauth_assertions where expires_at <= $1"),
                &[&at],
            )
            .map_err(access_db_error)?;
            if expires <= at || tx.execute(&format!("insert into {s}.integration_oauth_assertions values($1,$2,$3) on conflict do nothing"),
                &[&token.service_id,assertion,&expires]).map_err(access_db_error)? != 1 { return Ok(false); }
        }
        let scopes: Vec<_> = token.scopes.iter().map(|scope| scope.as_str()).collect();
        let issued = tx.execute(&format!("insert into {s}.integration_application_tokens
            (digest,tenant_id,service_id,source_id,method,certificate_sha256,grant_version,scopes,audience,expires_at)
            values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)"),
            &[&token.digest,&token.tenant_id,&token.service_id,source,&method,&token.source.certificate_sha256,&version,&scopes,&token.audience,&expiry])
            .map_err(access_db_error)? == 1;
        tx.commit().map_err(access_db_error)?;
        Ok(issued)
    }

    fn token(
        &self,
        digest: &str,
        now: u64,
    ) -> Result<Option<IntegrationApplicationToken>, StoreError> {
        let s = self.adapter.schema_name();
        let at = i64::try_from(now).map_err(|_| invalid())?;
        let row = self.adapter.connect()?.query_opt(&format!("select tenant_id,service_id,source_id,method,certificate_sha256,grant_version,scopes,audience,expires_at
            from {s}.integration_application_tokens where digest=$1 and expires_at > $2"), &[&digest,&at]).map_err(access_db_error)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let scopes = row
            .get::<_, Vec<String>>("scopes")
            .iter()
            .map(|value| IntegrationScope::parse(value).ok_or_else(invalid))
            .collect::<Result<_, _>>()?;
        Ok(Some(IntegrationApplicationToken {
            digest: digest.into(),
            tenant_id: row.get("tenant_id"),
            service_id: row.get("service_id"),
            source: ApplicationTokenSource {
                material_id: row.get("source_id"),
                method: ClientAuthenticationMethod::parse(row.get("method")).ok_or_else(invalid)?,
                certificate_sha256: row.get("certificate_sha256"),
                assertion: None,
            },
            grant_version: u64::try_from(row.get::<_, i64>("grant_version"))
                .map_err(|_| invalid())?,
            scopes,
            audience: row.get("audience"),
            expires_at: u64::try_from(row.get::<_, i64>("expires_at")).map_err(|_| invalid())?,
        }))
    }

    fn verify_source(
        &self,
        token: &IntegrationApplicationToken,
        now: u64,
    ) -> Result<Option<ServiceIdentity>, StoreError> {
        let s = self.adapter.schema_name();
        let at = i64::try_from(now).map_err(|_| invalid())?;
        let mut db = self.adapter.connect()?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .map_err(access_db_error)?;
        let scope_sql = BINDING_SCOPES.replace("{SCHEMA}", s);
        let rows = tx.query(&format!("select s.tenant_id,s.service_id,s.grant_version,s.read_user_info,b.business_id,b.token_profile,b.client_id,b.issuer,b.audience,{scope_sql}
            from {s}.integration_application_tokens a join {s}.integration_services s using(tenant_id,service_id)
            join {s}.integration_oauth_modes m on m.service_id=s.service_id
            left join {s}.integration_credentials c on c.credential_id=a.source_id and c.service_id=s.service_id and a.method='client_secret_basic'
            left join {s}.integration_oauth_materials k on k.material_id=a.source_id and k.service_id=s.service_id and k.method=a.method
            join {s}.integration_service_bindings b on b.service_id=s.service_id
            where a.digest=$1 and a.expires_at>$2 and a.grant_version=s.grant_version and not s.disabled
            and m.mode in ('dual','oauth_only') and m.method=a.method and
              ((c.credential_id is not null and c.revoked_at is null and c.expires_at>$2 and coalesce(c.retire_at,c.expires_at)>$2)
                or (k.material_id is not null and not k.revoked and k.expires_at>$2 and coalesce(k.retire_at,k.expires_at)>$2))
            order by b.business_id,b.token_profile"), &[&token.digest,&at]).map_err(access_db_error)?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let identity = oauth_service_identity(row, &rows)?;
        tx.commit().map_err(access_db_error)?;
        Ok(Some(identity))
    }
}

fn decode_binding(r: &Row) -> ServiceBinding {
    ServiceBinding {
        business_id: r.get("business_id"),
        token_profile: r.get("token_profile"),
        client_id: r.get("client_id"),
        issuer: r.get("issuer"),
        audience: r.get("audience"),
    }
}
fn decode_grant(r: &Row) -> Result<BindingGrant, StoreError> {
    let mut scopes: Vec<_> = r
        .get::<_, Vec<String>>("scopes")
        .iter()
        .map(|value| IntegrationScope::parse(value).ok_or_else(invalid))
        .collect::<Result<_, _>>()?;
    scopes.sort_unstable();
    Ok(BindingGrant {
        business_id: r.get("business_id"),
        token_profile: r.get("token_profile"),
        scopes,
    })
}

const BINDING_SCOPES: &str = "array(select g.scope from {SCHEMA}.integration_binding_grants g
    where (g.service_id,g.business_id,g.token_profile)=(b.service_id,b.business_id,b.token_profile)) as scopes";

fn decode_meta(r: &Row) -> Result<CredentialMetadata, StoreError> {
    let epoch = |v: i64| u64::try_from(v).map_err(|_| invalid());
    Ok(CredentialMetadata {
        credential_id: r.get("credential_id"),
        issued_at_unix_secs: epoch(r.get("issued_at"))?,
        expires_at_unix_secs: epoch(r.get("expires_at"))?,
        old_valid_until_unix_secs: r
            .get::<_, Option<i64>>("retire_at")
            .map(epoch)
            .transpose()?,
        revoked_at_unix_secs: r
            .get::<_, Option<i64>>("revoked_at")
            .map(epoch)
            .transpose()?,
    })
}
impl IntegrationCredentialStore for PostgresAccessStore {
    type Tx<'a> = PostgresAccessAdminTransaction<'a>;
    fn credential_transaction<T>(
        &self,
        run: impl FnOnce(&mut Self::Tx<'_>) -> Result<T, CredentialError>,
    ) -> Result<T, CredentialError> {
        let mut db = self.adapter.connect()?;
        let tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(access_db_error)?;
        let mut tx = PostgresAccessAdminTransaction {
            tx,
            schema: self.adapter.schema_name(),
            mode: self.mode,
            actor: None,
            v4_governance: self.v4_governance,
        };
        let value = run(&mut tx)?;
        tx.tx.commit().map_err(access_db_error)?;
        Ok(value)
    }
    fn candidate(&self, kid: &str) -> Result<Option<CredentialCandidate>, StoreError> {
        let s = self.adapter.schema_name();
        let scope_sql = BINDING_SCOPES.replace("{SCHEMA}", s);
        let sql=format!("select c.*,s.tenant_id,s.disabled,s.read_user_info,s.grant_version,s.requires_user_grants,b.business_id,b.token_profile,b.client_id,b.issuer,b.audience,{scope_sql}
            from {s}.integration_credentials c
            join {s}.integration_services s using(service_id)
            join {s}.integration_service_bindings b using(service_id)
            where credential_id=$1
            order by b.business_id,b.token_profile");
        let rows = self
            .adapter
            .connect()?
            .query(&sql, &[&kid])
            .map_err(access_db_error)?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        Ok(Some(CredentialCandidate {
            identity: ServiceIdentity {
                read_user_info: row.get("read_user_info"),
                requires_user_grants: row.get("requires_user_grants"),
                grant_version: u64::try_from(row.get::<_, i64>("grant_version"))
                    .map_err(|_| invalid())?,
                grants: rows.iter().map(decode_grant).collect::<Result<_, _>>()?,
                service_id: row.get("service_id"),
                tenant_id: row.get("tenant_id"),
                bindings: rows.iter().map(decode_binding).collect(),
            },
            disabled: row.get("disabled"),
            metadata: decode_meta(row)?,
            digest: SecretString::new(row.get::<_, String>("digest")),
        }))
    }
}
fn changed(n: u64) -> Result<(), StoreError> {
    if n == 1 {
        Ok(())
    } else {
        Err(invalid())
    }
}
impl PostgresAccessAdminTransaction<'_> {
    fn insert_grants(&mut self, service: &ServiceIdentity) -> Result<(), StoreError> {
        let s = self.schema;
        let id = &service.service_id;
        for grant in &service.grants {
            let sql = format!("insert into {s}.integration_binding_grants(service_id,business_id,token_profile,scope)
                select $1,$2,$3,unnest($4::text[])");
            let scopes: Vec<_> = grant.scopes.iter().map(|scope| scope.as_str()).collect();
            self.tx
                .execute(
                    &sql,
                    &[id, &grant.business_id, &grant.token_profile, &scopes],
                )
                .map_err(access_db_error)?;
        }
        Ok(())
    }
}
fn material_receipt(
    tx: &mut PgTransaction<'_>,
    s: &str,
    ctx: &embedded_idp_core::access::AccessAdminContext,
    tenant: &str,
    service: &str,
    request: &str,
    parameters: &serde_json::Value,
) -> Result<Option<EnterpriseMaterial>, CredentialError> {
    let row = tx.query_opt(&format!("select m.*,e.tenant_id,e.actor_id,e.actor_tenant,e.parameters::text as parameters
        from {s}.integration_oauth_material_events e join {s}.integration_oauth_materials m using(material_id)
        where e.tenant_id=$1 and e.request_id=$2"), &[&tenant,&request]).map_err(access_db_error)?;
    let Some(row) = row else {
        return Ok(None);
    };
    if row.get::<_, &str>("service_id") != service
        || row.get::<_, &str>("actor_id") != ctx.actor.subject_id
        || row.get::<_, &str>("actor_tenant") != ctx.actor.tenant_id
        || serde_json::from_str::<serde_json::Value>(row.get("parameters"))
            .map_err(|_| invalid())?
            != *parameters
    {
        return Err(CredentialError::Conflict("request_conflict"));
    }
    Ok(Some(decode_enterprise_material(&row)?))
}
fn record_material_receipt(
    tx: &mut PgTransaction<'_>,
    s: &str,
    ctx: &embedded_idp_core::access::AccessAdminContext,
    material: &EnterpriseMaterial,
    request: &str,
    at: i64,
    parameters: &serde_json::Value,
) -> Result<(), StoreError> {
    tx.execute(&format!("insert into {s}.integration_oauth_material_events values($1,$2,$3,$4,$5,$6,$7::text::jsonb,$8)"),
        &[&material.tenant_id,&request,&ctx.actor.subject_id,&ctx.actor.tenant_id,&material.service_id,&material.material_id,
            &serde_json::to_string(parameters).map_err(|_| invalid())?,&at]).map_err(access_db_error)?;
    Ok(())
}
impl IntegrationCredentialTransaction for PostgresAccessAdminTransaction<'_> {
    fn registered_businesses(&mut self, tenant: &str) -> Result<Vec<String>, StoreError> {
        let s = self.schema;
        let rows = self
            .tx
            .query(
                &format!(
                    "select distinct business_id from {s}.access_permissions
            where tenant_id=$1 and category='business' and enabled and not archived"
                ),
                &[&tenant],
            )
            .map_err(access_db_error)?;
        Ok(rows.iter().map(|row| row.get(0)).collect())
    }
    fn mode(&self) -> TenancyMode {
        self.mode
    }
    fn lookup_service(
        &mut self,
        tenant: &str,
        id: &str,
    ) -> Result<Option<ServiceDetails>, StoreError> {
        let s = self.schema;
        let sql = format!(
            "select name,disabled,created_at,read_user_info,grant_version,requires_user_grants
            from {s}.integration_services
            where tenant_id=$1 and service_id=$2 for update"
        );
        let Some(row) = self
            .tx
            .query_opt(&sql, &[&tenant, &id])
            .map_err(access_db_error)?
        else {
            return Ok(None);
        };
        let scope_sql = BINDING_SCOPES.replace("{SCHEMA}", s);
        let sql = format!("select b.business_id,b.token_profile,b.client_id,b.issuer,b.audience,{scope_sql}
            from {s}.integration_service_bindings b where b.service_id=$1 order by b.business_id,b.token_profile");
        let binding_rows = self.tx.query(&sql, &[&id]).map_err(access_db_error)?;
        let bindings = binding_rows.iter().map(decode_binding).collect();
        let grants = binding_rows
            .iter()
            .map(decode_grant)
            .collect::<Result<_, _>>()?;
        let sql = format!(
            "select credential_id,issued_at,expires_at,retire_at,revoked_at
            from {s}.integration_credentials
            where service_id=$1
            order by issued_at,credential_id"
        );
        let credentials = self
            .tx
            .query(&sql, &[&id])
            .map_err(access_db_error)?
            .iter()
            .map(decode_meta)
            .collect::<Result<_, _>>()?;
        Ok(Some(ServiceDetails {
            identity: ServiceIdentity {
                read_user_info: row.get("read_user_info"),
                requires_user_grants: row.get("requires_user_grants"),
                grant_version: u64::try_from(row.get::<_, i64>("grant_version"))
                    .map_err(|_| invalid())?,
                grants,
                service_id: id.into(),
                tenant_id: tenant.into(),
                bindings,
            },
            name: row.get("name"),
            disabled: row.get("disabled"),
            created_at_unix_secs: u64::try_from(row.get::<_, i64>("created_at"))
                .map_err(|_| invalid())?,
            observed_at_unix_secs: 0,
            credentials,
        }))
    }
    fn list_service_ids(
        &mut self,
        tenant: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, StoreError> {
        let s = self.schema;
        let sql = format!(
            "select service_id
            from {s}.integration_services
            where tenant_id=$1 and ($2::text is null or service_id>$2)
            order by service_id limit $3"
        );
        let rows = self
            .tx
            .query(&sql, &[&tenant, &after, &(limit as i64)])
            .map_err(access_db_error)?;
        Ok(rows.iter().map(|r| r.get(0)).collect())
    }
    fn lookup_receipt(
        &mut self,
        tenant: &str,
        request: &str,
    ) -> Result<Option<CredentialReceipt>, StoreError> {
        let s = self.schema;
        let sql = format!(
            "select actor_id,actor_tenant,fingerprint,service_id,issued_id
            from {s}.integration_credential_events
            where tenant_id=$1 and request_id=$2"
        );
        let row = self
            .tx
            .query_opt(&sql, &[&tenant, &request])
            .map_err(access_db_error)?;
        Ok(row.map(|r| CredentialReceipt {
            actor_id: r.get(0),
            actor_tenant: r.get(1),
            fingerprint: r.get(2),
            service_id: r.get(3),
            issued_id: r.get(4),
        }))
    }
    fn record_receipt(
        &mut self,
        tenant: &str,
        request: &str,
        kind: &str,
        target_key: Option<&str>,
        at: u64,
        r: &CredentialReceipt,
    ) -> Result<(), StoreError> {
        let s = self.schema;
        let sql=format!("insert into {s}.integration_credential_events(tenant_id,request_id,actor_id,actor_tenant,
            fingerprint,service_id,issued_id,target_key,operation,occurred_at)
            values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)");
        changed(
            self.tx
                .execute(
                    &sql,
                    &[
                        &tenant,
                        &request,
                        &r.actor_id,
                        &r.actor_tenant,
                        &r.fingerprint,
                        &r.service_id,
                        &r.issued_id,
                        &target_key,
                        &kind,
                        &(at as i64),
                    ],
                )
                .map_err(access_db_error)?,
        )
    }
    fn insert_service(&mut self, record: &ServiceDetails) -> Result<(), StoreError> {
        let s = self.schema;
        let id = &record.identity.service_id;
        let sql = format!(
            "insert into {s}.integration_services(tenant_id,service_id,name,created_at,read_user_info,requires_user_grants)
            values ($1,$2,$3,$4,$5,$6)"
        );
        self.tx
            .execute(
                &sql,
                &[
                    &record.identity.tenant_id,
                    id,
                    &record.name,
                    &(record.created_at_unix_secs as i64),
                    &record.identity.read_user_info,
                    &record.identity.requires_user_grants,
                ],
            )
            .map_err(access_db_error)?;
        for b in &record.identity.bindings {
            let sql=format!("insert into {s}.integration_service_bindings(service_id,business_id,token_profile,client_id,issuer,audience)
                values ($1,$2,$3,$4,$5,$6)");
            self.tx
                .execute(
                    &sql,
                    &[
                        id,
                        &b.business_id,
                        &b.token_profile,
                        &b.client_id,
                        &b.issuer,
                        &b.audience,
                    ],
                )
                .map_err(access_db_error)?;
        }
        self.insert_grants(&record.identity)
    }
    fn enterprise_materials(
        &mut self,
        service: &ServiceIdentity,
    ) -> Result<Vec<EnterpriseMaterial>, StoreError> {
        self.tx.query(&format!("select m.*,$2::text as tenant_id from {}.integration_oauth_materials m where service_id=$1
            order by method,key_id",self.schema), &[&service.service_id,&service.tenant_id]).map_err(access_db_error)?
            .iter().map(decode_enterprise_material).collect()
    }

    fn add_enterprise_material(
        &mut self,
        ctx: &embedded_idp_core::access::AccessAdminContext,
        material: &EnterpriseMaterial,
        input: &EnterpriseMaterialInput,
        now: u64,
    ) -> Result<EnterpriseMaterial, CredentialError> {
        let s = self.schema;
        let method = material.method.as_str();
        let parameters = serde_json::json!({"operation":"register","method":method,"key_id":material.key_id,
            "public_material":material.public_material,"expires_at":material.expires_at,"replacing":input.replacing,"overlap_seconds":input.overlap_seconds});
        if let Some(saved) = material_receipt(
            &mut self.tx,
            s,
            ctx,
            &material.tenant_id,
            &material.service_id,
            &input.request_id,
            &parameters,
        )? {
            return Ok(saved);
        }
        let at = i64::try_from(now).map_err(|_| invalid())?;
        let expires = i64::try_from(material.expires_at).map_err(|_| invalid())?;
        let oid = &material.service_id;
        if let Some(replacing) = &input.replacing {
            let until =
                i64::try_from(now.saturating_add(input.overlap_seconds)).map_err(|_| invalid())?;
            if self.tx.execute(&format!("update {s}.integration_oauth_materials set retire_at=least(expires_at,$4)
                where service_id=$1 and material_id=$2 and method=$3 and not revoked and retire_at is null and expires_at>$5"),
                &[oid,replacing,&method,&until,&at]).map_err(access_db_error)? != 1 { return Err(CredentialError::NotFound); }
        }
        let insert = self.tx.query_opt(&format!("insert into {s}.integration_oauth_materials(material_id,service_id,method,key_id,public_material,expires_at)
            values($1,$2,$3,$4,$5,$6) on conflict(service_id,method,key_id) do nothing returning *,$7::text as tenant_id"),
            &[&material.material_id,oid,&method,&material.key_id,&material.public_material,&expires,&material.tenant_id]).map_err(access_db_error)?;
        let saved = decode_enterprise_material(
            &insert.ok_or(CredentialError::Conflict("material_key_exists"))?,
        )?;
        record_material_receipt(
            &mut self.tx,
            s,
            ctx,
            &saved,
            &input.request_id,
            at,
            &parameters,
        )?;
        Ok(saved)
    }

    fn revoke_enterprise_material(
        &mut self,
        ctx: &embedded_idp_core::access::AccessAdminContext,
        service: &ServiceIdentity,
        material: &str,
        request: &str,
        now: u64,
    ) -> Result<EnterpriseMaterial, CredentialError> {
        let s = self.schema;
        let tenant = &service.tenant_id;
        let service_id = &service.service_id;
        let parameters = serde_json::json!({"operation":"revoke","material_id":material});
        if let Some(saved) = material_receipt(
            &mut self.tx,
            s,
            ctx,
            tenant,
            service_id,
            request,
            &parameters,
        )? {
            return Ok(saved);
        }
        let row = self
            .tx
            .query_opt(
                &format!(
                    "update {s}.integration_oauth_materials set revoked=true
            where service_id=$1 and material_id=$2 returning *,$3::text as tenant_id"
                ),
                &[service_id, &material, tenant],
            )
            .map_err(access_db_error)?
            .ok_or(CredentialError::NotFound)?;
        let saved = decode_enterprise_material(&row)?;
        record_material_receipt(
            &mut self.tx,
            s,
            ctx,
            &saved,
            request,
            i64::try_from(now).map_err(|_| invalid())?,
            &parameters,
        )?;
        Ok(saved)
    }
    fn change_oauth_mode(
        &mut self,
        tenant: &str,
        service: &str,
        context: &embedded_idp_core::access::AccessAdminContext,
        change: &OAuthModeChange,
        now: u64,
    ) -> Result<OAuthServiceMode, CredentialError> {
        let s = self.schema;
        let expected =
            i64::try_from(change.expected_version).map_err(|_| CredentialError::InvalidRequest)?;
        let mode = change.mode.as_str();
        let method = change.method.as_str();
        let reason = change.reason.trim();
        let old = self.tx.query_opt(&format!("select service_id,actor_id,actor_tenant,expected_version,result_version,mode,reason,method
            from {s}.integration_oauth_mode_events where tenant_id=$1 and request_id=$2"),
            &[&tenant,&change.request_id]).map_err(access_db_error)?;
        if let Some(row) = old {
            if row.get::<_, &str>(0) != service
                || row.get::<_, &str>(1) != context.actor.subject_id
                || row.get::<_, &str>(2) != context.actor.tenant_id
                || row.get::<_, i64>(3) != expected
                || row.get::<_, &str>(5) != mode
                || row.get::<_, &str>(6) != reason
                || row.get::<_, &str>(7) != method
            {
                return Err(CredentialError::Conflict("request_conflict"));
            }
            return Ok(OAuthServiceMode {
                mode: change.mode,
                method: change.method,
                version: u64::try_from(row.get::<_, i64>(4)).map_err(|_| invalid())?,
            });
        }
        let current = oauth_mode(&mut self.tx, s, service)?;
        if current.version != change.expected_version {
            return Err(CredentialError::Conflict("authentication_version"));
        }
        let mut version = expected;
        if current.mode != change.mode || current.method != change.method {
            let at = i64::try_from(now).map_err(|_| invalid())?;
            if change.method != ClientAuthenticationMethod::SecretBasic &&
                !self.tx.query_one(&format!("select exists(select 1 from {s}.integration_oauth_materials where service_id=$1
                    and method=$2 and not revoked and expires_at>$3 and coalesce(retire_at,expires_at)>$3)"),
                    &[&service,&method,&at]).map_err(access_db_error)?.get::<_,bool>(0) {
                return Err(CredentialError::Conflict("authentication_material_required"));
            }
            version = expected.checked_add(1).ok_or_else(invalid)?;
            self.tx
                .execute(
                    &format!(
                        "insert into {s}.integration_oauth_modes(service_id,mode,version,method) values($1,$2,$3,$4)
                on conflict(service_id) do update set mode=excluded.mode,version=excluded.version,method=excluded.method"
                    ),
                    &[&service, &mode, &version, &method],
                )
                .map_err(access_db_error)?;
            if change.mode == IntegrationAuthenticationMode::Direct
                || current.method != change.method
            {
                self.tx
                    .execute(
                        &format!(
                            "delete from {s}.integration_application_tokens where service_id=$1"
                        ),
                        &[&service],
                    )
                    .map_err(access_db_error)?;
            }
        }
        let at = i64::try_from(now).map_err(|_| invalid())?;
        self.tx.execute(&format!("insert into {s}.integration_oauth_mode_events(tenant_id,service_id,request_id,actor_id,actor_tenant,expected_version,result_version,mode,reason,at,method) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)"),
            &[&tenant,&service,&change.request_id,&context.actor.subject_id,&context.actor.tenant_id,&expected,&version,&mode,&reason,&at,&method])
            .map_err(access_db_error)?;
        Ok(OAuthServiceMode {
            mode: change.mode,
            method: change.method,
            version: u64::try_from(version).map_err(|_| invalid())?,
        })
    }
    fn write_grants(&mut self, service: &ServiceIdentity, previous: u64) -> Result<(), StoreError> {
        let s = self.schema;
        let previous = i64::try_from(previous).map_err(|_| invalid())?;
        let next = i64::try_from(service.grant_version).map_err(|_| invalid())?;
        changed(
            self.tx
                .execute(
                    &format!(
                        "update {s}.integration_services set grant_version=$4,read_user_info=$5,requires_user_grants=true
            where service_id=$1 and tenant_id=$2 and grant_version=$3 and not disabled"
                    ),
                    &[
                        &service.service_id,
                        &service.tenant_id,
                        &previous,
                        &next,
                        &service.read_user_info,
                    ],
                )
                .map_err(access_db_error)?,
        )?;
        self.tx
            .execute(
                &format!("delete from {s}.integration_binding_grants where service_id=$1"),
                &[&service.service_id],
            )
            .map_err(access_db_error)?;
        self.insert_grants(service)
    }

    fn grant_receipt_version(&mut self, tenant: &str, request_id: &str) -> Result<u64, StoreError> {
        let s = self.schema;
        let row = self
            .tx
            .query_one(
                &format!(
                    "select grant_version from {s}.integration_credential_events
            where tenant_id=$1 and request_id=$2 and operation='update_grants'"
                ),
                &[&tenant, &request_id],
            )
            .map_err(access_db_error)?;
        u64::try_from(row.get::<_, Option<i64>>(0).ok_or_else(invalid)?).map_err(|_| invalid())
    }

    fn record_grant_change(
        &mut self,
        tenant: &str,
        request_id: &str,
        before: &ServiceIdentity,
        after: &ServiceIdentity,
        reason: Option<&str>,
    ) -> Result<(), StoreError> {
        let s = self.schema;
        let version = i64::try_from(after.grant_version).map_err(|_| invalid())?;
        let diff: Vec<_> = before.grants.iter().zip(&after.grants).filter(|(a,b)| a != b).map(|(old,next)| {
            let added: Vec<_> = next.scopes.iter().filter(|scope| !old.scopes.contains(scope)).map(|scope| scope.as_str()).collect();
            let removed: Vec<_> = old.scopes.iter().filter(|scope| !next.scopes.contains(scope)).map(|scope| scope.as_str()).collect();
            serde_json::json!({"business_id":next.business_id,"token_profile":next.token_profile,"added":added,"removed":removed})
        }).collect();
        changed(self.tx.execute(&format!("update {s}.integration_credential_events set grant_version=$3,grant_diff=$4::text::jsonb,grant_reason=$5
            where tenant_id=$1 and request_id=$2 and operation='update_grants'"),
            &[&tenant,&request_id,&version,&serde_json::to_string(&diff).map_err(|_| invalid())?,&reason]).map_err(access_db_error)?)
    }
    fn insert_key(
        &mut self,
        id: &str,
        m: &CredentialMetadata,
        digest: &SecretString,
    ) -> Result<(), StoreError> {
        let s = self.schema;
        let sql=format!("insert into {s}.integration_credentials(service_id,credential_id,issued_at,expires_at,digest)
            values ($1,$2,$3,$4,$5)");
        changed(
            self.tx
                .execute(
                    &sql,
                    &[
                        &id,
                        &m.credential_id,
                        &(m.issued_at_unix_secs as i64),
                        &(m.expires_at_unix_secs as i64),
                        &digest.expose_secret(),
                    ],
                )
                .map_err(access_db_error)?,
        )
    }
    fn mark_retiring(&mut self, id: &str, kid: &str, until: u64) -> Result<(), StoreError> {
        let s = self.schema;
        let sql = format!(
            "update {s}.integration_credentials
            set retire_at=$3
            where service_id=$1 and credential_id=$2 and retire_at is null and revoked_at is null"
        );
        changed(
            self.tx
                .execute(&sql, &[&id, &kid, &(until as i64)])
                .map_err(access_db_error)?,
        )
    }
    fn revoke_key(&mut self, id: &str, kid: &str, at: u64) -> Result<(), StoreError> {
        let s = self.schema;
        let sql = format!(
            "update {s}.integration_credentials
            set revoked_at=$3
            where service_id=$1 and credential_id=$2"
        );
        changed(
            self.tx
                .execute(&sql, &[&id, &kid, &(at as i64)])
                .map_err(access_db_error)?,
        )
    }
    fn disable_service(&mut self, tenant: &str, id: &str) -> Result<(), StoreError> {
        let s = self.schema;
        let sql = format!(
            "update {s}.integration_services
            set disabled=true
            where tenant_id=$1 and service_id=$2"
        );
        changed(
            self.tx
                .execute(&sql, &[&tenant, &id])
                .map_err(access_db_error)?,
        )
    }
}

impl embedded_idp_core::access::IntegrationUserInfoStore for PostgresAccessStore {
    fn user_info(
        &self,
        actor: &embedded_idp_core::access::AccessActor,
        business: &str,
    ) -> Result<Option<embedded_idp_core::access::IntegrationUserInfo>, StoreError> {
        self.user_info_fields(actor, business, &UserInfoField::ALL)
    }

    fn user_info_fields(
        &self,
        actor: &AccessActor,
        business: &str,
        fields: &[UserInfoField],
    ) -> Result<Option<IntegrationUserInfo>, StoreError> {
        let s = self.adapter.schema_name();
        let account = Uuid::parse_str(&actor.subject_id).map_err(|_| invalid())?;
        let session = Uuid::parse_str(&actor.session_id).map_err(|_| invalid())?;
        self.mode
            .validate_business_tenant(&actor.tenant_id)
            .map_err(|_| invalid())?;
        let mut db = self.adapter.connect()?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .map_err(access_db_error)?;
        self.verify(&mut tx)?;
        let freeze = if self.v4_governance {
            "and not a.authentication_frozen"
        } else {
            ""
        };
        let email = if fields.contains(&UserInfoField::Email) {
            "a.email"
        } else {
            "''::text"
        };
        let name = if fields.contains(&UserInfoField::Profile) {
            "a.display_name"
        } else {
            "null::text"
        };
        let sql = format!("select {email} as email,{name} as display_name from {s}.accounts a
            join {s}.access_memberships m on m.account_id=a.id and m.tenant_id=$1 and m.status='active'
            join {s}.access_tenants t on t.id=m.tenant_id and t.status='active'
            join {s}.auth_sessions ss on ss.tenant_id=m.tenant_id and ss.account_id=a.id and ss.id=$3
            where a.id=$2 and a.status='active' {freeze} and ss.purpose='business' and ss.status='active'
              and ss.expires_at_epoch>extract(epoch from current_timestamp)");
        let Some(row) = tx
            .query_opt(&sql, &[&actor.tenant_id, &account, &session])
            .map_err(access_db_error)?
        else {
            return Ok(None);
        };
        let mut info = IntegrationUserInfo {
            display_name: row.get("display_name"),
            email: row.get("email"),
            roles: Vec::new(),
        };
        if !fields.contains(&UserInfoField::Entitlements) {
            tx.commit().map_err(access_db_error)?;
            return Ok(Some(info));
        }
        // A business-admin binding covers all enabled business permissions. An ordinary binding
        // covers only grants of its role for its bound resource type and specific instance/type.
        let sql = format!("select b.id,b.role_id,r.key,r.name,b.scope_kind,b.resource_type,b.resource_id,p.resource_type as permission_type,p.action
            from {s}.access_role_bindings b
            join {s}.access_roles r on (r.tenant_id,r.business_id,r.id)=(b.tenant_id,b.business_id,b.role_id)
            left join {s}.access_permissions p on (p.tenant_id,p.business_id)=(b.tenant_id,b.business_id)
              and p.enabled and not p.archived and p.category='business' and p.resource_type not like 'idp.%'
              and (b.scope_kind='business' or (p.resource_type=b.resource_type and exists (
                  select 1 from {s}.access_role_permissions rp where (rp.tenant_id,rp.business_id,rp.role_id,rp.resource_type,rp.action)
                  =(r.tenant_id,r.business_id,r.id,p.resource_type,p.action))))
            where b.account_id=$1 and b.tenant_id=$2 and b.business_id=$3 and r.status='active'
              and ((r.kind='business_admin' and b.scope_kind='business') or (r.kind='business' and b.scope_kind in ('type','instance')))
            order by b.id,p.resource_type,p.action");
        let mut previous = None;
        for row in tx
            .query(&sql, &[&account, &actor.tenant_id, &business])
            .map_err(access_db_error)?
        {
            let binding = row.get::<_, Uuid>("id");
            if previous != Some(binding) {
                let scope = match row.get::<_, &str>("scope_kind") {
                    "business" => RoleBindingScope::Business,
                    "type" => RoleBindingScope::Resource {
                        resource_type: row.get("resource_type"),
                        scope: ResourceScope::Type,
                    },
                    "instance" => RoleBindingScope::Resource {
                        resource_type: row.get("resource_type"),
                        scope: ResourceScope::Instance(row.get("resource_id")),
                    },
                    _ => return Err(invalid()),
                };
                info.roles.push(IntegrationRoleGrant {
                    role_id: row.get::<_, Uuid>("role_id").to_string(),
                    key: row.get("key"),
                    name: row.get("name"),
                    scope,
                    permissions: Vec::new(),
                });
                previous = Some(binding);
            }
            if let Some(resource_type) = row.get("permission_type") {
                info.roles
                    .last_mut()
                    .ok_or_else(invalid)?
                    .permissions
                    .push(PermissionKey {
                        business_id: business.into(),
                        resource_type,
                        action: row.get("action"),
                    });
            }
        }
        tx.commit().map_err(access_db_error)?;
        Ok(Some(info))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DbPoolConfig, PgConnectionConfig, PgStorageConfig, PgTlsMode};

    #[test]
    #[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
    fn upgrade_existing_decision_services_preserves_credentials_without_user_info_access() {
        let schema = format!("idp_service_upgrade_{}", Uuid::now_v7().simple());
        let adapter = PostgresStorageAdapter::new(PgStorageConfig {
            connection: PgConnectionConfig {
                connection_uri: std::env::var("EMBEDDED_IDP_TEST_PG_CONNECTION_URI").unwrap(),
                schema_name: schema.clone(),
                tls_mode: PgTlsMode::Disable,
                tls_ca_cert_path: None,
            },
            pool: DbPoolConfig {
                application_name: "service-upgrade-test".into(),
                max_connections: 3,
                connect_timeout_secs: 3,
            },
        })
        .unwrap();
        let mut db = adapter.connect().unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mode = TenancyMode::Disabled;
            adapter
                .initialize_access_schema(mode, &PermissionCatalog::new(vec![]).unwrap())
                .unwrap();
            let mut tx = db.transaction().unwrap();
            tx.batch_execute("set local search_path=pg_catalog")
                .unwrap();
            tx.batch_execute(
                &include_str!("../sql/integration_decisions_v1.sql").replace("__SCHEMA__", &schema),
            )
            .unwrap();
            let signature = layout(&mut tx, &schema, PREVIOUS_VERSION).unwrap();
            tx.execute(
                &format!("insert into {schema}.integration_decision_state values(true,$1,$2)"),
                &[&PREVIOUS_VERSION, &signature],
            )
            .unwrap();
            tx.batch_execute(&format!("insert into {schema}.integration_services(service_id,tenant_id,name,created_at) values('existing','0','Existing',1);
                insert into {schema}.integration_credentials(credential_id,service_id,digest,issued_at,expires_at) values('kid','existing','fixture-digest',1,100);
                insert into {schema}.integration_service_bindings values('existing','reporting','profile','client','https://issuer.example','api')")).unwrap();
            tx.commit().unwrap();
            assert!(adapter.inspect_integration_decisions(mode).is_err());
            adapter.prepare_integration_decisions(mode).unwrap();
            adapter.prepare_integration_decisions(mode).unwrap();
            adapter.inspect_integration_decisions(mode).unwrap();
            let row = db.query_one(&format!("select s.read_user_info,c.digest from {schema}.integration_services s
                join {schema}.integration_credentials c using(service_id) where s.service_id='existing' and c.credential_id='kid'"), &[]).unwrap();
            assert!(!row.get::<_, bool>("read_user_info"));
            assert_eq!(row.get::<_, String>("digest"), "fixture-digest");
            let scopes: Vec<String> = db.query_one(&format!("select array(select scope from {schema}.integration_binding_grants where service_id='existing' order by scope)"), &[]).unwrap().get(0);
            assert_eq!(scopes, ["decisions.check"]);

            // Exercise the separately published v2 layout with both opt-in
            // values, then prove that a reserved-object collision is atomic.
            let mut legacy = db.transaction().unwrap();
            legacy
                .batch_execute("set local search_path=pg_catalog")
                .unwrap();
            legacy.batch_execute(&format!("drop table {schema}.integration_binding_grants;
                alter table {schema}.integration_services drop column grant_version,drop column requires_user_grants;
                alter table {schema}.integration_credential_events drop column grant_version,drop column grant_diff,drop column grant_reason;
                insert into {schema}.integration_services(service_id,tenant_id,name,created_at,read_user_info)
                    values('profile-service','0','Profiles',2,true);
                insert into {schema}.integration_service_bindings values('profile-service','reporting','profile','client','https://issuer.example','api');
                insert into {schema}.integration_credentials(credential_id,service_id,digest,issued_at,expires_at)
                    values('profile-kid','profile-service','legacy-profile-digest',2,200);
                create table {schema}.integration_binding_grants(unrelated text)")).unwrap();
            let signature = layout(&mut legacy, &schema, V2).unwrap();
            legacy
                .execute(
                    &format!("update {schema}.integration_decision_state set version=$1,layout=$2"),
                    &[&V2, &signature],
                )
                .unwrap();
            legacy.commit().unwrap();
            assert!(adapter.prepare_integration_decisions(mode).is_err());
            let mut legacy = db.transaction().unwrap();
            legacy
                .batch_execute("set local search_path=pg_catalog")
                .unwrap();
            verify(&mut legacy, &schema, V2).unwrap();
            legacy
                .batch_execute(&format!("drop table {schema}.integration_binding_grants"))
                .unwrap();
            legacy.commit().unwrap();
            adapter.prepare_integration_decisions(mode).unwrap();
            adapter.prepare_integration_decisions(mode).unwrap();
            let scopes: Vec<String> = db
                .query_one(
                    &format!(
                        "select array(select scope from {schema}.integration_binding_grants
                where service_id='profile-service' order by scope)"
                    ),
                    &[],
                )
                .unwrap()
                .get(0);
            assert_eq!(
                scopes,
                [
                    "decisions.check",
                    "userinfo.email",
                    "userinfo.entitlements",
                    "userinfo.profile"
                ]
            );
            let digest: String = db.query_one(&format!("select digest from {schema}.integration_credentials where credential_id='profile-kid'"),
                &[]).unwrap().get(0);
            assert_eq!(digest, "legacy-profile-digest");
        }));
        db.batch_execute(&format!("drop schema if exists {schema} cascade"))
            .unwrap();
        if let Err(failure) = result {
            std::panic::resume_unwind(failure);
        }
    }
}
