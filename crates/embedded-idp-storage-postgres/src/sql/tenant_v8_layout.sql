-- Restrict OIDs to this schema before calling PostgreSQL catalog deparsers.
with rel as materialized (
    select c.oid,c.relname,c.relkind from pg_catalog.pg_class c
    join pg_catalog.pg_namespace n on n.oid=c.relnamespace
    where n.nspname=$1 and (c.relname=any($2::text[]) or
        c.relname in ('accounts','access_state','access_tenants','access_memberships','oidc_clients','authorization_codes'))
), cols as materialized (
    select r.relname,a.attname,a.atttypid,a.atttypmod,a.attnotnull,d.adbin,d.adrelid
    from rel r join pg_attribute a on a.attrelid=r.oid
    left join pg_attrdef d on d.adrelid=r.oid and d.adnum=a.attnum
    where a.attnum>0 and not a.attisdropped and (r.relname=any($2::text[]) or
        (r.relname='access_state' and a.attname='governance_layout') or
        (r.relname='access_memberships' and a.attname='voluntary_leave') or
        (r.relname='authorization_codes' and a.attname='profile_version') or
        (r.relname='accounts' and (a.attname=any($3::text[]) or a.attname='registration_tenant_id')))
), cons as materialized (
    select r.relname,c.oid,c.convalidated from rel r join pg_constraint c on c.conrelid=r.oid
    where r.relname=any($2::text[]) or c.conname in ('account_registration_membership',
        'account_email_proof_pair','access_state_module_version_check','oidc_clients_client_type_check',
        'membership_voluntary_leave_check','authorization_codes_profile_version_check',
        'accounts_account_kind_check','accounts_credentials_version_check')
), idx as materialized (
    select r.relname,i.indexrelid,i.indisvalid from rel r join pg_index i on i.indrelid=r.oid
    where r.relname=any($2::text[])
), funcs as materialized (
    select p.oid,p.proname from pg_proc p join pg_namespace n on n.oid=p.pronamespace
    where n.nspname=$1 and (p.proname=any($4::text[]) or p.proname='access_require_membership')
), trigs as materialized (
    select g.oid,g.tgenabled from rel r join pg_trigger g on g.tgrelid=r.oid
    join funcs f on f.oid=g.tgfoid where not g.tgisinternal
), defs(definition) as (
    select concat_ws(':','column',relname,attname,format_type(atttypid,atttypmod),attnotnull,
        pg_get_expr(adbin,adrelid)) from cols
    union all select concat_ws(':','constraint',relname,pg_get_constraintdef(oid),convalidated) from cons
    union all select concat_ws(':','index',relname,pg_get_indexdef(indexrelid),indisvalid) from idx
    union all select concat_ws(':','function',pg_get_functiondef(oid)) from funcs
    union all select concat_ws(':','trigger',pg_get_triggerdef(oid),tgenabled) from trigs
    union all select concat_ws(':','relation',relname,relkind) from rel
)
select encode(sha256(convert_to(string_agg(definition,chr(10) order by definition),'UTF8')),'hex') from defs
