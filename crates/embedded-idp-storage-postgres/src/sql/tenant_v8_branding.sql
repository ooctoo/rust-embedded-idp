create table __SCHEMA__.tenant_branding (
    tenant_id text primary key references __SCHEMA__.tenant_governance(tenant_id),
    version bigint not null default 0 check (version >= 0),
    draft jsonb not null default '{"display_name":null,"tagline":null,"locale":null,"primary_color":null,"logo_asset_id":null}'::jsonb,
    published jsonb,
    previous_published jsonb,
    check (jsonb_typeof(draft) = 'object'),
    check (published is null or jsonb_typeof(published) = 'object'),
    check (previous_published is null or jsonb_typeof(previous_published) = 'object')
);

insert into __SCHEMA__.tenant_branding(tenant_id)
select tenant_id from __SCHEMA__.tenant_governance
on conflict (tenant_id) do nothing;

create function __SCHEMA__.access_initialize_tenant_branding() returns trigger language plpgsql as $$
begin
    insert into __SCHEMA__.tenant_branding(tenant_id) values(NEW.tenant_id)
    on conflict (tenant_id) do nothing;
    return null;
end $$;
create trigger tenant_branding_initialize after insert on __SCHEMA__.tenant_governance
    for each row execute function __SCHEMA__.access_initialize_tenant_branding();

create function __SCHEMA__.access_guard_tenant_branding() returns trigger language plpgsql as $$
begin
    if TG_OP='DELETE' or NEW.tenant_id is distinct from OLD.tenant_id then
        raise exception using errcode='23514', message='tenant branding identity is permanent';
    end if;
    if NEW.version < OLD.version or NEW.version > OLD.version + 1 then
        raise exception using errcode='23514', message='tenant branding version must advance by one';
    end if;
    return NEW;
end $$;
create trigger tenant_branding_identity_guard before update or delete on __SCHEMA__.tenant_branding
    for each row execute function __SCHEMA__.access_guard_tenant_branding();

create table __SCHEMA__.tenant_branding_assets (
    tenant_id text not null references __SCHEMA__.tenant_branding(tenant_id),
    logo_asset_id uuid not null,
    created_by uuid not null references __SCHEMA__.accounts(id),
    request_id uuid not null,
    request_digest bytea not null check (octet_length(request_digest)=32),
    content_type text not null default 'image/png' check (content_type='image/png'),
    png_bytes bytea not null check (octet_length(png_bytes) between 1 and 262144),
    public_asset_id uuid,
    public_version bigint,
    audit_id uuid not null,
    created_at_epoch bigint not null,
    primary key (tenant_id,logo_asset_id),
    unique (tenant_id,created_by,request_id),
    unique (public_asset_id),
    check ((public_asset_id is null) = (public_version is null)),
    check (public_version is null or public_version > 0)
);
create index tenant_branding_assets_public_version
    on __SCHEMA__.tenant_branding_assets(tenant_id,public_version)
    where public_asset_id is not null;
