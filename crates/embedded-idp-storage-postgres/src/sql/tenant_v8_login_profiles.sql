-- Dedicated channel clients cannot fall back to a legacy redirect policy.
alter table __SCHEMA__.oidc_clients drop constraint oidc_clients_client_type_check;
alter table __SCHEMA__.oidc_clients add constraint oidc_clients_client_type_check
    check(client_type in ('public_desktop','confidential_web','profile_public','profile_confidential'));
alter table __SCHEMA__.authorization_codes add column profile_version bigint check(profile_version>0);
create table __SCHEMA__.oidc_login_profiles (
    client_id text primary key references __SCHEMA__.oidc_clients(client_id),
    tenant_id text not null references __SCHEMA__.tenant_governance(tenant_id),
    login_entry text not null,
    issuer text not null,
    channel text not null check(channel in ('web_bff','web_spa','ios_https','android_https','native_private','desktop_loopback')),
    application_identity text,
    approved_redirect_uris text[] not null,
    approved_browser_origins text[] not null,
    redirect_uris text[] not null,
    browser_origins text[] not null,
    enabled boolean not null,
    version bigint not null check(version>0),
    check(redirect_uris <@ approved_redirect_uris and browser_origins <@ approved_browser_origins),
    check(channel='web_spa' or cardinality(approved_browser_origins)=0)
);
create function __SCHEMA__.access_guard_profile_identity() returns trigger language plpgsql as $$
begin
    if TG_TABLE_NAME='oidc_clients' then
        if OLD.client_type <> NEW.client_type and
            (OLD.client_type in ('profile_public','profile_confidential') or NEW.client_type in ('profile_public','profile_confidential')) then
            raise exception using errcode='23514', message='channel clients require a dedicated identity';
        end if;
    elsif TG_OP='DELETE' or (OLD.client_id,OLD.tenant_id,OLD.login_entry,OLD.channel,OLD.issuer)
            is distinct from (NEW.client_id,NEW.tenant_id,NEW.login_entry,NEW.channel,NEW.issuer)
            or NEW.version <> OLD.version+1 then
        raise exception using errcode='23514', message='channel binding is permanent and versioned';
    end if;
    return NEW;
end $$;
create trigger login_profile_client_guard before update on __SCHEMA__.oidc_clients
    for each row execute function __SCHEMA__.access_guard_profile_identity();
create trigger login_profile_identity_guard before delete or update on __SCHEMA__.oidc_login_profiles
    for each row execute function __SCHEMA__.access_guard_profile_identity();

create table __SCHEMA__.oidc_login_profile_events (
    client_id text not null references __SCHEMA__.oidc_login_profiles(client_id),
    version bigint not null,
    actor_id uuid not null,
    actor_tenant text not null,
    request_id text not null,
    occurred_at_epoch bigint not null,
    primary key(client_id,version),
    foreign key(actor_tenant,actor_id) references __SCHEMA__.access_memberships(tenant_id,account_id)
);
