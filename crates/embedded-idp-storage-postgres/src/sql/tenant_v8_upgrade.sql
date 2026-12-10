-- Executed only inside the explicit v7 -> v8 migration transaction.
alter table __SCHEMA__.accounts
    alter column registration_tenant_id drop not null,
    add column account_kind text not null default 'personal'
        check (account_kind in ('personal','platform_only')),
    add column credentials_version bigint not null default 1 check (credentials_version > 0),
    add column authentication_frozen boolean not null default false,
    add column email_verified_at_epoch bigint,
    add column email_verification_source text,
    add constraint account_email_proof_pair check
        ((email_verified_at_epoch is null) = (email_verification_source is null));

-- Removed memberships still provide evidence of a past platform identity.
update __SCHEMA__.accounts a set account_kind='platform_only'
where exists(select 1 from __SCHEMA__.access_state where tenancy_mode='enabled')
and (a.registration_tenant_id='0' or exists (
    select 1 from __SCHEMA__.access_memberships m where m.account_id=a.id and m.tenant_id='0'
));

create function __SCHEMA__.access_guard_account_kind() returns trigger language plpgsql as $$
declare enabled boolean;
begin
    select tenancy_mode='enabled' into strict enabled from __SCHEMA__.access_state where singleton;
    if TG_OP='UPDATE' then
        if OLD.account_kind='platform_only' and NEW.account_kind <> OLD.account_kind then
            raise exception using errcode='23514', message='platform account protection is permanent';
        end if;
        if OLD.registration_tenant_id is not null and NEW.registration_tenant_id is distinct from OLD.registration_tenant_id then
            raise exception using errcode='23514', message='account origin is immutable';
        end if;
        if OLD.email is distinct from NEW.email then
            NEW.email_verified_at_epoch := null;
            NEW.email_verification_source := null;
        end if;
        if (OLD.password_hash, OLD.status, OLD.email, OLD.account_kind, OLD.authentication_frozen) is distinct from
           (NEW.password_hash, NEW.status, NEW.email, NEW.account_kind, NEW.authentication_frozen) then
            NEW.credentials_version := greatest(OLD.credentials_version + 1, NEW.credentials_version);
        end if;
        if NEW.credentials_version < OLD.credentials_version then
            raise exception using errcode='23514', message='credential version cannot decrease';
        end if;
    end if;
    if enabled and NEW.registration_tenant_id='0' then NEW.account_kind := 'platform_only'; end if;
    if NEW.registration_tenant_id is null and (not enabled or NEW.account_kind <> 'personal') then
        raise exception using errcode='23514', message='registration tenant is required';
    end if;
    return NEW;
end $$;
create trigger account_kind_guard before insert or update on __SCHEMA__.accounts
    for each row execute function __SCHEMA__.access_guard_account_kind();

create function __SCHEMA__.access_guard_platform_member() returns trigger language plpgsql as $$
begin
    if NEW.tenant_id='0' and exists(select 1 from __SCHEMA__.access_state where tenancy_mode='enabled')
        and not exists(select 1 from __SCHEMA__.accounts where id=NEW.account_id and account_kind='platform_only') then
        raise exception using errcode='23514', message='platform membership requires a dedicated account';
    end if;
    return NEW;
end $$;
create trigger platform_member_guard before insert on __SCHEMA__.access_memberships
    for each row execute function __SCHEMA__.access_guard_platform_member();

create or replace function __SCHEMA__.access_require_membership() returns trigger language plpgsql as $$
declare target uuid; current_status text; kind text;
begin
    if TG_TABLE_NAME='accounts' then target := NEW.id;
    elsif TG_OP='DELETE' then target := OLD.account_id;
    else target := NEW.account_id; end if;
    update __SCHEMA__.accounts set status=status where id=target returning status,account_kind into current_status,kind;
    if found and current_status <> 'closed'
        and (kind='platform_only' or exists(select 1 from __SCHEMA__.access_state where tenancy_mode='disabled'))
        and not exists(select 1 from __SCHEMA__.access_memberships where account_id=target and status <> 'removed') then
        raise exception using errcode='23514', message='account requires membership';
    end if;
    return null;
end $$;

create table __SCHEMA__.tenant_governance (
    tenant_id text primary key references __SCHEMA__.access_tenants(id) check(tenant_id <> '0'),
    state text not null check(state in ('legacy_unclaimed','owned')),
    owner_account_id uuid,
    version bigint not null default 1 check(version > 0),
    check ((state='owned') = (owner_account_id is not null)),
    constraint governance_owner_membership foreign key(tenant_id,owner_account_id)
        references __SCHEMA__.access_memberships(tenant_id,account_id) deferrable initially deferred
);
insert into __SCHEMA__.tenant_governance(tenant_id,state)
select id,'legacy_unclaimed' from __SCHEMA__.access_tenants where id <> '0';

create function __SCHEMA__.access_guard_governance() returns trigger language plpgsql as $$
begin
    if TG_OP='DELETE' or (TG_OP='UPDATE' and NEW.tenant_id<>OLD.tenant_id) then
        raise exception using errcode='23514', message='tenant governance identity is permanent';
    end if;
    if NEW.state='legacy_unclaimed' and (TG_OP='INSERT' or OLD.state <> NEW.state) then
        raise exception using errcode='23514', message='only migrated tenants may be unclaimed';
    end if;
    return NEW;
end $$;
create trigger governance_identity_guard before insert or update or delete on __SCHEMA__.tenant_governance
    for each row execute function __SCHEMA__.access_guard_governance();

create function __SCHEMA__.access_require_initial_owner() returns trigger language plpgsql as $$
begin
    if NEW.id <> '0' and not exists (
        select 1 from __SCHEMA__.tenant_governance where tenant_id=NEW.id and state='owned'
    ) then raise exception using errcode='23514', message='new tenant requires an owner'; end if;
    return null;
end $$;
create constraint trigger tenant_requires_initial_owner after insert on __SCHEMA__.access_tenants
    deferrable initially deferred for each row execute function __SCHEMA__.access_require_initial_owner();

create table __SCHEMA__.personal_sessions (
    id uuid primary key,
    account_id uuid not null references __SCHEMA__.accounts(id),
    entry_id text not null check (length(entry_id)>0),
    token_key_id text not null,
    token_digest bytea not null unique check (octet_length(token_digest)=32),
    credentials_version bigint not null check (credentials_version>0),
    created_at_epoch bigint not null,
    expires_at_epoch bigint not null check(expires_at_epoch>created_at_epoch),
    revoked_at_epoch bigint,
    unique(account_id,id)
);
create table __SCHEMA__.personal_challenges (
    id uuid primary key,
    account_id uuid not null references __SCHEMA__.accounts(id),
    purpose text not null,
    credentials_version bigint check (credentials_version > 0),
    entry_id text not null,
    code_key_id text not null,
    code_digest bytea not null check(octet_length(code_digest)=32),
    created_at_epoch bigint not null,
    expires_at_epoch bigint not null check(expires_at_epoch>created_at_epoch),
    consumed_at_epoch bigint,
    attempts integer not null default 0 check(attempts>=0),
    check ((purpose='email_reverification') = (credentials_version is not null))
);
create index personal_challenge_account on __SCHEMA__.personal_challenges(account_id,purpose,entry_id,created_at_epoch desc);
create table __SCHEMA__.personal_email_outbox (
    id uuid primary key,
    challenge_id uuid not null unique references __SCHEMA__.personal_challenges(id),
    key_id text,
    protected_payload bytea,
    created_at_epoch bigint not null,
    delivered_at_epoch bigint,
    state text not null default 'pending' check(state in ('pending','sending','accepted','rejected','unknown','cancelled','expired')),
    attempts integer not null default 0 check(attempts between 0 and 3),
    next_attempt_at_epoch bigint not null default 0,
    lease_token uuid,
    lease_until_epoch bigint,
    last_outcome text check(last_outcome in ('accepted','rejected','unknown','not_started')),
    check((key_id is null)=(protected_payload is null)),
    check((state in ('pending','sending'))=(protected_payload is not null)),
    check((lease_token is null)=(lease_until_epoch is null)),
    check((state='sending')=(lease_token is not null)),
    check(state<>'sending' or (attempts>0 and lease_until_epoch>created_at_epoch)),
    check(state<>'pending' or attempts<3)
);
create index personal_outbox_claim on __SCHEMA__.personal_email_outbox(state,next_attempt_at_epoch,id);
create index personal_outbox_lease on __SCHEMA__.personal_email_outbox(state,lease_until_epoch,id);
create table __SCHEMA__.tenant_join_links (
    tenant_id text not null references __SCHEMA__.tenant_governance(tenant_id),
    generation bigint not null check(generation>0),
    token_digest bytea not null unique check(octet_length(token_digest)=32),
    created_at_epoch bigint not null,
    expires_at_epoch bigint not null check(expires_at_epoch>created_at_epoch),
    revoked_at_epoch bigint,
    primary key(tenant_id,generation)
);
create unique index tenant_join_link_current on __SCHEMA__.tenant_join_links(tenant_id) where revoked_at_epoch is null;
create table __SCHEMA__.personal_audit_events (
    id uuid primary key,
    account_id uuid not null references __SCHEMA__.accounts(id),
    session_id uuid,
    tenant_id text references __SCHEMA__.access_tenants(id),
    operation text not null,
    outcome text not null,
    occurred_at_epoch bigint not null,
    foreign key(account_id,session_id) references __SCHEMA__.personal_sessions(account_id,id)
);
create index personal_audit_tenant_time on __SCHEMA__.personal_audit_events(tenant_id,occurred_at_epoch,id);
create table __SCHEMA__.governance_request_receipts (
    actor_id uuid not null references __SCHEMA__.accounts(id),
    operation text not null,
    request_id uuid not null,
    parameter_digest bytea not null check(octet_length(parameter_digest)=32),
    tenant_id text not null references __SCHEMA__.access_tenants(id),
    version bigint not null check(version > 0 or (version = 0 and operation = 'branding.logo.upload')),
    audit_id uuid not null,
    primary key(actor_id,operation,request_id)
);

alter table __SCHEMA__.access_state add column governance_layout text not null default '';
alter table __SCHEMA__.access_state disable trigger access_state_guard;
alter table __SCHEMA__.access_state drop constraint access_state_module_version_check;
update __SCHEMA__.access_state set module_version='tenant_v8' where singleton and module_version='tenant_v7';
alter table __SCHEMA__.access_state add constraint access_state_module_version_check check(module_version='tenant_v8');
alter table __SCHEMA__.access_state enable trigger access_state_guard;
