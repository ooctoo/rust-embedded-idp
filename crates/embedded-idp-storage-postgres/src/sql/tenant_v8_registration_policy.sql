create table __SCHEMA__.tenant_registration_policies(
    tenant_id text primary key references __SCHEMA__.tenant_governance(tenant_id),
    version bigint not null default 1 check(version>0),
    join_link boolean not null default true,
    email_proof text not null default 'verified_account' check(email_proof in ('verified_account','fresh_challenge')),
    email_domains jsonb not null default '[]' check(jsonb_typeof(email_domains)='array'),
    username_mode text not null default 'off' check(username_mode in ('off','optional','required'))
);
insert into __SCHEMA__.tenant_registration_policies(tenant_id) select tenant_id from __SCHEMA__.tenant_governance;
create function __SCHEMA__.access_initialize_registration_policy() returns trigger language plpgsql as $$
begin
    insert into __SCHEMA__.tenant_registration_policies(tenant_id) values(NEW.tenant_id);
    return NEW;
end $$;
create trigger tenant_initial_registration_policy after insert on __SCHEMA__.tenant_governance
    for each row execute function __SCHEMA__.access_initialize_registration_policy();

create table __SCHEMA__.tenant_fixed_signup_entries(
    entry_id text primary key,
    tenant_id text not null references __SCHEMA__.tenant_registration_policies(tenant_id),
    enabled boolean not null default true
);
create table __SCHEMA__.tenant_member_aliases(
    tenant_id text not null,
    normalized_username text collate "C" not null,
    account_id uuid not null,
    active boolean not null,
    primary key(tenant_id,normalized_username),
    foreign key(tenant_id,account_id) references __SCHEMA__.access_memberships(tenant_id,account_id)
);
create unique index tenant_member_current_alias on __SCHEMA__.tenant_member_aliases(tenant_id,account_id) where active;
alter table __SCHEMA__.access_memberships add column voluntary_leave boolean not null default false
    constraint membership_voluntary_leave_check check(not voluntary_leave or status='removed');

create function __SCHEMA__.access_clear_left_membership() returns trigger language plpgsql as $$
begin
    if NEW.status <> 'removed' then NEW.voluntary_leave := false; end if;
    if NEW.status='removed' and OLD.status <> 'removed' then
        update __SCHEMA__.tenant_member_aliases set active=false where tenant_id=NEW.tenant_id and account_id=NEW.account_id and active;
    end if;
    return NEW;
end $$;
create trigger membership_leave_guard before update on __SCHEMA__.access_memberships
    for each row execute function __SCHEMA__.access_clear_left_membership();

create table __SCHEMA__.tenant_join_intents(
    id uuid primary key,
    account_id uuid not null,
    session_id uuid not null,
    email text not null,
    tenant_id text not null,
    link_generation bigint not null,
    policy_version bigint not null check(policy_version>0),
    challenge_id uuid unique references __SCHEMA__.personal_challenges(id),
    expires_at_epoch bigint not null,
    consumed_at_epoch bigint,
    proved_at_epoch bigint,
    foreign key(account_id,session_id) references __SCHEMA__.personal_sessions(account_id,id),
    foreign key(tenant_id,link_generation) references __SCHEMA__.tenant_join_links(tenant_id,generation)
);
create table __SCHEMA__.tenant_join_receipts(
    account_id uuid not null references __SCHEMA__.accounts(id),
    operation text not null,
    request_id uuid not null,
    intent_id uuid not null references __SCHEMA__.tenant_join_intents(id),
    parameter_key_id text not null,
    parameter_digest bytea not null check(octet_length(parameter_digest)=32),
    result boolean not null,
    primary key(account_id,operation,request_id)
);
create table __SCHEMA__.tenant_join_link_events(
    tenant_id text not null,
    actor_id uuid not null,
    request_id uuid not null,
    expected_version bigint not null,
    generation bigint not null,
    expires_at_epoch bigint not null,
    primary key(actor_id,request_id),
    foreign key(tenant_id,generation) references __SCHEMA__.tenant_join_links(tenant_id,generation)
);
create table __SCHEMA__.tenant_registration_policy_events(
    tenant_id text not null references __SCHEMA__.tenant_governance(tenant_id),
    version bigint not null,
    actor_id uuid not null references __SCHEMA__.accounts(id),
    occurred_at_epoch bigint not null,
    primary key(tenant_id,version)
);
create table __SCHEMA__.tenant_pending_signups (
    account_id uuid primary key,
    tenant_id text not null,
    entry_id text not null references __SCHEMA__.tenant_fixed_signup_entries(entry_id),
    policy_version bigint not null,
    username text,
    foreign key(tenant_id,account_id) references __SCHEMA__.access_memberships(tenant_id,account_id)
);
-- Existing administrative updates change the same switch as the policy API.
-- Closing or suspending a tenant immediately retires each current link.
create function __SCHEMA__.access_registration_switch() returns trigger language plpgsql as $$
begin
    update __SCHEMA__.tenant_registration_policies set version=version+1 where tenant_id=NEW.id;
    if not NEW.allow_registration or NEW.status <> 'active' then
        update __SCHEMA__.tenant_join_links set revoked_at_epoch=extract(epoch from clock_timestamp())::bigint
        where tenant_id=NEW.id and revoked_at_epoch is null;
    end if;
    return NEW;
end $$;
create trigger registration_switch_guard after update of allow_registration,status on __SCHEMA__.access_tenants
    for each row when(NEW.allow_registration is distinct from OLD.allow_registration or NEW.status is distinct from OLD.status)
    execute function __SCHEMA__.access_registration_switch();
