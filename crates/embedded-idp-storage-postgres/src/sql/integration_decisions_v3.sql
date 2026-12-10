alter table __SCHEMA__.integration_services
    add column grant_version bigint not null default 1 check (grant_version > 0),
    add column requires_user_grants boolean not null default false;

create table __SCHEMA__.integration_binding_grants (
    service_id text not null,
    business_id text not null,
    token_profile text not null,
    scope text not null check (scope in ('decisions.check','userinfo.profile','userinfo.email','userinfo.entitlements')),
    primary key (service_id,business_id,token_profile,scope),
    foreign key (service_id,business_id,token_profile)
        references __SCHEMA__.integration_service_bindings(service_id,business_id,token_profile)
        on delete cascade
);

insert into __SCHEMA__.integration_binding_grants(service_id,business_id,token_profile,scope)
select b.service_id,b.business_id,b.token_profile,scopes.scope
from __SCHEMA__.integration_service_bindings b
join __SCHEMA__.integration_services s using (service_id)
cross join (values ('decisions.check'),('userinfo.profile'),('userinfo.email'),('userinfo.entitlements')) scopes(scope)
where scopes.scope='decisions.check' or s.read_user_info;

alter table __SCHEMA__.integration_credential_events
    add column grant_version bigint check (grant_version > 0),
    add column grant_diff jsonb,
    add column grant_reason text;
