create table __SCHEMA__.integration_credential_usage_latest (
    service_id text not null references __SCHEMA__.integration_services(service_id),
    credential_id text not null,
    last_authenticated_at bigint not null,
    last_success_at bigint,
    primary key (service_id,credential_id)
);

create table __SCHEMA__.integration_credential_usage_hours (
    service_id text not null references __SCHEMA__.integration_services(service_id),
    credential_id text not null,
    hour bigint not null check (hour >= 0 and hour % 3600 = 0),
    mode text not null check(mode in ('direct','exchange','oauth')),
    endpoint text not null,
    outcome text not null,
    calls bigint not null check (calls > 0),
    primary key (service_id,credential_id,hour,mode,endpoint,outcome)
);
create index integration_usage_hour_idx on __SCHEMA__.integration_credential_usage_hours(hour);

create table __SCHEMA__.integration_usage_state (
    singleton boolean primary key check (singleton),
    version text not null,
    layout text not null
);
