create table __SCHEMA__.integration_services (
    service_id text primary key,
    tenant_id text not null references __SCHEMA__.access_tenants(id),
    name text not null,
    disabled boolean not null default false,
    created_at bigint not null check (created_at >= 0),
    unique (tenant_id, service_id)
);
create table __SCHEMA__.integration_service_bindings (
    service_id text not null references __SCHEMA__.integration_services(service_id),
    business_id text not null,
    token_profile text not null,
    client_id text not null,
    issuer text not null,
    audience text not null,
    primary key (service_id, business_id, token_profile)
);
create table __SCHEMA__.integration_credentials (
    credential_id text primary key,
    service_id text not null references __SCHEMA__.integration_services(service_id),
    digest text not null,
    issued_at bigint not null check (issued_at >= 0),
    expires_at bigint not null check (expires_at > issued_at),
    retire_at bigint check (retire_at between issued_at and expires_at),
    revoked_at bigint check (revoked_at >= issued_at)
);
create index integration_credentials_service on __SCHEMA__.integration_credentials(service_id);
-- Each committed management operation has one immutable audit row which also
-- arbitrates request replay. No secret or arbitrary request body is retained.
create table __SCHEMA__.integration_credential_events (
    tenant_id text not null,
    request_id text not null,
    actor_id text not null,
    actor_tenant text not null,
    fingerprint text not null,
    service_id text not null,
    issued_id text references __SCHEMA__.integration_credentials(credential_id),
    target_key text references __SCHEMA__.integration_credentials(credential_id),
    operation text not null,
    occurred_at bigint not null,
    primary key (tenant_id, request_id),
    foreign key(tenant_id,service_id) references __SCHEMA__.integration_services(tenant_id,service_id)
);
create table __SCHEMA__.integration_decision_state (
    singleton boolean primary key check (singleton),
    version text not null,
    layout text not null
);
