create table __SCHEMA__.integration_oauth_modes (
    service_id text primary key references __SCHEMA__.integration_services(service_id),
    method text not null check(method in ('client_secret_basic','private_key_jwt','tls_client_auth')),
    mode text not null check (mode in ('direct','dual','oauth_only')),
    version bigint not null check (version > 0)
);
create table __SCHEMA__.integration_oauth_mode_events (
    tenant_id text not null,
    service_id text not null,
    request_id text not null,
    actor_id text not null,
    actor_tenant text not null,
    expected_version bigint not null,
    result_version bigint not null,
    method text not null check(method in ('client_secret_basic','private_key_jwt','tls_client_auth')),
    mode text not null check (mode in ('direct','dual','oauth_only')),
    reason text not null,
    at bigint not null,
    primary key(tenant_id,request_id),
    foreign key(tenant_id,service_id) references __SCHEMA__.integration_services(tenant_id,service_id)
);
create table __SCHEMA__.integration_application_tokens (
    digest text primary key,
    tenant_id text not null,
    service_id text not null,
    source_id text not null,
    method text not null check(method in ('client_secret_basic','private_key_jwt','tls_client_auth')),
    certificate_sha256 text,
    grant_version bigint not null,
    scopes text[] not null,
    audience text not null,
    expires_at bigint not null,
    foreign key(tenant_id,service_id) references __SCHEMA__.integration_services(tenant_id,service_id)
);
create index integration_application_token_expiry on __SCHEMA__.integration_application_tokens(expires_at);
create index integration_application_token_service on __SCHEMA__.integration_application_tokens(service_id);
create table __SCHEMA__.integration_oauth_materials (
    material_id text primary key,
    service_id text not null references __SCHEMA__.integration_services(service_id),
    method text not null check(method in ('private_key_jwt','tls_client_auth')),
    key_id text not null,
    public_material text not null,
    expires_at bigint not null,
    retire_at bigint,
    revoked boolean not null default false,
    unique(service_id,method,key_id)
);
create table __SCHEMA__.integration_oauth_material_events (
    tenant_id text not null,
    request_id text not null,
    actor_id text not null,
    actor_tenant text not null,
    service_id text not null,
    material_id text not null references __SCHEMA__.integration_oauth_materials(material_id),
    parameters jsonb not null,
    at bigint not null,
    primary key(tenant_id,request_id),
    foreign key(tenant_id,service_id) references __SCHEMA__.integration_services(tenant_id,service_id)
);
create table __SCHEMA__.integration_oauth_assertions (
    service_id text not null references __SCHEMA__.integration_services(service_id),
    assertion_id text not null,
    expires_at bigint not null,
    primary key(service_id,assertion_id)
);
create index integration_oauth_assertion_expiry on __SCHEMA__.integration_oauth_assertions(expires_at);
create table __SCHEMA__.integration_oauth_state (
    singleton boolean primary key check(singleton),
    version text not null,
    layout text not null
);
