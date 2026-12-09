create table __SCHEMA__.hosted_login_transactions (
    id uuid primary key,
    tenant_id text not null references __SCHEMA__.tenant_governance(tenant_id),
    client_id text not null references __SCHEMA__.oidc_clients(client_id),
    login_entry text not null,
    issuer text not null,
    profile_version bigint not null check (profile_version>0),
    cookie_digest bytea not null unique check (octet_length(cookie_digest)=32),
    csrf_digest bytea not null check (octet_length(csrf_digest)=32),
    redirect_uri text not null,
    scope text not null,
    state text not null,
    nonce text not null,
    pkce_challenge text not null,
    expires_at_epoch bigint not null,
    attempts smallint not null default 0 check(attempts between 0 and 5)
);
create index hosted_login_expiry on __SCHEMA__.hosted_login_transactions(expires_at_epoch);

