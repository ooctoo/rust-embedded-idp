alter table __SCHEMA__.tenant_registration_policies
    add column member_self_service boolean not null default false,
    add column self_service_revision bigint not null default 0 check (self_service_revision >= 0);

-- Use the same active tenant administrator grant as
-- management login, including the active permission behind the role binding.
create function __SCHEMA__.access_visible_personal_tenant(subject uuid, target text)
returns boolean language sql stable as $$
    select exists (
        select 1 from __SCHEMA__.access_memberships m
        join __SCHEMA__.access_tenants t on t.id=m.tenant_id
        join __SCHEMA__.tenant_registration_policies p on p.tenant_id=m.tenant_id
        join __SCHEMA__.tenant_governance g on g.tenant_id=m.tenant_id
        where m.account_id=subject and m.tenant_id=target and m.status='active'
          and t.status='active' and t.id<>'0'
          and (p.member_self_service or g.owner_account_id=subject or __MANAGEMENT_GRANT__)
    )
$$;
