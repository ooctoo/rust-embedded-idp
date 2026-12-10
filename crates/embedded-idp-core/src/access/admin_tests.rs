use super::*;
use crate::access::service::time_page_key;
use crate::{Clock, IdGenerator, StoreError};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone)]
struct Data {
    passwords: BTreeMap<String, String>,
    account_records: Vec<AccessAccountRecord>,
    clients: Vec<crate::OidcClient>,
    admin_sessions: Vec<TenantSession>,
    devices: Vec<AccessDeviceRecord>,
    device_bindings: Vec<AccessDeviceBindingRecord>,
    active_device_bindings: Vec<(String, String, String)>,
    mode: TenancyMode,
    accounts: BTreeMap<String, bool>,
    tenants: BTreeMap<String, Tenant>,
    tenant_versions: BTreeMap<String, u64>,
    memberships: Vec<TenantMembership>,
    governance: Vec<TenantGovernanceRecord>,
    governance_receipts: Vec<GovernanceRequestReceipt>,
    authentication_states: BTreeMap<String, AccountAuthenticationState>,
    roles: Vec<AccessRoleRecord>,
    bindings: Vec<RoleBinding>,
    permissions: BTreeMap<PermissionKey, PermissionDefinition>,
    sessions: BTreeMap<String, (String, String, bool)>,
    audits: Vec<AccessAuditEvent>,
    device_operations: Vec<(String, String, String, String, [u8; 32], AccessAuditEvent)>,
    fail_audit: bool,
    revoke_before_permission: bool,
    lock_clock: Option<Arc<AtomicU64>>,
    locked: bool,
    session_expires_at: SystemTime,
    recent_authentication: bool,
}
#[derive(Clone)]
struct Store(Arc<Mutex<Data>>);
struct Tx {
    data: Data,
}
#[derive(Clone, Copy)]
struct FixedClock;
#[derive(Clone, Copy)]
struct SeqIds;
impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1000)
    }
}
impl IdGenerator for SeqIds {
    fn next_id(&self, prefix: &str) -> String {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        format!("{prefix}-test-{}", NEXT.fetch_add(1, Ordering::Relaxed))
    }
}
fn operation_id() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    uuid::Uuid::from_u128(NEXT.fetch_add(1, Ordering::Relaxed) as u128).to_string()
}

fn key(resource: &str, action: &str) -> PermissionKey {
    PermissionKey {
        business_id: if resource.starts_with("idp.") {
            "idp"
        } else {
            "f_01"
        }
        .into(),
        resource_type: resource.into(),
        action: action.into(),
    }
}
fn perm(resource: &str, action: &str, category: PermissionCategory) -> PermissionDefinition {
    PermissionDefinition {
        tenant_id: "0".into(),
        key: key(resource, action),
        description: action.into(),
        category,
        enabled: true,
        archived: false,
        version: 1,
        created_at: None,
    }
}
fn permission_page_key(permission: &PermissionDefinition) -> Vec<String> {
    let mut key = time_page_key(
        permission.created_at.unwrap_or(UNIX_EPOCH),
        permission.key.resource_type.clone(),
    );
    key.push(permission.key.action.clone());
    key.push(permission.key.business_id.clone());
    key
}
fn management_after(key: Vec<String>, page: &AccessPageRequest) -> bool {
    page.cursor
        .as_ref()
        .is_none_or(|cursor| match page.sort_order {
            Some(AccessSortOrder::Asc) => key > cursor.after,
            None | Some(AccessSortOrder::Desc) => key < cursor.after,
        })
}
fn sort_management<T>(rows: &mut [T], page: &AccessPageRequest, key: impl Fn(&T) -> Vec<String>) {
    rows.sort_by(|left, right| {
        let order = key(left).cmp(&key(right));
        if page.sort_order == Some(AccessSortOrder::Asc) {
            order
        } else {
            order.reverse()
        }
    });
}
fn role(
    id: &str,
    tenant: &str,
    kind: RoleKind,
    permissions: Vec<PermissionKey>,
) -> AccessRoleRecord {
    AccessRoleRecord {
        role: Role {
            id: id.into(),
            tenant_id: tenant.into(),
            business_id: if matches!(kind, RoleKind::SystemAdmin | RoleKind::TenantSecurityAdmin) {
                "idp"
            } else {
                "f_01"
            }
            .into(),
            key: id.into(),
            name: id.into(),
            status: RoleStatus::Active,
            kind,
            version: 1,
            created_at: UNIX_EPOCH,
        },
        permissions,
    }
}
fn membership(tenant: &str, subject: &str) -> TenantMembership {
    TenantMembership {
        tenant_id: tenant.into(),
        subject_id: subject.into(),
        status: MembershipStatus::Active,
        joined_at: UNIX_EPOCH,
        version: 1,
    }
}
fn binding(id: &str, tenant: &str, subject: &str, role_id: &str, resource: &str) -> RoleBinding {
    RoleBinding {
        id: id.into(),
        tenant_id: tenant.into(),
        business_id: if resource.starts_with("idp.") {
            "idp"
        } else {
            "f_01"
        }
        .into(),
        subject_id: subject.into(),
        role_id: role_id.into(),
        scope: RoleBindingScope::Resource {
            resource_type: resource.into(),
            scope: ResourceScope::Type,
        },
        created_at: UNIX_EPOCH,
    }
}
fn catalog() -> (
    PermissionCatalog,
    BTreeMap<PermissionKey, PermissionDefinition>,
) {
    let host = perm("report", "read", PermissionCategory::Business);
    let catalog = PermissionCatalog::new(vec![host]).unwrap();
    let permissions = catalog
        .definitions()
        .cloned()
        .map(|p| (p.key.clone(), p))
        .collect();
    (catalog, permissions)
}
fn seeded() -> Store {
    let (catalog, permissions) = catalog();
    let mut accounts = BTreeMap::new();
    for id in ["u1", "u2", "u3"] {
        accounts.insert(id.into(), true);
    }
    let mut tenants = BTreeMap::new();
    let mut tenant_versions = BTreeMap::new();
    for id in ["0", "t1", "t2"] {
        tenants.insert(
            id.into(),
            Tenant {
                id: id.into(),
                name: id.into(),
                status: TenantStatus::Active,
                allow_registration: true,
            },
        );
        tenant_versions.insert(id.into(), 1);
    }
    let platform: Vec<_> = catalog
        .definitions()
        .filter(|p| p.category == PermissionCategory::Platform)
        .map(|p| p.key.clone())
        .collect();
    let tenant: Vec<_> = catalog
        .definitions()
        .filter(|p| p.category == PermissionCategory::Tenant)
        .map(|p| p.key.clone())
        .collect();
    let roles = vec![
        role("sys", "0", RoleKind::SystemAdmin, platform),
        role("sec1", "t1", RoleKind::TenantSecurityAdmin, tenant.clone()),
        role("sec2", "t2", RoleKind::TenantSecurityAdmin, tenant),
    ];
    let memberships = [
        membership("0", "u1"),
        membership("t1", "u1"),
        membership("t1", "u2"),
        membership("t2", "u1"),
        membership("t2", "u2"),
    ]
    .into();
    let bindings = vec![
        binding("bsys", "0", "u1", "sys", "idp.platform"),
        binding("bsec1", "t1", "u1", "sec1", "idp.tenant"),
        binding("bsec2", "t2", "u1", "sec2", "idp.tenant"),
    ];
    let sessions = [
        ("s0", "0", "u1"),
        ("s1", "t1", "u1"),
        ("s2", "t1", "u2"),
        ("s3", "t2", "u1"),
    ]
    .into_iter()
    .map(|(s, t, u)| (s.into(), (t.into(), u.into(), true)))
    .collect();
    Store(Arc::new(Mutex::new(Data {
        passwords: BTreeMap::new(),
        account_records: vec![],
        clients: vec![],
        admin_sessions: vec![],
        devices: vec![],
        device_bindings: vec![],
        active_device_bindings: vec![],
        mode: TenancyMode::Enabled,
        accounts,
        tenants,
        tenant_versions,
        memberships,
        governance: ["t1", "t2"]
            .into_iter()
            .map(|tenant_id| TenantGovernanceRecord {
                tenant_id: tenant_id.into(),
                state: TenantGovernanceState::Owned,
                owner_subject_id: Some("u1".into()),
                version: 1,
            })
            .collect(),
        governance_receipts: vec![],
        authentication_states: BTreeMap::new(),
        roles,
        bindings,
        permissions,
        sessions,
        audits: vec![],
        device_operations: vec![],
        fail_audit: false,
        revoke_before_permission: false,
        lock_clock: None,
        locked: false,
        session_expires_at: UNIX_EPOCH + Duration::from_secs(2000),
        recent_authentication: true,
    })))
}
fn service(store: Store) -> (CoreAccessAdminService<Store, FixedClock, SeqIds>, Store) {
    let (c, _) = catalog();
    (
        CoreAccessAdminService::new(TenancyMode::Enabled, c, store.clone(), FixedClock, SeqIds),
        store,
    )
}

#[test]
fn owner_transfer_is_versioned_and_idempotent_and_preserves_admin_membership() {
    let (svc, store) = service(seeded());
    let mutation = AccessAdminMutation::TransferTenantOwner {
        subject_id: "u2".into(),
        expected_version: 1,
        request_id: operation_id(),
    };
    let cmd = command("t1", mutation);
    let first = svc.execute(ctx("0", "u1", "s0"), cmd.clone()).unwrap();
    let replay = svc.execute(ctx("0", "u1", "s0"), cmd).unwrap();
    assert_eq!(first.id, replay.id);
    let data = store.0.lock().unwrap();
    let governance = data
        .governance
        .iter()
        .find(|g| g.tenant_id == "t1")
        .unwrap();
    assert_eq!(governance.owner_subject_id.as_deref(), Some("u2"));
    assert_eq!(governance.version, 2);
    assert!(data
        .bindings
        .iter()
        .any(|b| b.tenant_id == "t1" && b.subject_id == "u2" && b.role_id == "sec1"));
    assert!(!data
        .bindings
        .iter()
        .any(|b| b.tenant_id == "t1" && b.subject_id == "u1" && b.role_id == "sec1"));
}

#[test]
fn owner_transfer_rejects_stale_management_authentication_before_receipt_replay() {
    let (svc, store) = service(seeded());
    store.0.lock().unwrap().recent_authentication = false;
    let mutation = AccessAdminMutation::TransferTenantOwner {
        subject_id: "u2".into(),
        expected_version: 1,
        request_id: operation_id(),
    };
    let event = svc
        .execute(ctx("t1", "u1", "s1"), command("t1", mutation))
        .unwrap_err();
    assert_eq!(event, AccessError::Conflict("reauthentication_required"));
    let data = store.0.lock().unwrap();
    assert_eq!(
        data.governance
            .iter()
            .find(|g| g.tenant_id == "t1")
            .unwrap()
            .owner_subject_id
            .as_deref(),
        Some("u1")
    );
    assert!(data.governance_receipts.is_empty());
    assert!(data.audits.is_empty());
}

#[test]
fn former_owner_cannot_replay_transfer_receipt_after_losing_admin_authority() {
    let (svc, store) = service(seeded());
    let mutation = AccessAdminMutation::TransferTenantOwner {
        subject_id: "u2".into(),
        expected_version: 1,
        request_id: operation_id(),
    };
    let cmd = command("t1", mutation);
    svc.execute(ctx("t1", "u1", "s1"), cmd.clone()).unwrap();
    assert_eq!(
        svc.execute(ctx("t1", "u1", "s1"), cmd),
        Err(AccessError::Forbidden)
    );
    let data = store.0.lock().unwrap();
    assert_eq!(data.governance_receipts.len(), 1);
    assert_eq!(
        data.governance
            .iter()
            .find(|g| g.tenant_id == "t1")
            .unwrap()
            .owner_subject_id
            .as_deref(),
        Some("u2")
    );
}

#[test]
fn one_time_owner_claim_requires_legacy_unclaimed_row_and_advances_version() {
    let (svc, store) = service(seeded());
    {
        let mut data = store.0.lock().unwrap();
        let row = data
            .governance
            .iter_mut()
            .find(|g| g.tenant_id == "t1")
            .unwrap();
        row.state = TenantGovernanceState::LegacyUnclaimed;
        row.owner_subject_id = None;
    }
    svc.execute(
        ctx("t1", "u1", "s1"),
        command(
            "t1",
            AccessAdminMutation::ClaimTenantOwner {
                subject_id: "u2".into(),
                expected_version: 1,
                request_id: operation_id(),
            },
        ),
    )
    .unwrap();
    let data = store.0.lock().unwrap();
    let governance = data
        .governance
        .iter()
        .find(|g| g.tenant_id == "t1")
        .unwrap();
    assert_eq!(governance.state, TenantGovernanceState::Owned);
    assert_eq!(governance.owner_subject_id.as_deref(), Some("u2"));
    assert_eq!(governance.version, 2);
}

#[test]
fn owner_admin_change_request_replay_returns_receipt_while_owner_remains_authorized() {
    let (svc, store) = service(seeded());
    let cmd = command(
        "t1",
        AccessAdminMutation::SetTenantGovernanceAdmin {
            subject_id: "u2".into(),
            appointed: true,
            expected_version: 1,
            request_id: operation_id(),
        },
    );
    let first = svc.execute(ctx("t1", "u1", "s1"), cmd.clone()).unwrap();
    let replay = svc.execute(ctx("t1", "u1", "s1"), cmd).unwrap();
    assert_eq!(first.id, replay.id);
    assert!(matches!(
        replay.change,
        AccessChange::GovernanceReceipt { version: 2, .. }
    ));
    assert_eq!(store.0.lock().unwrap().governance_receipts.len(), 1);
}
fn ctx(tenant: &str, subject: &str, session: &str) -> AccessAdminContext {
    AccessAdminContext {
        actor: AccessActor {
            tenant_id: tenant.into(),
            subject_id: subject.into(),
            session_id: session.into(),
        },
        authentication_source: "test".into(),
        request_id: "req".into(),
    }
}
fn command(tenant: &str, mutation: AccessAdminMutation) -> AccessAdminCommand {
    AccessAdminCommand {
        tenant_id: tenant.into(),
        mutation,
    }
}
fn report() -> PermissionKey {
    key("report", "read")
}
impl AccessAdminStore for Store {
    type Transaction<'a> = Tx;
    fn admin_transaction<R>(
        &self,
        run: impl FnOnce(&mut Tx) -> Result<R, AccessError>,
    ) -> Result<R, AccessError> {
        // Test-only serialization, not a model of PostgreSQL row-lock concurrency.
        let mut guard = self.0.lock().unwrap();
        let mut tx = Tx {
            data: guard.clone(),
        };
        tx.data.locked = false;
        let result = run(&mut tx);
        if result.is_ok() {
            *guard = tx.data;
        }
        result
    }
}
impl AccessAdminTransaction for Tx {
    fn insert_admin_tenant(
        &mut self,
        record: &AccessTenantRecord,
        _: SystemTime,
    ) -> Result<(), StoreError> {
        if self.data.tenants.contains_key(&record.tenant.id) {
            return Err(StoreError::Conflict("tenant.exists"));
        }
        self.data
            .tenants
            .insert(record.tenant.id.clone(), record.tenant.clone());
        self.data
            .tenant_versions
            .insert(record.tenant.id.clone(), record.version);
        Ok(())
    }

    fn insert_admin_account(
        &mut self,
        account: &AccessAccountRecord,
        hash: &crate::SecretString,
    ) -> Result<(), StoreError> {
        if self
            .data
            .account_records
            .iter()
            .any(|r| r.email == account.email)
        {
            return Err(StoreError::Conflict("account.email"));
        }
        let mut record = account.clone();
        self.data
            .memberships
            .push(record.membership.take().unwrap());
        self.data.account_records.push(record);
        self.data.accounts.insert(account.account_id.clone(), true);
        self.data
            .passwords
            .insert(account.account_id.clone(), hash.expose_secret().into());
        Ok(())
    }
    fn update_account_security(
        &mut self,
        before: &AccessAccountRecord,
        status: AccountIdentityStatus,
        hash: Option<&crate::SecretString>,
        _: SystemTime,
    ) -> Result<(), StoreError> {
        let row = self
            .data
            .account_records
            .iter_mut()
            .find(|r| r.account_id == before.account_id)
            .unwrap();
        row.status = status;
        self.data.accounts.insert(
            before.account_id.clone(),
            status == AccountIdentityStatus::Active,
        );
        if let Some(hash) = hash {
            self.data
                .passwords
                .insert(before.account_id.clone(), hash.expose_secret().into());
        }
        if hash.is_some() || before.status != status {
            for (_, subject, active) in self.data.sessions.values_mut() {
                if subject == &before.account_id {
                    *active = false;
                }
            }
        }
        Ok(())
    }
    fn account_authentication_state(
        &mut self,
        account: &str,
    ) -> Result<Option<AccountAuthenticationState>, StoreError> {
        Ok(self.data.authentication_states.get(account).copied())
    }
    fn set_account_authentication_frozen(
        &mut self,
        account: &str,
        expected_version: u64,
        frozen: bool,
        _: SystemTime,
    ) -> Result<u64, StoreError> {
        let new_version = {
            let state = self
                .data
                .authentication_states
                .get_mut(account)
                .ok_or(StoreError::NotFound("account"))?;
            if state.credentials_version != expected_version || state.frozen == frozen {
                return Err(StoreError::Conflict("account.authentication_version"));
            }
            state.frozen = frozen;
            state.credentials_version += 1;
            state.credentials_version
        };
        if frozen {
            for (_, subject, active) in self.data.sessions.values_mut() {
                if subject == account {
                    *active = false;
                }
            }
        }
        Ok(new_version)
    }
    fn account_admin_tenants(
        &mut self,
        subject: &str,
        after: Option<&str>,
        limit: u32,
    ) -> Result<Vec<String>, StoreError> {
        let mut rows: Vec<_> = self
            .data
            .memberships
            .iter()
            .filter(|m| {
                m.subject_id == subject
                    && m.status == MembershipStatus::Active
                    && self.data.tenants[&m.tenant_id].status == TenantStatus::Active
                    && self.data.bindings.iter().any(|b| {
                        b.tenant_id == m.tenant_id
                            && b.subject_id == subject
                            && matches!(
                                &b.scope,
                                RoleBindingScope::Resource {
                                    scope: ResourceScope::Type,
                                    ..
                                }
                            )
                            && self.data.roles.iter().any(|r| {
                                r.role.id == b.role_id
                                    && r.role.tenant_id == m.tenant_id
                                    && r.role.status == RoleStatus::Active
                                    && r.role.kind != RoleKind::Business
                            })
                    })
                    && after.is_none_or(|a| m.tenant_id.as_str() > a)
            })
            .map(|m| m.tenant_id.clone())
            .collect();
        rows.sort();
        rows.truncate(limit as usize);
        Ok(rows)
    }
    fn account_owned_tenants(
        &mut self,
        subject: &str,
        after: Option<&str>,
        limit: u32,
    ) -> Result<Vec<String>, StoreError> {
        let mut rows: Vec<_> = self
            .data
            .governance
            .iter()
            .filter(|g| {
                g.owner_subject_id.as_deref() == Some(subject)
                    && after.is_none_or(|a| g.tenant_id.as_str() > a)
            })
            .map(|g| g.tenant_id.clone())
            .collect();
        rows.sort();
        rows.truncate(limit as usize);
        Ok(rows)
    }

    fn admin_account(
        &mut self,
        tenant: Option<&str>,
        account: &str,
    ) -> Result<Option<AccessAccountRecord>, StoreError> {
        Ok(self
            .account_projections(tenant)
            .into_iter()
            .find(|r| r.account_id == account))
    }
    fn admin_accounts(
        &mut self,
        tenant: Option<&str>,
        filter: &AdminAccountFilter,
        page: &AccessPageRequest,
    ) -> Result<Vec<AccessAccountRecord>, StoreError> {
        let mut records: Vec<_> = self
            .account_projections(tenant)
            .into_iter()
            .filter(|r| {
                filter.matches(r)
                    && management_after(
                        time_page_key(
                            r.membership.as_ref().map_or(r.created_at, |m| m.joined_at),
                            r.account_id.clone(),
                        ),
                        page,
                    )
            })
            .collect();
        sort_management(&mut records, page, |r| {
            time_page_key(
                r.membership.as_ref().map_or(r.created_at, |m| m.joined_at),
                r.account_id.clone(),
            )
        });
        records.truncate(page.fetch_limit());
        Ok(records)
    }

    fn admin_client(&mut self, id: &str) -> Result<Option<crate::OidcClient>, StoreError> {
        Ok(self
            .data
            .clients
            .iter()
            .find(|c| c.client_id == id)
            .cloned())
    }
    fn admin_clients(
        &mut self,
        filter: &AdminClientFilter,
        page: &AccessPageRequest,
    ) -> Result<Vec<crate::AdminClientRecord>, StoreError> {
        let mut rows: Vec<_> = self
            .data
            .clients
            .iter()
            .cloned()
            .map(client_metadata)
            .filter(|c| {
                filter.matches(c)
                    && management_after(
                        time_page_key(c.created_at.unwrap_or(UNIX_EPOCH), c.client_id.clone()),
                        page,
                    )
            })
            .collect();
        sort_management(&mut rows, page, |c| {
            time_page_key(c.created_at.unwrap_or(UNIX_EPOCH), c.client_id.clone())
        });
        rows.truncate(page.fetch_limit());
        Ok(rows)
    }
    fn upsert_admin_client(
        &mut self,
        client: &crate::OidcClient,
        _: SystemTime,
    ) -> Result<(), StoreError> {
        self.data
            .clients
            .retain(|c| c.client_id != client.client_id);
        self.data.clients.push(client.clone());
        Ok(())
    }

    fn admin_session(&mut self, t: &str, id: &str) -> Result<Option<TenantSession>, StoreError> {
        Ok(self
            .data
            .admin_sessions
            .iter()
            .find(|s| s.tenant_id == t && s.id == id)
            .cloned())
    }
    fn admin_sessions(
        &mut self,
        t: &str,
        f: &AdminSessionFilter,
        p: &AccessPageRequest,
    ) -> Result<Vec<TenantSession>, StoreError> {
        let mut rows: Vec<_> = self
            .data
            .admin_sessions
            .iter()
            .filter(|s| {
                s.tenant_id == t
                    && f.matches(s)
                    && management_after(time_page_key(s.created_at, s.id.clone()), p)
            })
            .cloned()
            .collect();
        sort_management(&mut rows, p, |s| time_page_key(s.created_at, s.id.clone()));
        rows.truncate(p.fetch_limit());
        Ok(rows)
    }
    fn active_subject_session_count(&mut self, t: &str, subject: &str) -> Result<u64, StoreError> {
        Ok(self
            .data
            .admin_sessions
            .iter()
            .filter(|s| {
                s.tenant_id == t
                    && s.account_id == subject
                    && matches!(
                        s.status,
                        crate::SessionStatus::Active | crate::SessionStatus::Pending
                    )
            })
            .count() as u64)
    }

    fn admin_device(&mut self, t: &str, d: &str) -> Result<Option<AccessDeviceRecord>, StoreError> {
        Ok(self
            .data
            .devices
            .iter()
            .find(|r| r.device.tenant_id == t && r.device.id == d)
            .cloned())
    }
    fn admin_device_key_metadata(
        &mut self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<Option<DeviceKeyMetadata>, StoreError> {
        Ok(None)
    }
    fn device_has_active_key(&mut self, t: &str, d: &str) -> Result<bool, StoreError> {
        Ok(self.data.devices.iter().any(|r| {
            r.device.tenant_id == t && r.device.id == d && r.device.proof_key_id.is_some()
        }))
    }
    fn admin_device_binding(
        &mut self,
        tenant: &str,
        device: &str,
        binding_id: &str,
    ) -> Result<Option<AccessDeviceBindingRecord>, StoreError> {
        Ok(self
            .data
            .device_bindings
            .iter()
            .find(|r| r.tenant_id == tenant && r.device_id == device && r.id == binding_id)
            .cloned())
    }
    fn admin_device_bindings(
        &mut self,
        tenant: &str,
        device: &str,
        status: Option<&crate::AccountDeviceBindingStatus>,
        page: &AccessPageRequest,
    ) -> Result<Vec<AccessDeviceBindingRecord>, StoreError> {
        let mut rows: Vec<_> = self
            .data
            .device_bindings
            .iter()
            .filter(|r| {
                r.tenant_id == tenant
                    && r.device_id == device
                    && status.is_none_or(|s| s == &r.status)
                    && management_after(time_page_key(r.bound_at, r.id.clone()), page)
            })
            .cloned()
            .collect();
        sort_management(&mut rows, page, |r| time_page_key(r.bound_at, r.id.clone()));
        rows.truncate(page.fetch_limit());
        Ok(rows)
    }
    fn admin_devices(
        &mut self,
        t: &str,
        filter: &AdminDeviceFilter,
        p: &AccessPageRequest,
    ) -> Result<Vec<AccessDeviceRecord>, StoreError> {
        let mut rows: Vec<_> =
            self.data
                .devices
                .iter()
                .filter(|r| {
                    r.device.tenant_id == t
                        && filter.matches_metadata(r)
                        && filter.account_id.as_ref().is_none_or(|account| {
                            self.data.active_device_bindings.iter().any(
                                |(tenant, subject, device)| {
                                    tenant == t && subject == account && device == &r.device.id
                                },
                            )
                        })
                        && management_after(time_page_key(r.registered_at, r.device.id.clone()), p)
                })
                .cloned()
                .collect();
        sort_management(&mut rows, p, |r| {
            time_page_key(r.registered_at, r.device.id.clone())
        });
        rows.truncate(p.fetch_limit());
        Ok(rows)
    }

    fn lock_scope(&mut self, scope: &AccessWriteScope) -> Result<(), AccessError> {
        if self.data.mode != scope.mode {
            return Err(AccessError::ModeMismatch);
        }
        assert!(scope.tenant_ids.windows(2).all(|p| p[0] < p[1]));
        assert!(scope.subject_ids.windows(2).all(|p| p[0] < p[1]));
        if let Some(clock) = &self.data.lock_clock {
            clock.store(2000, Ordering::SeqCst);
        }
        self.data.locked = true;
        Ok(())
    }
    fn actor_is_active(
        &mut self,
        actor: &AccessActor,
        now: SystemTime,
    ) -> Result<bool, StoreError> {
        assert!(self.data.locked);
        Ok(now < self.data.session_expires_at
            && self
                .data
                .sessions
                .get(&actor.session_id)
                .is_some_and(|(t, s, a)| t == &actor.tenant_id && s == &actor.subject_id && *a)
            && self.data.accounts.get(&actor.subject_id) == Some(&true)
            && !self
                .data
                .authentication_states
                .get(&actor.subject_id)
                .is_some_and(|state| state.frozen)
            && self
                .data
                .tenants
                .get(&actor.tenant_id)
                .is_some_and(|t| t.status == TenantStatus::Active)
            && self.data.memberships.iter().any(|m| {
                m.tenant_id == actor.tenant_id
                    && m.subject_id == actor.subject_id
                    && m.status == MembershipStatus::Active
            }))
    }
    fn actor_is_recently_authenticated(
        &mut self,
        actor: &AccessActor,
        _: SystemTime,
        _: u64,
    ) -> Result<bool, StoreError> {
        Ok(self.data.recent_authentication
            && self.data.sessions.get(&actor.session_id).is_some_and(
                |(tenant, subject, active)| {
                    tenant == &actor.tenant_id && subject == &actor.subject_id && *active
                },
            ))
    }
    fn check_permission(&mut self, q: &AccessQuery) -> Result<bool, StoreError> {
        assert!(self.data.locked);
        if self.data.revoke_before_permission {
            self.data
                .bindings
                .retain(|b| !(b.tenant_id == q.tenant_id && b.subject_id == q.subject_id));
        }
        let active = self.data.accounts.get(&q.subject_id) == Some(&true)
            && !self
                .data
                .authentication_states
                .get(&q.subject_id)
                .is_some_and(|state| state.frozen)
            && self
                .data
                .tenants
                .get(&q.tenant_id)
                .is_some_and(|t| t.status == TenantStatus::Active)
            && self.data.memberships.iter().any(|m| {
                m.tenant_id == q.tenant_id
                    && m.subject_id == q.subject_id
                    && m.status == MembershipStatus::Active
            });
        let Some(mut permission) = self.data.permissions.get(&q.permission()).cloned() else {
            return Ok(false);
        };
        permission.tenant_id = q.tenant_id.clone();
        Ok(active
            && self.data.bindings.iter().any(|b| {
                self.data.roles.iter().any(|r| {
                    r.permissions.iter().any(|key| {
                        let link = RolePermission {
                            tenant_id: r.role.tenant_id.clone(),
                            business_id: r.role.business_id.clone(),
                            role_id: r.role.id.clone(),
                            permission: key.clone(),
                        };
                        b.grants(q, &r.role, Some(&link), &permission, self.data.mode)
                    })
                })
            }))
    }
    fn tenant(&mut self, id: &str) -> Result<Option<Tenant>, StoreError> {
        Ok(self.data.tenants.get(id).cloned())
    }
    fn tenant_record(&mut self, id: &str) -> Result<Option<AccessTenantRecord>, StoreError> {
        Ok(self
            .data
            .tenants
            .get(id)
            .cloned()
            .map(|tenant| AccessTenantRecord {
                version: self.data.tenant_versions.get(id).copied().unwrap_or(1),
                tenant,
                created_at: UNIX_EPOCH,
            }))
    }
    fn admin_tenants(
        &mut self,
        filter: &AdminTenantFilter,
        page: &AccessPageRequest,
    ) -> Result<Vec<AccessTenantRecord>, StoreError> {
        let mut rows: Vec<_> = self
            .data
            .tenants
            .values()
            .filter(|t| t.id != "0")
            .map(|tenant| AccessTenantRecord {
                tenant: tenant.clone(),
                version: self
                    .data
                    .tenant_versions
                    .get(&tenant.id)
                    .copied()
                    .unwrap_or(1),
                created_at: UNIX_EPOCH,
            })
            .filter(|t| filter.matches(t))
            .filter(|t| management_after(time_page_key(t.created_at, t.tenant.id.clone()), page))
            .collect();
        sort_management(&mut rows, page, |t| {
            time_page_key(t.created_at, t.tenant.id.clone())
        });
        rows.truncate(page.fetch_limit());
        Ok(rows)
    }
    fn resource_category(
        &mut self,
        _tenant_id: &str,
        business_id: &str,
        resource_type: &str,
    ) -> Result<Option<PermissionCategory>, StoreError> {
        let mut categories = self
            .data
            .permissions
            .values()
            .filter(|permission| {
                permission.key.business_id == business_id
                    && permission.key.resource_type == resource_type
            })
            .map(|permission| permission.category);
        let Some(first) = categories.next() else {
            return Ok(None);
        };
        if categories.any(|category| category != first) {
            return Err(StoreError::Conflict("permission_category"));
        }
        Ok(Some(first))
    }
    fn account_is_active(&mut self, id: &str) -> Result<bool, StoreError> {
        Ok(self.data.accounts.get(id).copied().unwrap_or(false))
    }
    fn tenant_owner_recovery_eligibility(
        &mut self,
        tenant: &str,
        subject: &str,
    ) -> Result<(bool, bool), StoreError> {
        let eligible = self.data.accounts.get(subject).copied().unwrap_or(false)
            && !self
                .data
                .authentication_states
                .get(subject)
                .is_some_and(|state| state.frozen);
        let has_eligible_member = self.data.memberships.iter().any(|member| {
            member.tenant_id == tenant
                && member.status == MembershipStatus::Active
                && self
                    .data
                    .accounts
                    .get(&member.subject_id)
                    .copied()
                    .unwrap_or(false)
                && !self
                    .data
                    .authentication_states
                    .get(&member.subject_id)
                    .is_some_and(|state| state.frozen)
        });
        Ok((eligible, has_eligible_member))
    }
    fn membership(&mut self, t: &str, s: &str) -> Result<Option<TenantMembership>, StoreError> {
        Ok(self
            .data
            .memberships
            .iter()
            .find(|m| m.tenant_id == t && m.subject_id == s)
            .cloned())
    }
    fn tenant_governance(&mut self, t: &str) -> Result<Option<TenantGovernanceRecord>, StoreError> {
        Ok(self
            .data
            .governance
            .iter()
            .find(|g| g.tenant_id == t)
            .cloned())
    }
    fn insert_governance_request_receipt(
        &mut self,
        receipt: &GovernanceRequestReceipt,
    ) -> Result<(), StoreError> {
        self.data.governance_receipts.push(receipt.clone());
        Ok(())
    }
    fn governance_request_receipt(
        &mut self,
        actor: &str,
        operation: &str,
        request: &str,
    ) -> Result<Option<GovernanceRequestReceipt>, StoreError> {
        Ok(self
            .data
            .governance_receipts
            .iter()
            .find(|r| r.actor_id == actor && r.operation == operation && r.request_id == request)
            .cloned())
    }
    fn set_tenant_governance(
        &mut self,
        before: &TenantGovernanceRecord,
        after: &TenantGovernanceRecord,
    ) -> Result<(), StoreError> {
        let row = self
            .data
            .governance
            .iter_mut()
            .find(|g| g.tenant_id == before.tenant_id && **g == *before)
            .ok_or(StoreError::Conflict("access.concurrent_write"))?;
        *row = after.clone();
        Ok(())
    }
    fn insert_tenant_governance(
        &mut self,
        tenant: &str,
        owner: &str,
        version: u64,
    ) -> Result<(), StoreError> {
        if self.data.governance.iter().any(|g| g.tenant_id == tenant) {
            return Err(StoreError::Conflict("access.concurrent_write"));
        }
        self.data.governance.push(TenantGovernanceRecord {
            tenant_id: tenant.into(),
            state: TenantGovernanceState::Owned,
            owner_subject_id: Some(owner.into()),
            version,
        });
        Ok(())
    }
    fn role(
        &mut self,
        t: &str,
        business_id: &str,
        id: &str,
    ) -> Result<Option<AccessRoleRecord>, StoreError> {
        Ok(self
            .data
            .roles
            .iter()
            .find(|r| r.role.tenant_id == t && r.role.business_id == business_id && r.role.id == id)
            .cloned())
    }
    fn admin_roles(
        &mut self,
        tenant: &str,
        business_id: Option<&str>,
        page: &AccessPageRequest,
    ) -> Result<Vec<Role>, StoreError> {
        let mut rows: Vec<_> = self
            .data
            .roles
            .iter()
            .map(|r| r.role.clone())
            .filter(|r| {
                r.tenant_id == tenant
                    && business_id.is_none_or(|id| r.business_id == id)
                    && management_after(time_page_key(r.created_at, r.id.clone()), page)
            })
            .collect();
        sort_management(&mut rows, page, |r| {
            time_page_key(r.created_at, r.id.clone())
        });
        rows.truncate(page.fetch_limit());
        Ok(rows)
    }
    fn permission(
        &mut self,
        k: &PermissionKey,
    ) -> Result<Option<PermissionDefinition>, StoreError> {
        Ok(self.data.permissions.get(k).cloned())
    }
    fn tenant_permission(
        &mut self,
        tenant: &str,
        key: &PermissionKey,
    ) -> Result<Option<PermissionDefinition>, StoreError> {
        Ok(self.data.permissions.get(key).cloned().map(|mut p| {
            p.tenant_id = tenant.into();
            p
        }))
    }
    fn admin_permissions(
        &mut self,
        scope: &AdminPermissionScope,
        filter: &AdminPermissionFilter,
        page: &AccessPageRequest,
    ) -> Result<Vec<PermissionDefinition>, StoreError> {
        let mut rows: Vec<_> = self
            .data
            .permissions
            .values()
            .filter(|p| {
                scope.permits(self.data.mode, p.category)
                    && match scope {
                        AdminPermissionScope::Tenant { business_id, .. } => business_id
                            .as_ref()
                            .is_none_or(|business_id| &p.key.business_id == business_id),
                        AdminPermissionScope::Platform => true,
                    }
                    && filter.matches(p)
                    && management_after(permission_page_key(p), page)
            })
            .cloned()
            .map(|mut p| {
                p.tenant_id = match scope {
                    AdminPermissionScope::Tenant { tenant_id, .. } => tenant_id.clone(),
                    AdminPermissionScope::Platform => SYSTEM_TENANT_ID.into(),
                };
                p
            })
            .collect();
        sort_management(&mut rows, page, permission_page_key);
        rows.truncate(page.fetch_limit());
        Ok(rows)
    }
    fn binding(
        &mut self,
        t: &str,
        business_id: &str,
        id: &str,
    ) -> Result<Option<RoleBinding>, StoreError> {
        Ok(self
            .data
            .bindings
            .iter()
            .find(|b| b.tenant_id == t && b.business_id == business_id && b.id == id)
            .cloned())
    }
    fn admin_role_bindings(
        &mut self,
        tenant: &str,
        business_id: Option<&str>,
        subject: &str,
        page: &AccessPageRequest,
    ) -> Result<Vec<RoleBinding>, StoreError> {
        let mut rows: Vec<_> = self
            .data
            .bindings
            .iter()
            .filter(|b| {
                b.tenant_id == tenant
                    && business_id.is_none_or(|id| b.business_id == id)
                    && b.subject_id == subject
                    && management_after(time_page_key(b.created_at, b.id.clone()), page)
            })
            .cloned()
            .collect();
        sort_management(&mut rows, page, |b| {
            time_page_key(b.created_at, b.id.clone())
        });
        rows.truncate(page.fetch_limit());
        Ok(rows)
    }
    fn security_role(
        &mut self,
        t: &str,
        k: RoleKind,
    ) -> Result<Option<AccessRoleRecord>, StoreError> {
        Ok(self
            .data
            .roles
            .iter()
            .find(|r| r.role.tenant_id == t && r.role.kind == k)
            .cloned())
    }
    fn business_admin_role(
        &mut self,
        tenant: &str,
        business_id: &str,
    ) -> Result<Option<AccessRoleRecord>, StoreError> {
        Ok(self
            .data
            .roles
            .iter()
            .find(|r| {
                r.role.tenant_id == tenant
                    && r.role.business_id == business_id
                    && r.role.kind == RoleKind::BusinessAdmin
            })
            .cloned())
    }
    fn security_binding(
        &mut self,
        t: &str,
        s: &str,
        r: &str,
    ) -> Result<Option<RoleBinding>, StoreError> {
        Ok(self
            .data
            .bindings
            .iter()
            .find(|b| b.tenant_id == t && b.subject_id == s && b.role_id == r)
            .cloned())
    }
    fn apply_change(&mut self, c: &AccessChange, _: SystemTime) -> Result<(), StoreError> {
        match c {
            AccessChange::TenantBranding { .. } => {
                return Err(StoreError::Conflict("branding.specialized_write"))
            }
            AccessChange::PermissionChecked { .. }
            | AccessChange::Client { .. }
            | AccessChange::AccountCreated { .. }
            | AccessChange::AccountSecurity { .. }
            | AccessChange::AccountAuthenticationFreeze { .. } => {
                unreachable!("client writes use their secret-bearing primitive")
            }
            AccessChange::AccountDisplayName { after, .. } => {
                let row = self
                    .data
                    .account_records
                    .iter_mut()
                    .find(|r| r.account_id == after.account_id)
                    .unwrap();
                row.display_name.clone_from(&after.display_name);
            }
            AccessChange::Session { before, after } => {
                *self
                    .data
                    .admin_sessions
                    .iter_mut()
                    .find(|s| s.tenant_id == before.tenant_id && s.id == before.id)
                    .unwrap() = after.clone();
            }
            AccessChange::SubjectSessionsRevoked {
                tenant_id,
                subject_id,
                ..
            } => {
                for s in &mut self.data.admin_sessions {
                    if s.tenant_id == *tenant_id
                        && s.account_id == *subject_id
                        && matches!(
                            s.status,
                            crate::SessionStatus::Active | crate::SessionStatus::Pending
                        )
                    {
                        s.status = crate::SessionStatus::Revoked;
                    }
                }
            }
            AccessChange::Device { before, after, .. } => {
                let row = self
                    .data
                    .devices
                    .iter_mut()
                    .find(|r| {
                        r.device.id == before.device.id
                            && r.device.tenant_id == before.device.tenant_id
                    })
                    .unwrap();
                *row = after.clone();
            }
            AccessChange::DeviceBinding { before, after, .. } => {
                let row = self
                    .data
                    .device_bindings
                    .iter_mut()
                    .find(|r| r.id == before.id && r.tenant_id == before.tenant_id)
                    .ok_or(StoreError::NotFound("device_binding"))?;
                if row != before {
                    return Err(StoreError::Conflict("device_binding_version"));
                }
                *row = after.clone();
            }
            AccessChange::DeviceReceipt(_) | AccessChange::GovernanceReceipt { .. } => {
                unreachable!("receipts are read-only")
            }
            AccessChange::TenantGovernance(change) => {
                if let Some(before) = &change.before {
                    self.set_tenant_governance(before, &change.after)?;
                } else {
                    self.insert_tenant_governance(
                        &change.after.tenant_id,
                        change
                            .after
                            .owner_subject_id
                            .as_deref()
                            .ok_or(StoreError::Conflict("tenant.owner"))?,
                        change.after.version,
                    )?;
                }
                for (before, after) in &change.memberships {
                    self.apply_change(
                        &AccessChange::Membership {
                            before: before.clone(),
                            after: after.clone(),
                        },
                        UNIX_EPOCH,
                    )?;
                }
                for (before, after) in &change.bindings {
                    self.apply_change(
                        &AccessChange::Binding {
                            before: before.clone(),
                            after: after.clone(),
                        },
                        UNIX_EPOCH,
                    )?;
                }
                if let Some((before, after)) = &change.tenant {
                    self.apply_change(
                        &AccessChange::Tenant {
                            before: before.clone(),
                            after: after.clone(),
                        },
                        UNIX_EPOCH,
                    )?;
                }
            }
            AccessChange::TenantCreated {
                record,
                administrator,
                permission_definitions,
                role,
                binding,
            } => {
                if self.data.tenants.contains_key(&record.tenant.id)
                    || self
                        .data
                        .roles
                        .iter()
                        .any(|current| current.role.id == role.role.id)
                    || self
                        .data
                        .bindings
                        .iter()
                        .any(|current| current.id == binding.id)
                {
                    return Err(StoreError::Conflict("tenant.exists"));
                }
                self.data
                    .tenants
                    .insert(record.tenant.id.clone(), record.tenant.clone());
                self.data
                    .tenant_versions
                    .insert(record.tenant.id.clone(), record.version);
                self.data.memberships.push(administrator.clone());
                self.insert_tenant_governance(&record.tenant.id, &administrator.subject_id, 1)?;
                for permission in permission_definitions {
                    self.data
                        .permissions
                        .insert(permission.key.clone(), permission.clone());
                }
                self.data.roles.push(role.clone());
                self.data.bindings.push(binding.clone());
            }
            AccessChange::Tenant { before, after } => {
                let current = self.data.tenants.get(&before.tenant.id).cloned();
                if current.as_ref() != Some(&before.tenant)
                    || self.data.tenant_versions.get(&before.tenant.id).copied()
                        != Some(before.version)
                {
                    return Err(StoreError::Conflict("tenant.version"));
                }
                self.data
                    .tenants
                    .insert(after.tenant.id.clone(), after.tenant.clone());
                self.data
                    .tenant_versions
                    .insert(after.tenant.id.clone(), after.version);
            }
            AccessChange::Catalog { changes } => {
                for change in changes {
                    if let Some(before) = &change.before {
                        if self.data.permissions.get(&before.key) != Some(before) {
                            return Err(StoreError::Conflict("permission.version"));
                        }
                    }
                    self.data
                        .permissions
                        .insert(change.after.key.clone(), change.after.clone());
                }
            }
            AccessChange::Role { before, after } => {
                if let Some(b) = before {
                    if !self.data.roles.contains(b) {
                        return Err(StoreError::Conflict("role.version"));
                    }
                    self.data
                        .roles
                        .retain(|r| r.role.tenant_id != b.role.tenant_id || r.role.id != b.role.id);
                    self.data.bindings.retain(|x| {
                        x.tenant_id != b.role.tenant_id
                            || x.role_id != b.role.id
                            || after.as_ref().is_some_and(|a| {
                                a.permissions
                                    .iter()
                                    .any(|p| matches!(&x.scope, RoleBindingScope::Resource { resource_type, .. } if p.resource_type == *resource_type))
                            })
                    });
                }
                if let Some(a) = after {
                    if self.data.roles.iter().any(|r| {
                        r.role.tenant_id == a.role.tenant_id
                            && (r.role.id == a.role.id || r.role.key == a.role.key)
                    }) {
                        return Err(StoreError::Conflict("role.key"));
                    }
                    self.data.roles.push(a.clone());
                }
            }
            AccessChange::Binding { before, after } => {
                if let Some(b) = before {
                    if !self.data.bindings.contains(b) {
                        return Err(StoreError::Conflict("binding"));
                    }
                    self.data.bindings.retain(|x| x.id != b.id);
                }
                if let Some(a) = after {
                    if self.data.bindings.iter().any(|b| {
                        b.id == a.id
                            || (b.tenant_id == a.tenant_id
                                && b.subject_id == a.subject_id
                                && b.role_id == a.role_id
                                && b.business_id == a.business_id
                                && b.scope == a.scope)
                    }) {
                        return Err(StoreError::Conflict("binding"));
                    }
                    self.data.bindings.push(a.clone());
                }
            }
            AccessChange::Membership { before, after } => {
                let current =
                    self.data.memberships.iter().find(|m| {
                        m.tenant_id == after.tenant_id && m.subject_id == after.subject_id
                    });
                if current != before.as_ref() {
                    return Err(StoreError::Conflict("membership.version"));
                }
                self.data
                    .memberships
                    .retain(|m| m.tenant_id != after.tenant_id || m.subject_id != after.subject_id);
                self.data.memberships.push(after.clone());
                if after.status != MembershipStatus::Active {
                    for (t, s, active) in self.data.sessions.values_mut() {
                        if t == &after.tenant_id && s == &after.subject_id {
                            *active = false;
                        }
                    }
                }
                if after.status == MembershipStatus::Removed {
                    self.data.bindings.retain(|b| {
                        !(b.tenant_id == after.tenant_id && b.subject_id == after.subject_id)
                    });
                }
            }
        }
        Ok(())
    }
    fn has_non_removed_membership(&mut self, s: &str) -> Result<bool, StoreError> {
        Ok(self
            .data
            .memberships
            .iter()
            .any(|m| m.subject_id == s && m.status != MembershipStatus::Removed))
    }
    fn has_effective_security_admin(
        &mut self,
        t: &str,
        kind: RoleKind,
    ) -> Result<bool, StoreError> {
        let resource = if kind == RoleKind::SystemAdmin {
            "idp.platform"
        } else {
            "idp.tenant"
        };
        let required: Vec<_> = catalog()
            .0
            .definitions()
            .filter(|p| p.key.resource_type == resource)
            .cloned()
            .collect();
        Ok(self.data.roles.iter().any(|r| {
            r.role.tenant_id == t
                && r.role.kind == kind
                && r.role.status == RoleStatus::Active
                && r.permissions.len() == required.len()
                && required.iter().all(|p| {
                    r.permissions.contains(&p.key)
                        && self.data.permissions.get(&p.key).is_some_and(|current| {
                            current.enabled && current.category == p.category
                        })
                })
                && self.data.bindings.iter().any(|b| {
                    b.tenant_id == t
                        && b.role_id == r.role.id
                        && matches!(&b.scope, RoleBindingScope::Resource { resource_type, scope: ResourceScope::Type } if resource_type == resource)
                        && self.data.accounts.get(&b.subject_id) == Some(&true)
                        && !self.data.authentication_states.get(&b.subject_id).is_some_and(|state| state.frozen)
                        && self.data.memberships.iter().any(|m| {
                            m.tenant_id == t
                                && m.subject_id == b.subject_id
                                && m.status == MembershipStatus::Active
                        })
                })
        }))
    }
    fn admin_audit_events(
        &mut self,
        tenant: &str,
        filter: &AdminAuditFilter,
        page: &AccessPageRequest,
    ) -> Result<Vec<AdminAuditRecord>, StoreError> {
        let mut rows: Vec<_> = self
            .data
            .audits
            .iter()
            .map(audit_metadata)
            .filter(|r| {
                r.target_domain == tenant
                    && filter.matches(r)
                    && management_after(r.page_key(), page)
            })
            .collect();
        sort_management(&mut rows, page, AdminAuditRecord::page_key);
        rows.truncate(page.fetch_limit());
        Ok(rows)
    }
    fn admin_audit_event(
        &mut self,
        tenant: &str,
        id: &str,
    ) -> Result<Option<AdminAuditDetail>, StoreError> {
        Ok(self
            .data
            .audits
            .iter()
            .find(|e| e.tenant_id == tenant && e.id == id)
            .map(|e| AdminAuditDetail {
                event: audit_metadata(e),
                change_json: "{}".into(),
            }))
    }
    fn append_audit(&mut self, e: &AccessAuditEvent) -> Result<(), StoreError> {
        if self.data.fail_audit {
            return Err(StoreError::Backend("audit".into()));
        }
        if self.data.audits.iter().any(|a| a.id == e.id) {
            return Err(StoreError::Conflict("audit.id"));
        }
        self.data.audits.push(e.clone());
        Ok(())
    }
    fn device_operation(
        &mut self,
        actor: &AccessActor,
        tenant: &str,
        operation_id: &str,
    ) -> Result<Option<([u8; 32], AccessAuditEvent)>, StoreError> {
        Ok(self
            .data
            .device_operations
            .iter()
            .find(|(domain, subject, target, id, _, _)| {
                domain == &actor.tenant_id
                    && subject == &actor.subject_id
                    && target == tenant
                    && id == operation_id
            })
            .map(|(_, _, _, _, digest, event)| {
                let mut event = event.clone();
                event.change =
                    AccessChange::DeviceReceipt(event.device_receipt(operation_id).unwrap());
                (*digest, event)
            }))
    }
    fn append_device_audit(
        &mut self,
        event: &AccessAuditEvent,
        operation_id: &str,
        digest: &[u8; 32],
    ) -> Result<(), StoreError> {
        self.append_audit(event)?;
        self.data.device_operations.push((
            event.context.actor.tenant_id.clone(),
            event.context.actor.subject_id.clone(),
            event.tenant_id.clone(),
            operation_id.into(),
            *digest,
            event.clone(),
        ));
        Ok(())
    }
}

#[test]
fn role_crud_permissions_binding_and_cleanup() {
    let store = seeded();
    let (svc, store) = service(store);
    let e = svc
        .execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::CreateRole {
                    business_id: "f_01".into(),
                    key: "reader".into(),
                    name: "Reader".into(),
                },
            ),
        )
        .unwrap();
    let id = match e.change {
        AccessChange::Role { after: Some(a), .. } => a.role.id,
        _ => panic!(),
    };
    svc.execute(
        ctx("t1", "u1", "s1"),
        command(
            "t1",
            AccessAdminMutation::ReplaceRolePermissions {
                business_id: "f_01".into(),
                role_id: id.clone(),
                permissions: vec![report()],
                expected_version: 1,
            },
        ),
    )
    .unwrap();
    svc.execute(
        ctx("t1", "u1", "s1"),
        command(
            "t1",
            AccessAdminMutation::GrantRole {
                business_id: "f_01".into(),
                subject_id: "u2".into(),
                role_id: id.clone(),
                scope: RoleBindingScope::Resource {
                    resource_type: "report".into(),
                    scope: ResourceScope::Type,
                },
            },
        ),
    )
    .unwrap();
    assert_eq!(
        store
            .0
            .lock()
            .unwrap()
            .bindings
            .iter()
            .filter(|b| b.role_id == id)
            .count(),
        1
    );
    svc.execute(
        ctx("t1", "u1", "s1"),
        command(
            "t1",
            AccessAdminMutation::DeleteRole {
                business_id: "f_01".into(),
                role_id: id.clone(),
                expected_version: 2,
            },
        ),
    )
    .unwrap();
    assert!(store
        .0
        .lock()
        .unwrap()
        .bindings
        .iter()
        .all(|b| b.role_id != id));
}
#[test]
fn rejects_invalid_session_cross_domain_version_and_permissions() {
    let store = seeded();
    let (svc, store) = service(store);
    assert_eq!(
        svc.execute(
            ctx("t1", "u1", "bad"),
            command(
                "t1",
                AccessAdminMutation::CreateRole {
                    business_id: "f_01".into(),
                    key: "x".into(),
                    name: "X".into()
                }
            )
        ),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t2",
                AccessAdminMutation::CreateRole {
                    business_id: "f_01".into(),
                    key: "x".into(),
                    name: "X".into()
                }
            )
        ),
        Err(AccessError::Forbidden)
    );
    let id = svc
        .execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::CreateRole {
                    business_id: "f_01".into(),
                    key: "x".into(),
                    name: "X".into(),
                },
            ),
        )
        .unwrap();
    let id = match id.change {
        AccessChange::Role { after: Some(a), .. } => a.role.id,
        _ => panic!(),
    };
    assert!(matches!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::ReplaceRolePermissions {
                    business_id: "f_01".into(),
                    role_id: id.clone(),
                    permissions: vec![key("unknown", "read")],
                    expected_version: 1
                }
            )
        ),
        Err(AccessError::InvalidInput("unknown_permission"))
    ));
    assert!(matches!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::UpdateRole {
                    business_id: "f_01".into(),
                    role_id: id,
                    name: "Y".into(),
                    status: RoleStatus::Active,
                    expected_version: 9
                }
            )
        ),
        Err(AccessError::Conflict("version"))
    ));
    assert!(store.0.lock().unwrap().audits.len() >= 1);
}
#[test]
fn protected_roles_only_security_path_and_last_admin_rollback() {
    let store = seeded();
    let (svc, store) = service(store);
    assert_eq!(
        svc.execute(
            ctx("0", "u1", "s0"),
            command(
                "0",
                AccessAdminMutation::UpdateRole {
                    business_id: "f_01".into(),
                    role_id: "sys".into(),
                    name: "x".into(),
                    status: RoleStatus::Active,
                    expected_version: 1
                }
            )
        ),
        Err(AccessError::NotFound("role"))
    );
    assert!(svc
        .execute(
            ctx("0", "u1", "s0"),
            command(
                "t1",
                AccessAdminMutation::SetSecurityAdmin {
                    subject_id: "u2".into(),
                    appointed: true
                }
            )
        )
        .is_ok());
    assert!(svc
        .execute(
            ctx("0", "u1", "s0"),
            command(
                "t1",
                AccessAdminMutation::SetSecurityAdmin {
                    subject_id: "u2".into(),
                    appointed: false,
                },
            ),
        )
        .is_ok());
    assert!(matches!(
        svc.execute(
            ctx("0", "u1", "s0"),
            command(
                "t1",
                AccessAdminMutation::SetSecurityAdmin {
                    subject_id: "u1".into(),
                    appointed: false
                }
            )
        ),
        Err(AccessError::Conflict("tenant_owner_transfer_required"))
    ));
    assert!(store
        .0
        .lock()
        .unwrap()
        .bindings
        .iter()
        .any(|b| b.id == "bsec1"));
}

#[test]
fn platform_must_transfer_owner_before_suspending_or_removing_membership() {
    let (svc, _) = service(seeded());
    for status in [MembershipStatus::Suspended, MembershipStatus::Removed] {
        assert_eq!(
            svc.execute(
                ctx("0", "u1", "s0"),
                command(
                    "t1",
                    AccessAdminMutation::SetMemberStatus {
                        subject_id: "u1".into(),
                        status,
                        expected_version: 1,
                    }
                )
            ),
            Err(AccessError::Conflict("tenant_owner_transfer_required"))
        );
    }
}

#[test]
fn tenant_creation_requires_platform_capabilities_and_is_atomic() {
    for action in ["tenants.manage", "users.bind", "access.manage"] {
        let (svc, store) = service(seeded());
        store
            .0
            .lock()
            .unwrap()
            .permissions
            .get_mut(&key("idp.platform", action))
            .unwrap()
            .enabled = false;
        assert_eq!(
            svc.execute(
                ctx("0", "u1", "s0"),
                command(
                    "t3",
                    AccessAdminMutation::CreateTenant {
                        name: "Tenant 3".into(),
                        allow_registration: true,
                        administrator_subject_id: "u2".into(),
                    }
                )
            ),
            Err(AccessError::Forbidden)
        );
        assert!(!store.0.lock().unwrap().tenants.contains_key("t3"));
    }
    let (svc, store) = service(seeded());
    let event = svc
        .execute(
            ctx("0", "u1", "s0"),
            command(
                "t3",
                AccessAdminMutation::CreateTenant {
                    name: "Tenant 3".into(),
                    allow_registration: true,
                    administrator_subject_id: "u2".into(),
                },
            ),
        )
        .unwrap();
    assert!(matches!(event.change, AccessChange::TenantCreated { .. }));
    let data = store.0.lock().unwrap();
    assert_eq!(data.tenants["t3"].status, TenantStatus::Active);
    assert_eq!(data.tenant_versions["t3"], 1);
    assert!(data
        .memberships
        .iter()
        .any(|m| m.tenant_id == "t3" && m.subject_id == "u2"));
    assert!(data
        .roles
        .iter()
        .any(|r| r.role.tenant_id == "t3" && r.role.kind == RoleKind::TenantSecurityAdmin));
    assert!(data
        .bindings
        .iter()
        .any(|b| b.tenant_id == "t3" && b.subject_id == "u2"));

    let disabled = seeded();
    disabled.0.lock().unwrap().mode = TenancyMode::Disabled;
    let (catalog, _) = catalog();
    let disabled_service =
        CoreAccessAdminService::new(TenancyMode::Disabled, catalog, disabled, FixedClock, SeqIds);
    assert_eq!(
        disabled_service.execute(
            ctx("0", "u1", "s0"),
            command(
                "t3",
                AccessAdminMutation::CreateTenant {
                    name: "Tenant 3".into(),
                    allow_registration: true,
                    administrator_subject_id: "u2".into(),
                }
            ),
        ),
        Err(AccessError::FeatureDisabled)
    );

    assert_eq!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t3",
                AccessAdminMutation::CreateTenant {
                    name: "Tenant 4".into(),
                    allow_registration: true,
                    administrator_subject_id: "u2".into(),
                }
            ),
        ),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        svc.execute(
            ctx("0", "u1", "s0"),
            command(
                "0",
                AccessAdminMutation::CreateTenant {
                    name: "System".into(),
                    allow_registration: true,
                    administrator_subject_id: "u2".into(),
                }
            ),
        ),
        Err(AccessError::ModeMismatch)
    );
}

#[test]
fn tenant_update_version_and_last_admin_failure_roll_back() {
    let (svc, store) = service(seeded());
    svc.execute(
        ctx("0", "u1", "s0"),
        command(
            "t3",
            AccessAdminMutation::CreateTenant {
                name: "Tenant 3".into(),
                allow_registration: true,
                administrator_subject_id: "u2".into(),
            },
        ),
    )
    .unwrap();
    svc.execute(
        ctx("0", "u1", "s0"),
        command(
            "t3",
            AccessAdminMutation::UpdateTenant {
                name: "Suspended".into(),
                status: TenantStatus::Suspended,
                allow_registration: false,
                expected_version: 1,
            },
        ),
    )
    .unwrap();
    {
        let mut data = store.0.lock().unwrap();
        // Keep the owner's protected binding but remove the effective grant
        // so the existing last-administrator check must reject restoration.
        data.roles
            .iter_mut()
            .find(|r| r.role.tenant_id == "t3" && r.role.kind == RoleKind::TenantSecurityAdmin)
            .unwrap()
            .permissions
            .clear();
    }
    assert_eq!(
        svc.execute(
            ctx("0", "u1", "s0"),
            command(
                "t3",
                AccessAdminMutation::UpdateTenant {
                    name: "Active again".into(),
                    status: TenantStatus::Active,
                    allow_registration: true,
                    expected_version: 2,
                }
            ),
        ),
        Err(AccessError::Conflict("last_security_admin"))
    );
    let data = store.0.lock().unwrap();
    assert_eq!(data.tenants["t3"].status, TenantStatus::Suspended);
    assert_eq!(data.tenant_versions["t3"], 2);
}

#[test]
fn tenant_creation_audit_failure_rolls_back_everything() {
    let store = seeded();
    store.0.lock().unwrap().fail_audit = true;
    let (svc, store) = service(store);
    assert!(matches!(
        svc.execute(
            ctx("0", "u1", "s0"),
            command(
                "t3",
                AccessAdminMutation::CreateTenant {
                    name: "Tenant 3".into(),
                    allow_registration: true,
                    administrator_subject_id: "u2".into(),
                }
            ),
        ),
        Err(AccessError::Store(StoreError::Backend(_)))
    ));
    let data = store.0.lock().unwrap();
    assert!(!data.tenants.contains_key("t3"));
    assert!(data.memberships.iter().all(|m| m.tenant_id != "t3"));
    assert!(data.roles.iter().all(|r| r.role.tenant_id != "t3"));
    assert!(data.bindings.iter().all(|b| b.tenant_id != "t3"));
}

#[test]
fn catalog_sync_preserves_omitted_and_enabled_state_and_checks_categories() {
    let store = seeded();
    {
        let mut data = store.0.lock().unwrap();
        let permission = data.permissions.get_mut(&report()).unwrap();
        permission.enabled = false;
        permission.description = "Tenant-specific report meaning".into();
    }
    let (svc, store) = service(store);
    let mut other_business = report();
    other_business.business_id = "other".into();
    assert_eq!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::SyncPermissions {
                    permissions: vec![report(), other_business]
                }
            )
        ),
        Err(AccessError::InvalidInput("mixed_business_permissions"))
    );
    svc.execute(
        ctx("t1", "u1", "s1"),
        command(
            "t1",
            AccessAdminMutation::SyncPermissions {
                permissions: vec![report()],
            },
        ),
    )
    .unwrap();
    assert!(!store.0.lock().unwrap().permissions[&report()].enabled);
    assert_eq!(
        store.0.lock().unwrap().permissions[&report()].description,
        "Tenant-specific report meaning"
    );

    assert!(matches!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::SyncPermissions {
                    permissions: vec![key("unknown", "read")]
                }
            ),
        ),
        Err(AccessError::InvalidInput("unknown_permission"))
    ));
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&report())
        .unwrap()
        .category = PermissionCategory::Tenant;
    assert_eq!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::SyncPermissions {
                    permissions: vec![report()]
                }
            ),
        ),
        Err(AccessError::Conflict("permission_category"))
    );
}

#[test]
fn permission_enable_changes_are_business_only_and_compare_expected_state() {
    let (svc, _) = service(seeded());
    assert_eq!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::SetPermissionEnabled {
                    permission: key("idp.platform", "access.manage"),
                    enabled: false,
                    expected_enabled: true,
                }
            ),
        ),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::SetPermissionEnabled {
                    permission: report(),
                    enabled: false,
                    expected_enabled: false,
                }
            ),
        ),
        Err(AccessError::Conflict("permission_enabled"))
    );
}

#[test]
fn manually_created_permission_is_versioned_and_archive_is_terminal() {
    let (svc, _) = service(seeded());
    let invoice = key("invoice", "read");
    let create = || {
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::CreatePermission {
                    key: invoice.clone(),
                    description: "Read invoices".into(),
                },
            ),
        )
    };
    create().unwrap();
    let initial = svc
        .get_permission(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            "f_01".into(),
            invoice.clone(),
        )
        .unwrap();
    assert_eq!(initial.version, 1);
    assert_eq!(initial.description, "Read invoices");
    assert_eq!(create(), Err(AccessError::Conflict("permission_exists")));
    assert_eq!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::UpdatePermission {
                    key: invoice.clone(),
                    description: "Updated".into(),
                    expected_version: 2,
                }
            )
        ),
        Err(AccessError::Conflict("version"))
    );
    svc.execute(
        ctx("t1", "u1", "s1"),
        command(
            "t1",
            AccessAdminMutation::UpdatePermission {
                key: invoice.clone(),
                description: "Updated".into(),
                expected_version: 1,
            },
        ),
    )
    .unwrap();
    let updated = svc
        .get_permission(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            "f_01".into(),
            invoice.clone(),
        )
        .unwrap();
    assert_eq!(updated.version, 2);
    svc.execute(
        ctx("t1", "u1", "s1"),
        command(
            "t1",
            AccessAdminMutation::ArchivePermission {
                key: invoice.clone(),
                expected_version: 2,
            },
        ),
    )
    .unwrap();
    let archived = svc
        .get_permission(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            "f_01".into(),
            invoice.clone(),
        )
        .unwrap();
    assert!(archived.archived);
    assert!(!archived.enabled);
    assert_eq!(archived.version, 3);
    assert_eq!(create(), Err(AccessError::Conflict("permission_exists")));
}

#[test]
fn removal_rejoin_has_no_old_grant() {
    let store = seeded();
    let (svc, store) = service(store);
    let id = svc
        .execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::CreateRole {
                    business_id: "f_01".into(),
                    key: "r".into(),
                    name: "R".into(),
                },
            ),
        )
        .unwrap();
    let id = match id.change {
        AccessChange::Role { after: Some(a), .. } => a.role.id,
        _ => panic!(),
    };
    svc.execute(
        ctx("t1", "u1", "s1"),
        command(
            "t1",
            AccessAdminMutation::ReplaceRolePermissions {
                business_id: "f_01".into(),
                role_id: id.clone(),
                permissions: vec![report()],
                expected_version: 1,
            },
        ),
    )
    .unwrap();
    svc.execute(
        ctx("t1", "u1", "s1"),
        command(
            "t1",
            AccessAdminMutation::GrantRole {
                business_id: "f_01".into(),
                subject_id: "u2".into(),
                role_id: id,
                scope: RoleBindingScope::Resource {
                    resource_type: "report".into(),
                    scope: ResourceScope::Type,
                },
            },
        ),
    )
    .unwrap();
    svc.execute(
        ctx("t1", "u1", "s1"),
        command(
            "t1",
            AccessAdminMutation::SetMemberStatus {
                subject_id: "u2".into(),
                status: MembershipStatus::Removed,
                expected_version: 1,
            },
        ),
    )
    .unwrap();
    assert!(store
        .0
        .lock()
        .unwrap()
        .bindings
        .iter()
        .all(|b| b.subject_id != "u2" || b.tenant_id != "t1"));
    svc.execute(
        ctx("0", "u1", "s0"),
        command(
            "t1",
            AccessAdminMutation::BindMember {
                subject_id: "u2".into(),
            },
        ),
    )
    .unwrap();
    assert!(store
        .0
        .lock()
        .unwrap()
        .bindings
        .iter()
        .all(|b| b.subject_id != "u2" || b.tenant_id != "t1"));
    svc.execute(
        ctx("t2", "u1", "s3"),
        command(
            "t2",
            AccessAdminMutation::SetMemberStatus {
                subject_id: "u2".into(),
                status: MembershipStatus::Removed,
                expected_version: 1,
            },
        ),
    )
    .unwrap();
    assert!(store
        .0
        .lock()
        .unwrap()
        .memberships
        .iter()
        .any(|m| m.tenant_id == "t2"
            && m.subject_id == "u2"
            && m.status == MembershipStatus::Removed));
}
#[test]
fn audit_failure_and_transaction_time_revocation_rollback() {
    let store = seeded();
    let (svc, store) = service(store.clone());
    store.0.lock().unwrap().fail_audit = true;
    assert!(matches!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::CreateRole {
                    business_id: "f_01".into(),
                    key: "x".into(),
                    name: "X".into()
                }
            )
        ),
        Err(AccessError::Store(StoreError::Backend(_)))
    ));
    assert!(store
        .0
        .lock()
        .unwrap()
        .roles
        .iter()
        .all(|r| r.role.key != "x"));
    store.0.lock().unwrap().fail_audit = false;
    store.0.lock().unwrap().revoke_before_permission = true;
    assert_eq!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::CreateRole {
                    business_id: "f_01".into(),
                    key: "y".into(),
                    name: "Y".into()
                }
            )
        ),
        Err(AccessError::Forbidden)
    );
}
#[test]
fn disabled_mode_keeps_role_management_but_disables_member_management() {
    let store = seeded();
    store.0.lock().unwrap().mode = TenancyMode::Disabled;
    let (c, _) = catalog();
    let svc =
        CoreAccessAdminService::new(TenancyMode::Disabled, c, store.clone(), FixedClock, SeqIds);
    assert!(matches!(
        svc.execute(
            ctx("0", "u1", "s0"),
            command(
                "0",
                AccessAdminMutation::CreateRole {
                    business_id: "f_01".into(),
                    key: "local".into(),
                    name: "Local".into()
                }
            )
        ),
        Ok(_)
    ));
    assert!(matches!(
        svc.execute(
            ctx("0", "u1", "s0"),
            command(
                "0",
                AccessAdminMutation::BindMember {
                    subject_id: "u3".into()
                }
            )
        ),
        Err(AccessError::FeatureDisabled)
    ));
}

fn seed_business(store: &Store, tenant: &str) {
    let mut d = store.0.lock().unwrap();
    d.roles
        .push(role("reader", tenant, RoleKind::Business, vec![report()]));
    d.bindings.push(binding(
        &format!("reader-{tenant}"),
        tenant,
        "u2",
        "reader",
        "report",
    ));
}

#[test]
fn role_updates_preserve_scope_and_removing_last_permission_cannot_revive_bindings() {
    let (svc, store) = service(seeded());
    seed_business(&store, "t1");
    seed_business(&store, "t2"); // Same role ID, independent tenant.
    svc.execute(
        ctx("t1", "u1", "s1"),
        command(
            "t1",
            AccessAdminMutation::UpdateRole {
                business_id: "f_01".into(),
                role_id: "reader".into(),
                name: "Renamed".into(),
                status: RoleStatus::Disabled,
                expected_version: 1,
            },
        ),
    )
    .unwrap();
    assert!(store
        .0
        .lock()
        .unwrap()
        .bindings
        .iter()
        .any(|b| b.id == "reader-t1"));
    svc.execute(
        ctx("t1", "u1", "s1"),
        command(
            "t1",
            AccessAdminMutation::ReplaceRolePermissions {
                business_id: "f_01".into(),
                role_id: "reader".into(),
                permissions: vec![],
                expected_version: 2,
            },
        ),
    )
    .unwrap();
    svc.execute(
        ctx("t1", "u1", "s1"),
        command(
            "t1",
            AccessAdminMutation::ReplaceRolePermissions {
                business_id: "f_01".into(),
                role_id: "reader".into(),
                permissions: vec![report()],
                expected_version: 3,
            },
        ),
    )
    .unwrap();
    let d = store.0.lock().unwrap();
    assert!(!d.bindings.iter().any(|b| b.id == "reader-t1"));
    assert!(d.bindings.iter().any(|b| b.id == "reader-t2"));
    assert_eq!(
        d.roles
            .iter()
            .find(|r| r.role.tenant_id == "t2" && r.role.id == "reader")
            .unwrap()
            .role
            .version,
        1
    );
}

#[test]
fn permission_and_assignment_validation_cannot_escalate_or_implicitly_bind() {
    let (svc, store) = service(seeded());
    seed_business(&store, "t1");
    for permissions in [
        vec![key("idp.tenant", "roles.manage")],
        vec![report(), report()],
        vec![report(); MAX_ROLE_PERMISSIONS + 1],
    ] {
        assert!(svc
            .execute(
                ctx("t1", "u1", "s1"),
                command(
                    "t1",
                    AccessAdminMutation::ReplaceRolePermissions {
                        business_id: "f_01".into(),
                        role_id: "reader".into(),
                        permissions,
                        expected_version: 1,
                    }
                )
            )
            .is_err());
    }
    let other_business_permission = PermissionKey {
        business_id: "f_02".into(),
        resource_type: "report".into(),
        action: "read".into(),
    };
    assert_eq!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::ReplaceRolePermissions {
                    business_id: "f_01".into(),
                    role_id: "reader".into(),
                    permissions: vec![other_business_permission],
                    expected_version: 1,
                },
            ),
        ),
        Err(AccessError::Forbidden)
    );
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&report())
        .unwrap()
        .enabled = false;
    assert_eq!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::ReplaceRolePermissions {
                    business_id: "f_01".into(),
                    role_id: "reader".into(),
                    permissions: vec![report()],
                    expected_version: 1,
                }
            )
        ),
        Err(AccessError::InvalidInput("disabled_permission"))
    );
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&report())
        .unwrap()
        .enabled = true;
    for (subject, resource, scope) in [
        ("u3", "report", ResourceScope::Type),
        ("u2", "dataset", ResourceScope::Type),
        ("u2", "report", ResourceScope::Instance(String::new())),
    ] {
        assert!(svc
            .execute(
                ctx("t1", "u1", "s1"),
                command(
                    "t1",
                    AccessAdminMutation::GrantRole {
                        business_id: "f_01".into(),
                        subject_id: subject.into(),
                        role_id: "reader".into(),
                        scope: RoleBindingScope::Resource {
                            resource_type: resource.into(),
                            scope
                        },
                    }
                )
            )
            .is_err());
    }
    for mutation in [
        AccessAdminMutation::BindMember {
            subject_id: "u3".into(),
        },
        AccessAdminMutation::SetSecurityAdmin {
            subject_id: "u2".into(),
            appointed: true,
        },
    ] {
        assert_eq!(
            svc.execute(ctx("t1", "u1", "s1"), command("t1", mutation)),
            Err(AccessError::Forbidden)
        );
    }
    assert!(store.0.lock().unwrap().audits.is_empty());
    let event = svc
        .execute(
            ctx("0", "u1", "s0"),
            command(
                "t1",
                AccessAdminMutation::BindMember {
                    subject_id: "u3".into(),
                },
            ),
        )
        .unwrap();
    assert_eq!(event.occurred_at, FixedClock.now());
    assert_eq!(
        event.context.authentication_source,
        ctx("0", "u1", "s0").authentication_source
    );
    assert!(matches!(
        event.change,
        AccessChange::Membership {
            before: None,
            after: TenantMembership { version: 1, .. }
        }
    ));
}

#[test]
fn concurrent_writers_preserve_last_membership_and_reject_stale_role_version() {
    // These races prove Core + serial transaction semantics, not real SQL locking.
    let (svc, store) = service(seeded());
    let barrier = std::sync::Barrier::new(3);
    let results = std::thread::scope(|threads| {
        let handles: Vec<_> = [("t1", "s1"), ("t2", "s3")]
            .into_iter()
            .map(|(tenant, session)| {
                let svc = &svc;
                let barrier = &barrier;
                threads.spawn(move || {
                    barrier.wait();
                    svc.execute(
                        ctx(tenant, "u1", session),
                        command(
                            tenant,
                            AccessAdminMutation::SetMemberStatus {
                                subject_id: "u2".into(),
                                status: MembershipStatus::Removed,
                                expected_version: 1,
                            },
                        ),
                    )
                })
            })
            .collect();
        barrier.wait();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == Err(AccessError::Conflict("last_membership")))
            .count(),
        1
    );
    assert_eq!(
        store
            .0
            .lock()
            .unwrap()
            .memberships
            .iter()
            .filter(|m| m.subject_id == "u2" && m.status != MembershipStatus::Removed)
            .count(),
        1
    );
    assert_eq!(store.0.lock().unwrap().audits.len(), 1);

    let (svc, store) = service(seeded());
    seed_business(&store, "t1");
    let results = std::thread::scope(|threads| {
        let handles: Vec<_> = ["First", "Second"]
            .into_iter()
            .map(|name| {
                let svc = &svc;
                let barrier = &barrier;
                threads.spawn(move || {
                    barrier.wait();
                    svc.execute(
                        ctx("t1", "u1", "s1"),
                        command(
                            "t1",
                            AccessAdminMutation::UpdateRole {
                                business_id: "f_01".into(),
                                role_id: "reader".into(),
                                name: name.into(),
                                status: RoleStatus::Active,
                                expected_version: 1,
                            },
                        ),
                    )
                })
            })
            .collect();
        barrier.wait();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == Err(AccessError::Conflict("version")))
            .count(),
        1
    );
}

#[test]
fn platform_and_tenant_last_admin_checks_count_only_effective_grants() {
    let (svc, store) = service(seeded());
    {
        let mut data = store.0.lock().unwrap();
        let tenant = data
            .governance
            .iter_mut()
            .find(|g| g.tenant_id == "t1")
            .unwrap();
        tenant.state = TenantGovernanceState::LegacyUnclaimed;
        tenant.owner_subject_id = None;
    }
    for tenant in ["0", "t1"] {
        assert_eq!(
            svc.execute(
                ctx("0", "u1", "s0"),
                command(
                    tenant,
                    AccessAdminMutation::SetSecurityAdmin {
                        subject_id: "u1".into(),
                        appointed: false,
                    }
                )
            ),
            Err(AccessError::Conflict("last_security_admin"))
        );
    }
    svc.execute(
        ctx("0", "u1", "s0"),
        command(
            "t1",
            AccessAdminMutation::SetSecurityAdmin {
                subject_id: "u2".into(),
                appointed: true,
            },
        ),
    )
    .unwrap();
    store.0.lock().unwrap().accounts.insert("u2".into(), false);
    assert_eq!(
        svc.execute(
            ctx("0", "u1", "s0"),
            command(
                "t1",
                AccessAdminMutation::SetMemberStatus {
                    subject_id: "u1".into(),
                    status: MembershipStatus::Suspended,
                    expected_version: 1,
                }
            )
        ),
        Err(AccessError::Conflict("last_security_admin"))
    );
    assert!(store
        .0
        .lock()
        .unwrap()
        .memberships
        .iter()
        .any(|m| m.tenant_id == "t1"
            && m.subject_id == "u1"
            && m.status == MembershipStatus::Active));
    assert_eq!(store.0.lock().unwrap().audits.len(), 1);
}

#[test]
fn audit_failure_rolls_back_cleanup_and_suspension_never_restores_a_session() {
    let (svc, store) = service(seeded());
    seed_business(&store, "t1");
    store
        .0
        .lock()
        .unwrap()
        .sessions
        .insert("user-session".into(), ("t1".into(), "u2".into(), true));
    store.0.lock().unwrap().fail_audit = true;
    assert!(svc
        .execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::SetMemberStatus {
                    subject_id: "u2".into(),
                    status: MembershipStatus::Removed,
                    expected_version: 1,
                }
            )
        )
        .is_err());
    {
        let d = store.0.lock().unwrap();
        assert!(d.bindings.iter().any(|b| b.id == "reader-t1"));
        assert!(d.sessions["user-session"].2);
        assert!(d.audits.is_empty());
    }
    store.0.lock().unwrap().fail_audit = false;
    for (status, version) in [
        (MembershipStatus::Suspended, 1),
        (MembershipStatus::Active, 2),
    ] {
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::SetMemberStatus {
                    subject_id: "u2".into(),
                    status,
                    expected_version: version,
                },
            ),
        )
        .unwrap();
    }
    let d = store.0.lock().unwrap();
    assert!(!d.sessions["user-session"].2);
    assert!(d.bindings.iter().any(|b| b.id == "reader-t1"));
}

#[test]
fn actor_expiry_is_checked_after_lock_wait_and_mode_mismatch_never_writes() {
    struct MovingClock(Arc<AtomicU64>);
    impl Clock for MovingClock {
        fn now(&self) -> SystemTime {
            UNIX_EPOCH + Duration::from_secs(self.0.load(Ordering::SeqCst))
        }
    }
    let store = seeded();
    let ticks = Arc::new(AtomicU64::new(1000));
    store.0.lock().unwrap().lock_clock = Some(ticks.clone());
    let svc = CoreAccessAdminService::new(
        TenancyMode::Enabled,
        catalog().0,
        store.clone(),
        MovingClock(ticks.clone()),
        SeqIds,
    );
    let create = || {
        command(
            "t1",
            AccessAdminMutation::CreateRole {
                business_id: "f_01".into(),
                key: "x".into(),
                name: "X".into(),
            },
        )
    };
    assert_eq!(
        svc.execute(ctx("t1", "u1", "s1"), create()),
        Err(AccessError::Forbidden)
    );
    assert!(store.0.lock().unwrap().audits.is_empty());
    ticks.store(1000, Ordering::SeqCst);
    assert_eq!(
        svc.diagnose_permission(
            ctx("t1", "u1", "s1"),
            AccessQuery {
                tenant_id: "t1".into(),
                business_id: "f_01".into(),
                subject_id: "u2".into(),
                resource_type: "report".into(),
                action: "read".into(),
                resource_id: None,
            }
        ),
        Err(AccessError::Forbidden)
    );
    assert!(store.0.lock().unwrap().audits.is_empty());
    store.0.lock().unwrap().mode = TenancyMode::Disabled;
    assert_eq!(
        svc.execute(ctx("t1", "u1", "s1"), create()),
        Err(AccessError::ModeMismatch)
    );
}

#[test]
fn binding_revocation_is_tenant_scoped_and_platform_can_clean_inactive_tenants() {
    let (svc, store) = service(seeded());
    seed_business(&store, "t1");
    assert_eq!(
        svc.execute(
            ctx("0", "u1", "s0"),
            command(
                "t2",
                AccessAdminMutation::RevokeRole {
                    business_id: "f_01".into(),
                    binding_id: "reader-t1".into()
                }
            )
        ),
        Err(AccessError::NotFound("binding"))
    );
    assert_eq!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::RevokeRole {
                    business_id: "f_01".into(),
                    binding_id: "bsec1".into()
                }
            )
        ),
        Err(AccessError::NotFound("binding"))
    );
    store
        .0
        .lock()
        .unwrap()
        .tenants
        .get_mut("t1")
        .unwrap()
        .status = TenantStatus::Suspended;
    let grant = || {
        command(
            "t1",
            AccessAdminMutation::GrantRole {
                business_id: "f_01".into(),
                subject_id: "u2".into(),
                role_id: "reader".into(),
                scope: RoleBindingScope::Resource {
                    resource_type: "report".into(),
                    scope: ResourceScope::Instance("r2".into()),
                },
            },
        )
    };
    assert_eq!(
        svc.execute(ctx("0", "u1", "s0"), grant()),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            command(
                "t1",
                AccessAdminMutation::RevokeRole {
                    business_id: "f_01".into(),
                    binding_id: "reader-t1".into()
                }
            )
        ),
        Err(AccessError::Forbidden)
    );
    svc.execute(
        ctx("0", "u1", "s0"),
        command(
            "t1",
            AccessAdminMutation::RevokeRole {
                business_id: "f_01".into(),
                binding_id: "reader-t1".into(),
            },
        ),
    )
    .unwrap();
    let d = store.0.lock().unwrap();
    assert!(!d.bindings.iter().any(|b| b.id == "reader-t1"));
    assert_eq!(d.audits.len(), 1);
}

#[test]
fn device_admin_requires_current_permission_and_audits_terminal_state_changes_atomically() {
    use crate::DeviceStatus;
    let store = seeded();
    let id = uuid::Uuid::from_u128(1).to_string();
    let row = AccessDeviceRecord {
        device: TenantProofDevice {
            tenant_id: "t1".into(),
            id: id.clone(),
            client_id: "web".into(),
            proof_key_id: None,
            status: DeviceStatus::Active,
            version: 1,
            key_version: None,
        },
        name: "Device".into(),
        registered_at: UNIX_EPOCH,
        last_seen_at: None,
    };
    store.0.lock().unwrap().devices.push(row.clone());
    let (svc, store) = service(store);
    let mutation = |status, _expected_status| {
        command(
            "t1",
            AccessAdminMutation::SetDeviceStatus {
                device_id: id.clone(),
                status,
                expected_version: store.0.lock().unwrap().devices[0].device.version,
                operation_id: operation_id(),
                reason: "test".into(),
            },
        )
    };
    assert_eq!(
        svc.get_device(ctx("t1", "u2", "s2"), "t1".into(), id.clone()),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        svc.execute(
            ctx("t2", "u1", "s3"),
            mutation(DeviceStatus::Disabled, DeviceStatus::Active)
        ),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        svc.execute(
            ctx("t1", "u1", "s1"),
            mutation(DeviceStatus::Active, DeviceStatus::Active)
        ),
        Err(AccessError::Conflict("device_status"))
    );
    store.0.lock().unwrap().fail_audit = true;
    assert!(svc
        .execute(
            ctx("t1", "u1", "s1"),
            mutation(DeviceStatus::Revoked, DeviceStatus::Active)
        )
        .is_err());
    assert_eq!(store.0.lock().unwrap().devices[0], row);
    assert!(store.0.lock().unwrap().audits.is_empty());
    store.0.lock().unwrap().fail_audit = false;
    let event = svc
        .execute(
            ctx("t1", "u1", "s1"),
            mutation(DeviceStatus::Disabled, DeviceStatus::Active),
        )
        .unwrap();
    assert_eq!(event.operation, "device.disable");
    assert_eq!(
        svc.get_device(ctx("0", "u1", "s0"), "t1".into(), id.clone())
            .unwrap()
            .device
            .status,
        DeviceStatus::Disabled
    );
    assert_eq!(
        svc.execute(
            ctx("0", "u1", "s0"),
            mutation(DeviceStatus::Active, DeviceStatus::Disabled)
        ),
        Err(AccessError::Conflict("device_status"))
    );
    svc.execute(
        ctx("0", "u1", "s0"),
        mutation(DeviceStatus::Revoked, DeviceStatus::Disabled),
    )
    .unwrap();
    assert_eq!(
        svc.execute(
            ctx("0", "u1", "s0"),
            mutation(DeviceStatus::Disabled, DeviceStatus::Revoked)
        ),
        Err(AccessError::Conflict("device_status"))
    );
    store.0.lock().unwrap().session_expires_at = FixedClock.now();
    assert_eq!(
        svc.list_devices(
            ctx("0", "u1", "s0"),
            "t1".into(),
            AdminDeviceFilter::default(),
            AccessPageRequest::default()
        ),
        Err(AccessError::Forbidden)
    );
    assert_eq!(store.0.lock().unwrap().audits.len(), 2);
}

#[test]
fn device_enable_requires_current_key_and_exact_version() {
    use crate::DeviceStatus;
    let store = seeded();
    let id = uuid::Uuid::from_u128(2).to_string();
    store.0.lock().unwrap().devices.push(AccessDeviceRecord {
        device: TenantProofDevice {
            tenant_id: "t1".into(),
            id: id.clone(),
            client_id: "web".into(),
            proof_key_id: Some("key-1".into()),
            status: DeviceStatus::Disabled,
            version: 2,
            key_version: None,
        },
        name: "Device".into(),
        registered_at: UNIX_EPOCH,
        last_seen_at: None,
    });
    let (svc, store) = service(store);
    let enable = |expected_version| {
        command(
            "t1",
            AccessAdminMutation::SetDeviceStatus {
                device_id: id.clone(),
                status: DeviceStatus::Active,
                expected_version,
                operation_id: operation_id(),
                reason: "test".into(),
            },
        )
    };
    store
        .0
        .lock()
        .unwrap()
        .tenants
        .get_mut("t1")
        .unwrap()
        .status = TenantStatus::Suspended;
    assert_eq!(
        svc.execute(ctx("0", "u1", "s0"), enable(2)),
        Err(AccessError::Forbidden)
    );
    store
        .0
        .lock()
        .unwrap()
        .tenants
        .get_mut("t1")
        .unwrap()
        .status = TenantStatus::Active;
    assert_eq!(
        svc.execute(ctx("0", "u1", "s0"), enable(1)),
        Err(AccessError::Conflict("device_version"))
    );
    assert_eq!(
        store.0.lock().unwrap().devices[0].device.status,
        DeviceStatus::Disabled
    );
    assert_eq!(
        svc.execute(ctx("0", "u1", "s0"), enable(2))
            .unwrap()
            .operation,
        "device.enable"
    );
    assert_eq!(store.0.lock().unwrap().devices[0].device.version, 3);
    assert_eq!(
        svc.execute(ctx("0", "u1", "s0"), enable(2)),
        Err(AccessError::Conflict("device_version"))
    );
    assert_eq!(store.0.lock().unwrap().audits.len(), 1);
}

#[test]
fn admin_unbind_targets_one_binding_version_and_audits_atomically() {
    let store = seeded();
    let device = uuid::Uuid::from_u128(91).to_string();
    let binding = uuid::Uuid::from_u128(92).to_string();
    let row = AccessDeviceBindingRecord {
        tenant_id: "t1".into(),
        id: binding.clone(),
        device_id: device.clone(),
        account_id: "u2".into(),
        status: crate::AccountDeviceBindingStatus::Active,
        version: 1,
        bound_at: UNIX_EPOCH,
        unbound_at: None,
        last_authenticated_at: None,
    };
    store.0.lock().unwrap().devices.push(AccessDeviceRecord {
        device: TenantProofDevice {
            tenant_id: "t1".into(),
            id: device.clone(),
            client_id: "web".into(),
            proof_key_id: None,
            status: crate::DeviceStatus::Active,
            version: 1,
            key_version: None,
        },
        name: "Device".into(),
        registered_at: UNIX_EPOCH,
        last_seen_at: None,
    });
    store.0.lock().unwrap().device_bindings.push(row.clone());
    let (svc, store) = service(store);
    let unbind = |version| {
        svc.unbind_device_binding(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            device.clone(),
            binding.clone(),
            version,
            operation_id(),
            "lost".into(),
        )
    };
    assert_eq!(
        svc.get_device_binding(
            ctx("t1", "u2", "s2"),
            "t1".into(),
            device.clone(),
            binding.clone()
        ),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        unbind(2),
        Err(AccessError::Conflict("device_binding_version"))
    );
    store.0.lock().unwrap().fail_audit = true;
    assert!(unbind(1).is_err());
    assert_eq!(store.0.lock().unwrap().device_bindings[0], row);
    store.0.lock().unwrap().fail_audit = false;
    let event = unbind(1).unwrap();
    assert_eq!(event.operation, "device.binding.unbind");
    assert_eq!(store.0.lock().unwrap().device_bindings[0].version, 2);
    assert_eq!(
        store.0.lock().unwrap().device_bindings[0].status,
        crate::AccountDeviceBindingStatus::Unbound
    );
    let mut newer = row;
    newer.id = uuid::Uuid::from_u128(93).to_string();
    store.0.lock().unwrap().device_bindings.push(newer.clone());
    assert_eq!(
        unbind(1),
        Err(AccessError::Conflict("device_binding_version"))
    );
    assert_eq!(store.0.lock().unwrap().device_bindings[1], newer);
    let page = svc
        .list_device_bindings(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            device.clone(),
            None,
            AccessPageRequest {
                limit: 1,
                cursor: None,
                sort_order: Some(AccessSortOrder::Desc),
            },
        )
        .unwrap();
    assert_eq!(page.items[0].id, newer.id);
    assert!(page.has_more);
    let next = svc
        .list_device_bindings(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            device.clone(),
            None,
            AccessPageRequest {
                limit: 1,
                cursor: page.next_cursor,
                sort_order: Some(AccessSortOrder::Desc),
            },
        )
        .unwrap();
    assert_eq!(next.items[0].id, binding);
    assert_eq!(
        next.items[0].status,
        crate::AccountDeviceBindingStatus::Unbound
    );
    assert!(!next.has_more);
    let filtered = svc
        .list_device_bindings(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            device,
            Some(crate::AccountDeviceBindingStatus::Active),
            AccessPageRequest::default(),
        )
        .unwrap();
    assert_eq!(filtered.items, vec![newer]);
}

#[test]
fn session_admin_filters_bind_cursors_and_revocation_requires_permission_and_atomic_audit() {
    use crate::SessionStatus;
    let store = seeded();
    let record = TenantSession {
        purpose: crate::AccessTokenPurpose::Business,
        tenant_id: "t1".into(),
        id: uuid::Uuid::from_u128(1).to_string(),
        account_id: "u2".into(),
        client_id: "web".into(),
        device_id: None,
        scope: None,
        authenticated_at: UNIX_EPOCH,
        status: SessionStatus::Active,
        created_at: UNIX_EPOCH,
        expires_at: FixedClock.now(),
        refresh_token_version: 1,
    };
    let mut other = record.clone();
    other.id = uuid::Uuid::from_u128(2).to_string();
    store.0.lock().unwrap().admin_sessions = vec![record.clone(), other];
    let (svc, store) = service(store);
    let filter = AdminSessionFilter {
        account_id: Some("u2".into()),
        ..Default::default()
    };
    let page = svc
        .list_sessions(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            filter.clone(),
            AccessPageRequest {
                limit: 1,
                cursor: None,
                sort_order: None,
            },
        )
        .unwrap();
    assert!(page.has_more);
    assert_eq!(
        svc.list_sessions(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            AdminSessionFilter::default(),
            AccessPageRequest {
                limit: 1,
                cursor: page.next_cursor,
                sort_order: None,
            }
        ),
        Err(AccessError::InvalidCursor)
    );
    assert_eq!(
        svc.get_session(ctx("t1", "u2", "s2"), "t1".into(), record.id.clone()),
        Err(AccessError::Forbidden)
    );
    let command = command(
        "t1",
        AccessAdminMutation::RevokeSubjectSessions {
            subject_id: "u2".into(),
        },
    );
    store.0.lock().unwrap().fail_audit = true;
    assert!(svc.execute(ctx("t1", "u1", "s1"), command.clone()).is_err());
    assert_eq!(
        store.0.lock().unwrap().admin_sessions[0].status,
        SessionStatus::Active
    );
    store.0.lock().unwrap().fail_audit = false;
    let event = svc.execute(ctx("0", "u1", "s0"), command).unwrap();
    assert!(matches!(
        event.change,
        AccessChange::SubjectSessionsRevoked {
            active_session_count: 2,
            ..
        }
    ));
    assert!(store
        .0
        .lock()
        .unwrap()
        .admin_sessions
        .iter()
        .all(|s| s.status == SessionStatus::Revoked));
    let invalid = AdminSessionFilter {
        created_after: Some(FixedClock.now()),
        created_before: Some(UNIX_EPOCH),
        ..Default::default()
    };
    assert!(invalid.validate().is_err());
}

#[test]
fn client_admin_keeps_secrets_out_of_audit_and_requires_current_platform_authority() {
    use crate::{ClientSecretError, ClientSecretHasher, OidcClientType, SecretString};
    struct Hasher;
    impl ClientSecretHasher for Hasher {
        fn hash_client_secret(&self, raw: &str) -> Result<String, ClientSecretError> {
            Ok(format!("test-hash:{raw}"))
        }
    }
    let (admin, store) = service(seeded());
    let clients = CoreClientAdminService::new(admin, Hasher);
    let platform = ctx("0", "u1", "s0");
    let command = AdminUpsertClient {
        client_id: "web".into(),
        client_name: "Web".into(),
        redirect_uris: vec!["https://example.test/callback".into()],
        client_type: OidcClientType::ConfidentialWeb,
        pkce_required: true,
        client_secret: Some(SecretString::new("exact secret ")),
    };
    assert!(!format!("{command:?}").contains("exact secret"));
    assert_eq!(
        clients.upsert_client(ctx("t1", "u1", "s1"), command.clone()),
        Err(AccessError::Forbidden)
    );
    let event = clients
        .upsert_client(platform.clone(), command.clone())
        .unwrap();
    assert!(!format!("{event:?}").contains("exact secret"));
    assert!(matches!(
        event.change,
        AccessChange::Client {
            secret_changed: true,
            ..
        }
    ));
    let stored = store.0.lock().unwrap().clients[0].clone();
    assert_eq!(
        stored.client_secret_hash.as_deref(),
        Some("test-hash:exact secret ")
    );
    let mut edit = command.clone();
    edit.client_secret = None;
    edit.client_name = "Updated".into();
    assert!(matches!(
        clients
            .upsert_client(platform.clone(), edit.clone())
            .unwrap()
            .change,
        AccessChange::Client {
            secret_changed: false,
            ..
        }
    ));
    store.0.lock().unwrap().fail_audit = true;
    edit.client_secret = Some(SecretString::new("replacement"));
    assert!(clients
        .upsert_client(platform.clone(), edit.clone())
        .is_err());
    assert_eq!(
        store.0.lock().unwrap().clients[0].client_secret_hash,
        stored.client_secret_hash
    );
    store.0.lock().unwrap().fail_audit = false;
    edit.client_id = "z-web".into();
    clients.upsert_client(platform.clone(), edit).unwrap();
    let page = clients
        .list_clients(
            platform.clone(),
            AdminClientFilter::default(),
            AccessPageRequest {
                limit: 1,
                cursor: None,
                sort_order: None,
            },
        )
        .unwrap();
    assert!(page.has_more);
    assert_eq!(
        clients.list_clients(
            platform.clone(),
            AdminClientFilter {
                pkce_required: Some(true),
                client_type: None
            },
            AccessPageRequest {
                limit: 1,
                cursor: page.next_cursor.clone(),
                sort_order: None,
            }
        ),
        Err(AccessError::InvalidCursor)
    );
    let next = clients
        .list_clients(
            platform.clone(),
            AdminClientFilter::default(),
            AccessPageRequest {
                limit: 1,
                cursor: page.next_cursor,
                sort_order: None,
            },
        )
        .unwrap();
    assert_eq!(next.items[0].client_id, "web");
    let mut public = command;
    public.client_type = OidcClientType::PublicDesktop;
    public.redirect_uris = vec!["http://127.0.0.1:4567/callback".into()];
    assert!(matches!(
        clients.upsert_client(platform.clone(), public.clone()),
        Err(AccessError::InvalidInput("client_secret"))
    ));
    public.client_secret = None;
    clients.upsert_client(platform.clone(), public).unwrap();
    assert!(
        !clients
            .get_client(platform.clone(), "web".into())
            .unwrap()
            .client_secret_configured
    );
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&key("idp.platform", "clients.manage"))
        .unwrap()
        .enabled = false;
    assert_eq!(
        clients.get_client(platform, "web".into()),
        Err(AccessError::Forbidden)
    );
}

#[test]
fn client_admin_rejects_invalid_config_and_redacts_hasher_errors() {
    use crate::{ClientSecretError, ClientSecretHasher, OidcClientType, SecretString};
    struct FailingHasher;
    impl ClientSecretHasher for FailingHasher {
        fn hash_client_secret(&self, raw: &str) -> Result<String, ClientSecretError> {
            Err(ClientSecretError::HasherRejected(raw.into()))
        }
    }
    let (admin, store) = service(seeded());
    let service = CoreClientAdminService::new(admin, FailingHasher);
    let context = ctx("0", "u1", "s0");
    let mut command = AdminUpsertClient {
        client_id: "web".into(),
        client_name: "Web".into(),
        redirect_uris: vec!["https://example.test/callback".into()],
        client_type: OidcClientType::ConfidentialWeb,
        pkce_required: true,
        client_secret: Some(SecretString::new("must-not-leak")),
    };
    let err = service
        .upsert_client(context.clone(), command.clone())
        .unwrap_err();
    assert!(!format!("{err:?}").contains("must-not-leak"));
    command.client_secret = None;
    assert_eq!(
        service.upsert_client(context.clone(), command.clone()),
        Err(AccessError::InvalidInput("client_config"))
    );
    command.client_type = OidcClientType::PublicDesktop;
    command.pkce_required = false;
    assert_eq!(
        service.upsert_client(context.clone(), command.clone()),
        Err(AccessError::InvalidInput("client_config"))
    );
    command.pkce_required = true;
    assert_eq!(
        service.upsert_client(context, command),
        Err(AccessError::InvalidInput("client_config"))
    );
    assert!(store.0.lock().unwrap().clients.is_empty());
    assert!(store.0.lock().unwrap().audits.is_empty());
}

#[test]
fn client_admin_budget_saturation_preserves_marker_without_partial_write() {
    use crate::{
        BudgetedClientSecretCodec, OidcClientType, PasswordWorkBudget, PhcClientSecretCodec,
        SecretString,
    };
    let (admin, store) = service(seeded());
    let budget = PasswordWorkBudget::default();
    let permits: Vec<_> = (0..4).map(|_| budget.try_login().unwrap()).collect();
    let hasher = BudgetedClientSecretCodec::new(PhcClientSecretCodec, budget);
    let clients = CoreClientAdminService::new(admin, hasher);
    let command = AdminUpsertClient {
        client_id: "budgeted-web".into(),
        client_name: "Budgeted Web".into(),
        redirect_uris: vec!["https://example.test/callback".into()],
        client_type: OidcClientType::ConfidentialWeb,
        pkce_required: true,
        client_secret: Some(SecretString::new("fixture-secret")),
    };
    assert_eq!(
        clients.upsert_client(ctx("0", "u1", "s0"), command),
        Err(AccessError::Store(StoreError::Backend(
            "password.work_unavailable".into()
        )))
    );
    assert!(store.0.lock().unwrap().clients.is_empty());
    assert!(store.0.lock().unwrap().audits.is_empty());
    drop(permits);
}

#[test]
fn client_secret_hashing_cannot_commit_after_management_session_expires() {
    use crate::{ClientSecretError, ClientSecretHasher, OidcClientType, SecretString};
    struct MovingClock(Arc<AtomicU64>);
    impl Clock for MovingClock {
        fn now(&self) -> SystemTime {
            UNIX_EPOCH + Duration::from_secs(self.0.load(Ordering::SeqCst))
        }
    }
    struct SlowHasher(Arc<AtomicU64>);
    impl ClientSecretHasher for SlowHasher {
        fn hash_client_secret(&self, _: &str) -> Result<String, ClientSecretError> {
            self.0.store(2000, Ordering::SeqCst);
            Ok("test-hash".into())
        }
    }
    let store = seeded();
    let ticks = Arc::new(AtomicU64::new(1000));
    let admin = CoreAccessAdminService::new(
        TenancyMode::Enabled,
        catalog().0,
        store.clone(),
        MovingClock(ticks.clone()),
        SeqIds,
    );
    let service = CoreClientAdminService::new(admin, SlowHasher(ticks));
    let command = AdminUpsertClient {
        client_id: "slow".into(),
        client_name: "Slow".into(),
        redirect_uris: vec!["https://example.test/callback".into()],
        client_type: OidcClientType::ConfidentialWeb,
        pkce_required: true,
        client_secret: Some(SecretString::new("fixture-only")),
    };
    assert_eq!(
        service.upsert_client(ctx("0", "u1", "s0"), command),
        Err(AccessError::Forbidden)
    );
    let data = store.0.lock().unwrap();
    assert!(data.clients.is_empty());
    assert!(data.audits.is_empty());
}

impl Tx {
    fn account_projections(&self, tenant: Option<&str>) -> Vec<AccessAccountRecord> {
        self.data
            .account_records
            .iter()
            .filter_map(|r| {
                let mut record = r.clone();
                record.membership = match tenant {
                    Some(t) => Some(
                        self.data
                            .memberships
                            .iter()
                            .find(|m| m.tenant_id == t && m.subject_id == r.account_id)?
                            .clone(),
                    ),
                    None => None,
                };
                Some(record)
            })
            .collect()
    }
}

#[test]
fn account_queries_enforce_projection_scope_permissions_and_filter_bound_cursors() {
    let (svc, store) = service(seeded());
    let ids: Vec<String> = (1..=3)
        .map(|i| uuid::Uuid::from_u128(i).to_string())
        .collect();
    {
        let mut data = store.0.lock().unwrap();
        data.account_records = ids
            .iter()
            .enumerate()
            .map(|(i, id)| AccessAccountRecord {
                account_id: id.clone(),
                email: format!("User_{i}@Example.test"),
                display_name: None,
                status: if i == 1 {
                    AccountIdentityStatus::Closed
                } else {
                    AccountIdentityStatus::Active
                },
                created_at: FixedClock.now(),
                membership: None,
            })
            .collect();
        for id in &ids[..2] {
            data.memberships.push(membership("t1", id));
        }
        for id in [&ids[0], &ids[2]] {
            data.memberships.push(membership("t2", id));
        }
    }
    let platform = ctx("0", "u1", "s0");
    let tenant = ctx("t1", "u1", "s1");
    let all = svc
        .list_accounts(
            platform.clone(),
            None,
            AdminAccountFilter::default(),
            AccessPageRequest::default(),
        )
        .unwrap();
    assert_eq!(all.items.len(), 3);
    assert!(all.items.iter().all(|r| r.membership.is_none()));
    let page = svc
        .list_accounts(
            tenant.clone(),
            Some("t1".into()),
            AdminAccountFilter::default(),
            AccessPageRequest {
                limit: 1,
                cursor: None,
                sort_order: None,
            },
        )
        .unwrap();
    assert!(page.has_more);
    assert_eq!(page.items[0].membership.as_ref().unwrap().tenant_id, "t1");
    let next = svc
        .list_accounts(
            tenant.clone(),
            Some("t1".into()),
            AdminAccountFilter::default(),
            AccessPageRequest {
                limit: 1,
                cursor: page.next_cursor.clone(),
                sort_order: None,
            },
        )
        .unwrap();
    assert_eq!(next.items[0].status, AccountIdentityStatus::Active);
    assert_eq!(
        svc.list_accounts(
            platform.clone(),
            None,
            AdminAccountFilter::default(),
            AccessPageRequest {
                limit: 1,
                cursor: page.next_cursor.clone(),
                sort_order: None,
            }
        ),
        Err(AccessError::InvalidCursor)
    );
    assert_eq!(
        svc.list_accounts(
            tenant.clone(),
            Some("t1".into()),
            AdminAccountFilter {
                email: Some("user".into()),
                ..Default::default()
            },
            AccessPageRequest {
                limit: 1,
                cursor: page.next_cursor,
                sort_order: None,
            }
        ),
        Err(AccessError::InvalidCursor)
    );
    assert_eq!(
        svc.get_account(tenant.clone(), Some("t1".into()), ids[2].clone()),
        Err(AccessError::NotFound("account"))
    );
    assert_eq!(
        svc.get_account(tenant.clone(), None, ids[0].clone()),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        svc.get_account(tenant.clone(), Some("t2".into()), ids[0].clone()),
        Err(AccessError::Forbidden)
    );
    let filter = AdminAccountFilter {
        email: Some("USER_1@".into()),
        created_after: Some(FixedClock.now()),
        created_before: Some(FixedClock.now()),
        ..Default::default()
    };
    assert_eq!(
        svc.list_accounts(
            tenant.clone(),
            Some("t1".into()),
            filter,
            AccessPageRequest::default()
        )
        .unwrap()
        .items
        .len(),
        1
    );
    assert!(AdminAccountFilter {
        membership_status: Some(MembershipStatus::Active),
        ..Default::default()
    }
    .validate(None)
    .is_err());
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&key("idp.platform", "users.read"))
        .unwrap()
        .enabled = false;
    assert_eq!(
        svc.get_account(platform, Some("t1".into()), ids[0].clone()),
        Err(AccessError::Forbidden)
    );
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&key("idp.tenant", "members.manage"))
        .unwrap()
        .enabled = false;
    assert_eq!(
        svc.get_account(tenant, Some("t1".into()), ids[0].clone()),
        Err(AccessError::Forbidden)
    );
}

#[test]
fn repeated_member_binding_keeps_version_join_time_and_grants_unchanged() {
    let (svc, store) = service(seeded());
    let before = store
        .0
        .lock()
        .unwrap()
        .memberships
        .iter()
        .find(|m| m.tenant_id == "t1" && m.subject_id == "u2")
        .unwrap()
        .clone();
    let event = svc
        .execute(
            ctx("0", "u1", "s0"),
            command(
                "t1",
                AccessAdminMutation::BindMember {
                    subject_id: "u2".into(),
                },
            ),
        )
        .unwrap();
    assert_eq!(
        event.change,
        AccessChange::Membership {
            before: Some(before.clone()),
            after: before
        }
    );
    let data = store.0.lock().unwrap();
    assert_eq!(
        data.memberships
            .iter()
            .filter(|m| m.tenant_id == "t1" && m.subject_id == "u2")
            .count(),
        1
    );
    assert!(!data.bindings.iter().any(|b| b.subject_id == "u2"));
}

fn security_config() -> crate::AuthConfig {
    crate::AuthConfig {
        allow_local_registration: false,
        access_token_ttl_secs: 60,
        refresh_token_ttl_secs: 600,
        session_ttl_secs: 1200,
        verification_code_ttl_secs: 300,
        password_min_length: 8,
        password_max_length: 128,
    }
}
fn security_service() -> (CoreAccountSecurityService<Store, FixedClock, SeqIds>, Store) {
    security_service_with_budget(crate::PasswordWorkBudget::default())
}

fn security_service_with_budget(
    budget: crate::PasswordWorkBudget,
) -> (CoreAccountSecurityService<Store, FixedClock, SeqIds>, Store) {
    let (admin, store) = service(seeded());
    {
        let mut data = store.0.lock().unwrap();
        data.account_records = ["u1", "u2"]
            .into_iter()
            .map(|id| AccessAccountRecord {
                account_id: id.into(),
                email: format!("{id}@example.test"),
                display_name: None,
                status: AccountIdentityStatus::Active,
                created_at: FixedClock.now(),
                membership: None,
            })
            .collect();
    }
    (
        CoreAccountSecurityService::new(admin, security_config())
            .unwrap()
            .with_password_work_budget(budget),
        store,
    )
}

fn saturated_password_budget() -> (crate::PasswordWorkBudget, Vec<crate::PasswordWorkPermit>) {
    let budget = crate::PasswordWorkBudget::default();
    let permits = (0..4).map(|_| budget.try_login().unwrap()).collect();
    (budget, permits)
}

#[test]
fn account_creation_budget_saturation_prevents_hashing_and_writes() {
    use crate::SecretString;
    let (budget, permits) = saturated_password_budget();
    let (svc, store) = security_service_with_budget(budget);
    let before = store.0.lock().unwrap().clone();
    assert_eq!(
        svc.create_account(
            ctx("0", "u1", "s0"),
            AdminCreateAccount {
                tenant_id: "t1".into(),
                email: "budgeted@example.test".into(),
                password: SecretString::new("Fixture-budget-123"),
                display_name: None,
            },
        ),
        Err(AccessError::Store(StoreError::Backend(
            "password.work_unavailable".into()
        )))
    );
    let after = store.0.lock().unwrap();
    assert_eq!(after.account_records.len(), before.account_records.len());
    assert_eq!(after.passwords, before.passwords);
    assert_eq!(after.audits, before.audits);
    drop(after);
    drop(permits);
}

#[test]
fn account_password_reset_budget_saturation_prevents_hashing_and_writes() {
    use crate::SecretString;
    let (budget, permits) = saturated_password_budget();
    let (svc, store) = security_service_with_budget(budget);
    let before = store.0.lock().unwrap().clone();
    assert_eq!(
        svc.set_account_password(
            ctx("0", "u1", "s0"),
            AdminSetAccountPassword {
                account_id: "u2".into(),
                new_password: SecretString::new("Fixture-budget-123"),
            },
        ),
        Err(AccessError::Store(StoreError::Backend(
            "password.work_unavailable".into()
        )))
    );
    let after = store.0.lock().unwrap();
    assert_eq!(after.passwords, before.passwords);
    assert_eq!(after.sessions, before.sessions);
    assert_eq!(after.audits, before.audits);
    drop(after);
    drop(permits);
}

#[test]
fn new_tenant_administrator_budget_saturation_prevents_hashing_and_writes() {
    let (budget, permits) = saturated_password_budget();
    let (svc, store) = security_service_with_budget(budget);
    let before = store.0.lock().unwrap().clone();
    assert_eq!(
        svc.create_tenant(ctx("0", "u1", "s0"), new_tenant_administrator_command()),
        Err(AccessError::Store(StoreError::Backend(
            "password.work_unavailable".into()
        )))
    );
    let after = store.0.lock().unwrap();
    assert_eq!(after.tenants, before.tenants);
    assert_eq!(after.memberships, before.memberships);
    assert_eq!(after.account_records, before.account_records);
    assert_eq!(after.passwords, before.passwords);
    assert_eq!(after.audits, before.audits);
    drop(after);
    drop(permits);
}

#[test]
fn no_kdf_admin_operations_remain_available_when_password_budget_is_full() {
    let (budget, permits) = saturated_password_budget();
    let (svc, _store) = security_service_with_budget(budget.clone());
    svc.set_account_status(
        ctx("0", "u1", "s0"),
        AdminSetAccountStatus {
            account_id: "u2".into(),
            status: AccountIdentityStatus::Disabled,
            expected_status: AccountIdentityStatus::Active,
        },
    )
    .unwrap();

    let (other, other_store) = security_service_with_budget(budget);
    let mut existing_admin = new_tenant_administrator_command();
    existing_admin.administrator = InitialTenantAdministrator::Existing {
        subject_id: "u2".into(),
    };
    other
        .create_tenant(ctx("0", "u1", "s0"), existing_admin)
        .unwrap();
    assert!(other_store
        .0
        .lock()
        .unwrap()
        .tenants
        .contains_key("created-tenant"));
    drop(permits);
}
#[test]
fn display_name_change_requires_platform_authority_and_atomic_audit() {
    let (svc, store) = security_service();
    let platform = ctx("0", "u1", "s0");
    let command = AdminSetAccountDisplayName {
        account_id: "u2".into(),
        display_name: "张三".into(),
    };
    assert_eq!(
        svc.set_account_display_name(ctx("t1", "u1", "s1"), command.clone()),
        Err(AccessError::Forbidden)
    );
    for invalid in [" \t".into(), "x\0y".into(), "名".repeat(86)] {
        assert_eq!(
            svc.set_account_display_name(
                platform.clone(),
                AdminSetAccountDisplayName {
                    display_name: invalid,
                    ..command.clone()
                },
            ),
            Err(AccessError::InvalidInput("display_name"))
        );
    }
    let original = store.0.lock().unwrap().account_records[1].clone();
    store.0.lock().unwrap().fail_audit = true;
    assert!(svc
        .set_account_display_name(platform.clone(), command.clone())
        .is_err());
    assert_eq!(store.0.lock().unwrap().account_records[1], original);

    store.0.lock().unwrap().fail_audit = false;
    let event = svc.set_account_display_name(platform, command).unwrap();
    let mut updated = original;
    updated.display_name = Some("张三".into());
    assert_eq!(event.operation, "account.display_name");
    assert_eq!(
        event.change,
        AccessChange::AccountDisplayName {
            before: None,
            after: updated.clone()
        }
    );
    let data = store.0.lock().unwrap();
    assert_eq!(data.account_records[1], updated);
    assert_eq!(data.audits.last(), Some(&event));
}
#[test]
fn account_security_creation_requires_platform_permissions_and_initial_membership() {
    use crate::SecretString;
    let (svc, store) = security_service();
    let command = AdminCreateAccount {
        tenant_id: "t1".into(),
        email: "created@example.test".into(),
        password: SecretString::new("Fixture-created-123"),
        display_name: None,
    };
    assert_eq!(
        svc.create_account(ctx("t1", "u1", "s1"), command.clone()),
        Err(AccessError::Forbidden)
    );
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&key("idp.platform", "users.bind"))
        .unwrap()
        .enabled = false;
    assert_eq!(
        svc.create_account(ctx("0", "u1", "s0"), command.clone()),
        Err(AccessError::Forbidden)
    );
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&key("idp.platform", "users.bind"))
        .unwrap()
        .enabled = true;
    store.0.lock().unwrap().fail_audit = true;
    assert!(svc
        .create_account(ctx("0", "u1", "s0"), command.clone())
        .is_err());
    assert_eq!(store.0.lock().unwrap().account_records.len(), 2);
    store.0.lock().unwrap().fail_audit = false;
    let event = svc.create_account(ctx("0", "u1", "s0"), command).unwrap();
    assert!(!format!("{event:?}").contains("Fixture-created-123"));
    assert!(!format!("{event:?}").contains("argon2"));
    let AccessChange::AccountCreated { after } = event.change else {
        panic!()
    };
    assert_eq!(after.membership.unwrap().tenant_id, "t1");
    let data = store.0.lock().unwrap();
    assert!(data.passwords[&after.account_id].starts_with("$argon2id$"));
    assert!(!data
        .bindings
        .iter()
        .any(|b| b.subject_id == after.account_id));
}
#[test]
fn account_security_revokes_all_sessions_and_preserves_last_administrators() {
    use crate::SecretString;
    let (svc, store) = security_service();
    let platform = ctx("0", "u1", "s0");
    let disable = AdminSetAccountStatus {
        account_id: "u2".into(),
        status: AccountIdentityStatus::Disabled,
        expected_status: AccountIdentityStatus::Active,
    };
    assert_eq!(
        svc.set_account_status(ctx("t1", "u1", "s1"), disable.clone()),
        Err(AccessError::Forbidden)
    );
    store.0.lock().unwrap().fail_audit = true;
    assert!(svc
        .set_account_status(platform.clone(), disable.clone())
        .is_err());
    assert!(store.0.lock().unwrap().sessions["s2"].2);
    store.0.lock().unwrap().fail_audit = false;
    svc.set_account_status(platform.clone(), disable.clone())
        .unwrap();
    assert!(!store.0.lock().unwrap().sessions["s2"].2);
    assert_eq!(
        svc.set_account_status(platform.clone(), disable),
        Err(AccessError::Conflict("account_status"))
    );
    svc.set_account_status(
        platform.clone(),
        AdminSetAccountStatus {
            account_id: "u2".into(),
            status: AccountIdentityStatus::Active,
            expected_status: AccountIdentityStatus::Disabled,
        },
    )
    .unwrap();
    assert!(!store.0.lock().unwrap().sessions["s2"].2);
    assert_eq!(
        svc.set_account_status(
            platform.clone(),
            AdminSetAccountStatus {
                account_id: "u1".into(),
                status: AccountIdentityStatus::Disabled,
                expected_status: AccountIdentityStatus::Active
            }
        ),
        Err(AccessError::Conflict("tenant_owner_transfer_required"))
    );
    assert!(store.0.lock().unwrap().sessions["s0"].2);
    let event = svc
        .set_account_password(
            platform,
            AdminSetAccountPassword {
                account_id: "u1".into(),
                new_password: SecretString::new("Changed-fixture-123"),
            },
        )
        .unwrap();
    assert!(!format!("{event:?}").contains("Changed-fixture"));
    let data = store.0.lock().unwrap();
    assert!(!data.sessions["s0"].2);
    assert!(!data.sessions["s1"].2);
    assert!(!data.sessions["s3"].2);
}

#[test]
fn authentication_freeze_is_versioned_revokes_sessions_and_unfreeze_does_not_restore_them() {
    let (svc, store) = security_service();
    let account_id = uuid::Uuid::from_u128(9200).to_string();
    {
        let mut data = store.0.lock().unwrap();
        data.account_records.push(AccessAccountRecord {
            account_id: account_id.clone(),
            email: "freeze-target@example.test".into(),
            display_name: None,
            status: AccountIdentityStatus::Active,
            created_at: FixedClock.now(),
            membership: None,
        });
        data.accounts.insert(account_id.clone(), true);
        data.authentication_states.insert(
            account_id.clone(),
            AccountAuthenticationState {
                frozen: false,
                credentials_version: 1,
            },
        );
        data.sessions.insert(
            "freeze-target-session".into(),
            ("t1".into(), account_id.clone(), true),
        );
    }
    let platform = ctx("0", "u1", "s0");
    store.0.lock().unwrap().recent_authentication = false;
    assert_eq!(
        svc.freeze_account_authentication(
            platform.clone(),
            AdminSetAccountAuthenticationFreeze {
                account_id: account_id.clone(),
                reason: "stale management authentication".into(),
                expected_version: 1,
                request_id: uuid::Uuid::from_u128(9100).to_string(),
                credentials_secured: false,
            }
        ),
        Err(AccessError::Conflict("reauthentication_required"))
    );
    store.0.lock().unwrap().recent_authentication = true;
    assert_eq!(
        svc.get_account_authentication_state(platform.clone(), account_id.clone())
            .unwrap(),
        AccountAuthenticationSnapshot {
            account_id: account_id.clone(),
            frozen: false,
            version: 1
        }
    );
    let freeze = AdminSetAccountAuthenticationFreeze {
        account_id: account_id.clone(),
        reason: "suspected credential exposure".into(),
        expected_version: 1,
        request_id: uuid::Uuid::from_u128(9101).to_string(),
        credentials_secured: false,
    };
    let receipt = svc
        .freeze_account_authentication(platform.clone(), freeze.clone())
        .unwrap();
    assert!(receipt.frozen);
    assert_eq!(receipt.version, 2);
    assert_eq!(
        svc.get_account_authentication_state(platform.clone(), account_id.clone())
            .unwrap(),
        AccountAuthenticationSnapshot {
            account_id: account_id.clone(),
            frozen: true,
            version: 2
        }
    );
    assert!(!store.0.lock().unwrap().sessions["freeze-target-session"].2);
    let replay = svc
        .freeze_account_authentication(platform.clone(), freeze)
        .unwrap();
    assert_eq!(replay, receipt);
    assert_eq!(store.0.lock().unwrap().audits.len(), 1);

    let unfreeze = AdminSetAccountAuthenticationFreeze {
        account_id: account_id.clone(),
        reason: "credentials rotated and reviewed".into(),
        expected_version: 2,
        request_id: uuid::Uuid::from_u128(9102).to_string(),
        credentials_secured: true,
    };
    let receipt = svc
        .unfreeze_account_authentication(platform.clone(), unfreeze.clone())
        .unwrap();
    assert!(!receipt.frozen);
    assert_eq!(receipt.version, 3);
    assert!(!store.0.lock().unwrap().sessions["freeze-target-session"].2);
    assert_eq!(
        svc.unfreeze_account_authentication(platform.clone(), unfreeze)
            .unwrap(),
        receipt
    );
    assert_eq!(store.0.lock().unwrap().audits.len(), 2);

    let invalid_unfreeze = AdminSetAccountAuthenticationFreeze {
        account_id: account_id.clone(),
        reason: "credentials not confirmed".into(),
        expected_version: 3,
        request_id: uuid::Uuid::from_u128(9103).to_string(),
        credentials_secured: false,
    };
    assert_eq!(
        svc.unfreeze_account_authentication(platform.clone(), invalid_unfreeze.clone()),
        Err(AccessError::InvalidInput("credentials_secured"))
    );
    {
        let mut data = store.0.lock().unwrap();
        let role = data
            .roles
            .iter_mut()
            .find(|role| role.role.tenant_id == "0" && role.role.kind == RoleKind::SystemAdmin)
            .unwrap();
        role.permissions.retain(|permission| {
            !(permission.resource_type == "idp.platform" && permission.action == "access.manage")
        });
    }
    assert_eq!(
        svc.freeze_account_authentication(
            platform,
            AdminSetAccountAuthenticationFreeze {
                account_id: account_id.clone(),
                reason: "would remove the final effective platform administrator".into(),
                expected_version: 3,
                request_id: uuid::Uuid::from_u128(9104).to_string(),
                credentials_secured: false,
            }
        ),
        Err(AccessError::Conflict("last_platform_security_admin"))
    );
    let data = store.0.lock().unwrap();
    assert!(!data.authentication_states[&account_id].frozen);
    assert_eq!(data.audits.len(), 2);
}

#[test]
fn account_security_rechecks_actor_after_password_hashing() {
    struct StepClock(AtomicU64);
    impl Clock for StepClock {
        fn now(&self) -> SystemTime {
            UNIX_EPOCH + Duration::from_secs(self.0.fetch_add(1000, Ordering::SeqCst))
        }
    }
    for create in [true, false] {
        let (_, store) = security_service();
        let admin = CoreAccessAdminService::new(
            TenancyMode::Enabled,
            catalog().0,
            store.clone(),
            StepClock(AtomicU64::new(1000)),
            SeqIds,
        );
        let service = CoreAccountSecurityService::new(admin, security_config()).unwrap();
        let result = if create {
            service.create_account(
                ctx("0", "u1", "s0"),
                AdminCreateAccount {
                    tenant_id: "t1".into(),
                    email: "expires@example.test".into(),
                    password: crate::SecretString::new("Expiry-fixture-123"),
                    display_name: None,
                },
            )
        } else {
            service.set_account_password(
                ctx("0", "u1", "s0"),
                AdminSetAccountPassword {
                    account_id: "u2".into(),
                    new_password: crate::SecretString::new("Expiry-fixture-123"),
                },
            )
        };
        assert_eq!(result, Err(AccessError::Forbidden));
        let data = store.0.lock().unwrap();
        assert_eq!(data.account_records.len(), 2);
        assert!(data.passwords.is_empty());
        assert!(data.audits.is_empty());
    }
}
#[test]
fn account_disable_checks_protected_administrator_domains_beyond_the_first_page() {
    let (svc, store) = security_service();
    {
        let mut data = store.0.lock().unwrap();
        // Exercise the last-admin pagination independently of owner transfers.
        for tenant in &mut data.governance {
            tenant.state = TenantGovernanceState::LegacyUnclaimed;
            tenant.owner_subject_id = None;
        }
        data.memberships.push(membership("0", "u2"));
        for (t, r, resource) in [
            ("0", "sys", "idp.platform"),
            ("t1", "sec1", "idp.tenant"),
            ("t2", "sec2", "idp.tenant"),
        ] {
            data.bindings
                .push(binding(&format!("backup-{r}"), t, "u2", r, resource));
        }
        let permissions = data
            .roles
            .iter()
            .find(|r| r.role.id == "sec1")
            .unwrap()
            .permissions
            .clone();
        for i in 0..101 {
            let tenant = format!("a{i:03}");
            let role_id = format!("sec-{tenant}");
            data.tenants.insert(
                tenant.clone(),
                Tenant {
                    id: tenant.clone(),
                    name: tenant.clone(),
                    status: TenantStatus::Active,
                    allow_registration: false,
                },
            );
            data.roles.push(role(
                &role_id,
                &tenant,
                RoleKind::TenantSecurityAdmin,
                permissions.clone(),
            ));
            data.memberships.push(membership(&tenant, "u1"));
            data.bindings.push(binding(
                &format!("target-{tenant}"),
                &tenant,
                "u1",
                &role_id,
                "idp.tenant",
            ));
            if i != 100 {
                data.memberships.push(membership(&tenant, "u2"));
                data.bindings.push(binding(
                    &format!("backup-{tenant}"),
                    &tenant,
                    "u2",
                    &role_id,
                    "idp.tenant",
                ));
            }
        }
    }
    assert_eq!(
        svc.set_account_status(
            ctx("0", "u1", "s0"),
            AdminSetAccountStatus {
                account_id: "u1".into(),
                status: AccountIdentityStatus::Disabled,
                expected_status: AccountIdentityStatus::Active
            }
        ),
        Err(AccessError::Conflict("last_security_admin"))
    );
    let data = store.0.lock().unwrap();
    assert_eq!(data.accounts["u1"], true);
    assert!(data.sessions["s0"].2);
    assert!(data.audits.is_empty());
}

#[test]
fn device_admin_filters_validate_bounds_and_bind_every_cursor_condition() {
    use crate::DeviceStatus;
    let store = seeded();
    let row = AccessDeviceRecord {
        device: TenantProofDevice {
            tenant_id: "t1".into(),
            id: uuid::Uuid::from_u128(1).to_string(),
            client_id: "web".into(),
            proof_key_id: None,
            status: DeviceStatus::Active,
            version: 1,
            key_version: None,
        },
        name: "Device".into(),
        registered_at: FixedClock.now(),
        last_seen_at: None,
    };
    let mut second = row.clone();
    second.device.id = uuid::Uuid::from_u128(2).to_string();
    {
        let mut d = store.0.lock().unwrap();
        d.devices = vec![row.clone(), second.clone()];
        d.active_device_bindings = vec![
            ("t1".into(), "u2".into(), row.device.id.clone()),
            ("t1".into(), "u2".into(), second.device.id.clone()),
        ];
    }
    let (svc, _) = service(store);
    let filter = AdminDeviceFilter {
        account_id: Some("u2".into()),
        client_id: Some("web".into()),
        status: Some(DeviceStatus::Active),
        registered_after: Some(FixedClock.now()),
        registered_before: Some(FixedClock.now()),
    };
    let page = svc
        .list_devices(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            filter.clone(),
            AccessPageRequest {
                limit: 1,
                cursor: None,
                sort_order: None,
            },
        )
        .unwrap();
    assert_eq!(page.items, vec![second.clone()]);
    assert!(page.has_more);
    let cursor = page.next_cursor.unwrap();
    let request = AccessPageRequest {
        limit: 1,
        cursor: Some(cursor.clone()),
        sort_order: None,
    };
    assert_eq!(
        svc.list_devices(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            filter.clone(),
            request.clone()
        )
        .unwrap()
        .items,
        vec![row]
    );
    for changed in [
        AdminDeviceFilter {
            account_id: None,
            ..filter.clone()
        },
        AdminDeviceFilter {
            client_id: None,
            ..filter.clone()
        },
        AdminDeviceFilter {
            status: None,
            ..filter.clone()
        },
        AdminDeviceFilter {
            registered_after: None,
            ..filter.clone()
        },
        AdminDeviceFilter {
            registered_before: None,
            ..filter.clone()
        },
    ] {
        assert_eq!(
            svc.list_devices(ctx("t1", "u1", "s1"), "t1".into(), changed, request.clone()),
            Err(AccessError::InvalidCursor)
        );
    }
    assert_eq!(
        svc.list_devices(ctx("0", "u1", "s0"), "t2".into(), filter.clone(), request),
        Err(AccessError::InvalidCursor)
    );
    let mut malformed = cursor;
    malformed.after.clear();
    assert_eq!(
        svc.list_devices(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            filter.clone(),
            AccessPageRequest {
                limit: 1,
                cursor: Some(malformed),
                sort_order: None,
            }
        ),
        Err(AccessError::InvalidCursor)
    );
    assert_eq!(
        AdminDeviceFilter {
            registered_after: Some(FixedClock.now() + Duration::from_secs(1)),
            ..filter.clone()
        }
        .validate(),
        Err(AccessError::InvalidInput("registered_time_range"))
    );
    for invalid in [
        UNIX_EPOCH - Duration::from_secs(1),
        UNIX_EPOCH + Duration::from_nanos(1),
    ] {
        assert_eq!(
            AdminDeviceFilter {
                registered_after: Some(invalid),
                ..Default::default()
            }
            .validate(),
            Err(AccessError::InvalidInput("registered_time"))
        );
    }
    assert!(AdminDeviceFilter {
        account_id: Some(String::new()),
        ..Default::default()
    }
    .validate()
    .is_err());
    assert!(AdminDeviceFilter {
        client_id: Some("x".repeat(129)),
        ..Default::default()
    }
    .validate()
    .is_err());
    assert_eq!(
        svc.list_devices(
            ctx("t1", "u2", "s2"),
            "t1".into(),
            filter,
            AccessPageRequest::default()
        ),
        Err(AccessError::Forbidden)
    );
}

#[test]
fn tenant_management_queries_require_platform_authority_and_bind_search_cursors() {
    let store = seeded();
    {
        let mut data = store.0.lock().unwrap();
        data.tenants.get_mut("t1").unwrap().name = "Alpha%_One".into();
        data.tenants.get_mut("t2").unwrap().name = "ALPHA Two".into();
    }
    let (svc, store) = service(store);
    let filter = AdminTenantFilter {
        name: Some("alpha".into()),
        status: Some(TenantStatus::Active),
        ..Default::default()
    };
    let page = svc
        .list_tenants(
            ctx("0", "u1", "s0"),
            filter.clone(),
            AccessPageRequest {
                limit: 1,
                cursor: None,
                sort_order: None,
            },
        )
        .unwrap();
    assert_eq!(page.items[0].tenant.id, "t2");
    assert!(page.has_more);
    let request = AccessPageRequest {
        limit: 1,
        cursor: page.next_cursor,
        sort_order: None,
    };
    let next = svc
        .list_tenants(ctx("0", "u1", "s0"), filter.clone(), request.clone())
        .unwrap();
    assert_eq!(next.items[0].tenant.id, "t1");
    assert!(!next.has_more);
    for changed in [
        AdminTenantFilter {
            name: None,
            ..filter.clone()
        },
        AdminTenantFilter {
            status: None,
            ..filter.clone()
        },
        AdminTenantFilter {
            tenant_id: Some("t2".into()),
            ..filter.clone()
        },
    ] {
        assert_eq!(
            svc.list_tenants(ctx("0", "u1", "s0"), changed, request.clone()),
            Err(AccessError::InvalidCursor)
        );
    }
    let literal = svc
        .list_tenants(
            ctx("0", "u1", "s0"),
            AdminTenantFilter {
                name: Some("%_".into()),
                ..Default::default()
            },
            AccessPageRequest::default(),
        )
        .unwrap();
    assert_eq!(literal.items.len(), 1);
    assert_eq!(
        svc.list_tenants(
            ctx("t1", "u1", "s1"),
            AdminTenantFilter::default(),
            AccessPageRequest::default()
        ),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        svc.get_tenant(ctx("0", "u1", "s0"), "0".into()),
        Err(AccessError::ModeMismatch)
    );
    assert_eq!(
        svc.get_tenant(ctx("0", "u1", "s0"), "missing".into()),
        Err(AccessError::NotFound("tenant"))
    );
    store
        .0
        .lock()
        .unwrap()
        .tenants
        .get_mut("t1")
        .unwrap()
        .status = TenantStatus::Archived;
    assert_eq!(
        svc.get_tenant(ctx("0", "u1", "s0"), "t1".into())
            .unwrap()
            .tenant
            .status,
        TenantStatus::Archived
    );
    for invalid in [
        AdminTenantFilter {
            tenant_id: Some("0".into()),
            ..Default::default()
        },
        AdminTenantFilter {
            name: Some(" ".into()),
            ..Default::default()
        },
        AdminTenantFilter {
            name: Some("x".repeat(257)),
            ..Default::default()
        },
    ] {
        assert!(invalid.validate().is_err());
    }
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&key("idp.platform", "tenants.manage"))
        .unwrap()
        .enabled = false;
    assert_eq!(
        svc.list_tenants(ctx("0", "u1", "s0"), filter.clone(), request.clone()),
        Err(AccessError::Forbidden)
    );
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&key("idp.platform", "tenants.manage"))
        .unwrap()
        .enabled = true;
    store.0.lock().unwrap().session_expires_at = FixedClock.now();
    assert_eq!(
        svc.list_tenants(ctx("0", "u1", "s0"), filter, request),
        Err(AccessError::Forbidden)
    );
    let (catalog, _) = catalog();
    let disabled =
        CoreAccessAdminService::new(TenancyMode::Disabled, catalog, store, FixedClock, SeqIds);
    assert_eq!(
        disabled.list_tenants(
            ctx("0", "u1", "s0"),
            AdminTenantFilter::default(),
            AccessPageRequest::default()
        ),
        Err(AccessError::FeatureDisabled)
    );
    assert_eq!(
        disabled.get_tenant(ctx("0", "u1", "s0"), "t1".into()),
        Err(AccessError::FeatureDisabled)
    );
}

#[test]
fn role_admin_queries_bind_tenant_and_validate_bounded_configuration_snapshots() {
    let store = seeded();
    let first = uuid::Uuid::from_u128(1).to_string();
    let second = uuid::Uuid::from_u128(2).to_string();
    {
        let mut data = store.0.lock().unwrap();
        data.roles.push(role(
            &first,
            "t1",
            RoleKind::Business,
            vec![key("report", "read")],
        ));
        data.roles
            .push(role(&second, "t1", RoleKind::Business, vec![]));
        data.roles
            .push(role(&first, "t2", RoleKind::Business, vec![]));
        data.roles
            .iter_mut()
            .find(|role| role.role.id == "sec1")
            .unwrap()
            .role
            .created_at = UNIX_EPOCH;
        for role in data
            .roles
            .iter_mut()
            .filter(|role| role.role.id == first || role.role.id == second)
        {
            role.role.created_at = UNIX_EPOCH + Duration::from_secs(1);
        }
    }
    let (svc, store) = service(store);
    let page = svc
        .list_roles(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            Some("f_01".into()),
            AccessPageRequest {
                limit: 1,
                cursor: None,
                sort_order: None,
            },
        )
        .unwrap();
    assert_eq!(page.items[0].id, second);
    let request = AccessPageRequest {
        limit: 1,
        cursor: page.next_cursor,
        sort_order: None,
    };
    assert_eq!(
        svc.list_roles(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            Some("f_01".into()),
            request.clone()
        )
        .unwrap()
        .items[0]
            .id,
        first
    );
    assert_eq!(
        svc.list_roles(
            ctx("0", "u1", "s0"),
            "t2".into(),
            Some("f_01".into()),
            request
        ),
        Err(AccessError::InvalidCursor)
    );
    assert_eq!(
        svc.get_role(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            "f_01".into(),
            first.clone()
        )
        .unwrap()
        .permissions,
        vec![key("report", "read")]
    );
    assert!(svc
        .get_role(
            ctx("0", "u1", "s0"),
            "t2".into(),
            "f_01".into(),
            first.clone()
        )
        .unwrap()
        .permissions
        .is_empty());
    assert_eq!(
        svc.get_role(
            ctx("t1", "u1", "s1"),
            "t2".into(),
            "f_01".into(),
            first.clone()
        ),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        svc.get_role(
            ctx("t1", "u2", "s2"),
            "t1".into(),
            "f_01".into(),
            first.clone()
        ),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        svc.get_role(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            "f_01".into(),
            "missing".into()
        ),
        Err(AccessError::NotFound("role"))
    );
    store
        .0
        .lock()
        .unwrap()
        .roles
        .iter_mut()
        .find(|r| r.role.id == first && r.role.tenant_id == "t1")
        .unwrap()
        .permissions = vec![key("report", "read"); MAX_ROLE_PERMISSIONS + 1];
    assert_eq!(
        svc.get_role(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            "f_01".into(),
            first.clone()
        ),
        Err(AccessError::InvalidStoreResponse)
    );
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&key("idp.tenant", "access.read"))
        .unwrap()
        .enabled = false;
    assert_eq!(
        svc.list_roles(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            Some("f_01".into()),
            AccessPageRequest::default()
        ),
        Err(AccessError::Forbidden)
    );
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&key("idp.tenant", "access.read"))
        .unwrap()
        .enabled = true;
    store.0.lock().unwrap().session_expires_at = FixedClock.now();
    assert_eq!(
        svc.list_roles(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            Some("f_01".into()),
            AccessPageRequest::default()
        ),
        Err(AccessError::Forbidden)
    );
}

#[test]
fn role_and_binding_lists_include_all_businesses_without_a_filter() {
    let store = seeded();
    let role_id = uuid::Uuid::from_u128(99).to_string();
    let binding_id = uuid::Uuid::from_u128(99).to_string();
    {
        let mut data = store.0.lock().unwrap();
        let mut other_role = role(&role_id, "t1", RoleKind::Business, vec![]);
        other_role.role.business_id = "f_02".into();
        data.roles.push(other_role);
        let mut other_binding = binding(&binding_id, "t1", "u2", &role_id, "report");
        other_binding.business_id = "f_02".into();
        data.bindings.push(other_binding);
    }
    let (svc, _) = service(store);
    let roles = svc
        .list_roles(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            None,
            AccessPageRequest::default(),
        )
        .unwrap();
    assert!(roles.items.iter().any(|role| role.business_id == "f_02"));
    let filtered_roles = svc
        .list_roles(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            Some("f_01".into()),
            AccessPageRequest::default(),
        )
        .unwrap();
    assert!(filtered_roles
        .items
        .iter()
        .all(|role| role.business_id == "f_01"));
    let bindings = svc
        .list_subject_role_bindings(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            None,
            "u2".into(),
            AccessPageRequest::default(),
        )
        .unwrap();
    assert!(bindings
        .items
        .iter()
        .any(|binding| binding.business_id == "f_02"));
}

#[test]
fn subject_binding_queries_preserve_scopes_and_bind_both_tenant_and_subject() {
    let store = seeded();
    let mut one = binding(
        &uuid::Uuid::from_u128(1).to_string(),
        "t1",
        "u2",
        "reader",
        "report",
    );
    one.scope = RoleBindingScope::Resource {
        resource_type: "report".into(),
        scope: ResourceScope::Instance("report-1".into()),
    };
    let two = binding(
        &uuid::Uuid::from_u128(2).to_string(),
        "t1",
        "u2",
        "reader",
        "report",
    );
    store.0.lock().unwrap().bindings.extend([
        one.clone(),
        two.clone(),
        binding("other", "t2", "u2", "reader", "report"),
    ]);
    let (svc, store) = service(store);
    let page = svc
        .list_subject_role_bindings(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            Some("f_01".into()),
            "u2".into(),
            AccessPageRequest {
                limit: 1,
                cursor: None,
                sort_order: None,
            },
        )
        .unwrap();
    assert_eq!(page.items, vec![two]);
    let request = AccessPageRequest {
        limit: 1,
        cursor: page.next_cursor,
        sort_order: None,
    };
    let page = svc
        .list_subject_role_bindings(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            Some("f_01".into()),
            "u2".into(),
            request.clone(),
        )
        .unwrap();
    assert_eq!(page.items, vec![one]);
    assert!(!page.has_more);
    for (tenant, subject) in [("t2", "u2"), ("t1", "u1")] {
        assert_eq!(
            svc.list_subject_role_bindings(
                ctx("0", "u1", "s0"),
                tenant.into(),
                Some("f_01".into()),
                subject.into(),
                request.clone()
            ),
            Err(AccessError::InvalidCursor)
        );
    }
    assert_eq!(
        svc.list_subject_role_bindings(
            ctx("t1", "u2", "s2"),
            "t1".into(),
            Some("f_01".into()),
            "u2".into(),
            AccessPageRequest::default()
        ),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        svc.list_subject_role_bindings(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            Some("f_01".into()),
            "u3".into(),
            AccessPageRequest::default()
        ),
        Err(AccessError::NotFound("membership"))
    );
    store
        .0
        .lock()
        .unwrap()
        .memberships
        .iter_mut()
        .find(|m| m.tenant_id == "t1" && m.subject_id == "u2")
        .unwrap()
        .status = MembershipStatus::Suspended;
    assert_eq!(
        svc.list_subject_role_bindings(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            Some("f_01".into()),
            "u2".into(),
            AccessPageRequest::default()
        )
        .unwrap()
        .items
        .len(),
        2
    );
    store
        .0
        .lock()
        .unwrap()
        .bindings
        .iter_mut()
        .find(|b| b.tenant_id == "t1" && b.subject_id == "u2")
        .unwrap()
        .scope = RoleBindingScope::Resource {
        resource_type: "report".into(),
        scope: ResourceScope::Instance(String::new()),
    };
    assert_eq!(
        svc.list_subject_role_bindings(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            Some("f_01".into()),
            "u2".into(),
            AccessPageRequest::default()
        ),
        Err(AccessError::InvalidStoreResponse)
    );
    store.0.lock().unwrap().session_expires_at = FixedClock.now();
    assert_eq!(
        svc.list_subject_role_bindings(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            Some("f_01".into()),
            "u2".into(),
            AccessPageRequest::default()
        ),
        Err(AccessError::Forbidden)
    );
}

#[test]
fn permission_directory_queries_bound_category_filters_and_compound_cursors() {
    let store = seeded();
    store.0.lock().unwrap().permissions.insert(
        key("report", "update"),
        perm("report", "update", PermissionCategory::Business),
    );
    let (svc, store) = service(store);
    let scope = AdminPermissionScope::Tenant {
        tenant_id: "t1".into(),
        business_id: Some("f_01".into()),
    };
    let filter = AdminPermissionFilter {
        resource_type: Some("report".into()),
        category: Some(PermissionCategory::Business),
        enabled: Some(true),
    };
    let first = svc
        .list_permissions(
            ctx("t1", "u1", "s1"),
            scope.clone(),
            filter.clone(),
            AccessPageRequest {
                limit: 1,
                cursor: None,
                sort_order: None,
            },
        )
        .unwrap();
    assert_eq!(first.items[0].key, key("report", "update"));
    let request = AccessPageRequest {
        limit: 1,
        cursor: first.next_cursor,
        sort_order: None,
    };
    assert_eq!(request.cursor.as_ref().unwrap().after.len(), 4);
    let last = svc
        .list_permissions(
            ctx("t1", "u1", "s1"),
            scope.clone(),
            filter.clone(),
            request.clone(),
        )
        .unwrap();
    assert_eq!(last.items[0].key, key("report", "read"));
    assert!(!last.has_more);
    for changed in [
        AdminPermissionFilter {
            enabled: None,
            ..filter.clone()
        },
        AdminPermissionFilter {
            category: None,
            ..filter.clone()
        },
        AdminPermissionFilter {
            resource_type: None,
            ..filter.clone()
        },
    ] {
        assert_eq!(
            svc.list_permissions(
                ctx("t1", "u1", "s1"),
                scope.clone(),
                changed,
                request.clone()
            ),
            Err(AccessError::InvalidCursor)
        );
    }
    for changed in [
        AdminPermissionScope::Tenant {
            tenant_id: "t2".into(),
            business_id: Some("f_01".into()),
        },
        AdminPermissionScope::Tenant {
            tenant_id: "t1".into(),
            business_id: None,
        },
        AdminPermissionScope::Platform,
    ] {
        assert_eq!(
            svc.list_permissions(
                ctx("0", "u1", "s0"),
                changed,
                filter.clone(),
                request.clone()
            ),
            Err(AccessError::InvalidCursor)
        );
    }
    let mut malformed = request.clone();
    malformed.cursor.as_mut().unwrap().after.pop();
    assert_eq!(
        svc.list_permissions(
            ctx("t1", "u1", "s1"),
            scope.clone(),
            filter.clone(),
            malformed
        ),
        Err(AccessError::InvalidCursor)
    );
    let tenant = svc
        .list_permissions(
            ctx("t1", "u1", "s1"),
            scope.clone(),
            AdminPermissionFilter::default(),
            AccessPageRequest::default(),
        )
        .unwrap();
    assert!(tenant
        .items
        .iter()
        .all(|p| p.category != PermissionCategory::Platform));
    let platform = svc
        .list_permissions(
            ctx("0", "u1", "s0"),
            AdminPermissionScope::Platform,
            AdminPermissionFilter::default(),
            AccessPageRequest::default(),
        )
        .unwrap();
    assert!(platform
        .items
        .iter()
        .any(|p| p.category == PermissionCategory::Platform));
    assert_eq!(
        svc.list_permissions(
            ctx("t1", "u1", "s1"),
            AdminPermissionScope::Platform,
            AdminPermissionFilter::default(),
            AccessPageRequest::default()
        ),
        Err(AccessError::Forbidden)
    );
    store.0.lock().unwrap().session_expires_at = FixedClock.now();
    assert_eq!(
        svc.list_permissions(ctx("t1", "u1", "s1"), scope, filter, request),
        Err(AccessError::Forbidden)
    );
}

#[test]
fn unfiltered_disabled_permission_scope_includes_supported_categories() {
    let all = AdminPermissionScope::Tenant {
        tenant_id: "0".into(),
        business_id: None,
    };
    assert!(all.permits(TenancyMode::Disabled, PermissionCategory::Platform));
    assert!(all.permits(TenancyMode::Disabled, PermissionCategory::Tenant));
    assert!(all.permits(TenancyMode::Disabled, PermissionCategory::Business));
    let idp = AdminPermissionScope::Tenant {
        tenant_id: "0".into(),
        business_id: Some("idp".into()),
    };
    assert!(idp.permits(TenancyMode::Disabled, PermissionCategory::Platform));
    assert!(idp.permits(TenancyMode::Disabled, PermissionCategory::Tenant));
    assert!(!idp.permits(TenancyMode::Disabled, PermissionCategory::Business));
}

#[test]
fn permission_diagnosis_reuses_grants_and_commits_allow_and_deny_audits() {
    let (svc, store) = service(seeded());
    {
        let mut data = store.0.lock().unwrap();
        data.roles.push(role(
            "reader",
            "t1",
            RoleKind::Business,
            vec![key("report", "read")],
        ));
        let mut grant = binding("reader1", "t1", "u2", "reader", "report");
        grant.scope = RoleBindingScope::Resource {
            resource_type: "report".into(),
            scope: ResourceScope::Instance("r1".into()),
        };
        data.bindings.push(grant);
    }
    let query = AccessQuery {
        tenant_id: "t1".into(),
        business_id: "f_01".into(),
        subject_id: "u2".into(),
        resource_type: "report".into(),
        action: "read".into(),
        resource_id: Some("r1".into()),
    };
    for (resource_id, expected) in [
        (Some("r1"), AccessDecision::Allow),
        (Some("r2"), AccessDecision::Deny),
        (None, AccessDecision::Deny),
    ] {
        let q = AccessQuery {
            resource_id: resource_id.map(str::to_owned),
            ..query.clone()
        };
        let event = svc
            .diagnose_permission(ctx("t1", "u1", "s1"), q.clone())
            .unwrap();
        assert_eq!(event.operation, "access.check");
        assert_eq!(event.occurred_at, FixedClock.now());
        assert_eq!(
            event.change,
            AccessChange::PermissionChecked {
                query: q,
                decision: expected
            }
        );
        assert_eq!(store.0.lock().unwrap().audits.last(), Some(&event));
    }
    for q in [
        AccessQuery {
            action: "unknown".into(),
            ..query.clone()
        },
        AccessQuery {
            resource_type: "idp.platform".into(),
            action: "access.manage".into(),
            resource_id: None,
            ..query.clone()
        },
    ] {
        assert!(matches!(
            svc.diagnose_permission(ctx("0", "u1", "s0"), q)
                .unwrap()
                .change,
            AccessChange::PermissionChecked {
                decision: AccessDecision::Deny,
                ..
            }
        ));
    }
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&key("report", "read"))
        .unwrap()
        .enabled = false;
    assert!(matches!(
        svc.diagnose_permission(ctx("0", "u1", "s0"), query.clone())
            .unwrap()
            .change,
        AccessChange::PermissionChecked {
            decision: AccessDecision::Deny,
            ..
        }
    ));
    let count = store.0.lock().unwrap().audits.len();
    store.0.lock().unwrap().fail_audit = true;
    assert!(matches!(
        svc.diagnose_permission(ctx("t1", "u1", "s1"), query.clone()),
        Err(AccessError::Store(_))
    ));
    assert_eq!(store.0.lock().unwrap().audits.len(), count);
    store.0.lock().unwrap().fail_audit = false;
    assert_eq!(
        svc.diagnose_permission(ctx("t1", "u2", "s2"), query.clone()),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        svc.diagnose_permission(ctx("t2", "u1", "s3"), query.clone()),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        svc.diagnose_permission(
            ctx("t1", "u1", "s1"),
            AccessQuery {
                subject_id: "u3".into(),
                ..query.clone()
            }
        ),
        Err(AccessError::NotFound("membership"))
    );
    store.0.lock().unwrap().session_expires_at = FixedClock.now();
    assert_eq!(
        svc.diagnose_permission(ctx("t1", "u1", "s1"), query),
        Err(AccessError::Forbidden)
    );
    assert_eq!(store.0.lock().unwrap().audits.len(), count);
}

fn audit_metadata(event: &AccessAuditEvent) -> AdminAuditRecord {
    AdminAuditRecord {
        id: event.id.clone(),
        target_business_id: None,
        occurred_at: event.occurred_at,
        actor_id: event.context.actor.subject_id.clone(),
        actor_domain: Some(event.context.actor.tenant_id.clone()),
        actor_session_id: Some(event.context.actor.session_id.clone()),
        authentication_source: event.context.authentication_source.clone(),
        target_domain: event.tenant_id.clone(),
        operation: event.operation.into(),
        request_id: event.context.request_id.clone(),
    }
}

#[test]
fn audit_queries_bind_domain_filters_and_numeric_time_and_require_audit_permission() {
    let (svc, store) = service(seeded());
    for tenant in ["t1", "t1", "t1", "t2"] {
        svc.diagnose_permission(
            ctx("0", "u1", "s0"),
            AccessQuery {
                tenant_id: tenant.into(),
                business_id: "f_01".into(),
                subject_id: "u2".into(),
                resource_type: "report".into(),
                action: "read".into(),
                resource_id: None,
            },
        )
        .unwrap();
    }
    {
        let mut d = store.0.lock().unwrap();
        for (i, e) in d.audits.iter_mut().enumerate() {
            e.id = uuid::Uuid::from_u128(i as u128 + 1).to_string();
            e.occurred_at = UNIX_EPOCH + Duration::from_secs(if i == 0 { 9 } else { 10 });
        }
        d.permissions
            .get_mut(&key("idp.tenant", "access.read"))
            .unwrap()
            .enabled = false;
        d.permissions
            .get_mut(&key("idp.platform", "access.manage"))
            .unwrap()
            .enabled = false;
    }
    let filter = AdminAuditFilter {
        business_id: None,
        actor_id: Some("u1".into()),
        operation: Some("access.check".into()),
        occurred_after: Some(UNIX_EPOCH + Duration::from_secs(9)),
        occurred_before: Some(UNIX_EPOCH + Duration::from_secs(10)),
    };
    let first = svc
        .list_audit_events(
            ctx("t1", "u1", "s1"),
            "t1".into(),
            filter.clone(),
            AccessPageRequest {
                limit: 1,
                cursor: None,
                sort_order: None,
            },
        )
        .unwrap();
    assert_eq!(first.items.len(), 1);
    assert_eq!(
        first.items[0].occurred_at,
        UNIX_EPOCH + Duration::from_secs(10)
    );
    let request = AccessPageRequest {
        limit: 2,
        cursor: first.next_cursor,
        sort_order: None,
    };
    let rest = svc
        .list_audit_events(
            ctx("0", "u1", "s0"),
            "t1".into(),
            filter.clone(),
            request.clone(),
        )
        .unwrap();
    assert_eq!(rest.items.len(), 2);
    assert!(!rest.has_more);
    assert!(rest.items[0].id > rest.items[1].id);
    for changed in [
        AdminAuditFilter {
            business_id: None,
            actor_id: None,
            ..filter.clone()
        },
        AdminAuditFilter {
            business_id: None,
            operation: None,
            ..filter.clone()
        },
        AdminAuditFilter {
            business_id: None,
            occurred_after: None,
            ..filter.clone()
        },
        AdminAuditFilter {
            business_id: None,
            occurred_before: None,
            ..filter.clone()
        },
    ] {
        assert_eq!(
            svc.list_audit_events(ctx("0", "u1", "s0"), "t1".into(), changed, request.clone()),
            Err(AccessError::InvalidCursor)
        );
    }
    assert_eq!(
        svc.list_audit_events(
            ctx("0", "u1", "s0"),
            "t2".into(),
            filter.clone(),
            request.clone()
        ),
        Err(AccessError::InvalidCursor)
    );
    for keys in [
        vec!["9".into(), first.items[0].id.clone()],
        vec!["9999999999999999999".into(), first.items[0].id.clone()],
        vec!["0000000000000000009".into(), "not-uuid".into()],
    ] {
        let mut invalid = request.clone();
        invalid.cursor.as_mut().unwrap().after = keys;
        assert_eq!(
            svc.list_audit_events(ctx("0", "u1", "s0"), "t1".into(), filter.clone(), invalid),
            Err(AccessError::InvalidCursor)
        );
    }
    let id = first.items[0].id.clone();
    assert!(svc
        .get_audit_event(ctx("t1", "u1", "s1"), "t1".into(), id.clone())
        .is_ok());
    assert_eq!(
        svc.get_audit_event(ctx("t2", "u1", "s3"), "t2".into(), id.clone()),
        Err(AccessError::NotFound("audit_event"))
    );
    assert_eq!(
        svc.get_audit_event(ctx("t2", "u1", "s3"), "t1".into(), id.clone()),
        Err(AccessError::Forbidden)
    );
    assert!(svc
        .list_audit_events(
            ctx("0", "u1", "s0"),
            "0".into(),
            AdminAuditFilter::default(),
            AccessPageRequest::default()
        )
        .is_ok());
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&key("idp.tenant", "audit.read"))
        .unwrap()
        .enabled = false;
    assert_eq!(
        svc.get_audit_event(ctx("t1", "u1", "s1"), "t1".into(), id.clone()),
        Err(AccessError::Forbidden)
    );
    store.0.lock().unwrap().session_expires_at = FixedClock.now();
    assert_eq!(
        svc.get_audit_event(ctx("0", "u1", "s0"), "t1".into(), id),
        Err(AccessError::Forbidden)
    );
    assert_eq!(store.0.lock().unwrap().audits.len(), 4);
}

fn new_tenant_administrator_command() -> AdminCreateTenant {
    AdminCreateTenant {
        tenant_id: "created-tenant".into(),
        name: "Created tenant".into(),
        allow_registration: false,
        administrator: InitialTenantAdministrator::New {
            email: "new-admin@example.test".into(),
            password: crate::SecretString::new("Fixture-new-admin-123"),
            display_name: None,
        },
    }
}
#[test]
fn tenant_creation_with_new_administrator_is_atomic_and_has_secret_free_audits() {
    let (svc, store) = security_service();
    let event = svc
        .create_tenant(ctx("0", "u1", "s0"), new_tenant_administrator_command())
        .unwrap();
    let AccessChange::TenantCreated { administrator, .. } = &event.change else {
        panic!("expected tenant");
    };
    let data = store.0.lock().unwrap();
    let id = &administrator.subject_id;
    assert!(data.accounts[id]);
    assert_eq!(
        data.memberships
            .iter()
            .filter(|m| m.subject_id == *id)
            .count(),
        1
    );
    assert!(data
        .bindings
        .iter()
        .any(|b| b.subject_id == *id && b.tenant_id == "created-tenant"));
    assert!(crate::service::password::verify_password(
        &data.passwords[id],
        "Fixture-new-admin-123"
    )
    .unwrap());
    assert_eq!(
        data.audits.iter().map(|a| a.operation).collect::<Vec<_>>(),
        vec!["account.create", "tenant.create"]
    );
    let audit = format!("{:?}", data.audits);
    assert!(!audit.contains("Fixture-new-admin-123"));
    assert!(!audit.contains("$argon2"));
}
#[test]
fn tenant_creation_with_new_administrator_rechecks_all_platform_permissions() {
    for action in [
        "users.security",
        "tenants.manage",
        "users.bind",
        "access.manage",
    ] {
        let (svc, store) = security_service();
        store
            .0
            .lock()
            .unwrap()
            .permissions
            .get_mut(&key("idp.platform", action))
            .unwrap()
            .enabled = false;
        assert_eq!(
            svc.create_tenant(ctx("0", "u1", "s0"), new_tenant_administrator_command()),
            Err(AccessError::Forbidden)
        );
        assert!(!store
            .0
            .lock()
            .unwrap()
            .tenants
            .contains_key("created-tenant"));
    }
    let (svc, _) = security_service();
    assert_eq!(
        svc.create_tenant(ctx("t1", "u1", "s1"), new_tenant_administrator_command()),
        Err(AccessError::Forbidden)
    );
    let mut command = new_tenant_administrator_command();
    command.tenant_id = "0".into();
    assert!(svc.create_tenant(ctx("0", "u1", "s0"), command).is_err());
    let mut command = new_tenant_administrator_command();
    command.administrator = InitialTenantAdministrator::New {
        email: "new@example.test".into(),
        password: crate::SecretString::new("weak"),
        display_name: None,
    };
    assert_eq!(
        svc.create_tenant(ctx("0", "u1", "s0"), command),
        Err(AccessError::InvalidInput("password"))
    );
}
#[test]
fn new_tenant_administrator_duplicate_email_and_audit_failure_leave_no_partial_state() {
    for duplicate in [false, true] {
        let (svc, store) = security_service();
        if duplicate {
            store.0.lock().unwrap().account_records[0].email = "new-admin@example.test".into();
        } else {
            store.0.lock().unwrap().fail_audit = true;
        }
        let before = store.0.lock().unwrap().clone();
        assert!(svc
            .create_tenant(ctx("0", "u1", "s0"), new_tenant_administrator_command())
            .is_err());
        let data = store.0.lock().unwrap();
        assert_eq!(data.tenants, before.tenants);
        assert_eq!(data.memberships, before.memberships);
        assert_eq!(data.accounts, before.accounts);
        assert_eq!(data.passwords, before.passwords);
        assert_eq!(data.roles, before.roles);
        assert_eq!(data.bindings, before.bindings);
        assert_eq!(data.audits, before.audits);
    }
}

#[test]
fn administrator_snapshot_is_platform_authorized_and_never_creates_membership() {
    let (_, store) = security_service();
    let (svc, store) = service(store);
    let before = store.0.lock().unwrap().clone();
    for tenant in ["0", "t1"] {
        let value = svc
            .get_security_administrator(ctx("0", "u1", "s0"), tenant.into(), "u2".into())
            .unwrap();
        assert_eq!(value.tenant.id, tenant);
        assert_eq!(value.account.account_id, "u2");
        assert_eq!(
            value.role.kind,
            if tenant == "0" {
                RoleKind::SystemAdmin
            } else {
                RoleKind::TenantSecurityAdmin
            }
        );
        assert!(value.binding.is_none());
    }
    let data = store.0.lock().unwrap();
    assert_eq!(data.memberships, before.memberships);
    assert_eq!(data.audits, before.audits);
    drop(data);
    for actor in [ctx("t1", "u1", "s1"), ctx("t2", "u1", "s2")] {
        assert!(svc
            .get_security_administrator(actor, "t1".into(), "u2".into())
            .is_err());
    }
    store
        .0
        .lock()
        .unwrap()
        .permissions
        .get_mut(&key("idp.platform", "access.manage"))
        .unwrap()
        .enabled = false;
    assert_eq!(
        svc.get_security_administrator(ctx("0", "u1", "s0"), "0".into(), "u2".into()),
        Err(AccessError::Forbidden)
    );
}

#[test]
fn administrator_snapshot_tracks_appointment_and_removal_without_other_tenant_grants() {
    let (_, store) = security_service();
    let (svc, _) = service(store);
    svc.execute(
        ctx("0", "u1", "s0"),
        command(
            "t1",
            AccessAdminMutation::SetSecurityAdmin {
                subject_id: "u2".into(),
                appointed: true,
            },
        ),
    )
    .unwrap();
    let assigned = svc
        .get_security_administrator(ctx("0", "u1", "s0"), "t1".into(), "u2".into())
        .unwrap();
    assert_eq!(
        assigned.binding.unwrap().scope,
        RoleBindingScope::Resource {
            resource_type: "idp.tenant".into(),
            scope: ResourceScope::Type
        }
    );
    assert!(svc
        .get_security_administrator(ctx("0", "u1", "s0"), "t2".into(), "u2".into())
        .unwrap()
        .binding
        .is_none());
    svc.execute(
        ctx("0", "u1", "s0"),
        command(
            "t1",
            AccessAdminMutation::SetSecurityAdmin {
                subject_id: "u2".into(),
                appointed: false,
            },
        ),
    )
    .unwrap();
    assert!(svc
        .get_security_administrator(ctx("0", "u1", "s0"), "t1".into(), "u2".into())
        .unwrap()
        .binding
        .is_none());
}
