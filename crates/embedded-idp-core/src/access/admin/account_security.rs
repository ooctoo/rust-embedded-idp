use super::*;
use crate::service::{
    contracts::is_valid_email,
    password::{hash_password, validate_registration_password},
};
use crate::{AuthConfig, ConfigValidationError, PasswordWorkBudget, SecretString};
use sha2::Digest;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminCreateAccount {
    pub tenant_id: String,
    pub email: String,
    pub password: SecretString,
    pub display_name: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminSetAccountStatus {
    pub account_id: String,
    pub status: AccountIdentityStatus,
    pub expected_status: AccountIdentityStatus,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminSetAccountPassword {
    pub account_id: String,
    pub new_password: SecretString,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminSetAccountDisplayName {
    pub account_id: String,
    pub display_name: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminSetAccountAuthenticationFreeze {
    pub account_id: String,
    pub reason: String,
    pub expected_version: u64,
    pub request_id: String,
    pub credentials_secured: bool,
}
/// Exactly one initial administrator source; secrets never enter AccessChange/audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitialTenantAdministrator {
    Existing {
        subject_id: String,
    },
    New {
        email: String,
        password: SecretString,
        display_name: Option<String>,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminCreateTenant {
    pub tenant_id: String,
    pub name: String,
    pub allow_registration: bool,
    pub administrator: InitialTenantAdministrator,
}
pub trait TenantCreationService: Send + Sync {
    fn create_tenant(
        &self,
        context: AccessAdminContext,
        command: AdminCreateTenant,
    ) -> Result<AccessAuditEvent, AccessError>;
}

pub trait AccountSecurityService: Send + Sync {
    fn get_account_authentication_state(
        &self,
        context: AccessAdminContext,
        account_id: String,
    ) -> Result<AccountAuthenticationSnapshot, AccessError>;
    fn create_account(
        &self,
        context: AccessAdminContext,
        command: AdminCreateAccount,
    ) -> Result<AccessAuditEvent, AccessError>;
    fn set_account_status(
        &self,
        context: AccessAdminContext,
        command: AdminSetAccountStatus,
    ) -> Result<AccessAuditEvent, AccessError>;
    fn set_account_password(
        &self,
        context: AccessAdminContext,
        command: AdminSetAccountPassword,
    ) -> Result<AccessAuditEvent, AccessError>;
    /// Change the shared account display name under platform management authority.
    fn set_account_display_name(
        &self,
        _context: AccessAdminContext,
        _command: AdminSetAccountDisplayName,
    ) -> Result<AccessAuditEvent, AccessError> {
        Err(AccessError::FeatureDisabled)
    }
    fn freeze_account_authentication(
        &self,
        context: AccessAdminContext,
        command: AdminSetAccountAuthenticationFreeze,
    ) -> Result<AccountAuthenticationReceipt, AccessError>;
    fn unfreeze_account_authentication(
        &self,
        context: AccessAdminContext,
        command: AdminSetAccountAuthenticationFreeze,
    ) -> Result<AccountAuthenticationReceipt, AccessError>;
}
pub struct CoreAccountSecurityService<S, C, I> {
    admin: CoreAccessAdminService<S, C, I>,
    config: AuthConfig,
    password_work: PasswordWorkBudget,
}
impl<S, C, I> CoreAccountSecurityService<S, C, I> {
    pub fn new(
        admin: CoreAccessAdminService<S, C, I>,
        config: AuthConfig,
    ) -> Result<Self, ConfigValidationError> {
        config.validate()?;
        Ok(Self {
            admin,
            config,
            password_work: PasswordWorkBudget::default(),
        })
    }

    pub fn with_password_work_budget(mut self, password_work: PasswordWorkBudget) -> Self {
        self.password_work = password_work;
        self
    }
}
impl<S: AccessAdminStore, C: Clock + Send + Sync, I: IdGenerator + Send + Sync>
    AccountSecurityService for CoreAccountSecurityService<S, C, I>
{
    fn get_account_authentication_state(
        &self,
        context: AccessAdminContext,
        account_id: String,
    ) -> Result<AccountAuthenticationSnapshot, AccessError> {
        validate_id(&account_id, 128, "account_id")?;
        self.admin.store.admin_transaction(|tx| {
            self.admin.authorize_management(
                tx,
                &context,
                SYSTEM_TENANT_ID,
                AccessAdminOperation::ManageAccountSecurity,
                false,
                Some(&account_id),
            )?;
            self.account(tx, &account_id)?;
            let state = tx
                .account_authentication_state(&account_id)
                .map_err(authentication_freeze_store_error)?
                .ok_or(AccessError::NotFound("account"))?;
            Ok(AccountAuthenticationSnapshot {
                account_id,
                frozen: state.frozen,
                version: state.credentials_version,
            })
        })
    }

    fn create_account(
        &self,
        context: AccessAdminContext,
        command: AdminCreateAccount,
    ) -> Result<AccessAuditEvent, AccessError> {
        self.admin
            .mode
            .validate_business_tenant(&command.tenant_id)?;
        validate_account_profile(&command.email, &command.display_name)?;
        self.password(&command.password)?;
        let account_id = self.admin.new_id("acct")?;
        self.admin.store.admin_transaction(|tx| {
            self.authorize(tx, &context, Some(&account_id))?;
            if self.admin.mode == TenancyMode::Enabled {
                let permission = super::super::service::admin_permission_query(
                    self.admin.mode,
                    &context.actor,
                    &command.tenant_id,
                    AccessAdminOperation::BindUser,
                )?;
                if !tx.check_permission(&permission)? {
                    return Err(AccessError::Forbidden);
                }
            }
            let tenant = tx
                .tenant(&command.tenant_id)?
                .ok_or(AccessError::NotFound("tenant"))?;
            if tenant.id != command.tenant_id {
                return Err(AccessError::InvalidStoreResponse);
            }
            if tenant.status != TenantStatus::Active {
                return Err(AccessError::Forbidden);
            }
            let permit = self.password_work.try_login()?;
            let hash = SecretString::new(hash_password(command.password.expose_secret())?);
            drop(permit);
            let now = self.admin.clock.now();
            if !tx.actor_is_active(&context.actor, now)? {
                return Err(AccessError::Forbidden);
            }
            let record = AccessAccountRecord {
                account_id: account_id.clone(),
                email: command.email,
                display_name: command.display_name,
                status: AccountIdentityStatus::Active,
                created_at: now,
                membership: Some(TenantMembership {
                    tenant_id: command.tenant_id.clone(),
                    subject_id: account_id,
                    status: MembershipStatus::Active,
                    joined_at: now,
                    version: 1,
                }),
            };
            tx.insert_admin_account(&record, &hash)?;
            let event = AccessAuditEvent {
                id: self.admin.new_id("audit")?,
                occurred_at: now,
                context,
                tenant_id: command.tenant_id,
                target_business_id: None,
                operation: "account.create",
                change: AccessChange::AccountCreated { after: record },
            };
            tx.append_audit(&event)?;
            Ok(event)
        })
    }
    fn set_account_status(
        &self,
        context: AccessAdminContext,
        command: AdminSetAccountStatus,
    ) -> Result<AccessAuditEvent, AccessError> {
        validate_id(&command.account_id, 128, "account_id")?;
        if !matches!(
            command.status,
            AccountIdentityStatus::Active | AccountIdentityStatus::Disabled
        ) {
            return Err(AccessError::InvalidInput("account_status"));
        }
        self.admin.store.admin_transaction(|tx| {
            self.authorize(tx, &context, Some(&command.account_id))?;
            let before = self.account(tx, &command.account_id)?;
            if before.status != command.expected_status {
                return Err(AccessError::Conflict("account_status"));
            }
            if before.status == AccountIdentityStatus::Closed {
                return Err(AccessError::Conflict("account_closed"));
            }
            if command.status == AccountIdentityStatus::Active
                && !tx.has_non_removed_membership(&command.account_id)?
            {
                return Err(AccessError::Conflict("last_membership"));
            }
            let now = self.admin.clock.now();
            let mut after = before.clone();
            after.status = command.status;
            tx.update_account_security(&before, command.status, None, now)?;
            if before.status == AccountIdentityStatus::Active
                && command.status == AccountIdentityStatus::Disabled
            {
                self.protect_administrators(tx, &command.account_id)?;
            }
            self.audit(tx, context, before, after, false, now)
        })
    }
    fn set_account_password(
        &self,
        context: AccessAdminContext,
        command: AdminSetAccountPassword,
    ) -> Result<AccessAuditEvent, AccessError> {
        validate_id(&command.account_id, 128, "account_id")?;
        self.password(&command.new_password)?;
        self.admin.store.admin_transaction(|tx| {
            self.authorize(tx, &context, Some(&command.account_id))?;
            let before = self.account(tx, &command.account_id)?;
            if before.status == AccountIdentityStatus::Closed {
                return Err(AccessError::Conflict("account_closed"));
            }
            // ponytail: rare security writes hold the deployment lock while hashing;
            // split preparation only after measuring contention and preserving rechecks.
            let permit = self.password_work.try_login()?;
            let hash = SecretString::new(hash_password(command.new_password.expose_secret())?);
            drop(permit);
            let now = self.admin.clock.now();
            if !tx.actor_is_active(&context.actor, now)? {
                return Err(AccessError::Forbidden);
            }
            tx.update_account_security(&before, before.status, Some(&hash), now)?;
            self.audit(tx, context, before.clone(), before, true, now)
        })
    }

    fn set_account_display_name(
        &self,
        context: AccessAdminContext,
        command: AdminSetAccountDisplayName,
    ) -> Result<AccessAuditEvent, AccessError> {
        validate_id(&command.account_id, 128, "account_id")?;
        validate_display_name(&command.display_name)?;
        self.admin.store.admin_transaction(|tx| {
            let now = self.authorize(tx, &context, Some(&command.account_id))?;
            let mut after = self.account(tx, &command.account_id)?;
            if after.status == AccountIdentityStatus::Closed {
                return Err(AccessError::Conflict("account_closed"));
            }
            let before = after.display_name.replace(command.display_name);
            let event = AccessAuditEvent {
                id: self.admin.new_id("audit")?,
                occurred_at: now,
                context,
                tenant_id: SYSTEM_TENANT_ID.into(),
                target_business_id: None,
                operation: "account.display_name",
                change: AccessChange::AccountDisplayName { before, after },
            };
            tx.apply_change(&event.change, now)?;
            tx.append_audit(&event)?;
            Ok(event)
        })
    }

    fn freeze_account_authentication(
        &self,
        context: AccessAdminContext,
        command: AdminSetAccountAuthenticationFreeze,
    ) -> Result<AccountAuthenticationReceipt, AccessError> {
        self.set_authentication_frozen(context, command, true)
    }

    fn unfreeze_account_authentication(
        &self,
        context: AccessAdminContext,
        command: AdminSetAccountAuthenticationFreeze,
    ) -> Result<AccountAuthenticationReceipt, AccessError> {
        self.set_authentication_frozen(context, command, false)
    }
}
impl<S: AccessAdminStore, C: Clock, I: IdGenerator> CoreAccountSecurityService<S, C, I> {
    fn set_authentication_frozen(
        &self,
        context: AccessAdminContext,
        command: AdminSetAccountAuthenticationFreeze,
        frozen: bool,
    ) -> Result<AccountAuthenticationReceipt, AccessError> {
        validate_id(&command.account_id, 128, "account_id")?;
        if uuid::Uuid::parse_str(&command.account_id)
            .map_or(true, |value| value.to_string() != command.account_id)
        {
            return Err(AccessError::InvalidInput("account_id"));
        }
        if uuid::Uuid::parse_str(&command.request_id)
            .map_or(true, |value| value.to_string() != command.request_id)
        {
            return Err(AccessError::InvalidInput("request_id"));
        }
        validate_device_reason(&command.reason)?;
        if command.expected_version == 0 {
            return Err(AccessError::InvalidInput("expected_version"));
        }
        if !frozen && !command.credentials_secured {
            return Err(AccessError::InvalidInput("credentials_secured"));
        }
        if context.actor.tenant_id != SYSTEM_TENANT_ID {
            return Err(AccessError::Forbidden);
        }
        let operation = if frozen {
            "account.authentication.freeze"
        } else {
            "account.authentication.unfreeze"
        };
        let mut digest = sha2::Sha256::new();
        digest.update(b"embedded-idp-account-authentication-freeze-v1");
        let fields = [
            command.account_id.clone(),
            frozen.to_string(),
            command.expected_version.to_string(),
            command.reason.clone(),
            command.credentials_secured.to_string(),
        ];
        for field in fields {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field.as_bytes());
        }
        let digest: [u8; 32] = digest.finalize().into();
        self.admin.store.admin_transaction(|tx| {
            let now = self.authorize(tx, &context, Some(&command.account_id))?;
            if !tx.actor_is_recently_authenticated(
                &context.actor,
                now,
                RECENT_MANAGEMENT_AUTH_SECS,
            )? {
                return Err(AccessError::Conflict("reauthentication_required"));
            }
            let receipt = tx.governance_request_receipt(
                &context.actor.subject_id,
                operation,
                &command.request_id,
            )?;
            if let Some(saved) = receipt {
                if saved.parameter_digest != digest || saved.tenant_id != SYSTEM_TENANT_ID {
                    return Err(AccessError::Conflict(
                        "account.authentication.request_conflict",
                    ));
                }
                return Ok(AccountAuthenticationReceipt {
                    account_id: command.account_id.clone(),
                    frozen,
                    version: saved.version,
                    audit_id: saved.audit_id,
                });
            }
            let account = self.account(tx, &command.account_id)?;
            if account.status == AccountIdentityStatus::Closed {
                return Err(AccessError::Conflict("account_closed"));
            }
            let before = tx
                .account_authentication_state(&command.account_id)?
                .ok_or(AccessError::NotFound("account"))?;
            if before.credentials_version != command.expected_version || before.frozen == frozen {
                return Err(AccessError::Conflict("account.authentication_version"));
            }
            let version = tx
                .set_account_authentication_frozen(
                    &command.account_id,
                    command.expected_version,
                    frozen,
                    now,
                )
                .map_err(authentication_freeze_store_error)?;
            if frozen
                && !tx.has_effective_security_admin(SYSTEM_TENANT_ID, RoleKind::SystemAdmin)?
            {
                return Err(AccessError::Conflict("last_platform_security_admin"));
            }
            let event = AccessAuditEvent {
                id: self.admin.new_id("audit")?,
                occurred_at: now,
                context,
                tenant_id: SYSTEM_TENANT_ID.into(),
                target_business_id: None,
                operation,
                change: AccessChange::AccountAuthenticationFreeze {
                    account_id: command.account_id.clone(),
                    before_frozen: before.frozen,
                    after_frozen: frozen,
                    before_version: before.credentials_version,
                    after_version: version,
                    reason: command.reason.clone(),
                },
            };
            tx.append_audit(&event)?;
            tx.insert_governance_request_receipt(&GovernanceRequestReceipt {
                actor_id: event.context.actor.subject_id.clone(),
                operation: operation.into(),
                request_id: command.request_id.clone(),
                parameter_digest: digest,
                tenant_id: SYSTEM_TENANT_ID.into(),
                version,
                audit_id: event.id.clone(),
            })?;
            Ok(AccountAuthenticationReceipt {
                account_id: command.account_id.clone(),
                frozen,
                version,
                audit_id: event.id,
            })
        })
    }

    fn password(&self, password: &SecretString) -> Result<(), AccessError> {
        validate_registration_password(&self.config, password.expose_secret())
            .map_err(|_| AccessError::InvalidInput("password"))
    }
    fn authorize(
        &self,
        tx: &mut impl AccessAdminTransaction,
        context: &AccessAdminContext,
        subject: Option<&str>,
    ) -> Result<SystemTime, AccessError> {
        self.admin.authorize_management(
            tx,
            context,
            SYSTEM_TENANT_ID,
            AccessAdminOperation::ManageAccountSecurity,
            true,
            subject,
        )
    }
    fn account(
        &self,
        tx: &mut impl AccessAdminTransaction,
        id: &str,
    ) -> Result<AccessAccountRecord, AccessError> {
        let record = tx
            .admin_account(None, id)?
            .ok_or(AccessError::NotFound("account"))?;
        if record.account_id != id || record.membership.is_some() {
            return Err(AccessError::InvalidStoreResponse);
        }
        Ok(record)
    }
    fn protect_administrators(
        &self,
        tx: &mut impl AccessAdminTransaction,
        subject: &str,
    ) -> Result<(), AccessError> {
        if !tx.account_owned_tenants(subject, None, 1)?.is_empty() {
            return Err(AccessError::Conflict("tenant_owner_transfer_required"));
        }
        let mut after: Option<String> = None;
        loop {
            // Bound memory even when one identity belongs to many tenants. Reuse
            // the same effective-admin predicate as role/member mutations.
            let tenants = tx.account_admin_tenants(subject, after.as_deref(), 100)?;
            if tenants.len() > 100 {
                return Err(AccessError::InvalidStoreResponse);
            }
            let full = tenants.len() == 100;
            for tenant in tenants {
                validate_id(&tenant, 128, "tenant_id")?;
                if after.as_ref().is_some_and(|a| a >= &tenant) {
                    return Err(AccessError::InvalidStoreResponse);
                }
                if !tx.has_effective_security_admin(&tenant, security_kind(&tenant))? {
                    return Err(AccessError::Conflict("last_security_admin"));
                }
                after = Some(tenant);
            }
            if !full {
                return Ok(());
            }
        }
    }
    fn audit(
        &self,
        tx: &mut impl AccessAdminTransaction,
        context: AccessAdminContext,
        before: AccessAccountRecord,
        after: AccessAccountRecord,
        password_changed: bool,
        now: SystemTime,
    ) -> Result<AccessAuditEvent, AccessError> {
        let event = AccessAuditEvent {
            id: self.admin.new_id("audit")?,
            occurred_at: now,
            context,
            tenant_id: SYSTEM_TENANT_ID.into(),
            target_business_id: None,
            operation: if password_changed {
                "account.password"
            } else {
                "account.status"
            },
            change: AccessChange::AccountSecurity {
                before,
                after,
                password_changed,
            },
        };
        tx.append_audit(&event)?;
        Ok(event)
    }
}

fn authentication_freeze_store_error(error: crate::StoreError) -> AccessError {
    match error {
        crate::StoreError::Conflict("account.authentication_freeze_unavailable") => {
            AccessError::FeatureDisabled
        }
        crate::StoreError::Conflict("account.authentication_version") => {
            AccessError::Conflict("account.authentication_version")
        }
        other => AccessError::Store(other),
    }
}

fn validate_account_profile(email: &str, display_name: &Option<String>) -> Result<(), AccessError> {
    if !is_valid_email(email) || email.len() > 254 || email.chars().any(char::is_control) {
        return Err(AccessError::InvalidInput("email"));
    }
    if let Some(display_name) = display_name {
        validate_display_name(display_name)?;
    }
    Ok(())
}

fn validate_display_name(name: &str) -> Result<(), AccessError> {
    if name.trim().is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
        return Err(AccessError::InvalidInput("display_name"));
    }
    Ok(())
}

impl<S: AccessAdminStore, C: Clock + Send + Sync, I: IdGenerator + Send + Sync>
    TenantCreationService for CoreAccountSecurityService<S, C, I>
{
    fn create_tenant(
        &self,
        context: AccessAdminContext,
        command: AdminCreateTenant,
    ) -> Result<AccessAuditEvent, AccessError> {
        if self.admin.mode != TenancyMode::Enabled {
            return Err(AccessError::Forbidden);
        }
        self.admin
            .mode
            .validate_business_tenant(&command.tenant_id)?;
        let (subject_id, new_account) = match command.administrator {
            InitialTenantAdministrator::Existing { subject_id } => (subject_id, None),
            InitialTenantAdministrator::New {
                email,
                password,
                display_name,
            } => {
                validate_account_profile(&email, &display_name)?;
                self.password(&password)?;
                (
                    self.admin.new_id("acct")?,
                    Some((email, password, display_name)),
                )
            }
        };
        let admin_command = AccessAdminCommand {
            tenant_id: command.tenant_id.clone(),
            mutation: AccessAdminMutation::CreateTenant {
                name: command.name,
                allow_registration: command.allow_registration,
                administrator_subject_id: subject_id.clone(),
            },
        };
        admin_command.mutation.validate()?;
        let Some((email, password, display_name)) = new_account else {
            return self.admin.execute(context, admin_command);
        };
        self.admin.store.admin_transaction(|tx| {
            // Account creation additionally requires platform users.security.
            // The exclusive state lock covers the not-yet-existing tenant and account.
            self.authorize(tx, &context, Some(&subject_id))?;
            for operation in [
                AccessAdminOperation::ManageTenants,
                AccessAdminOperation::BindUser,
                AccessAdminOperation::ManageSecurityAdmins,
            ] {
                let query = super::super::service::admin_permission_query(
                    self.admin.mode,
                    &context.actor,
                    &command.tenant_id,
                    operation,
                )?;
                if !tx.check_permission(&query)? {
                    return Err(AccessError::Forbidden);
                }
            }
            // ponytail: infrequent administrator creation hashes under the existing
            // exclusive security-write lock; move preparation only if contention is measured.
            let permit = self.password_work.try_login()?;
            let hash = SecretString::new(hash_password(password.expose_secret())?);
            drop(permit);
            let now = self.admin.clock.now();
            if !tx.actor_is_active(&context.actor, now)? {
                return Err(AccessError::Forbidden);
            }
            let change = self
                .admin
                .prepare_tenant_creation(tx, &admin_command, now)?;
            let AccessChange::TenantCreated {
                record,
                administrator,
                permission_definitions,
                role,
                binding,
            } = &change
            else {
                return Err(AccessError::InvalidStoreResponse);
            };
            let account = AccessAccountRecord {
                account_id: subject_id.clone(),
                email,
                display_name,
                status: AccountIdentityStatus::Active,
                created_at: now,
                membership: Some(administrator.clone()),
            };
            tx.insert_admin_tenant(record, now)?;
            tx.insert_admin_account(&account, &hash)?;
            tx.insert_tenant_governance(&command.tenant_id, &subject_id, 1)?;
            tx.apply_change(
                &AccessChange::Catalog {
                    changes: permission_definitions
                        .iter()
                        .cloned()
                        .map(|after| AccessPermissionChange {
                            before: None,
                            after,
                        })
                        .collect(),
                },
                now,
            )?;
            tx.apply_change(
                &AccessChange::Role {
                    before: None,
                    after: Some(role.clone()),
                },
                now,
            )?;
            tx.apply_change(
                &AccessChange::Binding {
                    before: None,
                    after: Some(binding.clone()),
                },
                now,
            )?;
            if !tx
                .has_effective_security_admin(&command.tenant_id, RoleKind::TenantSecurityAdmin)?
            {
                return Err(AccessError::Conflict("last_security_admin"));
            }
            tx.append_audit(&AccessAuditEvent {
                id: self.admin.new_id("audit")?,
                occurred_at: now,
                context: context.clone(),
                tenant_id: command.tenant_id.clone(),
                target_business_id: None,
                operation: "account.create",
                change: AccessChange::AccountCreated { after: account },
            })?;
            let event = AccessAuditEvent {
                id: self.admin.new_id("audit")?,
                occurred_at: now,
                context,
                tenant_id: command.tenant_id,
                target_business_id: None,
                operation: "tenant.create",
                change,
            };
            tx.append_audit(&event)?;
            Ok(event)
        })
    }
}
