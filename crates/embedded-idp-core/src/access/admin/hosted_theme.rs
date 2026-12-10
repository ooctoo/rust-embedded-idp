use super::*;
use crate::access::IDP_BUSINESS_ID;
use sha2::{Digest, Sha256};
use std::time::SystemTime;
use uuid::Uuid;

/// Editable tenant branding. `None` selects the host's built-in value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantBrandingFields {
    pub display_name: Option<String>,
    pub tagline: Option<String>,
    pub locale: Option<String>,
    pub primary_color: Option<String>,
    pub logo_asset_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedTenantBranding {
    pub version: u64,
    pub fields: TenantBrandingFields,
    pub asset_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantBrandingSnapshot {
    pub tenant_id: String,
    pub version: u64,
    pub draft: TenantBrandingFields,
    pub published: Option<PublishedTenantBranding>,
    pub previous_published: Option<PublishedTenantBranding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantBrandingReceipt {
    pub snapshot: TenantBrandingSnapshot,
    pub audit_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantBrandingUpdate {
    pub expected_version: u64,
    pub request_id: Uuid,
    pub fields: TenantBrandingFields,
}

pub trait TenantBrandingTransaction: AccessAdminTransaction {
    fn tenant_branding(
        &mut self,
        tenant: &str,
    ) -> Result<Option<TenantBrandingSnapshot>, StoreError>;
    fn save_tenant_branding(
        &mut self,
        tenant: &str,
        expected_version: u64,
        snapshot: &TenantBrandingSnapshot,
        actor: &AccessAdminContext,
        request_id: Uuid,
        operation: &'static str,
        now: SystemTime,
    ) -> Result<(Uuid, TenantBrandingSnapshot), StoreError>;
    fn insert_tenant_branding_logo(
        &mut self,
        tenant: &str,
        actor: &AccessAdminContext,
        expected_version: u64,
        request_id: Uuid,
        digest: &[u8; 32],
        png: &[u8],
        now: SystemTime,
    ) -> Result<Uuid, StoreError>;
    fn tenant_branding_logo(
        &mut self,
        tenant: &str,
        asset: Uuid,
    ) -> Result<Option<Vec<u8>>, StoreError>;
    fn public_tenant_branding_logo(&mut self, asset: Uuid) -> Result<Option<Vec<u8>>, StoreError>;
    fn hosted_tenant_branding(
        &mut self,
        tenant: &str,
        login_entry: &str,
    ) -> Result<Option<PublishedTenantBranding>, StoreError>;
}

pub trait TenantBrandingService: Send + Sync {
    fn snapshot(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
    ) -> Result<TenantBrandingSnapshot, AccessError>;
    fn save_draft(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        update: TenantBrandingUpdate,
    ) -> Result<TenantBrandingReceipt, AccessError>;
    fn publish(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        expected_version: u64,
        request_id: Uuid,
    ) -> Result<TenantBrandingReceipt, AccessError>;
    fn rollback(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        expected_version: u64,
        request_id: Uuid,
    ) -> Result<TenantBrandingReceipt, AccessError>;
    fn upload_logo(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        expected_version: u64,
        request_id: Uuid,
        png: Vec<u8>,
    ) -> Result<Uuid, AccessError>;
    fn preview_logo(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        asset: Uuid,
    ) -> Result<Vec<u8>, AccessError>;
    fn public_logo(&self, asset: Uuid) -> Result<Vec<u8>, AccessError>;
}

pub trait HostedThemeProvider: Send + Sync {
    fn published_theme(&self, tenant: &str, login_entry: &str) -> Option<PublishedTenantBranding>;
}

pub struct CoreHostedThemeService<S, C, I> {
    admin: CoreAccessAdminService<S, C, I>,
}

impl<S, C, I> CoreHostedThemeService<S, C, I> {
    pub fn new(mode: TenancyMode, catalog: PermissionCatalog, store: S, clock: C, ids: I) -> Self {
        Self {
            admin: CoreAccessAdminService::new(mode, catalog, store, clock, ids),
        }
    }
}

fn validate_fields(fields: &TenantBrandingFields) -> Result<(), AccessError> {
    if fields
        .display_name
        .as_ref()
        .is_some_and(|s| s.chars().count() > 80 || s.chars().any(char::is_control))
    {
        return Err(AccessError::InvalidInput("branding_display_name"));
    }
    if fields
        .tagline
        .as_ref()
        .is_some_and(|s| s.chars().count() > 160 || s.chars().any(char::is_control))
    {
        return Err(AccessError::InvalidInput("branding_tagline"));
    }
    if fields
        .locale
        .as_deref()
        .is_some_and(|s| !matches!(s, "zh-CN" | "en"))
    {
        return Err(AccessError::InvalidInput("branding_locale"));
    }
    if let Some(color) = fields.primary_color.as_deref() {
        if color.len() != 7
            || !color.starts_with('#')
            || !color[1..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(AccessError::InvalidInput("branding_primary_color"));
        }
        let channel = |i| u8::from_str_radix(&color[i..i + 2], 16).unwrap_or(0) as f64 / 255.0;
        let linear = |c: f64| {
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        let luminance =
            0.2126 * linear(channel(1)) + 0.7152 * linear(channel(3)) + 0.0722 * linear(channel(5));
        if 1.05 / (luminance + 0.05) < 4.5 {
            return Err(AccessError::InvalidInput("branding_primary_color_contrast"));
        }
    }
    Ok(())
}

impl<S, C, I> CoreHostedThemeService<S, C, I>
where
    S: AccessAdminStore,
    C: Clock + Send + Sync,
    I: IdGenerator + Send + Sync,
    for<'a> S::Transaction<'a>: TenantBrandingTransaction,
{
    fn authorize(
        &self,
        tx: &mut S::Transaction<'_>,
        ctx: &AccessAdminContext,
        tenant: &str,
        write: bool,
    ) -> Result<SystemTime, AccessError> {
        let platform = ctx.actor.tenant_id == SYSTEM_TENANT_ID;
        let now = if platform {
            let now = self.admin.authorize_management(
                tx,
                ctx,
                tenant,
                AccessAdminOperation::ManageTenants,
                write,
                None,
            )?;
            self.admin.authorize_management(
                tx,
                ctx,
                SYSTEM_TENANT_ID,
                AccessAdminOperation::ManageCatalog,
                write,
                None,
            )?;
            now
        } else {
            self.admin.authorize_management(
                tx,
                ctx,
                tenant,
                AccessAdminOperation::ManageMembers,
                write,
                None,
            )?
        };
        let domain = &ctx.actor.tenant_id;
        let kind = if platform {
            RoleKind::SystemAdmin
        } else {
            RoleKind::TenantSecurityAdmin
        };
        let governance = if platform {
            None
        } else {
            Some(
                tx.tenant_governance(tenant)?
                    .ok_or(AccessError::NotFound("tenant"))?,
            )
        };
        let protected_admin = if let Some(role) = tx.security_role(domain, kind)? {
            if let Some(binding) =
                tx.security_binding(domain, &ctx.actor.subject_id, &role.role.id)?
            {
                let required_scope = RoleBindingScope::Resource {
                    resource_type: if platform {
                        "idp.platform"
                    } else {
                        "idp.tenant"
                    }
                    .into(),
                    scope: ResourceScope::Type,
                };
                role.role.status == RoleStatus::Active
                    && role.role.kind == kind
                    && binding.scope == required_scope
                    && binding.tenant_id == *domain
                    && binding.subject_id == ctx.actor.subject_id
                    && binding.business_id == IDP_BUSINESS_ID
                    && binding.role_id == role.role.id
            } else {
                false
            }
        } else {
            false
        };
        if platform && !protected_admin {
            return Err(AccessError::Forbidden);
        }
        if let Some(governance) = governance {
            if governance.owner_subject_id.as_deref() != Some(&ctx.actor.subject_id)
                && !protected_admin
            {
                return Err(AccessError::Forbidden);
            }
        }
        Ok(now)
    }

    fn mutate(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        expected: u64,
        request: Uuid,
        op: &'static str,
        fields: Option<TenantBrandingFields>,
        publish: bool,
        rollback: bool,
    ) -> Result<TenantBrandingReceipt, AccessError> {
        self.admin.store.admin_transaction(|tx| {
            let now = self.authorize(tx, &ctx, &tenant, true)?;
            let mut snapshot = tx
                .tenant_branding(&tenant)?
                .ok_or(AccessError::NotFound("tenant_branding"))?;
            if let Some(fields) = fields {
                validate_fields(&fields)?;
                if let Some(asset) = fields.logo_asset_id {
                    if tx.tenant_branding_logo(&tenant, asset)?.is_none() {
                        return Err(AccessError::NotFound("branding_logo"));
                    }
                }
                snapshot.draft = fields;
            }
            if publish {
                let version = expected
                    .checked_add(1)
                    .ok_or(AccessError::Conflict("branding_version"))?;
                let asset_id = snapshot.draft.logo_asset_id;
                snapshot.previous_published = snapshot.published.take();
                snapshot.published = Some(PublishedTenantBranding {
                    version,
                    fields: snapshot.draft.clone(),
                    asset_id: asset_id.map(|_| Uuid::now_v7()),
                });
            } else if rollback {
                let version = expected
                    .checked_add(1)
                    .ok_or(AccessError::Conflict("branding_version"))?;
                let prior = snapshot
                    .previous_published
                    .take()
                    .ok_or(AccessError::Conflict("branding_no_previous"))?;
                snapshot.previous_published = snapshot.published.take();
                let asset_id = prior.fields.logo_asset_id.map(|_| Uuid::now_v7());
                snapshot.published = Some(PublishedTenantBranding {
                    version,
                    fields: prior.fields,
                    asset_id,
                });
            }
            snapshot.version = expected
                .checked_add(1)
                .ok_or(AccessError::Conflict("branding_version"))?;
            let (audit_id, snapshot) =
                tx.save_tenant_branding(&tenant, expected, &snapshot, &ctx, request, op, now)?;
            Ok(TenantBrandingReceipt { snapshot, audit_id })
        })
    }
}

impl<S, C, I> TenantBrandingService for CoreHostedThemeService<S, C, I>
where
    S: AccessAdminStore,
    C: Clock + Send + Sync,
    I: IdGenerator + Send + Sync,
    for<'a> S::Transaction<'a>: TenantBrandingTransaction,
{
    fn snapshot(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
    ) -> Result<TenantBrandingSnapshot, AccessError> {
        self.admin.store.admin_transaction(|tx| {
            self.authorize(tx, &ctx, &tenant, false)?;
            tx.tenant_branding(&tenant)?
                .ok_or(AccessError::NotFound("tenant_branding"))
        })
    }
    fn save_draft(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        update: TenantBrandingUpdate,
    ) -> Result<TenantBrandingReceipt, AccessError> {
        self.mutate(
            ctx,
            tenant,
            update.expected_version,
            update.request_id,
            "branding.draft",
            Some(update.fields),
            false,
            false,
        )
    }
    fn publish(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        expected: u64,
        request: Uuid,
    ) -> Result<TenantBrandingReceipt, AccessError> {
        self.mutate(
            ctx,
            tenant,
            expected,
            request,
            "branding.publish",
            None,
            true,
            false,
        )
    }
    fn rollback(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        expected: u64,
        request: Uuid,
    ) -> Result<TenantBrandingReceipt, AccessError> {
        self.mutate(
            ctx,
            tenant,
            expected,
            request,
            "branding.rollback",
            None,
            false,
            true,
        )
    }
    fn upload_logo(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        expected: u64,
        request: Uuid,
        png: Vec<u8>,
    ) -> Result<Uuid, AccessError> {
        if png.is_empty() || png.len() > 262_144 {
            return Err(AccessError::InvalidInput("branding_logo"));
        }
        let mut digest_input = expected.to_be_bytes().to_vec();
        digest_input.extend_from_slice(&png);
        let digest: [u8; 32] = Sha256::digest(&digest_input).into();
        self.admin.store.admin_transaction(|tx| {
            self.authorize(tx, &ctx, &tenant, true)?;
            tx.insert_tenant_branding_logo(
                &tenant,
                &ctx,
                expected,
                request,
                &digest,
                &png,
                self.admin.clock.now(),
            )
            .map_err(Into::into)
        })
    }
    fn preview_logo(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        asset: Uuid,
    ) -> Result<Vec<u8>, AccessError> {
        self.admin.store.admin_transaction(|tx| {
            self.authorize(tx, &ctx, &tenant, false)?;
            tx.tenant_branding_logo(&tenant, asset)?
                .ok_or(AccessError::NotFound("branding_logo"))
        })
    }
    fn public_logo(&self, asset: Uuid) -> Result<Vec<u8>, AccessError> {
        self.admin.store.admin_transaction(|tx| {
            tx.public_tenant_branding_logo(asset)?
                .ok_or(AccessError::NotFound("branding_logo"))
        })
    }
}

impl<S, C, I> HostedThemeProvider for CoreHostedThemeService<S, C, I>
where
    S: AccessAdminStore,
    C: Clock + Send + Sync,
    I: IdGenerator + Send + Sync,
    for<'a> S::Transaction<'a>: TenantBrandingTransaction,
{
    fn published_theme(&self, tenant: &str, login_entry: &str) -> Option<PublishedTenantBranding> {
        self.admin
            .store
            .admin_transaction(|tx| {
                tx.hosted_tenant_branding(tenant, login_entry)
                    .map_err(Into::into)
            })
            .ok()
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields() -> TenantBrandingFields {
        TenantBrandingFields {
            display_name: None,
            tagline: None,
            locale: None,
            primary_color: None,
            logo_asset_id: None,
        }
    }

    #[test]
    fn branding_text_locale_and_contrast_limits_are_enforced() {
        let mut value = fields();
        value.display_name = Some("界".repeat(80));
        value.tagline = Some("语".repeat(160));
        value.locale = Some("zh-CN".into());
        value.primary_color = Some("#225E51".into());
        assert!(validate_fields(&value).is_ok());
        value.display_name = Some("界".repeat(81));
        assert_eq!(
            validate_fields(&value),
            Err(AccessError::InvalidInput("branding_display_name"))
        );
        value.display_name = None;
        value.primary_color = Some("#eeeeee".into());
        assert_eq!(
            validate_fields(&value),
            Err(AccessError::InvalidInput("branding_primary_color_contrast"))
        );
        value.primary_color = Some("#GG0000".into());
        assert_eq!(
            validate_fields(&value),
            Err(AccessError::InvalidInput("branding_primary_color"))
        );
    }
}
