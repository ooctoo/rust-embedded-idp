use crate::{
    tenant_admin::{error, platform_context, target},
    tenant_auth::{call, no_store},
};
use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, Method},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Extension, Json, Router,
};
use embedded_idp_core::access::*;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

#[derive(Clone, Copy)]
enum OwnerAction {
    Claim,
    Transfer,
}

pub fn tenant_governance_router<S>(mode: TenancyMode, service: Arc<S>) -> Router
where
    S: AccessAdminService + TenantGovernanceService + 'static,
{
    if mode != TenancyMode::Enabled {
        return Router::new();
    }
    let read: Arc<dyn TenantGovernanceService> = service.clone();
    let writes: Arc<dyn AccessAdminService> = service;
    Router::new()
        .route("/admin/tenant-governance/self", get(summary))
        .with_state(read)
        .merge(
            Router::new()
                .route(
                    "/admin/tenant-governance/self/admins/:subject",
                    put(set_admin).delete(set_admin),
                )
                .route(
                    "/admin/tenant-governance/self/claim-owner",
                    post(set_owner).layer(Extension(OwnerAction::Claim)),
                )
                .route(
                    "/admin/tenant-governance/self/transfer-owner",
                    post(set_owner).layer(Extension(OwnerAction::Transfer)),
                )
                .route("/admin/tenant-governance/self/archive", post(archive))
                .route(
                    "/admin/tenant-governance/self/owner-recovery",
                    post(recover_selected),
                )
                .route("/admin/tenants/:tenant_id/owner-recovery", post(recover))
                .with_state(writes),
        )
        .layer(DefaultBodyLimit::max(16384))
        .layer(middleware::from_fn(no_store))
}

async fn summary(
    State(service): State<Arc<dyn TenantGovernanceService>>,
    actor: Option<Extension<AccessAdminContext>>,
    headers: HeaderMap,
) -> Response {
    let (actor, tenant) = match target(TenancyMode::Enabled, actor, &headers) {
        Ok(target) => target,
        Err(e) => return e,
    };
    match call(move || service.tenant_governance_summary(actor, tenant)).await {
        Ok(result) => Json(json!({
            "tenant_id": result.governance.tenant_id, "version": result.governance.version,
            "state": match result.governance.state {
                TenantGovernanceState::Owned => "owned", TenantGovernanceState::LegacyUnclaimed => "legacy_unclaimed",
            },
            "owner_account_id": result.governance.owner_subject_id,
            "is_owner": result.is_owner, "is_tenant_admin": result.is_tenant_admin,
            "can_claim": result.can_claim, "can_transfer": result.can_transfer,
            "can_manage_admins": result.can_manage_admins, "can_archive": result.can_archive, "can_recover": result.can_recover,
        })).into_response(),
        Err(e) => error(e),
    }
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

async fn set_admin(
    State(service): State<Arc<dyn AccessAdminService>>,
    actor: Option<Extension<AccessAdminContext>>,
    Path(subject_id): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let (actor, tenant) = match target(TenancyMode::Enabled, actor, &headers) {
        Ok(target) => target,
        Err(e) => return e,
    };
    let Some(expected_version) = single_header(&headers, "if-match")
        .and_then(|etag| etag.strip_prefix('"')?.strip_suffix('"'))
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|v| *v > 0)
    else {
        return error(AccessError::InvalidInput("if_match"));
    };
    let Some(request_id) = single_header(&headers, "idempotency-key") else {
        return error(AccessError::InvalidInput("request_id"));
    };
    execute(
        service,
        actor,
        tenant,
        AccessAdminMutation::SetTenantGovernanceAdmin {
            subject_id,
            expected_version,
            request_id: request_id.to_owned(),
            appointed: method == Method::PUT,
        },
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetOwner {
    target_account_id: String,
    expected_version: u64,
    request_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Archive {
    expected_version: u64,
    request_id: String,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recover {
    target_account_id: String,
    expected_version: u64,
    request_id: String,
    reason: String,
    #[serde(default)]
    prepare_membership: bool,
}

async fn set_owner(
    State(service): State<Arc<dyn AccessAdminService>>,
    Extension(action): Extension<OwnerAction>,
    actor: Option<Extension<AccessAdminContext>>,
    headers: HeaderMap,
    Json(body): Json<SetOwner>,
) -> Response {
    let (actor, tenant) = match target(TenancyMode::Enabled, actor, &headers) {
        Ok(target) => target,
        Err(e) => return e,
    };
    let SetOwner {
        target_account_id: subject_id,
        expected_version,
        request_id,
    } = body;
    let mutation = match action {
        OwnerAction::Claim => AccessAdminMutation::ClaimTenantOwner {
            subject_id,
            expected_version,
            request_id,
        },
        OwnerAction::Transfer => AccessAdminMutation::TransferTenantOwner {
            subject_id,
            expected_version,
            request_id,
        },
    };
    execute(service, actor, tenant, mutation).await
}

async fn archive(
    State(service): State<Arc<dyn AccessAdminService>>,
    actor: Option<Extension<AccessAdminContext>>,
    headers: HeaderMap,
    Json(body): Json<Archive>,
) -> Response {
    let (actor, tenant) = match target(TenancyMode::Enabled, actor, &headers) {
        Ok(target) => target,
        Err(e) => return e,
    };
    execute(
        service,
        actor,
        tenant,
        AccessAdminMutation::ArchiveTenant {
            expected_version: body.expected_version,
            request_id: body.request_id,
            reason: body.reason,
        },
    )
    .await
}

async fn recover(
    State(service): State<Arc<dyn AccessAdminService>>,
    actor: Option<Extension<AccessAdminContext>>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Recover>,
) -> Response {
    let actor = match platform_context(actor, &headers) {
        Ok(actor) => actor,
        Err(e) => return e,
    };
    recover_owner(service, actor, tenant, body).await
}

async fn recover_selected(
    State(service): State<Arc<dyn AccessAdminService>>,
    actor: Option<Extension<AccessAdminContext>>,
    headers: HeaderMap,
    Json(body): Json<Recover>,
) -> Response {
    match target(TenancyMode::Enabled, actor, &headers) {
        Ok((context, tenant)) if context.actor.tenant_id == SYSTEM_TENANT_ID => {
            recover_owner(service, context, tenant, body).await
        }
        Ok(_) => error(AccessError::Forbidden),
        Err(e) => e,
    }
}

async fn recover_owner(
    service: Arc<dyn AccessAdminService>,
    actor: AccessAdminContext,
    tenant: String,
    body: Recover,
) -> Response {
    execute(
        service,
        actor,
        tenant,
        AccessAdminMutation::RecoverTenantOwner {
            subject_id: body.target_account_id,
            expected_version: body.expected_version,
            request_id: body.request_id,
            reason: body.reason,
            prepare_membership: body.prepare_membership,
        },
    )
    .await
}

async fn execute(
    service: Arc<dyn AccessAdminService>,
    context: AccessAdminContext,
    tenant_id: String,
    mutation: AccessAdminMutation,
) -> Response {
    match call(move || {
        service.execute(
            context,
            AccessAdminCommand {
                tenant_id,
                mutation,
            },
        )
    })
    .await
    {
        Ok(event) => {
            let (version, audit_id) = match event.change {
                AccessChange::TenantGovernance(change) => (change.after.version, event.id),
                AccessChange::GovernanceReceipt {
                    version, audit_id, ..
                } => (version, audit_id),
                _ => return error(AccessError::InvalidStoreResponse),
            };
            Json(json!({"version":version, "audit_id":audit_id})).into_response()
        }
        Err(e) => error(e),
    }
}
