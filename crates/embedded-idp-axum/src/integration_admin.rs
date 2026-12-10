//! Management identity is injected by the host. The credential service verifies
//! current authority for the target on every read, mutation and replay.
use super::{
    integration_decisions::{error, json_error},
    tenant_admin::target,
    tenant_auth::{call, no_store},
};
use axum::{
    extract::{
        rejection::{JsonRejection, QueryRejection},
        DefaultBodyLimit, Path, Query, State,
    },
    http::{HeaderMap, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Extension, Json, Router,
};
use embedded_idp_core::access::{
    integration_credentials::*, AccessAdminContext, IntegrationProfiles, TenancyMode,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Clone)]
struct Admin {
    mode: TenancyMode,
    credentials: Arc<dyn CredentialService>,
    profiles: Arc<IntegrationProfiles>,
    grants_enabled: bool,
}
#[derive(Clone)]
pub struct IntegrationUsageReader(pub Arc<dyn CredentialUsageStore>);
type Context = Option<Extension<AccessAdminContext>>;
type Payload<T> = Result<Json<T>, JsonRejection>;

pub fn integration_admin_router(
    mode: TenancyMode,
    credentials: Arc<dyn CredentialService>,
    profiles: Arc<IntegrationProfiles>,
) -> Router {
    integration_admin_router_with_grants(mode, credentials, profiles, false)
}

pub fn integration_admin_router_with_grants(
    mode: TenancyMode,
    credentials: Arc<dyn CredentialService>,
    profiles: Arc<IntegrationProfiles>,
    grants_enabled: bool,
) -> Router {
    let mut routes = Router::new()
        .route("/admin/integration/services", get(list).post(register))
        .route("/admin/integration/binding-options", get(preview_binding))
        .route("/admin/integration/services/:id", get(details))
        .route("/admin/integration/services/:id/credentials", post(issue))
        .route(
            "/admin/integration/services/:id/credentials/:kid/usage",
            get(credential_usage),
        )
        .route(
            "/admin/integration/services/:id/credentials/:kid/rotate",
            post(rotate),
        )
        .route(
            "/admin/integration/services/:id/credentials/:kid/revoke",
            post(revoke),
        )
        .route(
            "/admin/integration/services/:id/authentication",
            get(crate::integration_oauth::read_authentication)
                .put(crate::integration_oauth::change_authentication),
        )
        .route(
            "/admin/integration/services/:id/materials",
            get(crate::integration_oauth::list_materials)
                .post(crate::integration_oauth::register_material),
        )
        .route(
            "/admin/integration/services/:id/materials/:kid/revoke",
            post(crate::integration_oauth::revoke_material),
        )
        .route("/admin/integration/services/:id/disable", post(disable));
    if grants_enabled {
        routes = routes.route("/admin/integration/services/:id/grants", put(update_grants));
    }
    routes
        .with_state(Admin {
            mode,
            credentials,
            profiles,
            grants_enabled,
        })
        .layer(DefaultBodyLimit::max(16384))
        .layer(middleware::from_fn(no_store))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    business_id: Option<String>,
    token_profile: Option<String>,
    cursor: Option<String>,
    limit: Option<usize>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingInput {
    business_id: String,
    token_profile: String,
    expected: Option<BindingIdentity>,
    scopes: Option<Vec<String>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingIdentity {
    client_id: String,
    issuer: String,
    audience: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Register {
    read_user_info: Option<bool>,
    request_id: String,
    name: String,
    bindings: Vec<BindingInput>,
    ttl_seconds: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    request_id: String,
    ttl_seconds: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rotate {
    request_id: String,
    ttl_seconds: Option<u64>,
    overlap_seconds: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestId {
    request_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    cursor: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantInput {
    business_id: String,
    token_profile: String,
    scopes: Vec<String>,
}

impl GrantInput {
    fn into_grant(self) -> Result<BindingGrant, CredentialError> {
        let scopes = self
            .scopes
            .iter()
            .map(|scope| IntegrationScope::parse(scope).ok_or(CredentialError::InvalidRequest))
            .collect::<Result<_, _>>()?;
        Ok(BindingGrant {
            business_id: self.business_id,
            token_profile: self.token_profile,
            scopes,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateGrants {
    expected_version: u64,
    request_id: String,
    bindings: Vec<GrantInput>,
    #[serde(default)]
    confirmed_additions: Vec<GrantInput>,
    reason: Option<String>,
}

async fn update_grants(
    State(s): State<Admin>,
    ctx: Context,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Payload<UpdateGrants>,
) -> Response {
    let (ctx, tenant) = match target(s.mode, ctx, &headers) {
        Ok(target) => target,
        Err(e) => return e,
    };
    let Json(body) = match body {
        Ok(value) => value,
        Err(e) => return json_error(e),
    };
    match call(move || {
        let bindings = body
            .bindings
            .into_iter()
            .map(GrantInput::into_grant)
            .collect::<Result<_, _>>()?;
        let confirmed_additions = body
            .confirmed_additions
            .into_iter()
            .map(GrantInput::into_grant)
            .collect::<Result<_, _>>()?;
        s.credentials.update_grants(
            ctx,
            tenant,
            id,
            body.request_id,
            GrantUpdate {
                expected_version: body.expected_version,
                grants: bindings,
                confirmed_additions,
                reason: body.reason,
            },
        )
    })
    .await
    {
        Ok(receipt) => {
            Json(json!({"service_id":receipt.service_id,"grant_version":receipt.grant_version}))
                .into_response()
        }
        Err(e) => failed(e),
    }
}

fn binding_json(binding: ServiceBinding) -> Value {
    json!({
        "business_id":binding.business_id, "token_profile":binding.token_profile,
        "client_id":binding.client_id, "issuer":binding.issuer, "audience":binding.audience
    })
}

fn service_json(service: ServiceDetails) -> Value {
    let identity = service.identity;
    let bindings: Vec<_> = identity
        .bindings
        .iter()
        .map(|binding| {
            let mut result = binding_json(binding.clone());
            result["scopes"] = json!(identity
                .binding_scopes(&binding.business_id, &binding.token_profile)
                .iter()
                .map(|scope| scope.as_str())
                .collect::<Vec<_>>());
            result
        })
        .collect();
    let now = service.observed_at_unix_secs;
    let credentials: Vec<_> = service
        .credentials
        .into_iter()
        .map(|credential| {
            json!({
                "credential_id": credential.credential_id,
                "issued_at_unix_secs": credential.issued_at_unix_secs,
                "expires_at_unix_secs": credential.expires_at_unix_secs,
                "old_valid_until_unix_secs": credential.old_valid_until_unix_secs,
                "revoked_at_unix_secs": credential.revoked_at_unix_secs,
                "status": credential.status(now),
                "usable": !service.disabled && credential.usable(now)
            })
        })
        .collect();
    json!({
        "service_id": identity.service_id,
        "tenant_id": identity.tenant_id,
        "read_user_info": identity.read_user_info,
        "grant_version": identity.grant_version,
        "name": service.name,
        "status": if service.disabled { "disabled" } else { "active" },
        "created_at_unix_secs": service.created_at_unix_secs,
        "bindings": bindings,
        "credentials": credentials
    })
}

pub(crate) fn failed(reason: CredentialError) -> Response {
    let (status, code) = match reason {
        CredentialError::InvalidRequest => (StatusCode::BAD_REQUEST, "invalid_request"),
        CredentialError::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
        CredentialError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
        CredentialError::InvalidServiceCredential => {
            (StatusCode::UNAUTHORIZED, "invalid_service_credential")
        }
        CredentialError::Conflict(code) => (StatusCode::CONFLICT, code),
        CredentialError::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "credential_service_unavailable",
        ),
        CredentialError::SecretAlreadyIssued {
            service_id,
            credential_id,
        } => {
            let body = json!({
                "error": "secret_already_issued", "service_id": service_id, "credential_id": credential_id
            });
            return (StatusCode::CONFLICT, Json(body)).into_response();
        }
    };
    error(status, code)
}

async fn list(
    State(s): State<Admin>,
    ctx: Context,
    headers: HeaderMap,
    page: Result<Query<Page>, QueryRejection>,
) -> Response {
    let (ctx, tenant) = match target(s.mode, ctx, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let Query(page) = match page {
        Ok(p) => p,
        Err(_) => return failed(CredentialError::InvalidRequest),
    };
    let limit = page.limit.unwrap_or(50);
    match call(move || s.credentials.list(ctx, tenant, page.cursor, limit)).await {
        Ok(page) => {
            let items = page.items.into_iter().map(service_json).collect::<Vec<_>>();
            Json(json!({"items":items,"has_more":page.next_cursor.is_some(),"next_cursor":page.next_cursor})).into_response()
        }
        Err(reason) => failed(reason),
    }
}
async fn details(
    State(s): State<Admin>,
    ctx: Context,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (ctx, tenant) = match target(s.mode, ctx, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match call(move || s.credentials.get(ctx, tenant, id)).await {
        Ok(service) => Json(service_json(service)).into_response(),
        Err(e) => failed(e),
    }
}

async fn change(
    s: Admin,
    ctx: Context,
    headers: HeaderMap,
    request_id: String,
    op: CredentialMutation,
) -> Response {
    let (ctx, tenant) = match target(s.mode, ctx, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match call(move || s.credentials.mutate(ctx, tenant, request_id, op)).await {
        Ok(result) => {
            let service = service_json(result.service);
            if let Some(c) = result.issued {
                let mut body = json!({"service_id":service["service_id"],"service":service,"credential_id":c.credential_id,
                    "credential_secret":c.credential_secret.into_exposed(),"expires_at_unix_secs":c.expires_at_unix_secs});
                if let (Some(old), Some(until)) = (c.old_credential_id, c.old_valid_until_unix_secs)
                {
                    body["old_credential_id"] = json!(old);
                    body["old_valid_until_unix_secs"] = json!(until);
                }
                (StatusCode::CREATED, Json(body)).into_response()
            } else {
                Json(service).into_response()
            }
        }
        Err(e) => failed(e),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UsageWindow {
    from: Option<u64>,
    to: Option<u64>,
}

async fn credential_usage(
    State(s): State<Admin>,
    ctx: Context,
    headers: HeaderMap,
    Path((id, kid)): Path<(String, String)>,
    usage: Option<Extension<IntegrationUsageReader>>,
    oauth: Option<Extension<crate::integration_oauth::IntegrationOAuthAdmin>>,
    window: Result<Query<UsageWindow>, QueryRejection>,
) -> Response {
    let (ctx, tenant) = match target(s.mode, ctx, &headers) {
        Ok(target) => target,
        Err(e) => return e,
    };
    let Some(Extension(usage)) = usage else {
        return failed(CredentialError::NotFound);
    };
    let Ok(Query(window)) = window else {
        return failed(CredentialError::InvalidRequest);
    };
    let current = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let hour = current - current % 3600;
    let to = window.to.unwrap_or(hour);
    let from = window.from.unwrap_or(to.saturating_sub(86400));
    if to > hour
        || from >= to
        || from % 3600 != 0
        || to % 3600 != 0
        || to - from > 30 * 86400
        || from < hour.saturating_sub(30 * 86400)
    {
        return failed(CredentialError::InvalidRequest);
    }
    match call(move || {
        let service = s.credentials.get(ctx.clone(), tenant.clone(), id)?;
        if !service.credentials.iter().any(|credential| credential.credential_id == kid) {
            let Some(Extension(oauth)) = oauth else { return Err(CredentialError::NotFound); };
            if !oauth.0.materials(ctx,tenant,service.identity.service_id.clone())?.iter()
                .any(|material| material.material_id == kid) {
                return Err(CredentialError::NotFound);
            }
        }
        let result = usage.0.read(&service.identity.service_id,&kid,from,to)?;
        Ok::<_, CredentialError>(json!({
            "credential_id":kid,"last_authenticated_at":result.last_authenticated_at,
            "last_success_at":result.last_success_at,"observed_through":null,"completeness":"unknown",
            "buckets":result.buckets.into_iter().map(|bucket|json!({"hour":bucket.hour,"mode":bucket.mode,
                "endpoint":bucket.endpoint,"outcome":bucket.outcome,"count":bucket.count})).collect::<Vec<_>>(),
        }))
    }).await {
        Ok(result) => Json(result).into_response(),
        Err(e) => failed(e),
    }
}

async fn preview_binding(
    State(s): State<Admin>,
    ctx: Context,
    headers: HeaderMap,
    query: Result<Query<Binding>, QueryRejection>,
) -> Response {
    let (ctx, tenant) = match target(s.mode, ctx, &headers) {
        Ok(target) => target,
        Err(e) => return e,
    };
    let Ok(Query(query)) = query else {
        return failed(CredentialError::InvalidRequest);
    };
    match call(move || {
        let allowed = s.credentials.binding_businesses(ctx, &tenant)?;
        match (query.business_id, query.token_profile) {
            (Some(business), Some(profile)) if query.cursor.is_none() && query.limit.is_none() => {
                if allowed.as_ref().is_some_and(|items| !items.contains(&business)) { return Err(CredentialError::NotFound); }
                let binding = s.profiles.registration_binding(&tenant, &business, &profile, true)
                    .map_err(|_| CredentialError::NotFound)?;
                Ok(binding_json(binding))
            }
            (None, None) => {
                let cursor = query.cursor.as_deref().map(|value| {
                    let (position, target) = value.split_once(':').ok_or(CredentialError::InvalidRequest)?;
                    if target != tenant { return Err(CredentialError::InvalidRequest); }
                    position.parse::<usize>().map_err(|_| CredentialError::InvalidRequest)
                }).transpose()?;
                let (items, next) = s.profiles.registration_page(&tenant, allowed.as_deref(), cursor, query.limit.unwrap_or(50))?;
                Ok(json!({"items":items.into_iter().map(binding_json).collect::<Vec<_>>(),
                    "next_cursor":next.map(|position| format!("{position}:{tenant}")), "has_more":next.is_some(),
                    "grants_enabled":s.grants_enabled}))
            }
            _ => Err(CredentialError::InvalidRequest),
        }
    }).await {
        Ok(value) => Json(value).into_response(),
        Err(e) => failed(e),
    }
}

async fn register(
    State(s): State<Admin>,
    ctx: Context,
    headers: HeaderMap,
    body: Payload<Register>,
) -> Response {
    let Json(b) = match body {
        Ok(b) => b,
        Err(e) => return json_error(e),
    };
    let custom = b.bindings.iter().any(|binding| binding.scopes.is_some());
    if custom
        && (!s.grants_enabled
            || b.read_user_info.is_some()
            || b.bindings.iter().any(|v| v.scopes.is_none()))
    {
        return failed(CredentialError::InvalidRequest);
    }
    let (context, tenant) = match target(s.mode, ctx.clone(), &headers) {
        Ok(value) => value,
        Err(e) => return e,
    };
    let bindings = match call({
        let profiles = s.profiles.clone();
        let credentials = s.credentials.clone();
        move || {
            credentials.authorize_binding_preview(context, &tenant)?;
            let mut grants = Vec::new();
            let bindings = b
                .bindings
                .into_iter()
                .map(|v| {
                    let binding = profiles
                        .registration_binding(
                            &tenant,
                            &v.business_id,
                            &v.token_profile,
                            v.expected.is_some(),
                        )
                        .map_err(|e| match e {
                            embedded_idp_core::access::AccessError::Forbidden => {
                                CredentialError::Forbidden
                            }
                            _ => CredentialError::InvalidRequest,
                        })?;
                    if v.expected.is_some_and(|e| {
                        e.client_id != binding.client_id
                            || e.issuer != binding.issuer
                            || e.audience != binding.audience
                    }) {
                        return Err(CredentialError::Conflict("binding_changed"));
                    }
                    if let Some(scopes) = v.scopes {
                        grants.push(
                            GrantInput {
                                business_id: binding.business_id.clone(),
                                token_profile: binding.token_profile.clone(),
                                scopes,
                            }
                            .into_grant()?,
                        );
                    }
                    Ok(binding)
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok::<_, CredentialError>((
                bindings,
                custom.then_some(grants),
                b.request_id,
                b.name,
                b.read_user_info.unwrap_or(false),
                b.ttl_seconds,
            ))
        }
    })
    .await
    {
        Ok(v) => v,
        Err(e) => return failed(e),
    };
    let (bindings, grants, request_id, name, read_user_info, ttl_seconds) = bindings;
    change(
        s,
        ctx,
        headers,
        request_id,
        CredentialMutation::Register {
            grants,
            read_user_info,
            name,
            bindings,
            ttl_seconds,
        },
    )
    .await
}
async fn issue(
    State(s): State<Admin>,
    ctx: Context,
    headers: HeaderMap,
    Path(service_id): Path<String>,
    body: Payload<Issue>,
) -> Response {
    let Json(b) = match body {
        Ok(b) => b,
        Err(e) => return json_error(e),
    };
    change(
        s,
        ctx,
        headers,
        b.request_id,
        CredentialMutation::Issue {
            service_id,
            ttl_seconds: b.ttl_seconds,
        },
    )
    .await
}
async fn rotate(
    State(s): State<Admin>,
    ctx: Context,
    headers: HeaderMap,
    Path((service_id, credential_id)): Path<(String, String)>,
    body: Payload<Rotate>,
) -> Response {
    let Json(b) = match body {
        Ok(b) => b,
        Err(e) => return json_error(e),
    };
    change(
        s,
        ctx,
        headers,
        b.request_id,
        CredentialMutation::Rotate {
            service_id,
            credential_id,
            ttl_seconds: b.ttl_seconds,
            overlap_seconds: b.overlap_seconds,
        },
    )
    .await
}
async fn revoke(
    State(s): State<Admin>,
    ctx: Context,
    headers: HeaderMap,
    Path((service_id, credential_id)): Path<(String, String)>,
    body: Payload<RequestId>,
) -> Response {
    let Json(b) = match body {
        Ok(b) => b,
        Err(e) => return json_error(e),
    };
    change(
        s,
        ctx,
        headers,
        b.request_id,
        CredentialMutation::Revoke {
            service_id,
            credential_id,
        },
    )
    .await
}
async fn disable(
    State(s): State<Admin>,
    ctx: Context,
    headers: HeaderMap,
    Path(service_id): Path<String>,
    body: Payload<RequestId>,
) -> Response {
    let Json(b) = match body {
        Ok(b) => b,
        Err(e) => return json_error(e),
    };
    change(
        s,
        ctx,
        headers,
        b.request_id,
        CredentialMutation::Disable { service_id },
    )
    .await
}
