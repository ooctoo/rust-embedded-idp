use crate::{
    brand_logo::normalize_brand_logo,
    tenant_admin::{error, platform_context, target},
    tenant_auth::{call, no_store},
};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Extension, Json, Router,
};
use embedded_idp_core::access::*;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{str::FromStr, sync::Arc};
use uuid::Uuid;

type Service = Arc<dyn TenantBrandingService>;
type Context = Option<Extension<AccessAdminContext>>;

#[derive(Clone, Copy)]
enum TargetKind {
    SelfTenant,
    PlatformPath,
}

pub fn tenant_branding_router(mode: TenancyMode, service: Service) -> Router {
    if mode != TenancyMode::Enabled {
        return Router::new();
    }
    let self_routes = Router::new()
        .route("/admin/tenant-branding/self", get(read).put(write_draft))
        .route("/admin/tenant-branding/self/publish", post(publish))
        .route("/admin/tenant-branding/self/rollback", post(rollback))
        .route("/admin/tenant-branding/self/logo", put(upload))
        .route(
            "/admin/tenant-branding/self/logo-preview/:asset",
            get(preview),
        )
        .with_state(service.clone())
        .layer(Extension(TargetKind::SelfTenant));
    let platform_routes = Router::new()
        .route(
            "/admin/tenants/:tenant/branding",
            get(read).put(write_draft),
        )
        .route("/admin/tenants/:tenant/branding/publish", post(publish))
        .route("/admin/tenants/:tenant/branding/rollback", post(rollback))
        .route("/admin/tenants/:tenant/branding/logo", put(upload))
        .route(
            "/admin/tenants/:tenant/branding/logo-preview/:asset",
            get(preview),
        )
        .with_state(service.clone())
        .layer(Extension(TargetKind::PlatformPath));
    Router::new()
        .merge(self_routes)
        .merge(platform_routes)
        .layer(DefaultBodyLimit::max(262_144))
        .layer(middleware::from_fn(no_store))
}

pub fn public_branding_assets_router(service: Service) -> Router {
    Router::new().route(
        "/branding/assets/:asset",
        get(public_logo).with_state(service),
    )
}

fn context_and_target(
    ctx: Context,
    headers: &HeaderMap,
    path: Option<String>,
) -> Result<(AccessAdminContext, String), Response> {
    match path {
        None => target(TenancyMode::Enabled, ctx, headers),
        Some(tenant) => {
            let ctx = platform_context(ctx, headers)?;
            if ctx.actor.tenant_id != "0" {
                return Err(error(AccessError::Forbidden));
            }
            Ok((ctx, tenant))
        }
    }
}

fn target_path(kind: TargetKind, tenant: Option<String>) -> Result<Option<String>, Response> {
    match kind {
        TargetKind::SelfTenant => Ok(None),
        TargetKind::PlatformPath => tenant
            .map(Some)
            .ok_or_else(|| error(AccessError::InvalidInput("tenant_id"))),
    }
}

fn version(headers: &HeaderMap) -> Result<u64, Response> {
    let mut values = headers.get_all(header::IF_MATCH).iter();
    let raw = values
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| error(AccessError::InvalidInput("if_match")))?;
    if values.next().is_some() {
        return Err(error(AccessError::InvalidInput("if_match")));
    }
    raw.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| error(AccessError::InvalidInput("if_match")))
}
fn request_id(headers: &HeaderMap) -> Result<Uuid, Response> {
    let mut values = headers.get_all("idempotency-key").iter();
    let value = values
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| error(AccessError::InvalidInput("request_id")))?;
    if values.next().is_some() {
        return Err(error(AccessError::InvalidInput("request_id")));
    }
    Uuid::from_str(value).map_err(|_| error(AccessError::InvalidInput("request_id")))
}
fn fields_json(f: TenantBrandingFields) -> Value {
    json!({"display_name":f.display_name,"tagline":f.tagline,"locale":f.locale,"primary_color":f.primary_color,"logo_asset_id":f.logo_asset_id})
}
fn published_json(p: Option<PublishedTenantBranding>) -> Value {
    p.map(|p|json!({"version":p.version,"display_name":p.fields.display_name,"tagline":p.fields.tagline,"locale":p.fields.locale,"primary_color":p.fields.primary_color,"logo_asset_id":p.fields.logo_asset_id,"asset_id":p.asset_id})).unwrap_or(Value::Null)
}
fn snapshot_json(s: TenantBrandingSnapshot) -> Value {
    json!({"tenant_id":s.tenant_id,"version":s.version,"draft":fields_json(s.draft),"published":published_json(s.published),"previous_published":published_json(s.previous_published)})
}
fn receipt_json(r: TenantBrandingReceipt) -> Value {
    let mut value = snapshot_json(r.snapshot);
    value
        .as_object_mut()
        .expect("snapshot object")
        .insert("audit_id".into(), json!(r.audit_id));
    value
}
fn path_target(
    kind: TargetKind,
    params: Option<std::collections::HashMap<String, String>>,
) -> Result<Option<String>, Response> {
    let tenant = params.as_ref().and_then(|p| p.get("tenant")).cloned();
    target_path(kind, tenant)
}

async fn read(
    State(service): State<Service>,
    kind: Extension<TargetKind>,
    ctx: Context,
    headers: HeaderMap,
    params: Option<Path<std::collections::HashMap<String, String>>>,
) -> Response {
    let tenant = match path_target(kind.0, params.map(|Path(p)| p)) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let (ctx, tenant) = match context_and_target(ctx, &headers, tenant) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match call(move || service.snapshot(ctx, tenant)).await {
        Ok(s) => Json(snapshot_json(s)).into_response(),
        Err(e) => error(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    display_name: Option<String>,
    tagline: Option<String>,
    locale: Option<String>,
    primary_color: Option<String>,
    logo_asset_id: Option<Uuid>,
    expected_version: u64,
    request_id: Uuid,
}
async fn write_draft(
    State(service): State<Service>,
    kind: Extension<TargetKind>,
    ctx: Context,
    headers: HeaderMap,
    params: Option<Path<std::collections::HashMap<String, String>>>,
    Json(body): Json<Draft>,
) -> Response {
    let tenant = match path_target(kind.0, params.map(|Path(p)| p)) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let expected = body.expected_version;
    let request = body.request_id;
    let (ctx, tenant) = match context_and_target(ctx, &headers, tenant) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let update = TenantBrandingUpdate {
        expected_version: expected,
        request_id: request,
        fields: TenantBrandingFields {
            display_name: body.display_name,
            tagline: body.tagline,
            locale: body.locale,
            primary_color: body.primary_color,
            logo_asset_id: body.logo_asset_id,
        },
    };
    match call(move || service.save_draft(ctx, tenant, update)).await {
        Ok(r) => Json(receipt_json(r)).into_response(),
        Err(e) => error(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mutation {
    expected_version: u64,
    request_id: Uuid,
}
#[derive(Clone, Copy)]
enum Action {
    Publish,
    Rollback,
}
async fn mutate(
    State(service): State<Service>,
    Extension(action): Extension<Action>,
    kind: Extension<TargetKind>,
    ctx: Context,
    headers: HeaderMap,
    params: Option<Path<std::collections::HashMap<String, String>>>,
    Json(body): Json<Mutation>,
) -> Response {
    let tenant = match path_target(kind.0, params.map(|Path(p)| p)) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let (ctx, tenant) = match context_and_target(ctx, &headers, tenant) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let run = move || match action {
        Action::Publish => service.publish(ctx, tenant, body.expected_version, body.request_id),
        Action::Rollback => service.rollback(ctx, tenant, body.expected_version, body.request_id),
    };
    match call(run).await {
        Ok(r) => Json(receipt_json(r)).into_response(),
        Err(e) => error(e),
    }
}
async fn publish(
    State(service): State<Service>,
    kind: Extension<TargetKind>,
    ctx: Context,
    headers: HeaderMap,
    params: Option<Path<std::collections::HashMap<String, String>>>,
    Json(body): Json<Mutation>,
) -> Response {
    mutate(
        State(service),
        Extension(Action::Publish),
        kind,
        ctx,
        headers,
        params,
        Json(body),
    )
    .await
}
async fn rollback(
    State(service): State<Service>,
    kind: Extension<TargetKind>,
    ctx: Context,
    headers: HeaderMap,
    params: Option<Path<std::collections::HashMap<String, String>>>,
    Json(body): Json<Mutation>,
) -> Response {
    mutate(
        State(service),
        Extension(Action::Rollback),
        kind,
        ctx,
        headers,
        params,
        Json(body),
    )
    .await
}

async fn upload(
    State(service): State<Service>,
    kind: Extension<TargetKind>,
    ctx: Context,
    headers: HeaderMap,
    params: Option<Path<std::collections::HashMap<String, String>>>,
    body: Bytes,
) -> Response {
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_none_or(|v| v.split(';').next().map(str::trim) != Some("image/png"))
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let tenant = match path_target(kind.0, params.map(|Path(p)| p)) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let expected = match version(&headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let request = match request_id(&headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (ctx, tenant) = match context_and_target(ctx, &headers, tenant) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let bytes = body.to_vec();
    let png = match call(move || {
        normalize_brand_logo(&bytes).map_err(|_| AccessError::InvalidInput("branding_logo"))
    })
    .await
    {
        Ok(png) => png,
        Err(e) => return error(e),
    };
    match call(move || service.upload_logo(ctx, tenant, expected, request, png)).await {
        Ok(id) => Json(json!({"logo_asset_id":id})).into_response(),
        Err(e) => error(e),
    }
}
async fn preview(
    State(service): State<Service>,
    kind: Extension<TargetKind>,
    ctx: Context,
    headers: HeaderMap,
    params: Option<Path<std::collections::HashMap<String, String>>>,
) -> Response {
    let params = params.map(|Path(p)| p);
    let tenant = match path_target(kind.0, params.clone()) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let Some(raw_asset) = params.and_then(|p| p.get("asset").cloned()) else {
        return error(AccessError::InvalidInput("asset_id"));
    };
    let asset = match Uuid::parse_str(&raw_asset) {
        Ok(id) => id,
        Err(_) => return error(AccessError::NotFound("branding_logo")),
    };
    let (ctx, tenant) = match context_and_target(ctx, &headers, tenant) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match call(move || service.preview_logo(ctx, tenant, asset)).await {
        Ok(bytes) => image_response(bytes),
        Err(e) => error(e),
    }
}
async fn public_logo(
    State(service): State<Service>,
    Path(params): Path<std::collections::HashMap<String, String>>,
) -> Response {
    let Some(raw_asset) = params.get("asset") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let asset = match Uuid::parse_str(raw_asset) {
        Ok(id) => id,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    match call(move || service.public_logo(asset)).await {
        Ok(bytes) => image_response(bytes),
        Err(AccessError::NotFound(_)) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => error(e),
    }
}
fn image_response(bytes: Vec<u8>) -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response()
}
