use crate::{
    tenant_admin::{error, platform_context},
    tenant_auth::{call, no_store},
};
use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::HeaderMap,
    middleware,
    response::{IntoResponse, Response},
    routing::get,
    Extension, Json, Router,
};
use embedded_idp_core::{access::*, OidcLoginChannel, OidcLoginProfile};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

type Admin = Arc<dyn OidcLoginProfileAdmin>;
type Context = Option<Extension<AccessAdminContext>>;

pub fn oidc_login_profile_admin_router(admin: Admin) -> Router {
    Router::new()
        .route(
            "/admin/clients/:client_id/login-profile",
            get(platform_detail).put(approve),
        )
        .route(
            "/admin/tenant-governance/self/login-clients/:client_id",
            get(detail).patch(narrow),
        )
        .with_state(admin)
        .layer(DefaultBodyLimit::max(32768))
        .layer(middleware::from_fn(no_store))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileApproval {
    expected_version: u64,
    tenant_id: String,
    login_entry: String,
    issuer: String,
    channel: String,
    application_identity: Option<String>,
    approved_redirect_uris: Vec<String>,
    approved_browser_origins: Vec<String>,
    enabled: bool,
    redirect_uris: Vec<String>,
    browser_origins: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileSettings {
    expected_version: u64,
    enabled: bool,
    redirect_uris: Vec<String>,
    browser_origins: Vec<String>,
}
fn present(p: OidcLoginProfile) -> Value {
    json!({"tenant_id":p.tenant_id,"client_id":p.client_id,"login_entry":p.login_entry,"issuer":p.issuer,
        "channel":p.channel.as_str(),"application_identity":p.application_identity,"version":p.version,
        "approved_redirect_uris":p.approved_redirect_uris,"approved_browser_origins":p.approved_browser_origins,
        "redirect_uris":p.redirect_uris,"browser_origins":p.browser_origins,"enabled":p.enabled})
}
fn respond(result: Result<OidcLoginProfile, AccessError>) -> Response {
    match result {
        Ok(p) => Json(present(p)).into_response(),
        Err(e) => error(e),
    }
}
async fn platform_detail(
    State(service): State<Admin>,
    Path(client): Path<String>,
    ctx: Context,
    headers: HeaderMap,
) -> Response {
    let ctx = match platform_context(ctx, &headers) {
        Ok(ctx) => ctx,
        Err(e) => return e,
    };
    let response_id = client.clone();
    match call(move || service.platform_profile(ctx, client)).await {
        Ok(profile) => {
            Json(json!({"client_id":response_id,"profile":profile.map(present)})).into_response()
        }
        Err(e) => error(e),
    }
}
async fn approve(
    State(service): State<Admin>,
    Path(client_id): Path<String>,
    ctx: Context,
    headers: HeaderMap,
    Json(input): Json<ProfileApproval>,
) -> Response {
    let ctx = match platform_context(ctx, &headers) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let Some(channel) = OidcLoginChannel::parse(&input.channel) else {
        return error(AccessError::InvalidInput("channel"));
    };
    let expected = input.expected_version;
    let p = OidcLoginProfile {
        tenant_id: input.tenant_id,
        client_id,
        login_entry: input.login_entry,
        issuer: input.issuer,
        channel,
        application_identity: input.application_identity,
        approved_redirect_uris: input.approved_redirect_uris,
        approved_browser_origins: input.approved_browser_origins,
        redirect_uris: input.redirect_uris,
        browser_origins: input.browser_origins,
        enabled: input.enabled,
        version: 1,
    };
    respond(call(move || service.approve_profile(ctx, p, expected)).await)
}
fn self_context(ctx: Context, headers: &HeaderMap) -> Result<AccessAdminContext, Response> {
    if headers.contains_key("x-embedded-idp-tenant-id")
        || headers.contains_key("x-embedded-idp-business-id")
    {
        return Err(error(AccessError::InvalidInput("self_scope")));
    }
    platform_context(ctx, headers)
}
async fn detail(
    State(service): State<Admin>,
    Path(client): Path<String>,
    ctx: Context,
    headers: HeaderMap,
) -> Response {
    let ctx = match self_context(ctx, &headers) {
        Ok(c) => c,
        Err(e) => return e,
    };
    respond(call(move || service.tenant_profile(ctx, client)).await)
}
async fn narrow(
    State(service): State<Admin>,
    Path(client): Path<String>,
    ctx: Context,
    headers: HeaderMap,
    Json(input): Json<ProfileSettings>,
) -> Response {
    let ctx = match self_context(ctx, &headers) {
        Ok(c) => c,
        Err(e) => return e,
    };
    respond(
        call(move || {
            service.narrow_profile(
                ctx,
                client,
                DelegatedLoginSettings {
                    expected_version: input.expected_version,
                    enabled: input.enabled,
                    redirect_uris: input.redirect_uris,
                    browser_origins: input.browser_origins,
                },
            )
        })
        .await,
    )
}
