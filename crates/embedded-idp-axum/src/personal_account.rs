use std::sync::Arc;

use axum::{
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use embedded_idp_core::{
    access::{
        AccessCursor, AccessListScope, AccessPageRequest, PersonalAccount, PersonalAccountError,
        PersonalAccountService, PersonalRegistrationCommand, PersonalTenantSummary,
    },
    SecretString,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

const COOKIE_TTL_SECS: u64 = 28_800;

#[derive(Clone)]
pub struct PersonalCookieConfig {
    pub cookie_name: String,
    pub allowed_origin: String,
    pub secure: bool,
}

#[derive(Clone)]
struct StateData {
    service: Arc<dyn PersonalAccountService>,
    config: PersonalCookieConfig,
}

/// Account-only authentication. The opaque session is delivered only in the
/// configured HttpOnly cookie and is never returned in a response body.
pub fn personal_account_router(
    service: Arc<dyn PersonalAccountService>,
    config: PersonalCookieConfig,
) -> Router {
    let state = StateData { service, config };
    Router::new()
        .route("/auth/personal/registrations", post(register))
        .route("/auth/personal/registrations/verify", post(verify))
        .route("/auth/personal/registrations/resend", post(resend))
        .route("/auth/personal/login", post(login))
        .route("/auth/personal/logout", post(logout))
        .route("/auth/personal/me", get(me))
        .route("/auth/personal/tenants", get(tenants))
        .with_state(state.clone())
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn_with_state(
            state.config,
            protect_personal_routes,
        ))
        .layer(middleware::from_fn(crate::tenant_auth::no_store))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterRequest {
    email: String,
    password: String,
    display_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyRequest {
    email: String,
    challenge_id: String,
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResendRequest {
    email: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct TenantPageQuery {
    limit: Option<u32>,
    cursor: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PersonalTenantCursor {
    version: u8,
    account_id: String,
    after_tenant_id: String,
}

async fn register(
    State(state): State<StateData>,
    Json(request): Json<RegisterRequest>,
) -> Response {
    let service = state.service.clone();
    let result = tokio::task::spawn_blocking(move || {
        service.register(PersonalRegistrationCommand {
            email: request.email,
            password: SecretString::new(request.password),
            display_name: request.display_name,
        })
    })
    .await;
    match result {
        Ok(Ok(())) => accepted(),
        Ok(Err(error)) => map_error(error),
        Err(_) => unavailable(),
    }
}

async fn verify(State(state): State<StateData>, Json(request): Json<VerifyRequest>) -> Response {
    let challenge = match uuid::Uuid::parse_str(&request.challenge_id) {
        Ok(id) if id.to_string() == request.challenge_id => id,
        _ => return invalid_request(),
    };
    let service = state.service.clone();
    let result = tokio::task::spawn_blocking(move || {
        service.verify_email(&request.email, challenge, &request.code)
    })
    .await;
    match result {
        Ok(Ok(_)) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(error)) => map_error(error),
        Err(_) => unavailable(),
    }
}

async fn resend(State(state): State<StateData>, Json(request): Json<ResendRequest>) -> Response {
    let service = state.service.clone();
    match tokio::task::spawn_blocking(move || service.resend_verification(&request.email)).await {
        Ok(Ok(())) => accepted(),
        Ok(Err(error)) => map_error(error),
        Err(_) => unavailable(),
    }
}

async fn login(State(state): State<StateData>, Json(request): Json<LoginRequest>) -> Response {
    let service = state.service.clone();
    match tokio::task::spawn_blocking(move || {
        service.login(&request.email, SecretString::new(request.password))
    })
    .await
    {
        Ok(Ok(cookie)) => {
            let mut response = Json(json!({"status":"authenticated"})).into_response();
            let value = cookie_header(&state.config, cookie.expose_secret(), COOKIE_TTL_SECS);
            match value {
                Ok(value) => {
                    response.headers_mut().insert(header::SET_COOKIE, value);
                    response
                }
                Err(_) => unavailable(),
            }
        }
        Ok(Err(error)) => map_error(error),
        Err(_) => unavailable(),
    }
}

async fn logout(State(state): State<StateData>, headers: HeaderMap) -> Response {
    let cookie = read_cookie(&headers, &state.config.cookie_name);
    if let Some(cookie) = cookie {
        let service = state.service.clone();
        match tokio::task::spawn_blocking(move || service.logout(&SecretString::new(cookie))).await
        {
            Ok(Ok(())) | Ok(Err(PersonalAccountError::InvalidSession)) => {}
            Ok(Err(error)) => return map_error(error),
            Err(_) => return unavailable(),
        }
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Ok(value) = cookie_header(&state.config, "", 0) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

async fn me(State(state): State<StateData>, headers: HeaderMap) -> Response {
    let Some(cookie) = read_cookie(&headers, &state.config.cookie_name) else {
        return unauthorized();
    };
    let service = state.service.clone();
    match tokio::task::spawn_blocking(move || service.authenticate(&SecretString::new(cookie)))
        .await
    {
        Ok(Ok((_, account))) => Json(account_response(account)).into_response(),
        Ok(Err(error)) => map_error(error),
        Err(_) => unavailable(),
    }
}

async fn tenants(
    State(state): State<StateData>,
    headers: HeaderMap,
    Query(query): Query<TenantPageQuery>,
) -> Response {
    let Some(cookie) = read_cookie(&headers, &state.config.cookie_name) else {
        return unauthorized();
    };
    let service = state.service.clone();
    let actor =
        match tokio::task::spawn_blocking(move || service.authenticate(&SecretString::new(cookie)))
            .await
        {
            Ok(Ok((actor, _))) => actor,
            Ok(Err(error)) => return map_error(error),
            Err(_) => return unavailable(),
        };
    let limit = query.limit.unwrap_or(50);
    let cursor = match query.cursor {
        Some(raw) => {
            let bytes = match Base64UrlUnpadded::decode_vec(&raw) {
                Ok(v) => v,
                Err(_) => return invalid_request(),
            };
            let cursor: PersonalTenantCursor = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(_) => return invalid_request(),
            };
            if cursor.version != 1 || cursor.account_id != actor.account_id {
                return invalid_request();
            }
            Some(AccessCursor {
                version: 1,
                scope: AccessListScope::SubjectTenants {
                    subject_id: actor.account_id.clone(),
                },
                after: vec![cursor.after_tenant_id],
                sort_order: None,
            })
        }
        None => None,
    };
    let page = AccessPageRequest {
        limit,
        cursor,
        sort_order: None,
    };
    let service = state.service.clone();
    match tokio::task::spawn_blocking(move || service.list_tenants(&actor, page)).await {
        Ok(Ok(tenants)) => tenant_page_response(tenants, limit),
        Ok(Err(error)) => map_error(error),
        Err(_) => unavailable(),
    }
}

fn tenant_page_response(rows: Vec<PersonalTenantSummary>, limit: u32) -> Response {
    let has_more = rows.len() > limit as usize;
    let rows = rows.into_iter().take(limit as usize).collect::<Vec<_>>();
    let next_cursor = if has_more {
        rows.last()
            .and_then(|row| {
                serde_json::to_vec(&PersonalTenantCursor {
                    version: 1,
                    account_id: row.subject_tenant.membership.subject_id.clone(),
                    after_tenant_id: row.subject_tenant.tenant.id.clone(),
                })
                .ok()
            })
            .map(|bytes| Base64UrlUnpadded::encode_string(&bytes))
    } else {
        None
    };
    Json(json!({
        "tenants": rows.into_iter().map(|row| json!({
            "tenant_id": row.subject_tenant.tenant.id,
            "name": row.subject_tenant.tenant.name,
            "membership_status": "active",
            "can_set_username": row.can_set_username,
            "can_leave": row.can_leave
        })).collect::<Vec<_>>(),
        "next_cursor": next_cursor,
        "has_more": has_more,
    }))
    .into_response()
}

fn account_response(account: PersonalAccount) -> serde_json::Value {
    json!({"account_id":account.account_id,"email":account.email,"display_name":account.display_name,"email_verified":account.email_verified})
}

pub(crate) async fn protect_personal_routes(
    State(config): State<PersonalCookieConfig>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method();
    if method == axum::http::Method::GET || method == axum::http::Method::HEAD {
        return next.run(request).await;
    }
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok());
    if origin != Some(config.allowed_origin.as_str())
        || request
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == "cross-site")
    {
        return invalid_request();
    }
    next.run(request).await
}

pub(crate) fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(key, value)| (key == name && !value.is_empty()).then(|| value.to_owned()))
}

fn cookie_header(
    config: &PersonalCookieConfig,
    value: &str,
    max_age: u64,
) -> Result<HeaderValue, ()> {
    if config.cookie_name.is_empty()
        || config
            .cookie_name
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && b != b'-' && b != b'_')
    {
        return Err(());
    }
    let secure = if config.secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{}={}; Path=/auth/personal; Max-Age={}; HttpOnly; SameSite=Lax{}",
        config.cookie_name, value, max_age, secure
    ))
    .map_err(|_| ())
}

fn accepted() -> Response {
    (StatusCode::ACCEPTED, Json(json!({"status":"accepted"}))).into_response()
}
fn invalid_request() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"error":"invalid_request"})),
    )
        .into_response()
}
fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error":"invalid_session"})),
    )
        .into_response()
}
fn unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"error":"personal_service_unavailable"})),
    )
        .into_response()
}

pub(crate) fn map_error(error: PersonalAccountError) -> Response {
    match error {
        PersonalAccountError::InvalidRequest => invalid_request(),
        PersonalAccountError::VerificationRequired => (
            StatusCode::ACCEPTED,
            Json(json!({"status":"verification_required"})),
        )
            .into_response(),
        PersonalAccountError::InvalidCredentials
        | PersonalAccountError::InvalidSession
        | PersonalAccountError::VerificationInvalid => unauthorized(),
        PersonalAccountError::Unavailable => unavailable(),
    }
}
