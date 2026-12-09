use crate::{
    personal_account::{map_error, protect_personal_routes, read_cookie, PersonalCookieConfig},
    tenant_admin::error,
    tenant_auth::no_store,
};
use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{post, put},
    Json, Router,
};
use embedded_idp_core::{access::*, SecretString};
use serde::Deserialize;
use serde_json::json;
use std::{sync::Arc, time::UNIX_EPOCH};
use uuid::Uuid;

#[derive(Clone)]
struct Services {
    account: Arc<dyn PersonalAccountService>,
    tenants: Arc<dyn PersonalTenantOnboardingService>,
    join: Arc<dyn TenantJoinService>,
    cookie_name: String,
}

pub fn personal_tenant_router(
    account: Arc<dyn PersonalAccountService>,
    tenants: Arc<dyn PersonalTenantOnboardingService>,
    join: Arc<dyn TenantJoinService>,
    config: PersonalCookieConfig,
) -> Router {
    Router::new()
        .route("/auth/personal/tenants", post(create))
        .route("/auth/personal/tenants/:id/leave", post(leave))
        .route("/auth/personal/tenant-membership/leave", post(leave_by_id))
        .route("/auth/personal/tenants/:id/username", put(set_username))
        .route(
            "/auth/personal/tenant-membership/username",
            put(set_username_by_id),
        )
        .route("/auth/personal/tenant-join/preview", post(preview))
        .route(
            "/auth/personal/tenant-join/intents/:id/challenge",
            post(challenge),
        )
        .route(
            "/auth/personal/tenant-join/intents/:id/challenge/verify",
            post(verify),
        )
        .route(
            "/auth/personal/tenant-join/intents/:id/confirm",
            post(confirm),
        )
        .with_state(Services {
            account,
            tenants,
            join,
            cookie_name: config.cookie_name.clone(),
        })
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn_with_state(
            config,
            protect_personal_routes,
        ))
        .layer(middleware::from_fn(no_store))
}

async fn authenticated(
    services: Services,
    headers: HeaderMap,
    operation: impl FnOnce(PersonalActor, Services) -> Response + Send + 'static,
) -> Response {
    let Some(cookie) = read_cookie(&headers, &services.cookie_name) else {
        return map_error(PersonalAccountError::InvalidSession);
    };
    tokio::task::spawn_blocking(move || {
        match services.account.authenticate(&SecretString::new(cookie)) {
            Ok((actor, _)) => operation(actor, services),
            Err(e) => map_error(e),
        }
    })
    .await
    .unwrap_or_else(|_| map_error(PersonalAccountError::Unavailable))
}

pub(crate) fn join_error(e: JoinError) -> Response {
    let (status, code) = match e {
        JoinError::Unauthorized => (StatusCode::UNAUTHORIZED, "invalid_session"),
        JoinError::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
        JoinError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
        JoinError::Invalid(code) => (StatusCode::BAD_REQUEST, code),
        JoinError::Conflict(code) => (StatusCode::CONFLICT, code),
        JoinError::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
        JoinError::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "service_unavailable"),
    };
    (status, Json(json!({"error":code}))).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
    request_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preview {
    link: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestId {
    request_id: Uuid,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verify {
    code: String,
    request_id: Uuid,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    username: Option<String>,
    request_id: Uuid,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Leave {
    tenant_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Alias {
    username: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopedAlias {
    tenant_id: String,
    username: String,
}

async fn create(
    State(s): State<Services>,
    headers: HeaderMap,
    Json(body): Json<Create>,
) -> Response {
    authenticated(s, headers, move |actor, s| {
        match s.tenants.create_tenant(&actor, body.name, body.request_id) {
            Ok(result) => (
                StatusCode::CREATED,
                Json(json!({"tenant_id":result.tenant.tenant.id,
            "membership":"active","governance_role":"owner","version":result.governance.version})),
            )
                .into_response(),
            Err(AccessError::Store(embedded_idp_core::StoreError::Conflict(
                "personal.session_invalid",
            ))) => StatusCode::UNAUTHORIZED.into_response(),
            Err(AccessError::Conflict("personal_tenant_creation_quota")) => {
                join_error(JoinError::RateLimited)
            }
            Err(e) => error(e),
        }
    })
    .await
}

// Browsers normalize dot-only URL segments, which are valid legacy tenant IDs.
async fn leave_by_id(
    state: State<Services>,
    headers: HeaderMap,
    Json(body): Json<Leave>,
) -> Response {
    leave(state, headers, Path(body.tenant_id)).await
}

async fn set_username(
    State(s): State<Services>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Alias>,
) -> Response {
    authenticated(s, headers, move |actor, s| {
        match s.join.set_username(actor, id, body.username) {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(e) => join_error(e),
        }
    })
    .await
}

async fn set_username_by_id(
    state: State<Services>,
    headers: HeaderMap,
    Json(body): Json<ScopedAlias>,
) -> Response {
    set_username(
        state,
        headers,
        Path(body.tenant_id),
        Json(Alias {
            username: body.username,
        }),
    )
    .await
}

async fn leave(State(s): State<Services>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    authenticated(s, headers, move |actor, s| {
        match s.tenants.leave_tenant(&actor, id) {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(e) => error(e),
        }
    })
    .await
}

pub(crate) fn username_mode(mode: UsernameMode) -> &'static str {
    match mode {
        UsernameMode::Off => "off",
        UsernameMode::Optional => "optional",
        UsernameMode::Required => "required",
    }
}
pub(crate) fn email_proof(mode: JoinEmailProof) -> &'static str {
    match mode {
        JoinEmailProof::VerifiedAccount => "verified_account",
        JoinEmailProof::FreshChallenge => "fresh_challenge",
    }
}

async fn preview(
    State(s): State<Services>,
    headers: HeaderMap,
    Json(body): Json<Preview>,
) -> Response {
    authenticated(s, headers, move |actor, s| match s.join.preview(actor, SecretString::new(body.link)) {
        Ok(p) => Json(json!({"intent_id":p.intent_id,"expires_at":p.expires_at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
            "policy_version":p.policy_version,"required_fields":if p.username_mode==UsernameMode::Required {vec!["username"]} else {vec![]},
            "username_mode":username_mode(p.username_mode),"email_proof":email_proof(p.email_proof),"tenant_display_name":p.tenant_display_name})).into_response(),
        Err(e) => join_error(e),
    }).await
}
async fn challenge(
    State(s): State<Services>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<RequestId>,
) -> Response {
    authenticated(s, headers, move |actor, s| {
        match s.join.start_challenge(actor, id, body.request_id) {
            Ok(()) => (StatusCode::ACCEPTED, Json(json!({"status":"accepted"}))).into_response(),
            Err(e) => join_error(e),
        }
    })
    .await
}
async fn verify(
    State(s): State<Services>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<Verify>,
) -> Response {
    authenticated(s, headers, move |actor, s| {
        match s
            .join
            .verify_challenge(actor, id, body.request_id, SecretString::new(body.code))
        {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(e) => join_error(e),
        }
    })
    .await
}
async fn confirm(
    State(s): State<Services>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<Confirm>,
) -> Response {
    authenticated(s, headers, move |actor, s| {
        match s.join.confirm(actor, id, body.request_id, body.username) {
            Ok(result) => (
                if result.created {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                },
                Json(json!({"tenant_id":result.tenant_id,"membership":"active"})),
            )
                .into_response(),
            Err(e) => join_error(e),
        }
    })
    .await
}
