//! Server-to-server resource decisions. The Authorization header belongs to
//! the product; the independently authenticated subject token is in the body.
use crate::{http_support::bearer_token, tenant_auth::no_store};
use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode, Uri},
    middleware,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use embedded_idp_core::access::integration_credentials::CredentialUsageEvent;
use embedded_idp_core::access::integration_oauth::VerifiedMutualTlsPeer;
use embedded_idp_core::{access::*, IdGenerator, SecretString, UuidV7IdGenerator};
use serde::Deserialize;
use serde_json::json;
use std::{
    io::Write,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
pub type CredentialUsageSink = tokio::sync::mpsc::Sender<CredentialUsageEvent>;

#[derive(Clone)]
struct ApplicationOAuthEnabled;

pub fn integration_decisions_router(service: Arc<CoreIntegrationDecisions>) -> Router {
    let mut routes = Router::new()
        .route("/integration/v1/decisions", post(decide))
        .route("/integration/v1/userinfo", post(user_info));
    if service.user_grants_enabled() {
        routes = routes.route("/integration/v2/userinfo", post(user_info_fields));
    }
    let mut router = routes
        .with_state(service.clone())
        .layer(DefaultBodyLimit::max(128 * 1024))
        .layer(middleware::from_fn(no_store))
        .layer(middleware::from_fn(observe));
    if service.application_oauth_enabled() {
        router = router.layer(axum::Extension(ApplicationOAuthEnabled));
    }
    router
}

#[derive(Clone)]
struct Outcome(&'static str);

#[derive(Clone)]
struct AuditSummary {
    batch_size: usize,
    service_id: Option<String>,
    credential_id: Option<String>,
}

async fn observe(request: axum::extract::Request, next: middleware::Next) -> Response {
    let request_id = UuidV7IdGenerator.next_id("request");
    let marker = bearer_token(request.headers()).is_some_and(|bearer| bearer.starts_with("idpa1."));
    let oauth = request
        .extensions()
        .get::<ApplicationOAuthEnabled>()
        .is_some();
    let missing = request.headers().get(header::AUTHORIZATION).is_none();
    let usage = request.extensions().get::<CredentialUsageSink>().cloned();
    let endpoint = if request.uri().path().ends_with("/decisions") {
        "decisions"
    } else {
        "userinfo"
    };
    let started = Instant::now();
    let mut response = next.run(request).await;
    let outcome = response
        .extensions()
        .get::<Outcome>()
        .map_or("http_error", |c| c.0);
    let challenge = match (oauth, marker, missing, outcome) {
        (true, true, _, "invalid_service_credential") => Some("Bearer error=\"invalid_token\""),
        (true, true, _, "service_scope_denied") => Some("Bearer error=\"insufficient_scope\""),
        (true, _, true, "invalid_service_credential") => Some("Bearer"),
        _ => None,
    };
    if let Some(value) = challenge {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static(value),
        );
    }
    let summary = response.extensions().get::<AuditSummary>();
    // These fields come exclusively from the server. Never log request headers,
    // incoming trace IDs, raw bodies, identities or error text.
    let service = summary.and_then(|s| s.service_id.as_deref()).unwrap_or("-");
    let credential_id = summary
        .and_then(|s| s.credential_id.as_deref())
        .unwrap_or("-");
    if let (Some(sink), Some(service), Some(credential), Ok(observed)) = (
        usage,
        summary.and_then(|s| s.service_id.as_ref()),
        summary.and_then(|s| s.credential_id.as_ref()),
        SystemTime::now().duration_since(UNIX_EPOCH),
    ) {
        if sink
            .try_send(CredentialUsageEvent {
                service_id: service.clone(),
                credential_id: credential.clone(),
                mode: if marker { "oauth" } else { "direct" },
                endpoint,
                outcome,
                successful: response.status().is_success(),
                observed_at: observed.as_secs(),
            })
            .is_err()
        {
            let _ = writeln!(
                std::io::stderr().lock(),
                "integration_usage dropped request_id={request_id}"
            );
        }
    }
    let batch_size = summary.map_or(0, |s| s.batch_size);
    let _ = writeln!(std::io::stderr().lock(), "integration_decision request_id={request_id} service_id={service} credential_id={credential_id} result={outcome} batch_size={batch_size} duration_us={}",started.elapsed().as_micros());
    response.headers_mut().insert(
        "x-request-id",
        request_id.parse().expect("generated UUID header"),
    );
    response
}

pub(super) fn error(status: StatusCode, code: &'static str) -> Response {
    let mut response = (status, Json(json!({"error":code}))).into_response();
    response.extensions_mut().insert(Outcome(code));
    response
}

pub(super) fn json_error(rejection: JsonRejection) -> Response {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        error(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large")
    } else {
        error(StatusCode::BAD_REQUEST, "invalid_request")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    business_id: String,
    token_profile: String,
    subject_token: String,
    checks: Vec<Check>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    resource_type: String,
    action: String,
    resource_id: String,
}

async fn decide(
    State(service): State<Arc<CoreIntegrationDecisions>>,
    uri: Uri,
    headers: HeaderMap,
    peer: Option<axum::Extension<VerifiedMutualTlsPeer>>,
    body: Result<Json<Body>, JsonRejection>,
) -> Response {
    let credential = match service_credential(&uri, &headers) {
        Ok(value) => value,
        Err(reason) => return failure_response(reason),
    };
    let Json(body) = match body {
        Ok(body) => body,
        Err(e) => return json_error(e),
    };
    let request = DecisionRequest {
        business_id: body.business_id,
        token_profile: body.token_profile,
        subject_token: SecretString::new(body.subject_token),
        checks: body
            .checks
            .into_iter()
            .map(|c| IntegrationCheck {
                resource_type: c.resource_type,
                action: c.action,
                resource_id: c.resource_id,
            })
            .collect(),
    };
    let batch_size = request.checks.len();
    let result = tokio::task::spawn_blocking(move || {
        service.decide_with_peer(credential, request, peer.as_ref().map(|value| &value.0))
    })
    .await
    .unwrap_or_else(|_| Err(DecisionError::Unavailable.into()));
    let (service_id, credential_id) = match &result {
        Ok(result) => (
            Some(result.service_id.clone()),
            result.credential_id.clone(),
        ),
        Err(failure) => (failure.service_id.clone(), failure.credential_id.clone()),
    };
    let mut response = match result {
        Ok(result) => {
            let any_allow = result.decisions.contains(&AccessDecision::Allow);
            let any_deny = result.decisions.contains(&AccessDecision::Deny);
            let outcome = match (any_allow, any_deny) {
                (true, true) => "mixed",
                (true, false) => "allow",
                _ => "deny",
            };
            let results = result
                .decisions
                .into_iter()
                .enumerate()
                .map(|(index, decision)| {
                    let decision = match decision {
                        AccessDecision::Allow => "allow",
                        AccessDecision::Deny => "deny",
                    };
                    json!({"index":index, "decision":decision})
                })
                .collect::<Vec<_>>();
            let mut response = Json(json!({"tenant_id":result.tenant_id, "business_id":result.business_id, "results":results})).into_response();
            response.extensions_mut().insert(Outcome(outcome));
            response
        }
        Err(failure) => failure_response(failure.reason),
    };
    response.extensions_mut().insert(AuditSummary {
        service_id,
        credential_id,
        batch_size,
    });
    response
}

fn service_credential(uri: &Uri, headers: &HeaderMap) -> Result<SecretString, DecisionError> {
    if uri.query().is_some()
        || headers.contains_key(header::COOKIE)
        || headers
            .keys()
            .any(|h| h.as_str().starts_with("x-embedded-idp-"))
    {
        return Err(DecisionError::InvalidRequest);
    }
    let Some(bearer) = bearer_token(headers) else {
        return Err(DecisionError::InvalidCredential);
    };
    Ok(SecretString::new(bearer.to_owned()))
}

fn failure_response(reason: DecisionError) -> Response {
    let (status, code) = match reason {
        DecisionError::InvalidRequest => (StatusCode::BAD_REQUEST, "invalid_request"),
        DecisionError::InvalidApplicationToken => {
            (StatusCode::UNAUTHORIZED, "invalid_service_credential")
        }
        DecisionError::InvalidCredential => {
            (StatusCode::UNAUTHORIZED, "invalid_service_credential")
        }
        DecisionError::InsufficientUserScope => (StatusCode::FORBIDDEN, "insufficient_user_scope"),
        DecisionError::ScopeDenied => (StatusCode::FORBIDDEN, "service_scope_denied"),
        DecisionError::InvalidSubject => (StatusCode::UNAUTHORIZED, "invalid_subject_token"),
        DecisionError::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "decision_unavailable"),
    };
    error(status, code)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserInfoBody {
    business_id: String,
    token_profile: String,
    subject_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Field {
    Profile,
    Email,
    Entitlements,
}
impl From<Field> for UserInfoField {
    fn from(field: Field) -> Self {
        match field {
            Field::Profile => Self::Profile,
            Field::Email => Self::Email,
            Field::Entitlements => Self::Entitlements,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserInfoFieldsBody {
    business_id: String,
    token_profile: String,
    subject_token: String,
    fields: Vec<Field>,
}

async fn user_info_fields(
    State(service): State<Arc<CoreIntegrationDecisions>>,
    uri: Uri,
    headers: HeaderMap,
    peer: Option<axum::Extension<VerifiedMutualTlsPeer>>,
    body: Result<Json<UserInfoFieldsBody>, JsonRejection>,
) -> Response {
    let credential = match service_credential(&uri, &headers) {
        Ok(value) => value,
        Err(reason) => return failure_response(reason),
    };
    let Json(body) = match body {
        Ok(body) => body,
        Err(error) => return json_error(error),
    };
    let fields: Vec<_> = body.fields.into_iter().map(UserInfoField::from).collect();
    let request = UserInfoRequest {
        business_id: body.business_id,
        token_profile: body.token_profile,
        subject_token: SecretString::new(body.subject_token),
    };
    let result = tokio::task::spawn_blocking(move || {
        let result = service.user_info_fields_with_peer(
            credential,
            request,
            &fields,
            peer.as_ref().map(|value| &value.0),
        );
        user_info_response(result, &fields)
    })
    .await;
    result.unwrap_or_else(|_| failure_response(DecisionError::Unavailable))
}

async fn user_info(
    State(service): State<Arc<CoreIntegrationDecisions>>,
    uri: Uri,
    headers: HeaderMap,
    peer: Option<axum::Extension<VerifiedMutualTlsPeer>>,
    body: Result<Json<UserInfoBody>, JsonRejection>,
) -> Response {
    let credential = match service_credential(&uri, &headers) {
        Ok(value) => value,
        Err(reason) => return failure_response(reason),
    };
    let Json(body) = match body {
        Ok(body) => body,
        Err(e) => return json_error(e),
    };
    let request = UserInfoRequest {
        business_id: body.business_id,
        token_profile: body.token_profile,
        subject_token: SecretString::new(body.subject_token),
    };
    let result = tokio::task::spawn_blocking(move || {
        service.user_info_with_peer(credential, request, peer.as_ref().map(|value| &value.0))
    })
    .await
    .unwrap_or_else(|_| Err(DecisionError::Unavailable.into()));
    user_info_response(result, &UserInfoField::ALL)
}

fn user_info_response(
    result: Result<IntegrationUserInfoResult, DecisionFailure>,
    fields: &[UserInfoField],
) -> Response {
    let (mut response, service_id, credential_id) = match result {
        Ok(result) => {
            let mut payload = json!({
                "tenant_id": result.tenant_id,
                "business_id": result.business_id,
                "account_id": result.account_id
            });
            if fields.contains(&UserInfoField::Profile) {
                payload["display_name"] = json!(result.profile.display_name);
            }
            if fields.contains(&UserInfoField::Email) {
                payload["email"] = json!(result.profile.email);
            }
            if fields.contains(&UserInfoField::Entitlements) {
                payload["roles"] = json!(result
                    .profile
                    .roles
                    .into_iter()
                    .map(role_grant_json)
                    .collect::<Vec<_>>());
            }
            let mut response = Json(payload).into_response();
            response.extensions_mut().insert(Outcome("userinfo"));
            (response, Some(result.service_id), result.credential_id)
        }
        Err(failure) => (
            failure_response(failure.reason),
            failure.service_id,
            failure.credential_id,
        ),
    };
    response.extensions_mut().insert(AuditSummary {
        service_id,
        credential_id,
        batch_size: 0,
    });
    response
}

fn role_grant_json(role: IntegrationRoleGrant) -> serde_json::Value {
    let (kind, resource_type, resource_id) = match role.scope {
        RoleBindingScope::Business => ("business", None, None),
        RoleBindingScope::Resource {
            resource_type,
            scope: ResourceScope::Type,
        } => ("type", Some(resource_type), None),
        RoleBindingScope::Resource {
            resource_type,
            scope: ResourceScope::Instance(id),
        } => ("instance", Some(resource_type), Some(id)),
    };
    let permissions: Vec<_> = role
        .permissions
        .into_iter()
        .map(|p| json!({"resource_type":p.resource_type,"action":p.action}))
        .collect();
    json!({
        "role_id": role.role_id,
        "key": role.key,
        "name": role.name,
        "scope_kind": kind,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "permissions": permissions
    })
}
