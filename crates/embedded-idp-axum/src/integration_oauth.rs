use crate::{tenant_admin::target, tenant_auth::no_store};
use axum::{
    extract::{rejection::FormRejection, DefaultBodyLimit, Extension, Form, Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64ct::{Base64, Encoding};
use embedded_idp_core::{
    access::{integration_oauth::*, AccessAdminContext, TenancyMode},
    SecretString,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

#[derive(Clone)]
pub struct IntegrationOAuthMetadata {
    pub issuer: String,
    pub token_endpoint: String,
    pub token_path: String,
    pub mtls_token_endpoint: Option<String>,
    pub discovery_path: String,
}

pub fn integration_oauth_router(
    service: Arc<CoreIntegrationOAuth>,
    metadata: IntegrationOAuthMetadata,
) -> Router {
    let mut methods = vec!["client_secret_basic"];
    if service.uses_private_key_jwt() {
        methods.push("private_key_jwt");
    }
    if service.uses_mutual_tls() {
        methods.push("tls_client_auth");
    }
    let mut body = json!({
        "issuer":metadata.issuer, "token_endpoint":metadata.token_endpoint,
        "grant_types_supported":["client_credentials"], "response_types_supported":[],
        "scopes_supported":["decisions.check","userinfo.profile","userinfo.email","userinfo.entitlements"],
        "token_endpoint_auth_methods_supported":methods
    });
    if service.uses_private_key_jwt() {
        body["token_endpoint_auth_signing_alg_values_supported"] = json!(["RS256"]);
    }
    if service.uses_mutual_tls() {
        body["tls_client_certificate_bound_access_tokens"] = json!(true);
        if let Some(endpoint) = &metadata.mtls_token_endpoint {
            body["mtls_endpoint_aliases"] = json!({"token_endpoint":endpoint});
        }
    }
    Router::new()
        .route(&metadata.token_path, post(exchange))
        .route(
            &metadata.discovery_path,
            get(move || async move { Json(body) }),
        )
        .with_state(service)
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn(no_store))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenRequest {
    grant_type: String,
    scope: Option<String>,
    client_id: Option<String>,
    client_assertion_type: Option<String>,
    client_assertion: Option<String>,
}

async fn exchange(
    State(service): State<Arc<CoreIntegrationOAuth>>,
    headers: HeaderMap,
    peer: Option<Extension<VerifiedMutualTlsPeer>>,
    usage: Option<Extension<super::integration_decisions::CredentialUsageSink>>,
    form: Result<Form<TokenRequest>, FormRejection>,
) -> Response {
    let Ok(Form(request)) = form else {
        return reply(StatusCode::BAD_REQUEST, "invalid_request", false);
    };
    if request.grant_type != "client_credentials" {
        return reply(StatusCode::BAD_REQUEST, "unsupported_grant_type", false);
    }
    let has_basic = headers.contains_key(header::AUTHORIZATION);
    let has_assertion =
        request.client_assertion.is_some() || request.client_assertion_type.is_some();
    if (has_basic && (has_assertion || request.client_id.is_some()))
        || (has_assertion && peer.is_some())
    {
        return reply(StatusCode::BAD_REQUEST, "invalid_request", false);
    }
    let result = tokio::task::spawn_blocking(move || {
        let scope = request.scope.as_deref();
        if has_assertion {
            if request.client_assertion_type.as_deref()
                != Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
            {
                return Err(ApplicationOAuthError::InvalidClient);
            }
            let assertion = request
                .client_assertion
                .ok_or(ApplicationOAuthError::InvalidClient)?;
            return service.issue_with_assertion(
                &SecretString::new(assertion),
                request.client_id.as_deref(),
                scope,
            );
        }
        if let (Some(Extension(peer)), Some(client)) = (peer, request.client_id.as_deref()) {
            return service.issue_with_peer(client, &peer, scope);
        }
        let basic = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
            .and_then(|(_, value)| Base64::decode_vec(value).ok())
            .and_then(|value| String::from_utf8(value).ok())
            .map(SecretString::new)
            .ok_or(ApplicationOAuthError::InvalidClient)?;
        let (client, secret) = basic
            .expose_secret()
            .split_once(':')
            .ok_or(ApplicationOAuthError::InvalidClient)?;
        service.issue_with_secret(client, &SecretString::new(secret.to_owned()), scope)
    })
    .await
    .unwrap_or(Err(ApplicationOAuthError::Unavailable));
    match result {
        Ok(token) => {
            if let (Some(Extension(sink)), Ok(observed)) = (
                usage,
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH),
            ) {
                let _ = sink.try_send(
                    embedded_idp_core::access::integration_credentials::CredentialUsageEvent {
                        service_id: token.service_id,
                        credential_id: token.material_id,
                        mode: "exchange",
                        endpoint: "token",
                        outcome: "issued",
                        successful: true,
                        observed_at: observed.as_secs(),
                    },
                );
            }

            let scope = token
                .scopes
                .iter()
                .map(|scope| scope.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            (
                [(header::PRAGMA, "no-cache")],
                Json(json!({
                    "access_token": token.access_token.into_exposed(), "token_type":"Bearer",
                    "expires_in":token.expires_in, "scope":scope
                })),
            )
                .into_response()
        }
        Err(ApplicationOAuthError::InvalidClient | ApplicationOAuthError::InvalidToken) => {
            reply(StatusCode::UNAUTHORIZED, "invalid_client", has_basic)
        }
        Err(ApplicationOAuthError::InvalidScope) => {
            reply(StatusCode::BAD_REQUEST, "invalid_scope", false)
        }
        Err(ApplicationOAuthError::Unavailable) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            false,
        ),
    }
}

fn reply(status: StatusCode, error: &'static str, basic: bool) -> Response {
    let mut response = (
        status,
        [(header::PRAGMA, "no-cache")],
        Json(json!({"error":error})),
    )
        .into_response();
    if basic {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"integration\""),
        );
    }
    response
}

#[derive(Clone)]
pub struct IntegrationOAuthAdmin(
    pub Arc<CoreIntegrationOAuth>,
    pub TenancyMode,
    pub IntegrationOAuthMetadata,
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModeRequest {
    mode: String,
    method: Option<String>,
    expected_version: u64,
    request_id: String,
    reason: String,
    confirmed: bool,
}

pub(crate) async fn read_authentication(
    admin: Option<Extension<IntegrationOAuthAdmin>>,
    context: Option<Extension<AccessAdminContext>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(Extension(admin)) = admin else {
        return super::integration_admin::failed(
            embedded_idp_core::access::integration_credentials::CredentialError::NotFound,
        );
    };
    let (context, tenant) = match target(admin.1, context, &headers) {
        Ok(result) => result,
        Err(error) => return error,
    };
    let mut methods = vec!["client_secret_basic"];
    if admin.0.uses_private_key_jwt() {
        methods.push("private_key_jwt");
    }
    if admin.0.uses_mutual_tls() {
        methods.push("tls_client_auth");
    }
    let metadata = admin.2.clone();
    match crate::tenant_auth::call(move || admin.0.read_mode(context, tenant, id)).await {
        Ok(mode) => Json(json!({"mode":mode.mode.as_str(),"version":mode.version,"method":mode.method.as_str(),
            "supported_methods":methods,"issuer":metadata.issuer,"token_endpoint":metadata.token_endpoint,
            "mtls_token_endpoint":metadata.mtls_token_endpoint})).into_response(),
        Err(error) => super::integration_admin::failed(error),
    }
}

pub(crate) async fn change_authentication(
    admin: Option<Extension<IntegrationOAuthAdmin>>,
    context: Option<Extension<AccessAdminContext>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Result<Json<ModeRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Some(Extension(admin)) = admin else {
        return super::integration_admin::failed(
            embedded_idp_core::access::integration_credentials::CredentialError::NotFound,
        );
    };
    let (context, tenant) = match target(admin.1, context, &headers) {
        Ok(result) => result,
        Err(error) => return error,
    };
    let Json(body) = match body {
        Ok(value) => value,
        Err(error) => return super::integration_decisions::json_error(error),
    };
    let Some(mode) = IntegrationAuthenticationMode::parse(&body.mode).filter(|_| body.confirmed)
    else {
        return reply(StatusCode::BAD_REQUEST, "invalid_request", false);
    };
    let method = match ClientAuthenticationMethod::parse(
        body.method.as_deref().unwrap_or("client_secret_basic"),
    ) {
        Some(method) => method,
        None => return reply(StatusCode::BAD_REQUEST, "invalid_request", false),
    };
    match crate::tenant_auth::call(move || {
        admin.0.change_mode(
            context,
            tenant,
            id,
            OAuthModeChange {
                mode,
                method,
                expected_version: body.expected_version,
                request_id: body.request_id,
                reason: body.reason,
            },
        )
    })
    .await
    {
        Ok(mode) => Json(
            json!({"mode":mode.mode.as_str(),"version":mode.version,"method":mode.method.as_str()}),
        )
        .into_response(),
        Err(error) => super::integration_admin::failed(error),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MaterialRequest {
    request_id: String,
    method: String,
    public_material: String,
    expires_at: u64,
    replacing: Option<String>,
    overlap_seconds: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RevokeRequest {
    request_id: String,
}

fn material_json(value: EnterpriseMaterial) -> serde_json::Value {
    json!({"material_id":value.material_id,"method":value.method.as_str(),"key_id":value.key_id,
        "expires_at":value.expires_at,"retire_at":value.retire_at,"revoked":value.revoked})
}

pub(crate) async fn list_materials(
    admin: Option<Extension<IntegrationOAuthAdmin>>,
    context: Option<Extension<AccessAdminContext>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(Extension(admin)) = admin else {
        return super::integration_admin::failed(
            embedded_idp_core::access::integration_credentials::CredentialError::NotFound,
        );
    };
    let (context, tenant) = match target(admin.1, context, &headers) {
        Ok(value) => value,
        Err(error) => return error,
    };
    match crate::tenant_auth::call(move || admin.0.materials(context, tenant, id)).await {
        Ok(result) => {
            Json(json!({"items":result.into_iter().map(material_json).collect::<Vec<_>>()}))
                .into_response()
        }
        Err(error) => super::integration_admin::failed(error),
    }
}

pub(crate) async fn register_material(
    admin: Option<Extension<IntegrationOAuthAdmin>>,
    context: Option<Extension<AccessAdminContext>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Result<Json<MaterialRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Some(Extension(admin)) = admin else {
        return super::integration_admin::failed(
            embedded_idp_core::access::integration_credentials::CredentialError::NotFound,
        );
    };
    let (context, tenant) = match target(admin.1, context, &headers) {
        Ok(value) => value,
        Err(error) => return error,
    };
    let Json(body) = match body {
        Ok(value) => value,
        Err(error) => return super::integration_decisions::json_error(error),
    };
    let Some(method) = ClientAuthenticationMethod::parse(&body.method) else {
        return reply(StatusCode::BAD_REQUEST, "invalid_request", false);
    };
    match crate::tenant_auth::call(move || {
        admin.0.add_material(
            context,
            tenant,
            id,
            EnterpriseMaterialInput {
                request_id: body.request_id,
                method,
                public_material: body.public_material,
                expires_at: body.expires_at,
                replacing: body.replacing,
                overlap_seconds: body.overlap_seconds.unwrap_or(0),
            },
        )
    })
    .await
    {
        Ok(result) => (StatusCode::CREATED, Json(material_json(result))).into_response(),
        Err(error) => super::integration_admin::failed(error),
    }
}

pub(crate) async fn revoke_material(
    admin: Option<Extension<IntegrationOAuthAdmin>>,
    context: Option<Extension<AccessAdminContext>>,
    headers: HeaderMap,
    Path((id, material)): Path<(String, String)>,
    body: Result<Json<RevokeRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Some(Extension(admin)) = admin else {
        return super::integration_admin::failed(
            embedded_idp_core::access::integration_credentials::CredentialError::NotFound,
        );
    };
    let (context, tenant) = match target(admin.1, context, &headers) {
        Ok(value) => value,
        Err(error) => return error,
    };
    let Json(body) = match body {
        Ok(value) => value,
        Err(error) => return super::integration_decisions::json_error(error),
    };
    match crate::tenant_auth::call(move || {
        admin
            .0
            .revoke_material(context, tenant, id, material, body.request_id)
    })
    .await
    {
        Ok(result) => Json(material_json(result)).into_response(),
        Err(error) => super::integration_admin::failed(error),
    }
}
