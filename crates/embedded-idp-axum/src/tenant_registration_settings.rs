use crate::{
    personal_tenant::{email_proof, join_error, username_mode},
    tenant_admin::target,
    tenant_auth::{call, no_store},
};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::HeaderMap,
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use embedded_idp_core::access::*;
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::{sync::Arc, time::UNIX_EPOCH};
use uuid::Uuid;

#[derive(Clone)]
struct Service {
    admin: Arc<dyn TenantRegistrationPolicyAdmin>,
    personal_origin: Option<String>,
}
type Actor = Option<Extension<AccessAdminContext>>;

pub fn tenant_registration_settings_router(
    admin: Arc<dyn TenantRegistrationPolicyAdmin>,
    personal_origin: Option<String>,
) -> Router {
    Router::new()
        .route(
            "/admin/tenant-governance/self/registration",
            get(read).patch(update),
        )
        .route(
            "/admin/tenant-governance/self/registration/rotate-link",
            post(rotate),
        )
        .with_state(Service {
            admin,
            personal_origin,
        })
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn(no_store))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainRule {
    domain: String,
    #[serde(default)]
    include_subdomains: bool,
}
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsUpdate {
    expected_version: u64,
    #[serde(default, deserialize_with = "present")]
    member_self_service: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    allow_registration: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    channels: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    email_proof: Option<String>,
    #[serde(default, deserialize_with = "present")]
    email_domains: Option<Vec<DomainRule>>,
    #[serde(default, deserialize_with = "present")]
    username_mode: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rotate {
    expected_version: u64,
    request_id: Uuid,
}

impl SettingsUpdate {
    fn into_patch(self) -> Result<RegistrationPolicyPatch, JoinError> {
        let channels = self
            .channels
            .map(|channels| {
                let mut join_link = false;
                let mut entries = Vec::new();
                for channel in channels {
                    if channel == "join_link" && !join_link {
                        join_link = true;
                    } else if let Some(entry) = channel
                        .strip_prefix("fixed_signup(")
                        .and_then(|c| c.strip_suffix(')'))
                    {
                        entries.push(entry.to_owned());
                    } else {
                        return Err(JoinError::Invalid("channels"));
                    }
                }
                Ok((join_link, entries))
            })
            .transpose()?;
        let email_proof = self
            .email_proof
            .as_deref()
            .map(|value| match value {
                "verified_account" => Ok(JoinEmailProof::VerifiedAccount),
                "fresh_challenge" => Ok(JoinEmailProof::FreshChallenge),
                _ => Err(JoinError::Invalid("email_proof")),
            })
            .transpose()?;
        let username_mode = self
            .username_mode
            .as_deref()
            .map(|value| match value {
                "off" => Ok(UsernameMode::Off),
                "optional" => Ok(UsernameMode::Optional),
                "required" => Ok(UsernameMode::Required),
                _ => Err(JoinError::Invalid("username_mode")),
            })
            .transpose()?;
        Ok(RegistrationPolicyPatch {
            member_self_service: self.member_self_service,
            allow_registration: self.allow_registration,
            channels,
            email_proof,
            email_domains: self.email_domains.map(|rules| {
                rules
                    .into_iter()
                    .map(|r| EmailDomainRule {
                        domain: r.domain,
                        include_subdomains: r.include_subdomains,
                    })
                    .collect()
            }),
            username_mode,
        })
    }
}

fn response(settings: RegistrationSettings) -> Value {
    let policy = settings.policy;
    let mut channels = Vec::new();
    if policy.join_link {
        channels.push("join_link".to_owned());
    }
    channels.extend(
        policy
            .fixed_signup_entries
            .iter()
            .map(|e| format!("fixed_signup({e})")),
    );
    json!({"tenant_id":settings.tenant_id,"version":settings.version,"allowed_fixed_entries":settings.allowed_fixed_entries,
        "allow_registration":policy.allow_registration,"member_self_service":policy.member_self_service.unwrap_or(false),"channels":channels,"email_proof":email_proof(policy.email_proof),
        "username_mode":username_mode(policy.username_mode),"email_domains":policy.email_domains.into_iter()
            .map(|r|json!({"domain":r.domain,"include_subdomains":r.include_subdomains})).collect::<Vec<_>>()})
}

async fn read(State(service): State<Service>, actor: Actor, headers: HeaderMap) -> Response {
    let (ctx, tenant) = match target(TenancyMode::Enabled, actor, &headers) {
        Ok(t) => t,
        Err(e) => return e,
    };
    match call(move || service.admin.settings(ctx, tenant)).await {
        Ok(s) => Json(response(s)).into_response(),
        Err(e) => join_error(e),
    }
}
async fn update(
    State(service): State<Service>,
    actor: Actor,
    headers: HeaderMap,
    body: Result<Json<SettingsUpdate>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let (ctx, tenant) = match target(TenancyMode::Enabled, actor, &headers) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let Ok(Json(body)) = body else {
        return join_error(JoinError::Invalid("policy"));
    };
    let version = body.expected_version;
    let policy = match body.into_patch() {
        Ok(p) => p,
        Err(e) => return join_error(e),
    };
    match call(move || service.admin.patch_settings(ctx, tenant, version, policy)).await {
        Ok(s) => Json(response(s)).into_response(),
        Err(e) => join_error(e),
    }
}
async fn rotate(
    State(service): State<Service>,
    actor: Actor,
    headers: HeaderMap,
    Json(body): Json<Rotate>,
) -> Response {
    let (ctx, tenant) = match target(TenancyMode::Enabled, actor, &headers) {
        Ok(t) => t,
        Err(e) => return e,
    };
    match call(move || service.admin.rotate_link(ctx, tenant, body.expected_version, body.request_id)).await {
        Ok(r) => Json(json!({"generation":r.generation,"expires_at":r.expires_at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
            "link":r.link.as_ref().map(|s|s.expose_secret()),"personal_origin":service.personal_origin})).into_response(), Err(e) => join_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_patch_distinguishes_absence_empty_and_null() {
        let patch = serde_json::from_value::<SettingsUpdate>(json!({
            "expected_version":1,"member_self_service":false,"email_domains":[]
        }))
        .unwrap()
        .into_patch()
        .unwrap();
        assert_eq!(patch.member_self_service, Some(false));
        assert_eq!(patch.email_domains, Some(Vec::new()));
        assert!(patch.channels.is_none());
        assert!(serde_json::from_value::<SettingsUpdate>(json!({
            "expected_version":1,"member_self_service":null
        }))
        .is_err());
        assert!(serde_json::from_value::<SettingsUpdate>(json!({
            "expected_version":1,"emial_domains":[]
        }))
        .is_err());
    }
}
