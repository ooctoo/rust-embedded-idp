use super::*;
use embedded_idp_axum::{
    integration_admin_router, integration_decisions_router, openapi::integration::document,
};
use embedded_idp_core::access::integration_credentials::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn binding() -> ServiceBinding {
    ServiceBinding {
        business_id: "reports".into(),
        token_profile: "reports-web".into(),
        client_id: "web".into(),
        issuer: "https://issuer.test".into(),
        audience: "report-api".into(),
    }
}
fn metadata() -> ServiceDetails {
    ServiceDetails {
        identity: ServiceIdentity {
            read_user_info: false,
            grants: Vec::new(),
            grant_version: 1,
            requires_user_grants: false,
            tenant_id: "t1".into(),
            service_id: "service".into(),
            bindings: vec![binding()],
        },
        name: "Reports".into(),
        disabled: false,
        created_at_unix_secs: 1,
        observed_at_unix_secs: 2,
        credentials: vec![CredentialMetadata {
            credential_id: "kid".into(),
            issued_at_unix_secs: 1,
            expires_at_unix_secs: 90,
            old_valid_until_unix_secs: None,
            revoked_at_unix_secs: None,
        }],
    }
}

struct Credentials;
impl CredentialService for Credentials {
    fn authorize_binding_preview(
        &self,
        ctx: AccessAdminContext,
        tenant: &str,
    ) -> Result<(), CredentialError> {
        if ctx.actor.tenant_id == tenant {
            Ok(())
        } else {
            Err(CredentialError::Forbidden)
        }
    }
    fn authenticate(&self, bearer: &SecretString) -> Result<ServiceIdentity, CredentialError> {
        let mut service = metadata().identity;
        match bearer.expose_secret() {
            "fixture" => {}
            "with-userinfo" => service.read_user_info = true,
            "other-tenant" => service.tenant_id = "t2".into(),
            "changed-profile" => service.bindings[0].audience = "other-api".into(),
            "unavailable" => return Err(CredentialError::Unavailable),
            _ => return Err(CredentialError::InvalidServiceCredential),
        }
        Ok(service)
    }
    fn mutate(
        &self,
        ctx: AccessAdminContext,
        tenant: String,
        _: String,
        op: CredentialMutation,
    ) -> Result<MutationResult, CredentialError> {
        assert_eq!(ctx.actor.tenant_id, tenant);
        let issued = match op {
            CredentialMutation::Register { bindings, .. } => {
                assert_eq!(bindings, vec![binding()]);
                true
            }
            CredentialMutation::Rotate { .. } | CredentialMutation::Issue { .. } => true,
            _ => false,
        };
        Ok(MutationResult {
            service: metadata(),
            issued: issued.then(|| IssuedCredential {
                credential_id: "kid".into(),
                credential_secret: SecretString::new("once-only"),
                expires_at_unix_secs: 90,
                old_credential_id: None,
                old_valid_until_unix_secs: None,
            }),
        })
    }
    fn get(
        &self,
        _: AccessAdminContext,
        _: String,
        _: String,
    ) -> Result<ServiceDetails, CredentialError> {
        Ok(metadata())
    }
    fn list(
        &self,
        _: AccessAdminContext,
        _: String,
        _: Option<String>,
        _: usize,
    ) -> Result<ServicePage, CredentialError> {
        Ok(ServicePage {
            items: vec![metadata()],
            next_cursor: None,
        })
    }
}
struct Grants(AtomicUsize);
impl AuthorizationService for Grants {
    fn check(&self, _: AccessQuery) -> Result<AccessDecision, AccessError> {
        panic!("must use one batch")
    }
    fn check_many(&self, batch: BatchAccessQuery) -> Result<Vec<AccessDecision>, AccessError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        let mut decisions = Vec::new();
        for q in batch.queries {
            assert_eq!(
                (&*q.tenant_id, &*q.subject_id, &*q.business_id),
                ("t1", "u1", "reports")
            );
            match q.resource_id.as_deref() {
                Some("invalid-result-count") => return Ok(vec![]),
                Some("sample-report") => decisions.push(AccessDecision::Allow),
                _ => decisions.push(AccessDecision::Deny),
            }
        }
        Ok(decisions)
    }
}

fn profiles(accept: bool) -> Arc<IntegrationProfiles> {
    let authentication: Arc<dyn TenantAuthenticationService> = if accept {
        Arc::new(Successful)
    } else {
        Arc::new(Auth(false))
    };
    Arc::new(
        IntegrationProfiles::new(vec![IntegrationProfile {
            token_profile: "reports-web".into(),
            client_id: "web".into(),
            issuer: "https://issuer.test".into(),
            audience: "report-api".into(),
            authentication,
        }])
        .unwrap(),
    )
}
fn request(method: &str, path: &str, bearer: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {bearer}"))
        .header("content-type", "application/json")
        .header("x-request-id", "caller-controlled")
        .body(if body.is_null() {
            Body::empty()
        } else {
            Body::from(body.to_string())
        })
        .unwrap()
}
async fn verify(router: &Router, req: Request<Body>, path: &str, status: u16) -> Value {
    let method = req.method().as_str().to_ascii_lowercase();
    let response = router.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status().as_u16(), status);
    assert_eq!(response.headers()["cache-control"], "no-store");
    if path.starts_with("/integration/v1/") {
        assert_ne!(response.headers()["x-request-id"], "caller-controlled");
    }
    assert_eq!(response.headers()["content-type"], "application/json");
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap();
    let doc = document();
    let schema = &doc["paths"][path][method]["responses"][status.to_string()]["content"]
        ["application/json"]["schema"];
    assert!(
        matches_schema(&body, schema, &doc),
        "{path} response does not match contract"
    );
    body
}

#[tokio::test]
async fn integration_decisions_validate_batch_and_trust_boundaries() {
    let grants = Arc::new(Grants(AtomicUsize::new(0)));
    let router = integration_decisions_router(Arc::new(CoreIntegrationDecisions::new(
        Arc::new(Credentials),
        profiles(true),
        grants.clone(),
    )));
    let path = "/integration/v1/decisions";
    let item = json!({"resource_type":"report","action":"read","resource_id":"sample-report"});
    let input = json!({"business_id":"reports","token_profile":"reports-web","subject_token":"user","checks":[item,{"resource_type":"report","action":"read","resource_id":"other"},item]});
    let res = verify(
        &router,
        request("POST", path, "fixture", input.clone()),
        path,
        200,
    )
    .await;
    assert_eq!(
        res["results"],
        json!([{"index":0,"decision":"allow"},{"index":1,"decision":"deny"},{"index":2,"decision":"allow"}])
    );
    assert_eq!(grants.0.load(Ordering::Relaxed), 1);
    for (bearer, status, code) in [
        ("unknown", 401, "invalid_service_credential"),
        ("other-tenant", 403, "service_scope_denied"),
        ("changed-profile", 403, "service_scope_denied"),
        ("unavailable", 503, "decision_unavailable"),
    ] {
        assert_eq!(
            verify(
                &router,
                request("POST", path, bearer, input.clone()),
                path,
                status
            )
            .await["error"],
            code
        );
    }
    for (key, value) in [
        ("subject_id", json!("forged")),
        ("checks", json!([])),
        ("checks", json!(vec![item.clone(); 101])),
        ("subject_token", json!("t".repeat(16385))),
    ] {
        let mut b = input.clone();
        b[key] = value;
        verify(&router, request("POST", path, "fixture", b), path, 400).await;
    }
    let mut crossed = input.clone();
    crossed["business_id"] = json!("other-business");
    verify(
        &router,
        request("POST", path, "fixture", crossed),
        path,
        403,
    )
    .await;
    let mut partial = input.clone();
    partial["checks"][1]["resource_id"] = json!("");
    verify(
        &router,
        request("POST", path, "fixture", partial),
        path,
        400,
    )
    .await;
    let mut too_large = input.clone();
    too_large["subject_token"] = json!("x".repeat(128 * 1024));
    verify(
        &router,
        request("POST", path, "fixture", too_large),
        path,
        413,
    )
    .await;
    assert_eq!(grants.0.load(Ordering::Relaxed), 1);
    for hdr in [
        "cookie",
        "x-embedded-idp-tenant-id",
        "x-embedded-idp-subject-id",
    ] {
        let mut req = request("POST", path, "fixture", input.clone());
        req.headers_mut().insert(hdr, "override".parse().unwrap());
        verify(&router, req, path, 400).await;
    }
    verify(
        &router,
        request("POST", &format!("{path}?q=test"), "fixture", input.clone()),
        path,
        400,
    )
    .await;
    let invalid_auth = integration_decisions_router(Arc::new(CoreIntegrationDecisions::new(
        Arc::new(Credentials),
        profiles(false),
        grants.clone(),
    )));
    assert_eq!(
        verify(
            &invalid_auth,
            request("POST", path, "fixture", input.clone()),
            path,
            401
        )
        .await["error"],
        "invalid_subject_token"
    );
    assert_eq!(grants.0.load(Ordering::Relaxed), 1);
    let mut one = input.clone();
    one["checks"] =
        json!([{"resource_type":"report","action":"read","resource_id":"invalid-result-count"}]);
    verify(&router, request("POST", path, "fixture", one), path, 503).await;
    let mut full = input;
    full["checks"] = json!(vec![item; 100]);
    assert_eq!(
        verify(&router, request("POST", path, "fixture", full), path, 200).await["results"]
            .as_array()
            .unwrap()
            .len(),
        100
    );
}

#[tokio::test]
async fn integration_admin_endpoints_publish_only_the_declared_projection() {
    let bare = integration_admin_router(
        TenancyMode::Enabled,
        Arc::new(Credentials),
        Arc::new(
            Arc::try_unwrap(profiles(true))
                .ok()
                .unwrap()
                .with_registration_options([("t1".into(), "reports".into(), "reports-web".into())])
                .unwrap(),
        ),
    );
    let base = "/admin/integration/services";
    verify(
        &bare,
        request("GET", base, "fixture", Value::Null),
        base,
        401,
    )
    .await;
    let router = bare.layer(axum::Extension(AccessAdminContext {
        actor: AccessActor {
            tenant_id: "t1".into(),
            subject_id: "admin".into(),
            session_id: "s".into(),
        },
        request_id: "server-id".into(),
        authentication_source: "management".into(),
    }));
    let preview = "/admin/integration/binding-options";
    verify(
        &router,
        request(
            "GET",
            &format!("{preview}?business_id=reports&token_profile=reports-web"),
            "fixture",
            Value::Null,
        ),
        preview,
        200,
    )
    .await;
    verify(
        &router,
        request(
            "GET",
            &format!("{preview}?business_id=elsewhere&token_profile=reports-web"),
            "fixture",
            Value::Null,
        ),
        preview,
        404,
    )
    .await;
    let r = json!({"request_id":"a87a9b72-460f-4e96-84bf-5e282e7ea1fd"});
    let mut register = r.clone();
    register["name"] = json!("Reports");
    register["bindings"] = json!([{"business_id":"reports","token_profile":"reports-web"}]);
    for (method, suffix, body, status) in [
        ("POST", "", register, 201),
        ("GET", "", Value::Null, 200),
        ("GET", "/{id}", Value::Null, 200),
        ("POST", "/{id}/credentials", r.clone(), 201),
        ("POST", "/{id}/credentials/{kid}/rotate", r.clone(), 201),
        ("POST", "/{id}/credentials/{kid}/revoke", r.clone(), 200),
        ("POST", "/{id}/disable", r.clone(), 200),
    ] {
        let path = format!("{base}{suffix}");
        let url = path.replace("{id}", "service").replace("{kid}", "kid");
        let result = verify(
            &router,
            request(method, &url, "fixture", body),
            &path,
            status,
        )
        .await;
        assert_eq!(result.to_string().contains("once-only"), status == 201);
    }
    verify(
        &router,
        request("GET", &format!("{base}?limit=bad"), "fixture", Value::Null),
        base,
        400,
    )
    .await;
    let mut cross = request("GET", base, "fixture", Value::Null);
    cross
        .headers_mut()
        .insert("x-embedded-idp-tenant-id", "other".parse().unwrap());
    verify(&router, cross, base, 403).await;
}

struct UserInfoStore(AtomicUsize);
impl IntegrationUserInfoStore for UserInfoStore {
    fn user_info(
        &self,
        actor: &AccessActor,
        business: &str,
    ) -> Result<Option<IntegrationUserInfo>, embedded_idp_core::StoreError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        assert_eq!(
            (
                &*actor.tenant_id,
                &*actor.subject_id,
                &*actor.session_id,
                business
            ),
            ("t1", "u1", "s1", "reports")
        );
        Ok(Some(IntegrationUserInfo {
            email: "reader@example.test".into(),
            display_name: None,
            roles: vec![IntegrationRoleGrant {
                role_id: "role".into(),
                key: "reader".into(),
                name: "Reader".into(),
                scope: RoleBindingScope::Resource {
                    resource_type: "report".into(),
                    scope: ResourceScope::Instance("one".into()),
                },
                permissions: vec![PermissionKey {
                    business_id: "reports".into(),
                    resource_type: "report".into(),
                    action: "read".into(),
                }],
            }],
        }))
    }
}
#[tokio::test]
async fn integration_userinfo_requires_an_opted_in_service_and_bound_live_subject() {
    let path = "/integration/v1/userinfo";
    let input =
        json!({"business_id":"reports","token_profile":"reports-web","subject_token":"user"});
    let store = Arc::new(UserInfoStore(AtomicUsize::new(0)));
    let make = |accept| {
        integration_decisions_router(Arc::new(
            CoreIntegrationDecisions::new(
                Arc::new(Credentials),
                profiles(accept),
                Arc::new(Grants(AtomicUsize::new(0))),
            )
            .with_user_info(store.clone()),
        ))
    };
    let router = make(true);
    for (key, value) in [
        ("account_id", "other"),
        ("tenant_id", "other"),
        ("subject_token", ""),
    ] {
        let mut body = input.clone();
        body[key] = json!(value);
        verify(
            &router,
            request("POST", path, "with-userinfo", body),
            path,
            400,
        )
        .await;
    }
    let mut wrong_business = input.clone();
    wrong_business["business_id"] = json!("another");
    verify(
        &router,
        request("POST", path, "with-userinfo", wrong_business),
        path,
        403,
    )
    .await;
    assert_eq!(
        verify(
            &router,
            request("POST", path, "fixture", input.clone()),
            path,
            403
        )
        .await["error"],
        "service_scope_denied"
    );
    assert_eq!(
        verify(
            &make(false),
            request("POST", path, "with-userinfo", input.clone()),
            path,
            401
        )
        .await["error"],
        "invalid_subject_token"
    );
    assert_eq!(store.0.load(Ordering::Relaxed), 0);
    let result = verify(
        &router,
        request("POST", path, "with-userinfo", input),
        path,
        200,
    )
    .await;
    assert_eq!(result["account_id"], "u1");
    assert_eq!(result["roles"][0]["scope_kind"], "instance");
    assert_eq!(result["roles"][0]["resource_id"], "one");
    assert_eq!(store.0.load(Ordering::Relaxed), 1);
}
