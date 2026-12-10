use axum::{body::Body, http::Request, Router};
use embedded_idp_axum::oidc_login_profile_admin_router;
use embedded_idp_core::{
    access::{AccessAdminContext, AccessError, DelegatedLoginSettings, OidcLoginProfileAdmin},
    OidcLoginProfile,
};
use std::sync::Arc;
use tower::ServiceExt;

struct UnusedAdmin;

impl OidcLoginProfileAdmin for UnusedAdmin {
    fn platform_profile(
        &self,
        _: AccessAdminContext,
        _: String,
    ) -> Result<Option<OidcLoginProfile>, AccessError> {
        unreachable!("unauthenticated requests must be rejected before service calls")
    }

    fn approve_profile(
        &self,
        _: AccessAdminContext,
        _: OidcLoginProfile,
        _: u64,
    ) -> Result<OidcLoginProfile, AccessError> {
        unreachable!()
    }

    fn tenant_profile(
        &self,
        _: AccessAdminContext,
        _: String,
    ) -> Result<OidcLoginProfile, AccessError> {
        unreachable!()
    }

    fn narrow_profile(
        &self,
        _: AccessAdminContext,
        _: String,
        _: DelegatedLoginSettings,
    ) -> Result<OidcLoginProfile, AccessError> {
        unreachable!()
    }
}

#[tokio::test]
async fn platform_login_profile_requires_authentication_and_contract_documents_401() {
    let app: Router = oidc_login_profile_admin_router(Arc::new(UnusedAdmin));
    let response = app
        .oneshot(
            Request::get("/admin/clients/client/login-profile")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 401);

    let contract: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../docs/api/oidc-login-profiles-openapi.json"
    ))
    .unwrap();
    assert_eq!(
        contract["paths"]["/admin/clients/{client_id}/login-profile"]["get"]["responses"]["401"]
            ["description"],
        "Management authentication required."
    );
    assert_eq!(
        contract["paths"]["/admin/tenant-governance/self/login-clients/{client_id}"]["get"]
            ["responses"]["401"]["description"],
        "Management authentication required"
    );
}
