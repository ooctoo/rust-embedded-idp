//! Contracts for the V4 personal identity and tenant governance routers.
//! These routers are mounted explicitly by hosts; this document describes their
//! module-local paths and host supplied cookie/Origin boundary.
use serde_json::{json, Value};

fn settings_patch(mut schema: Value) -> Value {
    schema["minProperties"] = json!(2);
    schema
}

fn r(name: &str) -> Value {
    json!({"$ref": format!("#/components/schemas/{name}")})
}

fn object(properties: Value, required: &[&str]) -> Value {
    json!({"type":"object","additionalProperties":false,"properties":properties,"required":required})
}

fn response(_status: &str, schema: Option<Value>) -> Value {
    let mut response = json!({"description":"HTTP response","headers":{"Cache-Control":{"schema":{"type":"string","const":"no-store"}}}});
    if let Some(schema) = schema {
        response["content"]["application/json"]["schema"] = schema;
    }
    response
}

/// Deterministic module-local OpenAPI document for V4 personal and tenant-governance routes.
pub fn document() -> Value {
    let string = json!({"type":"string"});
    let boolean = json!({"type":"boolean"});
    let integer = json!({"type":"integer","minimum":0});
    let tenant_governance = object(
        json!({"tenant_id":string,"version":{"type":"integer","minimum":1},"state":{"type":"string","enum":["owned","legacy_unclaimed"]},"owner_account_id":{"type":["string","null"]},"is_owner":boolean,"is_tenant_admin":boolean,"can_claim":boolean,"can_transfer":boolean,"can_manage_admins":boolean,"can_archive":boolean,"can_recover":boolean}),
        &[
            "tenant_id",
            "version",
            "state",
            "owner_account_id",
            "is_owner",
            "is_tenant_admin",
            "can_claim",
            "can_transfer",
            "can_manage_admins",
            "can_archive",
            "can_recover",
        ],
    );
    let schemas = json!({
        "Error": object(json!({"code":string,"message":string}), &["code","message"]),
        "JoinError": object(json!({"error":string}), &["error"]),
        "AnyError":{"oneOf":[r("Error"),r("JoinError")]},
        "RegisterPersonal": object(json!({"email":string,"password":{"type":"string","writeOnly":true},"display_name":{"type":["string","null"]}}), &["email","password"]),
        "VerifyPersonal": object(json!({"email":string,"challenge_id":{"type":"string","format":"uuid"},"code":string}), &["email","challenge_id","code"]),
        "ResendPersonal": object(json!({"email":string}), &["email"]),
        "LoginPersonal": object(json!({"email":string,"password":{"type":"string","writeOnly":true}}), &["email","password"]),
        "Authenticated": object(json!({"status":{"type":"string","const":"authenticated"}}), &["status"]),
        "EmailVerificationRequired": object(json!({"status":{"type":"string","const":"verification_required"}}), &["status"]),
        "PersonalAccount": object(json!({"account_id":{"type":"string","format":"uuid"},"email":string,"display_name":{"type":["string","null"]},"email_verified":boolean}), &["account_id","email","display_name","email_verified"]),
        "PersonalTenant": object(json!({"tenant_id":string,"name":string,"membership_status":{"type":"string","const":"active"},"can_set_username":boolean,"can_leave":boolean}), &["tenant_id","name","membership_status","can_set_username","can_leave"]),
        "PersonalTenantPage": object(json!({"tenants":{"type":"array","items":r("PersonalTenant")},"next_cursor":{"type":["string","null"]},"has_more":boolean}), &["tenants","next_cursor","has_more"]),
        "RecoveryStart": object(json!({"email":string,"operation_id":{"type":"string","format":"uuid"},"receipt_secret":{"type":"string","minLength":43,"maxLength":43}}), &["email","operation_id","receipt_secret"]),
        "RecoveryComplete": object(json!({"handle":string,"code":string,"new_password":{"type":"string","writeOnly":true},"operation_id":{"type":"string","format":"uuid"},"receipt_secret":{"type":"string","minLength":43,"maxLength":43}}), &["handle","code","new_password","operation_id","receipt_secret"]),
        "RecoveryResult": object(json!({"operation_id":{"type":"string","format":"uuid"},"receipt_secret":{"type":"string","minLength":43,"maxLength":43}}), &["operation_id","receipt_secret"]),
        "RecoveryStarted": object(json!({"handle":string,"expires_at_unix_secs":integer}), &["handle","expires_at_unix_secs"]),
        "RecoveryCompleted": object(json!({"completed":boolean}), &["completed"]),
        "TenantCreate": object(json!({"name":string,"request_id":{"type":"string","format":"uuid"}}), &["name","request_id"]),
        "TenantCreated": object(json!({"tenant_id":{"type":"string","format":"uuid"},"membership":{"type":"string","const":"active"},"governance_role":{"type":"string","const":"owner"},"version":{"type":"integer","minimum":1}}), &["tenant_id","membership","governance_role","version"]),
        "TenantId": object(json!({"tenant_id":string}), &["tenant_id"]),
        "Username": object(json!({"username":string}), &["username"]),
        "JoinPreview": object(json!({"link":{"type":"string","writeOnly":true}}), &["link"]),
        "RequestId": object(json!({"request_id":{"type":"string","format":"uuid"}}), &["request_id"]),
        "JoinVerify": object(json!({"request_id":{"type":"string","format":"uuid"},"code":string}), &["request_id","code"]),
        "JoinConfirm": object(json!({"request_id":{"type":"string","format":"uuid"},"username":{"type":["string","null"]}}), &["request_id"]),
        "RegistrationSettings": settings_patch(object(json!({"expected_version":{"type":"integer","minimum":1},"allow_registration":boolean,"member_self_service":boolean,"channels":{"type":"array","items":string},"email_proof":{"type":"string","enum":["verified_account","fresh_challenge"]},"email_domains":{"type":"array","items":object(json!({"domain":string,"include_subdomains":boolean}), &["domain"])},"username_mode":{"type":"string","enum":["off","optional","required"]}}), &["expected_version"])),
        "RotateLink": object(json!({"expected_version":{"type":"integer","minimum":1},"request_id":{"type":"string","format":"uuid"}}), &["expected_version","request_id"]),
        "GovernanceOwner": object(json!({"target_account_id":{"type":"string","format":"uuid"},"expected_version":{"type":"integer","minimum":1},"request_id":{"type":"string","format":"uuid"}}), &["target_account_id","expected_version","request_id"]),
        "GovernanceArchive": object(json!({"expected_version":{"type":"integer","minimum":1},"request_id":{"type":"string","format":"uuid"},"reason":string}), &["expected_version","request_id","reason"]),
        "GovernanceRecovery": object(json!({"target_account_id":{"type":"string","format":"uuid"},"expected_version":{"type":"integer","minimum":1},"request_id":{"type":"string","format":"uuid"},"reason":string,"prepare_membership":boolean}), &["target_account_id","expected_version","request_id","reason"]),
        "TenantGovernance": tenant_governance
    });

    let personal_cookie = json!([{"PersonalCookie":[]}]);
    let origin = json!({"name":"Origin","in":"header","required":true,"schema":{"type":"string","format":"uri"},"description":"Must exactly equal the host configured personal origin."});
    let operations = [
        (
            "/auth/personal/registrations",
            "post",
            "registerPersonal",
            Some("RegisterPersonal"),
            "202",
            Some("Accepted"),
            "public",
        ),
        (
            "/auth/personal/registrations/verify",
            "post",
            "verifyPersonal",
            Some("VerifyPersonal"),
            "204",
            None,
            "public",
        ),
        (
            "/auth/personal/registrations/resend",
            "post",
            "resendPersonal",
            Some("ResendPersonal"),
            "202",
            Some("Accepted"),
            "public",
        ),
        (
            "/auth/personal/login",
            "post",
            "loginPersonal",
            Some("LoginPersonal"),
            "200",
            Some("Authenticated"),
            "public",
        ),
        (
            "/auth/personal/logout",
            "post",
            "logoutPersonal",
            None,
            "204",
            None,
            "personal",
        ),
        (
            "/auth/personal/me",
            "get",
            "personalMe",
            None,
            "200",
            Some("PersonalAccount"),
            "personal",
        ),
        (
            "/auth/personal/tenants",
            "get",
            "personalTenants",
            None,
            "200",
            Some("PersonalTenantPage"),
            "personal",
        ),
        (
            "/auth/personal/recovery/start",
            "post",
            "personalRecoveryStart",
            Some("RecoveryStart"),
            "202",
            Some("RecoveryStarted"),
            "origin",
        ),
        (
            "/auth/personal/recovery/complete",
            "post",
            "personalRecoveryComplete",
            Some("RecoveryComplete"),
            "200",
            Some("RecoveryCompleted"),
            "origin",
        ),
        (
            "/auth/personal/recovery/result",
            "post",
            "personalRecoveryResult",
            Some("RecoveryResult"),
            "200",
            Some("RecoveryCompleted"),
            "origin",
        ),
        (
            "/auth/personal/tenants",
            "post",
            "createPersonalTenant",
            Some("TenantCreate"),
            "201",
            Some("TenantCreated"),
            "personal",
        ),
        (
            "/auth/personal/tenants/{id}/leave",
            "post",
            "leavePersonalTenantByPath",
            None,
            "204",
            None,
            "personal",
        ),
        (
            "/auth/personal/tenant-membership/leave",
            "post",
            "leavePersonalTenant",
            Some("TenantId"),
            "204",
            None,
            "personal",
        ),
        (
            "/auth/personal/tenants/{id}/username",
            "put",
            "setPersonalTenantUsernameByPath",
            Some("Username"),
            "204",
            None,
            "personal",
        ),
        (
            "/auth/personal/tenant-membership/username",
            "put",
            "setPersonalTenantUsername",
            Some("ScopedUsername"),
            "204",
            None,
            "personal",
        ),
        (
            "/auth/personal/tenant-join/preview",
            "post",
            "previewPersonalTenantJoin",
            Some("JoinPreview"),
            "200",
            Some("JoinPreviewResult"),
            "personal",
        ),
        (
            "/auth/personal/tenant-join/intents/{id}/challenge",
            "post",
            "challengePersonalTenantJoin",
            Some("RequestId"),
            "202",
            Some("Accepted"),
            "personal",
        ),
        (
            "/auth/personal/tenant-join/intents/{id}/challenge/verify",
            "post",
            "verifyPersonalTenantJoin",
            Some("JoinVerify"),
            "204",
            None,
            "personal",
        ),
        (
            "/auth/personal/tenant-join/intents/{id}/confirm",
            "post",
            "confirmPersonalTenantJoin",
            Some("JoinConfirm"),
            "201",
            Some("JoinedTenant"),
            "personal",
        ),
        (
            "/auth/register",
            "post",
            "registerTenantAccount",
            Some("TenantRegistration"),
            "202",
            Some("TenantRegistered"),
            "tenant_registration",
        ),
        (
            "/auth/verify-email",
            "post",
            "verifyTenantAccountEmail",
            Some("TenantVerify"),
            "200",
            Some("TenantVerified"),
            "tenant_registration",
        ),
        (
            "/auth/resend-verification",
            "post",
            "resendTenantAccountVerification",
            Some("TenantResend"),
            "202",
            Some("Resent"),
            "tenant_registration",
        ),
        (
            "/admin/tenant-governance/self/registration",
            "get",
            "getTenantRegistrationSettings",
            None,
            "200",
            Some("RegistrationSettingsRead"),
            "admin",
        ),
        (
            "/admin/tenant-governance/self/registration",
            "patch",
            "updateTenantRegistrationSettings",
            Some("RegistrationSettings"),
            "200",
            Some("RegistrationSettingsRead"),
            "admin",
        ),
        (
            "/admin/tenant-governance/self/registration/rotate-link",
            "post",
            "rotateTenantJoinLink",
            Some("RotateLink"),
            "200",
            Some("RotatedLink"),
            "admin",
        ),
        (
            "/admin/tenant-governance/self",
            "get",
            "getTenantGovernance",
            None,
            "200",
            Some("TenantGovernance"),
            "admin",
        ),
        (
            "/admin/tenant-governance/self/admins/{subject}",
            "put",
            "appointTenantGovernanceAdmin",
            None,
            "200",
            Some("AdminMutation"),
            "admin",
        ),
        (
            "/admin/tenant-governance/self/admins/{subject}",
            "delete",
            "removeTenantGovernanceAdmin",
            None,
            "200",
            Some("AdminMutation"),
            "admin",
        ),
        (
            "/admin/tenant-governance/self/claim-owner",
            "post",
            "claimTenantOwner",
            Some("GovernanceOwner"),
            "200",
            Some("AdminMutation"),
            "admin",
        ),
        (
            "/admin/tenant-governance/self/transfer-owner",
            "post",
            "transferTenantOwner",
            Some("GovernanceOwner"),
            "200",
            Some("AdminMutation"),
            "admin",
        ),
        (
            "/admin/tenant-governance/self/archive",
            "post",
            "archiveTenant",
            Some("GovernanceArchive"),
            "200",
            Some("AdminMutation"),
            "admin",
        ),
        (
            "/admin/tenant-governance/self/owner-recovery",
            "post",
            "recoverTenantOwner",
            Some("GovernanceRecovery"),
            "200",
            Some("AdminMutation"),
            "admin",
        ),
        (
            "/admin/tenants/{tenant_id}/owner-recovery",
            "post",
            "recoverSelectedTenantOwner",
            Some("GovernanceRecovery"),
            "200",
            Some("AdminMutation"),
            "admin",
        ),
        (
            "/admin/accounts/{account_id}/authentication",
            "get",
            "getAccountAuthenticationState",
            None,
            "200",
            Some("AuthenticationState"),
            "platform_admin",
        ),
        (
            "/admin/accounts/{account_id}/authentication-freeze",
            "post",
            "freezeAccountAuthentication",
            Some("FreezeRequest"),
            "200",
            Some("AuthenticationFreezeReceipt"),
            "platform_admin",
        ),
        (
            "/admin/accounts/{account_id}/authentication-unfreeze",
            "post",
            "unfreezeAccountAuthentication",
            Some("FreezeRequest"),
            "200",
            Some("AuthenticationFreezeReceipt"),
            "platform_admin",
        ),
    ];

    let mut all_schemas = schemas;
    all_schemas["ScopedUsername"] = object(
        json!({"tenant_id":string,"username":string}),
        &["tenant_id", "username"],
    );
    all_schemas["JoinPreviewResult"] = object(
        json!({"intent_id":{"type":"string","format":"uuid"},"expires_at":integer,"policy_version":{"type":"integer","minimum":1},"required_fields":{"type":"array","items":string},"username_mode":{"type":"string","enum":["off","optional","required"]},"email_proof":{"type":"string","enum":["verified_account","fresh_challenge"]},"tenant_display_name":string}),
        &[
            "intent_id",
            "expires_at",
            "policy_version",
            "required_fields",
            "username_mode",
            "email_proof",
            "tenant_display_name",
        ],
    );
    all_schemas["Accepted"] = object(
        json!({"status":{"type":"string","const":"accepted"}}),
        &["status"],
    );
    all_schemas["JoinedTenant"] = object(
        json!({"tenant_id":string,"membership":{"type":"string","const":"active"}}),
        &["tenant_id", "membership"],
    );
    all_schemas["TenantRegistration"] = object(
        json!({"tenant_id":string,"email":string,"password":{"type":"string","writeOnly":true},"display_name":{"type":["string","null"]},"username":{"type":["string","null"]}}),
        &["tenant_id", "email", "password"],
    );
    all_schemas["TenantVerify"] = object(
        json!({"tenant_id":string,"email":string,"verification_code":string}),
        &["tenant_id", "email", "verification_code"],
    );
    all_schemas["TenantResend"] = object(
        json!({"tenant_id":string,"email":string}),
        &["tenant_id", "email"],
    );
    all_schemas["TenantRegistered"] = object(
        json!({"tenant_id":string,"account_id":{"type":"string","format":"uuid"},"account_status":{"type":"string","const":"pending_verification"},"verification_channel":{"type":"string","const":"email"},"verification_expires_at_unix_secs":integer,"delivery_status":{"type":"string"}}),
        &[
            "tenant_id",
            "account_id",
            "account_status",
            "verification_channel",
            "verification_expires_at_unix_secs",
            "delivery_status",
        ],
    );
    all_schemas["TenantVerified"] = object(
        json!({"tenant_id":string,"account_id":{"type":"string","format":"uuid"},"account_status":{"type":"string","const":"active"}}),
        &["tenant_id", "account_id", "account_status"],
    );
    all_schemas["Resent"] = object(
        json!({"status":{"type":"string","const":"verification_requested"}}),
        &["status"],
    );
    all_schemas["RegistrationSettingsRead"] = object(
        json!({"tenant_id":string,"version":{"type":"integer","minimum":1},"allowed_fixed_entries":{"type":"array","items":string},"allow_registration":boolean,"member_self_service":boolean,"channels":{"type":"array","items":string},"email_proof":{"type":"string"},"username_mode":{"type":"string"},"email_domains":{"type":"array","items":r("EmailDomain")}}),
        &[
            "tenant_id",
            "version",
            "allowed_fixed_entries",
            "member_self_service",
            "allow_registration",
            "channels",
            "email_proof",
            "username_mode",
            "email_domains",
        ],
    );
    all_schemas["EmailDomain"] = object(
        json!({"domain":string,"include_subdomains":boolean}),
        &["domain", "include_subdomains"],
    );
    all_schemas["RotatedLink"] = object(
        json!({"generation":{"type":"integer","minimum":1},"expires_at":integer,"link":{"type":["string","null"],"writeOnly":true},"personal_origin":{"type":["string","null"],"format":"uri"}}),
        &["generation", "expires_at", "link", "personal_origin"],
    );
    all_schemas["AdminMutation"] = object(
        json!({"audit_id":{"type":"string","format":"uuid"}}),
        &["audit_id"],
    );
    all_schemas["FreezeRequest"] = object(
        json!({"reason":string,"expected_version":{"type":"integer","minimum":1},"request_id":{"type":"string","format":"uuid"},"credentials_secured":{"type":"boolean","default":false}}),
        &["reason", "expected_version", "request_id"],
    );
    all_schemas["AuthenticationState"] = object(
        json!({"account_id":{"type":"string","format":"uuid"},"frozen":boolean,"version":{"type":"integer","minimum":1}}),
        &["account_id", "frozen", "version"],
    );
    all_schemas["AuthenticationFreezeReceipt"] = object(
        json!({"account_id":{"type":"string","format":"uuid"},"frozen":boolean,"version":{"type":"integer","minimum":1},"audit_id":{"type":"string","format":"uuid"}}),
        &["account_id", "frozen", "version", "audit_id"],
    );

    all_schemas["PersonalTenantPage"]["properties"]["tenants"]["items"] = r("PersonalTenant");
    let mut all_paths = serde_json::Map::new();
    for (path, method, operation_id, request_schema, success, success_schema, guard) in operations {
        let body = request_schema.map(r);
        let mut responses = json!({
            "400":response("400",Some(r("AnyError"))),
            "401":response("401",Some(r("AnyError"))),
            "403":response("403",Some(r("AnyError"))),
            "409":response("409",Some(r("AnyError"))),
            "413":response("413",Some(r("AnyError"))),
            "500":response("500",Some(r("AnyError"))),
            "503":response("503",Some(r("AnyError")))
        });
        responses[success] = response(success, success_schema.map(r));
        if path == "/auth/personal/login" {
            responses["202"] = response("202", Some(r("EmailVerificationRequired")));
            responses["202"]["description"] = json!("The original password matched. Complete the email check and sign in again. No personal session is issued.");
        }
        let mut operation = json!({
            "operationId":operation_id,
            "responses":responses,
            "description":guard
        });
        if let Some(schema) = body {
            operation["requestBody"] =
                json!({"required":true,"content":{"application/json":{"schema":schema}}});
        }
        if guard == "personal" {
            operation["security"] = personal_cookie.clone();
        }
        if guard == "origin" || guard == "public" || guard == "personal" {
            operation["parameters"] = json!([origin]);
        }
        if guard == "admin" {
            operation["security"] = json!([{"Bearer":[]}]);
            operation["parameters"] = json!([{"name":"x-embedded-idp-tenant-id","in":"header","required":false,"schema":string}]);
        }
        if guard == "platform_admin" {
            operation["security"] = json!([{"Bearer":[]}]);
            operation["parameters"] = json!([{"name":"x-embedded-idp-tenant-id","in":"header","required":false,"schema":{"type":"string","const":"0"},"description":"Optional; if present the value must be the platform tenant 0."}]);
        }
        if guard == "tenant_registration" {
            operation["parameters"] = json!([{"name":"x-embedded-idp-tenant-id","in":"header","required":true,"schema":string}]);
        }
        if path.contains("{id}")
            || path.contains("{subject}")
            || path.contains("{tenant_id}")
            || path.contains("{account_id}")
        {
            let name = if path.contains("{tenant_id}") {
                "tenant_id"
            } else if path.contains("{account_id}") {
                "account_id"
            } else if path.contains("{subject}") {
                "subject"
            } else {
                "id"
            };
            let mut parameters = operation["parameters"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            parameters.push(json!({"name":name,"in":"path","required":true,"schema":string}));
            operation["parameters"] = json!(parameters);
        }
        if path == "/admin/tenant-governance/self/admins/{subject}" {
            let mut parameters = operation["parameters"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            parameters.extend([
                json!({"name":"If-Match","in":"header","required":true,"schema":{"type":"string","pattern":"^\\\"[1-9][0-9]*\\\"$"}}),
                json!({"name":"Idempotency-Key","in":"header","required":true,"schema":{"type":"string","format":"uuid"}})
            ]);
            operation["parameters"] = json!(parameters);
        }
        if path == "/auth/personal/tenants/{id}/leave"
            || path == "/auth/personal/tenants/{id}/username"
        {
            let mut parameters = operation["parameters"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            parameters.push(json!({"name":"id","in":"path","required":true,"schema":string}));
            operation["parameters"] = json!(parameters);
        }
        if operation_id == "loginPersonal" {
            operation["responses"]["200"]["headers"]["Set-Cookie"] =
                json!({"description":"Host-configured HttpOnly personal session cookie."});
        }
        if operation_id == "logoutPersonal" {
            operation["responses"]["204"]["headers"]["Set-Cookie"] =
                json!({"description":"Clears the host-configured personal session cookie."});
        }
        if path == "/auth/personal/tenants" && method == "get" {
            operation["parameters"] = json!([
                {"name":"limit","in":"query","required":false,"schema":{"type":"integer","minimum":1,"maximum":100}},
                {"name":"cursor","in":"query","required":false,"schema":{"type":"string"}}
            ]);
        }
        all_paths.entry(path).or_insert_with(|| json!({}))[method] = operation;
    }

    add_branding_contract(&mut all_schemas, &mut all_paths);

    json!({
        "openapi":"3.1.0",
        "info":{"title":"Embedded IDP V4 personal identity and tenant governance","version":env!("CARGO_PKG_VERSION")},
        "servers":[{"url":"/"}],
        "components":{"schemas":all_schemas,"securitySchemes":{"PersonalCookie":{"type":"apiKey","in":"cookie","name":"HOST_CONFIGURED_PERSONAL_COOKIE"},"Bearer":{"type":"http","scheme":"bearer"}}},
        "paths":all_paths
    })
}

fn add_branding_contract(schemas: &mut Value, paths: &mut serde_json::Map<String, Value>) {
    let string = json!({"type":"string"});
    let nullable_string = json!({"type":["string","null"]});
    let uuid = json!({"type":"string","format":"uuid"});
    let fields = json!({
        "display_name":nullable_string,
        "tagline":nullable_string,
        "locale":nullable_string,
        "primary_color":nullable_string,
        "logo_asset_id":{"type":["string","null"],"format":"uuid"}
    });
    schemas["TenantBrandingFields"] = object(
        fields.clone(),
        &[
            "display_name",
            "tagline",
            "locale",
            "primary_color",
            "logo_asset_id",
        ],
    );
    schemas["PublishedTenantBranding"] = object(
        json!({
            "version":{"type":"integer","minimum":1},
            "display_name":nullable_string,
            "tagline":nullable_string,
            "locale":nullable_string,
            "primary_color":nullable_string,
            "logo_asset_id":{"type":["string","null"],"format":"uuid"},
            "asset_id":{"type":["string","null"],"format":"uuid"}
        }),
        &[
            "version",
            "display_name",
            "tagline",
            "locale",
            "primary_color",
            "logo_asset_id",
            "asset_id",
        ],
    );
    schemas["TenantBrandingSnapshot"] = object(
        json!({
            "tenant_id":string,
            "version":{"type":"integer","minimum":1},
            "draft":r("TenantBrandingFields"),
            "published":{"oneOf":[r("PublishedTenantBranding"),{"type":"null"}]},
            "previous_published":{"oneOf":[r("PublishedTenantBranding"),{"type":"null"}]}
        }),
        &[
            "tenant_id",
            "version",
            "draft",
            "published",
            "previous_published",
        ],
    );
    schemas["TenantBrandingReceipt"] = object(
        json!({
            "tenant_id":string,
            "version":{"type":"integer","minimum":1},
            "draft":r("TenantBrandingFields"),
            "published":{"oneOf":[r("PublishedTenantBranding"),{"type":"null"}]},
            "previous_published":{"oneOf":[r("PublishedTenantBranding"),{"type":"null"}]},
            "audit_id":uuid
        }),
        &[
            "tenant_id",
            "version",
            "draft",
            "published",
            "previous_published",
            "audit_id",
        ],
    );
    let mut draft = fields.as_object().unwrap().clone();
    draft.insert(
        "expected_version".into(),
        json!({"type":"integer","minimum":1}),
    );
    draft.insert("request_id".into(), uuid.clone());
    schemas["TenantBrandingDraft"] =
        object(Value::Object(draft), &["expected_version", "request_id"]);
    schemas["TenantBrandingMutation"] = object(
        json!({
            "expected_version":{"type":"integer","minimum":1},"request_id":uuid
        }),
        &["expected_version", "request_id"],
    );
    schemas["TenantBrandingLogo"] = object(json!({"logo_asset_id":uuid}), &["logo_asset_id"]);

    let error_responses = json!({
        "400":response("400",Some(r("AnyError"))),
        "401":response("401",Some(r("AnyError"))),
        "403":response("403",Some(r("AnyError"))),
        "404":response("404",Some(r("AnyError"))),
        "409":response("409",Some(r("AnyError"))),
        "413":response("413",Some(r("AnyError"))),
        "415":response("415",Some(r("AnyError"))),
        "500":response("500",Some(r("AnyError"))),
        "503":response("503",Some(r("AnyError")))
    });
    let admin_security = json!([{"Bearer":[]}]);
    let self_tenant = json!([{
        "name":"x-embedded-idp-tenant-id","in":"header","required":false,"schema":{"type":"string"},
        "description":"Optional for tenant actors. Platform administrators must supply the target tenant."
    }]);
    let platform_tenant = json!([{
        "name":"x-embedded-idp-tenant-id","in":"header","required":false,"schema":{"type":"string","const":"0"},
        "description":"Optional; if present the value must be the platform tenant 0."
    }]);
    let path_tenant =
        json!([{"name":"tenant","in":"path","required":true,"schema":{"type":"string"}}]);
    let path_asset = json!([{"name":"asset","in":"path","required":true,"schema":uuid}]);

    let mut add_json = |path: &str,
                        method: &str,
                        operation_id: &str,
                        success_schema: &str,
                        headers: Value,
                        body_schema: Option<&str>| {
        let mut operation = json!({
            "operationId":operation_id,
            "description":"Tenant branding management; authorization is checked against the active tenant or platform context.",
            "security":admin_security,
            "parameters":headers,
            "responses":error_responses.clone()
        });
        operation["responses"]["200"] = response("200", Some(r(success_schema)));
        if let Some(schema) = body_schema {
            operation["requestBody"] =
                json!({"required":true,"content":{"application/json":{"schema":r(schema)}}});
        }
        paths.entry(path).or_insert_with(|| json!({}))[method] = operation;
    };

    add_json(
        "/admin/tenant-branding/self",
        "get",
        "readSelfTenantBranding",
        "TenantBrandingSnapshot",
        self_tenant.clone(),
        None,
    );
    add_json(
        "/admin/tenant-branding/self",
        "put",
        "writeSelfTenantBrandingDraft",
        "TenantBrandingReceipt",
        self_tenant.clone(),
        Some("TenantBrandingDraft"),
    );
    add_json(
        "/admin/tenants/{tenant}/branding",
        "get",
        "readTenantBranding",
        "TenantBrandingSnapshot",
        [
            &platform_tenant.as_array().unwrap()[..],
            &path_tenant.as_array().unwrap()[..],
        ]
        .concat()
        .into(),
        None,
    );
    add_json(
        "/admin/tenants/{tenant}/branding",
        "put",
        "writeTenantBrandingDraft",
        "TenantBrandingReceipt",
        [
            &platform_tenant.as_array().unwrap()[..],
            &path_tenant.as_array().unwrap()[..],
        ]
        .concat()
        .into(),
        Some("TenantBrandingDraft"),
    );
    let platform_headers = [
        &platform_tenant.as_array().unwrap()[..],
        &path_tenant.as_array().unwrap()[..],
    ]
    .concat()
    .into();
    drop(add_json);
    add_branding_mutations(
        paths,
        "/admin/tenants/{tenant}/branding",
        "tenant",
        &platform_headers,
        &admin_security,
        &error_responses,
        &r("TenantBrandingMutation"),
    );
    add_branding_mutations(
        paths,
        "/admin/tenant-branding/self",
        "self",
        &self_tenant,
        &admin_security,
        &error_responses,
        &r("TenantBrandingMutation"),
    );

    for (path, operation_id, security, parameters) in [
        (
            "/admin/tenant-branding/self/logo-preview/{asset}",
            "previewSelfTenantBrandingLogo",
            admin_security.clone(),
            [
                &self_tenant.as_array().unwrap()[..],
                &path_asset.as_array().unwrap()[..],
            ]
            .concat(),
        ),
        (
            "/admin/tenants/{tenant}/branding/logo-preview/{asset}",
            "previewTenantBrandingLogo",
            admin_security.clone(),
            [
                &platform_tenant.as_array().unwrap()[..],
                &path_tenant.as_array().unwrap()[..],
                &path_asset.as_array().unwrap()[..],
            ]
            .concat(),
        ),
    ] {
        let mut responses = error_responses.clone();
        responses["200"] = json!({"description":"Re-encoded PNG preview","headers":{"Content-Type":{"schema":{"type":"string","const":"image/png"}},"Cache-Control":{"schema":{"type":"string","const":"no-store"}}},"content":{"image/png":{"schema":{"type":"string","format":"binary"}}}});
        paths.entry(path).or_insert_with(|| json!({}))["get"] = json!({
            "operationId":operation_id,"description":"Private preview; requires current tenant or platform authorization.",
            "security":security,"parameters":parameters,"responses":responses
        });
    }

    for (path, prefix, headers) in [
        (
            "/admin/tenant-branding/self/logo",
            "SelfTenantBranding",
            self_tenant,
        ),
        (
            "/admin/tenants/{tenant}/branding/logo",
            "TenantBranding",
            platform_headers,
        ),
    ] {
        let mut parameters = headers.as_array().cloned().unwrap_or_default();
        parameters.extend([
            json!({"name":"Content-Type","in":"header","required":true,"schema":{"type":"string","const":"image/png"}}),
            json!({"name":"If-Match","in":"header","required":true,"schema":{"type":"string","pattern":"^\"[1-9][0-9]*\"$"}}),
            json!({"name":"Idempotency-Key","in":"header","required":true,"schema":{"type":"string","format":"uuid"}})
        ]);
        let mut responses = error_responses.clone();
        responses["200"] = response("200", Some(r("TenantBrandingLogo")));
        paths.entry(path).or_insert_with(|| json!({}))["put"] = json!({
            "operationId":format!("upload{prefix}Logo"),
            "description":"Upload a PNG; request body is limited to 262144 bytes and normalized before storage.",
            "security":admin_security,"parameters":parameters,
            "requestBody":{"required":true,"content":{"image/png":{"schema":{"type":"string","format":"binary","contentMediaType":"image/png","maxLength":262144}}}},
            "responses":responses
        });
    }

    paths.insert(
        "/branding/assets/{asset}".into(),
        json!({
            "get":{
                "operationId":"readPublishedBrandingAsset",
                "description":"Publicly serves only the active tenant's currently published asset; stale or unknown asset IDs return 404.",
                "parameters":path_asset,
                "responses":{
                    "200":{"description":"Published PNG","headers":{"Content-Type":{"schema":{"type":"string","const":"image/png"}},"Cache-Control":{"schema":{"type":"string","const":"no-store"}}},"content":{"image/png":{"schema":{"type":"string","format":"binary"}}}},
                    "404":{"description":"Asset not published or no longer active"},
                    "503":response("503",Some(r("AnyError")))
                }
            }
        }),
    );
}

fn add_branding_mutations(
    paths: &mut serde_json::Map<String, Value>,
    base: &str,
    prefix: &str,
    headers: &Value,
    security: &Value,
    error_responses: &Value,
    body_schema: &Value,
) {
    for (suffix, action) in [("publish", "Publish"), ("rollback", "Rollback")] {
        let path = format!("{base}/{suffix}");
        let mut responses = error_responses.clone();
        responses["200"] = response("200", Some(r("TenantBrandingReceipt")));
        paths.entry(path).or_insert_with(|| json!({}))["post"] = json!({
            "operationId":format!("{action}{prefix}TenantBranding"),
            "description":"Commit an idempotent tenant branding publish or rollback using the expected version.",
            "security":security,"parameters":headers,
            "requestBody":{"required":true,"content":{"application/json":{"schema":body_schema}}},
            "responses":responses
        });
    }
}
