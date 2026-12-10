//! Independently mounted resource-decision and service-management contracts.
use serde_json::{json, Value};

fn schema(name: &str) -> Value {
    json!({"$ref":format!("#/components/schemas/{name}")})
}
fn array(item: Value) -> Value {
    json!({"type":"array","items":item})
}
fn object(properties: Value, required: &[&str]) -> Value {
    json!({"type":"object","additionalProperties":false,"properties":properties,"required":required})
}
fn json_response(s: Value) -> Value {
    json!({"description":"JSON response","headers":{"Cache-Control":{"schema":{"type":"string","const":"no-store"}}},
        "content":{"application/json":{"schema":s}}})
}

pub fn document() -> Value {
    let string = json!({"type":"string"});
    let number = json!({"type":"integer","minimum":0});
    let time_or_null = json!({"type":["integer","null"],"minimum":0});
    let id = json!({"type":"string","format":"uuid"});
    let ttl = json!({"type":"integer","minimum":1,"maximum":7776000,"default":2592000});
    let mut schemas = json!({
        "UserInfoRequest":object(json!({"business_id":string,"token_profile":string,"subject_token":{"type":"string","writeOnly":true,"minLength":1,"maxLength":16384}}),&["business_id","token_profile","subject_token"]),
        "UserInfoFieldsRequest":object(json!({"business_id":string,"token_profile":string,"subject_token":{"type":"string","writeOnly":true,"minLength":1,"maxLength":16384},
            "fields":{"type":"array","minItems":1,"maxItems":3,"uniqueItems":true,"items":{"enum":["profile","email","entitlements"]}}}),&["business_id","token_profile","subject_token","fields"]),
        "UserInfoFields":object(json!({"tenant_id":string,"business_id":string,"account_id":string,"display_name":{"type":["string","null"]},
            "email":string,"roles":array(schema("ScopedRole"))}),&["tenant_id","business_id","account_id"]),
        "ScopedRole":object(json!({"role_id":string,"key":string,"name":string,"scope_kind":{"type":"string","enum":["business","type","instance"]},
            "resource_type":{"type":["string","null"]},"resource_id":{"type":["string","null"]},
            "permissions":array(object(json!({"resource_type":string,"action":string}),&["resource_type","action"]))}),&["role_id","key","name","scope_kind","resource_type","resource_id","permissions"]),
        "UserInfo":object(json!({"tenant_id":string,"business_id":string,"account_id":string,"display_name":{"type":["string","null"]},
            "email":string,"roles":array(schema("ScopedRole"))}),&["tenant_id","business_id","account_id","display_name","email","roles"]),
        "Check":object(json!({"resource_type":string,"action":string,"resource_id":{"type":"string","minLength":1,"maxLength":256}}),&["resource_type","action","resource_id"]),
        "DecisionRequest":object(json!({"business_id":string,"token_profile":string,"subject_token":{"type":"string","writeOnly":true,"minLength":1,"maxLength":16384},
            "checks":{"type":"array","minItems":1,"maxItems":100,"items":schema("Check")}}),&["business_id","token_profile","subject_token","checks"]),
        "Decision":object(json!({"index":number,"decision":{"type":"string","enum":["allow","deny"]}}),&["index","decision"]),
        "Decisions":object(json!({"tenant_id":string,"business_id":string,"results":array(schema("Decision"))}),&["tenant_id","business_id","results"]),
        "Error":object(json!({"error":string,"service_id":string,"credential_id":string}),&["error"]),
        "AdminError":{"oneOf":[schema("Error"),{"type":"object","required":["code","message"],"properties":{"code":string,"message":string}}]},
    });
    let management_schemas = json!({
        "AuthenticationMode":{"type":"string","enum":["direct","dual","oauth_only"]},
        "AuthenticationMethod":{"type":"string","enum":["client_secret_basic","private_key_jwt","tls_client_auth"]},
        "AuthenticationSettings":object(json!({"mode":schema("AuthenticationMode"),"method":schema("AuthenticationMethod"),"version":{"type":"integer","minimum":1},"supported_methods":array(schema("AuthenticationMethod")),"issuer":string,"token_endpoint":string,"mtls_token_endpoint":{"type":["string","null"]}}),&["mode","method","version"]),
        "AuthenticationChange":object(json!({"request_id":id,"expected_version":{"type":"integer","minimum":1},"mode":schema("AuthenticationMode"),"method":schema("AuthenticationMethod"),
            "reason":{"type":"string","minLength":1,"maxLength":512},"confirmed":{"const":true}}), &["request_id","expected_version","mode","reason","confirmed"]),
        "OAuthMaterial":object(json!({"material_id":id,"method":schema("AuthenticationMethod"),"key_id":string,
            "expires_at":number,"retire_at":time_or_null,"revoked":{"type":"boolean"}}),&["material_id","method","key_id","expires_at","retire_at","revoked"]),
        "OAuthMaterials":object(json!({"items":array(schema("OAuthMaterial"))}),&["items"]),
        "OAuthMaterialInput":object(json!({"request_id":id,"method":schema("AuthenticationMethod"),"public_material":string,
            "expires_at":number,"replacing":id,"overlap_seconds":{"type":"integer","minimum":0,"maximum":86400}}),&["request_id","method","public_material","expires_at"]),
        "UsageBucket":object(json!({"hour":number,"mode":{"enum":["direct","exchange","oauth"]},"endpoint":{"enum":["decisions","userinfo","token"]},"outcome":string,"count":number}), &["hour","mode","endpoint","outcome","count"]),
        "CredentialUsage":object(json!({"credential_id":id,"last_authenticated_at":time_or_null,"last_success_at":time_or_null,
            "observed_through":time_or_null,"completeness":{"const":"unknown"},"buckets":array(schema("UsageBucket"))}),
            &["credential_id","last_authenticated_at","last_success_at","observed_through","completeness","buckets"]),
        "GrantScope":{"type":"string","enum":["decisions.check","userinfo.profile","userinfo.email","userinfo.entitlements"]},
        "GrantBinding":object(json!({"business_id":string,"token_profile":string,"scopes":{"type":"array","uniqueItems":true,"maxItems":4,"items":schema("GrantScope")}}),&["business_id","token_profile","scopes"]),
        "GrantUpdate":object(json!({"request_id":id,"expected_version":{"type":"integer","minimum":1},"bindings":array(schema("GrantBinding")),
            "confirmed_additions":array(schema("GrantBinding")),"reason":{"type":"string","minLength":1,"maxLength":512}}),&["request_id","expected_version","bindings"]),
        "GrantReceipt":object(json!({"service_id":string,"grant_version":{"type":"integer","minimum":1}}),&["service_id","grant_version"]),
        "BindingOptions":object(json!({"items":array(schema("BoundProfile")),"next_cursor":{"type":["string","null"]},"has_more":{"type":"boolean"},"grants_enabled":{"type":"boolean"}}),&["items","next_cursor","has_more","grants_enabled"]),
        "Binding":object(json!({"business_id":string,"token_profile":string,"scopes":{"type":"array","uniqueItems":true,"maxItems":4,"items":schema("GrantScope")},"expected":object(json!({"client_id":string,"issuer":string,"audience":string}),&["client_id","issuer","audience"])}),&["business_id","token_profile"]),
        "BoundProfile":object(json!({"business_id":string,"token_profile":string,"issuer":string,"audience":string,"client_id":string,"scopes":array(schema("GrantScope"))}),&["business_id","token_profile","issuer","audience","client_id"]),
        "Register":object(json!({"request_id":id,"name":string,"read_user_info":{"type":"boolean","default":false},"bindings":array(schema("Binding")),"ttl_seconds":ttl}),&["request_id","name","bindings"]),
        "Issue":object(json!({"request_id":id,"ttl_seconds":ttl}),&["request_id"]),
        "Rotate":object(json!({"request_id":id,"ttl_seconds":ttl,"overlap_seconds":{"type":"integer","minimum":0,"maximum":86400,"default":3600}}),&["request_id"]),
        "Operation":object(json!({"request_id":id}),&["request_id"]),
        "Credential":object(json!({"credential_id":string,"issued_at_unix_secs":number,"expires_at_unix_secs":number,
            "old_valid_until_unix_secs":time_or_null,"revoked_at_unix_secs":time_or_null,"usable":{"type":"boolean"},
            "status":{"type":"string","enum":["current","retiring","retired","expired","revoked"]}}),
            &["credential_id","issued_at_unix_secs","expires_at_unix_secs","old_valid_until_unix_secs","revoked_at_unix_secs","status","usable"]),
        "Service":object(json!({"service_id":string,"tenant_id":string,"name":string,"read_user_info":{"type":"boolean"},"grant_version":{"type":"integer","minimum":1},"status":{"type":"string","enum":["active","disabled"]},
            "created_at_unix_secs":number,"bindings":array(schema("BoundProfile")),"credentials":array(schema("Credential"))}),
            &["service_id","tenant_id","name","read_user_info","grant_version","status","created_at_unix_secs","bindings","credentials"]),
        "ServicePage":object(json!({"items":array(schema("Service")),"next_cursor":{"type":["string","null"]},"has_more":{"type":"boolean"}}),&["items","next_cursor","has_more"]),
        "Issued":object(json!({"service_id":string,"service":schema("Service"),"credential_id":string,"credential_secret":{"type":"string","description":"Returned once at successful issuance."},
            "expires_at_unix_secs":number,"old_credential_id":string,"old_valid_until_unix_secs":number}),
            &["service_id","service","credential_id","credential_secret","expires_at_unix_secs"]),
    });
    schemas
        .as_object_mut()
        .expect("integration schemas object")
        .extend(
            management_schemas
                .as_object()
                .expect("management schemas object")
                .clone(),
        );
    let mut paths = json!({});
    for (path, method, name, payload, success, status) in [
        (
            "/integration/v1/userinfo",
            "post",
            "integrationUserInfo",
            Some("UserInfoRequest"),
            "UserInfo",
            "200",
        ),
        (
            "/integration/v2/userinfo",
            "post",
            "integrationUserInfoFields",
            Some("UserInfoFieldsRequest"),
            "UserInfoFields",
            "200",
        ),
        (
            "/integration/v1/decisions",
            "post",
            "integrationDecide",
            Some("DecisionRequest"),
            "Decisions",
            "200",
        ),
        (
            "/admin/integration/binding-options",
            "get",
            "previewIntegrationBinding",
            None,
            "BoundProfile",
            "200",
        ),
        (
            "/admin/integration/services/{id}/materials",
            "get",
            "listOAuthMaterials",
            None,
            "OAuthMaterials",
            "200",
        ),
        (
            "/admin/integration/services/{id}/materials",
            "post",
            "registerOAuthMaterial",
            Some("OAuthMaterialInput"),
            "OAuthMaterial",
            "201",
        ),
        (
            "/admin/integration/services/{id}/materials/{kid}/revoke",
            "post",
            "revokeOAuthMaterial",
            Some("Operation"),
            "OAuthMaterial",
            "200",
        ),
        (
            "/admin/integration/services/{id}/credentials/{kid}/usage",
            "get",
            "integrationCredentialUsage",
            None,
            "CredentialUsage",
            "200",
        ),
        (
            "/admin/integration/services/{id}/authentication",
            "get",
            "integrationAuthentication",
            None,
            "AuthenticationSettings",
            "200",
        ),
        (
            "/admin/integration/services/{id}/authentication",
            "put",
            "updateIntegrationAuthentication",
            Some("AuthenticationChange"),
            "AuthenticationSettings",
            "200",
        ),
        (
            "/admin/integration/services/{id}/grants",
            "put",
            "updateIntegrationGrants",
            Some("GrantUpdate"),
            "GrantReceipt",
            "200",
        ),
        (
            "/admin/integration/services",
            "get",
            "listIntegrationServices",
            None,
            "ServicePage",
            "200",
        ),
        (
            "/admin/integration/services",
            "post",
            "registerIntegrationService",
            Some("Register"),
            "Issued",
            "201",
        ),
        (
            "/admin/integration/services/{id}",
            "get",
            "getIntegrationService",
            None,
            "Service",
            "200",
        ),
        (
            "/admin/integration/services/{id}/credentials",
            "post",
            "issueIntegrationCredential",
            Some("Issue"),
            "Issued",
            "201",
        ),
        (
            "/admin/integration/services/{id}/credentials/{kid}/rotate",
            "post",
            "rotateIntegrationCredential",
            Some("Rotate"),
            "Issued",
            "201",
        ),
        (
            "/admin/integration/services/{id}/credentials/{kid}/revoke",
            "post",
            "revokeIntegrationCredential",
            Some("Operation"),
            "Service",
            "200",
        ),
        (
            "/admin/integration/services/{id}/disable",
            "post",
            "disableIntegrationService",
            Some("Operation"),
            "Service",
            "200",
        ),
    ] {
        let admin = path.starts_with("/admin/");
        let mut params = Vec::new();
        if admin {
            params.push(json!({"name":"x-embedded-idp-tenant-id","in":"header","required":false,"schema":string,
                "description":"Management-selected target subject to authenticated tenant scope."}));
        }
        for param in ["id", "kid"] {
            if path.contains(&format!("{{{param}}}")) {
                params.push(json!({"name":param,"in":"path","required":true,"schema":string}));
            }
        }
        if name == "previewIntegrationBinding" {
            for field in ["business_id", "token_profile"] {
                params.push(json!({"name":field,"in":"query","schema":string}));
            }
        }
        if name == "listIntegrationServices" || name == "previewIntegrationBinding" {
            params.push(json!({"name":"cursor","in":"query","schema":string}));
            params.push(json!({"name":"limit","in":"query","schema":{"type":"integer","minimum":1,"maximum":100,"default":50}}));
        }
        if name == "integrationCredentialUsage" {
            for field in ["from", "to"] {
                params.push(json!({"name":field,"in":"query","schema":number}));
            }
        }
        let mut op = json!({"operationId":name,"security":if admin{json!([{"ManagementBearer":[]}])}else{json!([{"ServiceCredential":[]}])},
            "parameters":params,"responses":{}});
        op["responses"][status] = if name == "previewIntegrationBinding" {
            json_response(json!({"oneOf":[schema("BoundProfile"),schema("BindingOptions")]}))
        } else {
            json_response(schema(success))
        };
        if name == "previewIntegrationBinding"
            || name == "updateIntegrationGrants"
            || name == "integrationUserInfoFields"
        {
            op["description"] = json!(match name {
                "previewIntegrationBinding" => "Pass both business_id and token_profile for one exact tuple, or cursor and limit for the target tenant directory.",
                _ => "Available only on hosts that enabled fine-grained grants for all resource call paths.",
            });
        }
        let mut failures = vec!["400", "401", "403", "503"];
        if payload.is_some() {
            failures.push("413");
        }
        if admin {
            failures.push("404");
            if payload.is_some() {
                failures.push("409");
            }
        }
        for code in failures {
            op["responses"][code] =
                json_response(schema(if admin { "AdminError" } else { "Error" }));
        }
        if let Some(body) = payload {
            op["requestBody"] =
                json!({"required":true,"content":{"application/json":{"schema":schema(body)}}});
        }
        if !admin {
            for response in op["responses"]
                .as_object_mut()
                .expect("responses object")
                .values_mut()
            {
                response["headers"]["X-Request-Id"] = json!({"description":"Server-generated correlation ID","schema":{"type":"string","format":"uuid"}});
            }
        }
        paths[path][method] = op;
    }
    json!({"openapi":"3.1.0","info":{"title":"Integration decisions and credential management","version":env!("CARGO_PKG_VERSION")},
        "paths":paths,"components":{"schemas":schemas,"securitySchemes":{"ManagementBearer":{"type":"http","scheme":"bearer"},
        "ServiceCredential":{"type":"http","scheme":"bearer"}}}})
}
