use super::{
    login,
    security_runtime::{LocalSmtp, SmtpBehavior},
    token, Db,
};
use embedded_idp_core::access::TenancyMode;
use serde_json::{json, Value};
use std::{
    env, fs,
    io::Write,
    net::TcpListener,
    path::Path,
    process::{Command, Stdio},
};

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn shared_account_membership_and_permissions_are_isolated_between_products() {
    const A: &str = "product-a";
    const B: &str = "product-b";
    const ADMIN_A: &str = "owner-a@example.test";
    const ADMIN_B: &str = "owner-b@example.test";
    const ADMIN_PASSWORD: &str = "Fixture-Owner123";
    const MEMBER: &str = "shared@example.test";
    const MEMBER_PASSWORD: &str = "Fixture-Member123";

    let db = Db::new(TenancyMode::Enabled);
    db.bootstrap();
    db.seed_management_client();
    let platform = db.start();
    let login_platform = login(&platform, true, "admin@example.test", "Runtime-Admin123");
    let platform_token = Some(token(&login_platform));
    for (tenant, email) in [(A, ADMIN_A), (B, ADMIN_B)] {
        let created = platform.json(
            "POST",
            "/api/admin/tenants",
            platform_token,
            None,
            Some(json!({
                "tenant_id":tenant,"name":tenant,"allow_registration":tenant == A,
                "administrator":{"kind":"new","email":email,"password":ADMIN_PASSWORD}
            })),
            201,
        );
        assert_eq!(created["tenant"]["tenant_id"], tenant);
        platform.json(
            "POST",
            "/api/admin/clients/upsert",
            platform_token,
            None,
            Some(json!({"client_id":tenant,"client_name":tenant,
                "redirect_uris":["http://127.0.0.1/callback"],
                "client_type":"public_desktop","pkce_required":true})),
            200,
        );
    }
    let created = platform.json(
        "POST",
        "/api/admin/platform/accounts",
        platform_token,
        None,
        Some(json!({"tenant_id":A,"email":MEMBER,"password":MEMBER_PASSWORD})),
        200,
    );
    let id = created["account"]["account_id"].as_str().unwrap();
    let account = format!("/api/admin/accounts/{id}");
    let status = format!("/api/admin/members/{id}/status");
    platform.json("GET", &account, platform_token, Some(B), None, 404);
    let joined = platform.json(
        "POST",
        &format!("/api/admin/members/{id}/bind"),
        platform_token,
        Some(B),
        Some(json!({})),
        200,
    );
    assert_eq!(joined["membership"]["account_id"], id);
    assert_eq!(joined["membership"]["tenant_id"], B);
    assert!(joined["audit_id"].is_string());

    // The deployment-shaped phase uses one explicitly configured runtime.
    // Keep the fixed platform fixture available for the optional browser checks.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    db.explicit_command(port, TenancyMode::Enabled, "/api", "/console");
    let mut config: Value =
        serde_json::from_slice(&fs::read(db.dir.join("explicit.json")).unwrap()).unwrap();
    config["management"]["tenant_policy"] = json!({"kind":"choose"});
    let smtp = LocalSmtp::start(SmtpBehavior::Accept);
    config["runtime"]["email"] = json!({
        "mode":"smtp", "smtp":{"host":"127.0.0.1","port":smtp.port(),"tls_mode":"plain"},
        "from_email":"sender@example.test","subject":"Registration verification"
    });
    config["business_entries"] = json!([
        {"login_entry": A, "client_id": A, "tenant_policy":{"kind":"fixed","tenant_id":A},"mount_prefix":"/product-a","registration_enabled":true},
        {"login_entry": B, "client_id": B, "tenant_policy":{"kind":"fixed","tenant_id":B},"mount_prefix":"/product-b","registration_enabled":true}
    ]);
    let host = db.start_command(port, &mut db.explicit_command_from_config(config));
    let admin_login = |email: &str, tenant: &str| {
        let choose = login(&host, true, email, ADMIN_PASSWORD);
        assert_eq!(choose["status"], "tenant_selection_required");
        let ticket = choose["selection_ticket"].as_str().unwrap();
        let session = host.json(
            "POST",
            "/api/admin/auth/tenant-selection/complete",
            Some(ticket),
            None,
            Some(json!({"tenant_id":tenant})),
            200,
        );
        assert_eq!(session["session"]["tenant_id"], tenant);
        session
    };
    let admin_a = admin_login(ADMIN_A, A);
    let admin_b = admin_login(ADMIN_B, B);
    let access_a = Some(token(&admin_a));
    let access_b = Some(token(&admin_b));
    let detail_a = host.json("GET", &account, access_a, None, None, 200);
    let detail_b = host.json("GET", &account, access_b, None, None, 200);
    assert_eq!(detail_a["account_id"], id);
    assert_eq!(detail_b["account_id"], id);
    assert_eq!(detail_a["membership"]["tenant_id"], A);
    assert_eq!(detail_b["membership"]["tenant_id"], B);

    // Keep the registration router mounted on both entries so the test proves
    // the tenant policy is enforced, rather than merely seeing a missing route.
    let signup_email = "signup@example.test";
    let signup_password = "Fixture-Signup123";
    let signup =
        |tenant, email| json!({"tenant_id":tenant,"email":email,"password":signup_password});
    let closed = host.json(
        "POST",
        "/product-b/auth/register",
        None,
        None,
        Some(signup(B, signup_email)),
        403,
    );
    assert_eq!(closed["code"], "registration_disabled");
    // Read the fixture DB to rule out a hidden account creation on denial.
    let account_count: i64 = db
        .adapter
        .connect()
        .unwrap()
        .query_one(
            &format!(
                "select count(*) from {}.accounts where email=$1",
                db.adapter.schema_name()
            ),
            &[&signup_email],
        )
        .unwrap()
        .get(0);
    assert_eq!(account_count, 0);
    assert_eq!(smtp.connection_count(), 0);
    let pending = host.json(
        "POST",
        "/product-a/auth/register",
        None,
        None,
        Some(signup(A, signup_email)),
        202,
    );
    assert_eq!(pending["account_status"], "pending_verification");
    assert_eq!(pending["tenant_id"], A);
    assert!(pending.get("verification_code").is_none());
    let pending_id = pending["account_id"].as_str().unwrap();
    let pending_path = format!("/api/admin/accounts/{pending_id}");
    host.json("GET", &pending_path, access_b, None, None, 404);
    host.json(
        "POST",
        "/product-a/auth/register",
        None,
        None,
        Some(signup(A, ADMIN_B)),
        409,
    );
    // The code must come from the SMTP transaction, never from a response or
    // the database. The following login calls exercise the actual tenant gates.
    let pending_login = json!({"email":signup_email,"password":signup_password});
    host.json(
        "POST",
        "/product-a/auth/login",
        None,
        None,
        Some(pending_login.clone()),
        401,
    );
    let message = smtp
        .captured_message()
        .expect("test mailbox did not receive registration mail");
    assert!(
        message.contains("To: signup@example.test"),
        "incorrect verification recipient"
    );
    assert!(
        message.contains("Subject: Registration verification"),
        "incorrect verification subject"
    );
    let verification_code = message
        .lines()
        .find_map(|line| line.strip_prefix("Verification code: "))
        .expect("verification code missing from test mailbox")
        .trim();
    assert!(
        verification_code.len() == 6 && verification_code.bytes().all(|byte| byte.is_ascii_digit())
    );
    let verification =
        json!({"tenant_id":A, "email":signup_email,"verification_code":verification_code});
    let verified = host.json(
        "POST",
        "/product-a/auth/verify-email",
        None,
        None,
        Some(verification.clone()),
        200,
    );
    assert_eq!(verified["account_id"], pending_id);
    assert_eq!(verified["account_status"], "active");
    host.json(
        "POST",
        "/product-a/auth/verify-email",
        None,
        None,
        Some(verification),
        401,
    );
    let first_login = host.json(
        "POST",
        "/product-a/auth/login",
        None,
        None,
        Some(pending_login.clone()),
        200,
    );
    assert_eq!(first_login["session"]["account_id"], pending_id);
    assert_eq!(first_login["session"]["tenant_id"], A);
    host.json(
        "POST",
        "/product-b/auth/login",
        None,
        None,
        Some(pending_login),
        401,
    );
    assert_eq!(smtp.connection_count(), 1);

    let b_owner_path = format!(
        "/api/admin/accounts/{}",
        admin_b["session"]["account_id"].as_str().unwrap()
    );
    host.json("GET", &b_owner_path, access_a, None, None, 404);

    // Identical permission keys are independent. Only product A grants the role.
    let permission = "/api/admin/access/permissions";
    for (auth, description) in [(access_a, "Reports A"), (access_b, "Reports B")] {
        host.json(
            "POST",
            permission,
            auth,
            None,
            Some(json!({"resource_type":"report","action":"read","description":description})),
            200,
        );
    }
    let role = host.json(
        "POST",
        "/api/admin/access/business-admin",
        access_a,
        None,
        Some(json!({})),
        201,
    );
    let role_id = role["role"]["role_id"].as_str().unwrap();
    // Browser writes start with no grant. The existing HTTP regression then
    // independently exercises role + suspension, including without a browser.
    if let Some(playwright) = env::var_os("IDP_MULTI_TENANT_PLAYWRIGHT_PATH") {
        let smoke = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts/check_multi_tenant_management_ui.mjs");
        // The dual-entry acceptance uses a distinct explicit platform process
        // against the same disposable identity schema as the tenant process.
        let dual_platform = env::var_os("IDP_DUAL_MANAGEMENT_BROWSER").map(|_| {
            assert!(env::var_os("IDP_EMBEDDED_MEMBERS_DEMO_DIR").is_some());
            platform.json(
                "POST", "/api/admin/clients/upsert", platform_token, None,
                Some(json!({"client_id":"fixture-platform-console","client_name":"Fixture platform console",
                    "redirect_uris":["http://127.0.0.1/callback"],"client_type":"public_desktop","pkce_required":true})),
                200,
            );
            let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            db.explicit_command(port, TenancyMode::Enabled, "/platform-api", "/platform-console");
            let mut config: Value =
                serde_json::from_slice(&fs::read(db.dir.join("explicit.json")).unwrap()).unwrap();
            config["management"]["login_entry"] = json!("fixture-platform-entry");
            config["management"]["client_id"] = json!("fixture-platform-console");
            config["management"]["browser"]["cookie_name"] = json!("fixture_platform_admin");
            db.start_command(port, &mut db.explicit_command_from_config(config))
        });
        let mut runner =
            Command::new(env::var_os("IDP_MULTI_TENANT_NODE").unwrap_or_else(|| "node".into()))
                .arg(smoke)
                .env("IDP_MULTI_TENANT_PLAYWRIGHT_PATH", playwright)
                .stdin(Stdio::piped())
                .spawn()
                .expect("start local browser test");
        let mut input = runner.stdin.take().unwrap();
        serde_json::to_writer(
            &mut input,
            &json!({
                "origin": format!("http://127.0.0.1:{}", host.port), "password":ADMIN_PASSWORD,
                "platformOrigin": format!("http://127.0.0.1:{}", platform.port),
                "dualPlatformOrigin": dual_platform.as_ref().map(|p| format!("http://127.0.0.1:{}", p.port)),
                "platformCredentials": {"email":"admin@example.test","password":"Runtime-Admin123"},
                "admins":[ADMIN_A, ADMIN_B], "products":[A, B], "member":MEMBER, "memberId":id,
                "roleName":role["role"]["name"], "roleId":role_id
            }),
        )
        .unwrap();
        input.flush().unwrap();
        drop(input);
        assert!(
            runner.wait().unwrap().success(),
            "browser grant/revoke failed"
        );
    }
    host.json(
        "POST",
        &format!("/api/admin/access/subjects/{id}/role-bindings"),
        access_a,
        None,
        Some(json!({"role_id":role_id,"scope":{"kind":"business"}})),
        201,
    );
    let check = json!({"subject_id":id,"resource_type":"report","action":"read"});
    let check_path = "/api/admin/access/check";
    assert_eq!(
        host.json("POST", check_path, access_a, None, Some(check.clone()), 200)["decision"],
        "allow"
    );
    assert_eq!(
        host.json("POST", check_path, access_b, None, Some(check.clone()), 200)["decision"],
        "deny"
    );

    let member_login = |path| {
        host.json(
            "POST",
            path,
            None,
            None,
            Some(json!({"email":MEMBER,"password":MEMBER_PASSWORD})),
            200,
        )
    };
    let session_a = member_login("/product-a/auth/login");
    let session_b = member_login("/product-b/auth/login");
    for (session, tenant) in [(&session_a, A), (&session_b, B)] {
        assert_eq!(session["session"]["account_id"], id);
        assert_eq!(session["session"]["tenant_id"], tenant);
    }
    for (path, valid, foreign) in [
        ("/product-a/auth/session", &session_a, &session_b),
        ("/product-b/auth/session", &session_b, &session_a),
    ] {
        host.json("GET", path, Some(token(valid)), None, None, 200);
        host.json("GET", path, Some(token(foreign)), None, None, 401);
    }
    // The optional browser scenario paused and restored A's membership above.
    // Re-read the current version instead of submitting the pre-browser one.
    let current_a = host.json("GET", &account, access_a, None, None, 200);
    assert_eq!(current_a["membership"]["status"], "active");
    let suspension =
        json!({"status":"suspended","expected_version":current_a["membership"]["version"]});
    host.json(
        "POST",
        &status,
        access_a,
        Some(B),
        Some(suspension.clone()),
        403,
    );
    host.json(
        "GET",
        &format!("/api/admin/platform/accounts/{id}"),
        access_a,
        None,
        None,
        403,
    );
    assert_eq!(
        host.json("GET", &account, access_b, None, None, 200),
        detail_b
    );

    let suspended = host.json("POST", &status, access_a, None, Some(suspension), 200);
    assert_eq!(suspended["membership"]["status"], "suspended");
    assert!(suspended["audit_id"].is_string());
    assert_eq!(
        host.json("POST", check_path, access_a, None, Some(check), 200)["decision"],
        "deny"
    );
    host.json(
        "GET",
        "/product-a/auth/session",
        Some(token(&session_a)),
        None,
        None,
        401,
    );
    assert_eq!(
        host.json("GET", &account, access_b, None, None, 200),
        detail_b
    );
    host.json(
        "GET",
        "/product-b/auth/session",
        Some(token(&session_b)),
        None,
        None,
        200,
    );
    assert_eq!(
        member_login("/product-b/auth/login")["session"]["account_id"],
        id
    );
}
