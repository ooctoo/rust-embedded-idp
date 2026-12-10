use super::*;
use embedded_idp_axum::{
    hosted_login_router, HostedLoginHttpConfig, HostedLoginTheme, HostedLoginThemeProvider,
};
use std::collections::BTreeMap;

struct Theme;
impl HostedLoginThemeProvider for Theme {
    fn published(&self, tenant: &str, entry: &str) -> Option<HostedLoginTheme> {
        assert_eq!((tenant, entry), ("t1", "oidc"));
        Some(HostedLoginTheme {
            display_name: Some("<Campus>".into()),
            description: Some("<script>foo()</script>".into()),
            language: Some("en".into()),
            primary_color: Some("#366daa".into()),
            logo_path: Some("//evil.example/logo".into()),
        })
    }
}
fn raw(
    router: &Router,
    method: &str,
    uri: &str,
    form: &str,
    cookie: &str,
    origin: &str,
) -> (StatusCode, HeaderMap, String) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, origin)
        .body(Body::from(form.to_owned()))
        .unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let res = router.clone().oneshot(req).await.unwrap();
            let status = res.status();
            let headers = res.headers().clone();
            (
                status,
                headers,
                String::from_utf8(to_bytes(res.into_body(), 65536).await.unwrap().to_vec())
                    .unwrap(),
            )
        })
}
fn field(html: &str, name: &str) -> String {
    html.split_once(&format!("name=\"{name}\" value=\""))
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap()
        .to_string()
}
#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn tenant_login_experience_hosted_form_binds_origin_cookie_csrf_and_codes_once() {
    let db = spa_database();
    let origin = "https://idp.example.test";
    let mut services: BTreeMap<String, Arc<dyn HostedLoginService>> = BTreeMap::new();
    services.insert("web".into(), Arc::new(oidc(&db, "t1", false)));
    let router = Router::new().nest(
        "/api",
        hosted_login_router(
            HostedLoginHttpConfig::new("https://idp.example.test/api").unwrap(),
            services,
            Arc::new(Theme),
        ),
    );
    let path = authorize_path()
        .replace("/api/oidc/authorize", "/api/auth/hosted/authorize")
        .replace(
            "http%3A%2F%2F127.0.0.1%3A49152%2Fcallback",
            "https%3A%2F%2Freports.test%2Fcallback",
        );
    assert_eq!(
        raw(
            &router,
            "GET",
            &path.replace("reports.test", "evil.test"),
            "",
            "",
            ""
        )
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        raw(
            &router,
            "GET",
            &path.replace("code_challenge_method=S256", "code_challenge_method=plain"),
            "",
            "",
            ""
        )
        .0,
        StatusCode::BAD_REQUEST
    );
    let begin = || {
        let (status, h, html) = raw(&router, "GET", &path, "", "", "");
        assert_eq!(status, StatusCode::OK);
        let set = h[header::SET_COOKIE].to_str().unwrap();
        assert!(
            set.starts_with("__Host-idp-hosted-")
                && set.contains("Max-Age=300")
                && set.contains("HttpOnly")
                && set.contains("Secure")
                && set.contains("SameSite=Lax")
        );
        assert_eq!(h["x-frame-options"], "DENY");
        assert_eq!(h["cache-control"], "no-store");
        assert!(
            html.contains("&lt;Campus&gt;") && html.contains("action=\"/api/auth/hosted/login\"")
        );
        assert!(
            !html.contains("<script") && !html.contains("//evil") && !html.contains("access_token")
        );
        (
            set.split(';').next().unwrap().to_owned(),
            format!(
                "client_id=web&transaction_id={}&csrf={}",
                field(&html, "transaction_id"),
                field(&html, "csrf")
            ),
        )
    };
    let post = |cookie: &str, form: &str, origin: &str| {
        raw(
            &router,
            "POST",
            "/api/auth/hosted/login",
            form,
            cookie,
            origin,
        )
    };
    let (cookie, base) = begin();
    let (other, other_base) = begin();
    let both = format!("{cookie}; {other}");
    assert_ne!(
        cookie.split_once('=').unwrap().0,
        other.split_once('=').unwrap().0
    );
    let full = (0..8)
        .map(|i| format!("__Host-idp-hosted-{}=pending", Uuid::from_u128(i).simple()))
        .collect::<Vec<_>>()
        .join("; ");
    assert_eq!(
        raw(&router, "GET", &path, "", &full, "").0,
        StatusCode::TOO_MANY_REQUESTS
    );
    let credentials = password();
    let form = format!(
        "{base}&identifier={}&password={}",
        credentials.email,
        credentials.password.expose_secret()
    );
    let counts = (
        count(&db, "auth_sessions"),
        count(&db, "authorization_codes"),
        count(&db, "refresh_tokens"),
    );
    assert_eq!(post(&other, &form, origin).0, StatusCode::BAD_REQUEST);
    assert_eq!(
        post(&cookie, &form, "https://reports.test").0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&cookie, &form.replace("csrf=", "csrf=wrong"), origin).0,
        StatusCode::BAD_REQUEST
    );
    let (status, _, retry_html) = post(
        &cookie,
        &form.replace(credentials.password.expose_secret(), "incorrect"),
        origin,
    );
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        retry_html.contains("&lt;Campus&gt;")
            && retry_html.contains("Check your account and password")
    );
    assert!(!retry_html.contains("tenant username"));
    assert_eq!(count(&db, "auth_sessions"), counts.0);
    let (status, h, body) = post(&both, &form, origin);
    assert!(h[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .starts_with(cookie.split_once('=').unwrap().0));
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = h[header::LOCATION].to_str().unwrap();
    assert!(
        location.starts_with("https://reports.test/callback?code=")
            && location.ends_with("&state=state+%26code%3Dinjected%2B%23")
    );
    assert!(
        !location.contains("access_token")
            && !location.contains("password")
            && !body.contains("access_token")
    );
    assert_eq!(post(&cookie, &form, origin).0, StatusCode::BAD_REQUEST);
    assert_eq!(count(&db, "auth_sessions"), counts.0 + 1);
    assert_eq!(count(&db, "authorization_codes"), counts.1 + 1);
    assert_eq!(count(&db, "refresh_tokens"), counts.2);
    let code = location
        .split_once("?code=")
        .unwrap()
        .1
        .split('&')
        .next()
        .unwrap();
    let mut exchange = super::super::exchange(SecretString::new(code));
    exchange.redirect_uri = "https://reports.test/callback".into();
    exchange.browser_origin = Some("https://reports.test".into());
    let redeemed = oidc(&db, "t1", false).exchange(exchange.clone()).unwrap();
    assert!(redeemed.id_token.is_some() && redeemed.login.tokens.refresh_token.is_none());
    assert!(oidc(&db, "t1", false).exchange(exchange).is_err());
    let path = "/api/auth/hosted/cancel";
    assert_eq!(
        raw(&router, "POST", path, &other_base, &both, origin).0,
        StatusCode::OK
    );
    assert_eq!(
        raw(&router, "POST", path, &other_base, &both, origin).0,
        StatusCode::BAD_REQUEST
    );
    let (expired, expired_form) = begin();
    db.adapter
        .connect()
        .unwrap()
        .execute(
            &format!(
                "update {}.hosted_login_transactions set expires_at_epoch=1",
                db.schema()
            ),
            &[],
        )
        .unwrap();
    assert_eq!(
        raw(&router, "POST", path, &expired_form, &expired, origin).0,
        StatusCode::BAD_REQUEST
    );
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn tenant_login_experience_policy_revocation_rollback_and_concurrent_submissions() {
    let db = spa_database();
    let s = db.schema();
    let svc = oidc(&db, "t1", false);
    let mut q = request("openid");
    q.redirect_uri = "https://reports.test/callback".into();
    let proof = |start: &HostedLoginStart| HostedBrowserProof {
        id: start.id,
        cookie: start.cookie.clone(),
        csrf: start.csrf.clone(),
    };
    let stale = svc.begin(q.clone()).unwrap();
    db.adapter
        .connect()
        .unwrap()
        .execute(
            &format!("update {s}.oidc_login_profiles set version=version+1 where client_id='web'"),
            &[],
        )
        .unwrap();
    assert!(svc.submit(proof(&stale), password()).is_err());
    let begin = svc.begin(q.clone()).unwrap();
    let before = count(&db, "auth_sessions");
    db.adapter.connect().unwrap().batch_execute(&format!("create function {s}.fail_hosted_code() returns trigger language plpgsql as $$ begin raise exception 'test rollback'; end $$;
        create trigger fail_hosted_code before insert on {s}.authorization_codes for each row execute function {s}.fail_hosted_code();")).unwrap();
    assert!(svc.submit(proof(&begin), password()).is_err());
    assert_eq!(count(&db, "auth_sessions"), before);
    db.adapter
        .connect()
        .unwrap()
        .batch_execute(&format!(
            "drop trigger fail_hosted_code on {s}.authorization_codes"
        ))
        .unwrap();
    let gate = std::sync::Barrier::new(2);
    let wins = std::thread::scope(|scope| {
        let handles = [proof(&begin), proof(&begin)].map(|token| {
            let svc = &svc;
            let gate = &gate;
            scope.spawn(move || {
                gate.wait();
                svc.submit(token, password()).is_ok()
            })
        });
        handles
            .map(|handle| handle.join().unwrap())
            .into_iter()
            .filter(|win| *win)
            .count()
    });
    assert_eq!(wins, 1);
    assert_eq!(count(&db, "auth_sessions"), before + 1);
    let limited = svc.begin(q).unwrap();
    for _ in 0..5 {
        let mut credentials = password();
        credentials.password = SecretString::new("incorrect");
        assert!(matches!(
            svc.submit(proof(&limited), credentials),
            Err(TenantAuthError::InvalidCredentials)
        ));
    }
    assert!(matches!(
        svc.submit(proof(&limited), password()),
        Err(TenantAuthError::Store(
            embedded_idp_core::StoreError::Conflict("hosted_login.attempt_limit")
        ))
    ));
}

#[test]
#[ignore = "requires explicit EMBEDDED_IDP_TEST_PG_CONNECTION_URI"]
fn tenant_login_experience_freeze_retires_hosted_and_existing_session_codes() {
    let db = spa_database();
    let svc = oidc(&db, "t1", false);
    let mut request = request("openid");
    request.redirect_uri = "https://reports.test/callback".into();
    let source = password_session(entry(&db, "t1").login(password()).unwrap());
    let authenticated = actor(&source.session);
    let existing = svc
        .authorize(authenticated.clone(), request.clone())
        .unwrap();
    let transaction = || {
        let start = svc.begin(request.clone()).unwrap();
        HostedBrowserProof {
            id: start.id,
            cookie: start.cookie,
            csrf: start.csrf,
        }
    };
    let hosted = svc.submit(transaction(), password()).unwrap();
    let store = db.store();
    let adjust = |frozen| {
        store
            .admin_transaction(|tx| {
                tx.lock_scope(&AccessWriteScope {
                    mode: db.mode,
                    exclusive_state: true,
                    tenant_ids: vec!["0".into()],
                    subject_ids: vec![authenticated.subject_id.clone()],
                })?;
                let state = tx
                    .account_authentication_state(&authenticated.subject_id)?
                    .unwrap();
                tx.set_account_authentication_frozen(
                    &authenticated.subject_id,
                    state.credentials_version,
                    frozen,
                    TestClock.now(),
                )?;
                Ok::<_, AccessError>(())
            })
            .unwrap();
    };
    let redeem = |code: SecretString| {
        let mut cmd = super::super::exchange(code);
        cmd.redirect_uri = request.redirect_uri.clone();
        cmd.browser_origin = Some("https://reports.test".into());
        svc.exchange(cmd)
    };
    adjust(true);
    assert!(matches!(
        svc.submit(transaction(), password()),
        Err(TenantAuthError::InvalidCredentials)
    ));
    assert!(svc
        .authorize(authenticated.clone(), request.clone())
        .is_err());
    assert!(redeem(hosted.code.clone()).is_err());
    assert!(redeem(existing.code.clone()).is_err());
    adjust(false);
    assert!(svc.authorize(authenticated, request.clone()).is_err());
    assert!(redeem(hosted.code).is_err());
    assert!(redeem(existing.code).is_err());
    assert!(redeem(svc.submit(transaction(), password()).unwrap().code).is_ok());
}
