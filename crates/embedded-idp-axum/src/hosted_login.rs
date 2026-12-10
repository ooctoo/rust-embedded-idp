use crate::{http_support::authorization_redirect_location, tenant_auth::call};
use axum::{
    extract::{DefaultBodyLimit, OriginalUri, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Router,
};
use embedded_idp_core::{access::*, PkceChallengeMethod, SecretString};
use serde::Deserialize;
use std::{collections::BTreeMap, sync::Arc};
use uuid::Uuid;

#[derive(Clone, Default)]
pub struct HostedLoginTheme {
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub language: Option<String>,
    pub primary_color: Option<String>,
    pub logo_path: Option<String>,
}
pub trait HostedLoginThemeProvider: Send + Sync {
    fn published(&self, tenant: &str, login_entry: &str) -> Option<HostedLoginTheme>;
}
pub struct DefaultHostedLoginTheme;
impl HostedLoginThemeProvider for DefaultHostedLoginTheme {
    fn published(&self, _: &str, _: &str) -> Option<HostedLoginTheme> {
        None
    }
}
#[derive(Clone)]
pub struct HostedLoginHttpConfig {
    origin: String,
    prefix: String,
    secure: bool,
    signup_link: Option<Arc<dyn Fn(&str, &str) -> Option<String> + Send + Sync>>,
}
impl HostedLoginHttpConfig {
    pub fn new(public_base_url: &str) -> Result<Self, &'static str> {
        let uri = public_base_url
            .parse::<Uri>()
            .map_err(|_| "invalid hosted login base URL")?;
        let scheme = uri.scheme_str().ok_or("missing hosted login scheme")?;
        let authority = uri.authority().ok_or("missing hosted login host")?;
        let secure = scheme == "https";
        if (!secure
            && !(scheme == "http"
                && matches!(authority.host(), "localhost" | "127.0.0.1" | "[::1]")))
            || authority.as_str().contains('@')
            || uri.query().is_some()
            || !valid_path(uri.path())
        {
            return Err("invalid hosted login base URL");
        }
        Ok(Self {
            origin: format!("{scheme}://{authority}"),
            prefix: uri.path().trim_end_matches('/').into(),
            secure,
            signup_link: None,
        })
    }
    /// Receives only the tenant and entry validated for the current transaction.
    pub fn with_signup_link(
        mut self,
        resolve: impl Fn(&str, &str) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        self.signup_link = Some(Arc::new(resolve));
        self
    }
    fn cookie_prefix(&self) -> &'static str {
        if self.secure {
            "__Host-idp-hosted-"
        } else {
            "idp_hosted_dev-"
        }
    }
    fn cookie_name(&self, id: Uuid) -> String {
        format!("{}{}", self.cookie_prefix(), id.simple())
    }
    fn cookie(&self, id: Uuid, token: &str, ttl: u64) -> Option<HeaderValue> {
        if token.len() > 512
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        {
            return None;
        }
        HeaderValue::from_str(&format!(
            "{}={token}; HttpOnly; Path=/; SameSite=Lax; Max-Age={ttl}{}",
            self.cookie_name(id),
            if self.secure { "; Secure" } else { "" }
        ))
        .ok()
    }
}
#[derive(Clone)]
struct HostedState {
    config: HostedLoginHttpConfig,
    services: BTreeMap<String, Arc<dyn HostedLoginService>>,
    theme: Arc<dyn HostedLoginThemeProvider>,
}
pub fn hosted_login_router(
    config: HostedLoginHttpConfig,
    services: BTreeMap<String, Arc<dyn HostedLoginService>>,
    theme: Arc<dyn HostedLoginThemeProvider>,
) -> Router {
    Router::new()
        .route("/auth/hosted/authorize", get(start))
        .route("/auth/hosted/login", post(login))
        .route("/auth/hosted/cancel", post(cancel))
        .with_state(HostedState {
            config,
            services,
            theme,
        })
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn(headers))
}
async fn headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name,value) in [("cache-control","no-store"),("referrer-policy","same-origin"),("x-content-type-options","nosniff"),("x-frame-options","DENY"),
        ("content-security-policy","default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'")]{
        headers.insert(name,HeaderValue::from_static(value));
    }
    response
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartQuery {
    response_type: String,
    client_id: String,
    redirect_uri: String,
    scope: String,
    state: String,
    nonce: String,
    code_challenge: String,
    code_challenge_method: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginForm {
    transaction_id: Uuid,
    csrf: String,
    client_id: String,
    identifier: String,
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelForm {
    transaction_id: Uuid,
    csrf: String,
    client_id: String,
}
fn header_matches_if_present(h: &HeaderMap, key: &str, value: &str) -> bool {
    let mut vs = h.get_all(key).iter();
    let matched = vs.next().is_none_or(|v| v.as_bytes() == value.as_bytes());
    matched && vs.next().is_none()
}
fn top_document(h: &HeaderMap) -> bool {
    header_matches_if_present(h, "sec-fetch-dest", "document")
        && header_matches_if_present(h, "sec-fetch-mode", "navigate")
}
fn same_origin_post(h: &HeaderMap, config: &HostedLoginHttpConfig) -> bool {
    h.get(header::ORIGIN).is_some()
        && header_matches_if_present(h, "origin", &config.origin)
        && header_matches_if_present(h, "sec-fetch-site", "same-origin")
        && top_document(h)
}
const MAX_PENDING_COOKIES: usize = 8;
fn pending_cookies(h: &HeaderMap, prefix: &str) -> usize {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|cookie| cookie.trim().split_once('='))
        .filter(|(key, _)| key.starts_with(prefix))
        .count()
}
fn browser_cookie(h: &HeaderMap, name: &str) -> Option<SecretString> {
    let mut found = None;
    for line in h.get_all(header::COOKIE) {
        for cookie in line.to_str().ok()?.split(';') {
            let Some((k, v)) = cookie.trim().split_once('=') else {
                continue;
            };
            if k == name {
                if found.is_some() || v.is_empty() || v.len() > 512 {
                    return None;
                }
                found = Some(SecretString::new(v));
            }
        }
    }
    found
}
fn failure(status: StatusCode) -> Response {
    (
        status,
        Html(document(
            "zh-CN",
            "登录未完成",
            "#405b83",
            "<h1>登录未完成</h1><p>请返回产品页面并重新发起登录。</p>",
        )),
    )
        .into_response()
}
fn service_error(e: TenantAuthError) -> Response {
    let status = match e {
        TenantAuthError::Store(embedded_idp_core::StoreError::Conflict(
            "hosted_login.attempt_limit",
        )) => StatusCode::TOO_MANY_REQUESTS,
        TenantAuthError::Store(_)
        | TenantAuthError::Token(_)
        | TenantAuthError::Configuration(_) => StatusCode::SERVICE_UNAVAILABLE,
        TenantAuthError::InvalidCredentials => StatusCode::UNAUTHORIZED,
        _ => StatusCode::BAD_REQUEST,
    };
    failure(status)
}
async fn start(
    State(s): State<HostedState>,
    OriginalUri(uri): OriginalUri,
    h: HeaderMap,
) -> Response {
    if !top_document(&h) || uri.query().is_none_or(|q| q.len() > 16384) {
        return failure(StatusCode::BAD_REQUEST);
    }
    let Ok(Query(q)) = Query::<StartQuery>::try_from_uri(&uri) else {
        return failure(StatusCode::BAD_REQUEST);
    };
    if pending_cookies(&h, s.config.cookie_prefix()) >= MAX_PENDING_COOKIES {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Html(document(
                "zh-CN",
                "登录页面过多",
                "#405b83",
                "<h1>登录页面过多</h1><p>请完成或取消其他标签页中的登录，或在五分钟后重试。</p>",
            )),
        )
            .into_response();
    }
    let Some(service) = s.services.get(&q.client_id).cloned() else {
        return failure(StatusCode::BAD_REQUEST);
    };
    if q.code_challenge_method != "S256" {
        return failure(StatusCode::BAD_REQUEST);
    }
    let client = q.client_id.clone();
    let request = TenantAuthorizationRequest {
        response_type: q.response_type,
        client_id: q.client_id,
        redirect_uri: q.redirect_uri,
        scope: q.scope,
        state: Some(q.state),
        nonce: Some(q.nonce),
        code_challenge: Some(q.code_challenge),
        code_challenge_method: Some(PkceChallengeMethod::S256),
    };
    let theme = s.theme.clone();
    let signup = s.config.signup_link.clone();
    let (start, theme, signup) = match call(move || {
        let start = service.begin(request)?;
        let theme = theme
            .published(&start.tenant_id, &start.login_entry)
            .unwrap_or_default();
        let signup = signup.and_then(|resolve| resolve(&start.tenant_id, &start.login_entry));
        Ok::<_, TenantAuthError>((start, theme, signup))
    })
    .await
    {
        Ok(result) => result,
        Err(e) => return service_error(e),
    };
    let Some(cookie) = s.config.cookie(
        start.id,
        start.cookie.expose_secret(),
        HOSTED_LOGIN_TTL_SECS,
    ) else {
        return failure(StatusCode::SERVICE_UNAVAILABLE);
    };
    let form = HostedForm {
        client: &client,
        id: start.id,
        csrf: start.csrf.expose_secret(),
        name: &start.tenant_name,
        aliases: start.accepts_username,
        signup: signup.as_deref(),
        theme: &theme,
        invalid: false,
    };
    let mut response = Html(render(&s.config, &form)).into_response();
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    response
}
async fn login(State(s): State<HostedState>, h: HeaderMap, Form(q): Form<LoginForm>) -> Response {
    if !same_origin_post(&h, &s.config) {
        return failure(StatusCode::FORBIDDEN);
    }
    let Some(cookie) = browser_cookie(&h, &s.config.cookie_name(q.transaction_id)) else {
        return failure(StatusCode::BAD_REQUEST);
    };
    let Some(service) = s.services.get(&q.client_id).cloned() else {
        return failure(StatusCode::BAD_REQUEST);
    };
    let proof = HostedBrowserProof {
        id: q.transaction_id,
        cookie,
        csrf: SecretString::new(&q.csrf),
    };
    let creds = TenantPasswordLogin {
        email: q.identifier,
        password: SecretString::new(q.password),
    };
    let theme = s.theme.clone();
    let signup = s.config.signup_link.clone();
    let result = call(move || match service.submit(proof.clone(), creds) {
        Ok(authorized) => Ok(Ok(authorized)),
        Err(TenantAuthError::InvalidCredentials) => {
            let prompt = service.retry_prompt(&proof)?;
            let theme = theme
                .published(&prompt.tenant_id, &prompt.login_entry)
                .unwrap_or_default();
            let signup = signup.and_then(|resolve| resolve(&prompt.tenant_id, &prompt.login_entry));
            Ok(Err((prompt, theme, signup)))
        }
        Err(error) => Err(error),
    })
    .await;
    match result {
        Ok(Ok(r)) => {
            let mut response = Redirect::to(&authorization_redirect_location(
                &r.redirect_uri,
                r.code.expose_secret(),
                r.state.as_deref(),
            ))
            .into_response();
            response.headers_mut().insert(
                header::SET_COOKIE,
                s.config
                    .cookie(q.transaction_id, "", 0)
                    .expect("static clear-cookie"),
            );
            response
        }
        Ok(Err((prompt, theme, signup))) => {
            let form = HostedForm {
                client: &q.client_id,
                id: q.transaction_id,
                csrf: &q.csrf,
                name: &prompt.tenant_name,
                aliases: prompt.accepts_username,
                signup: signup.as_deref(),
                theme: &theme,
                invalid: true,
            };
            (StatusCode::UNAUTHORIZED, Html(render(&s.config, &form))).into_response()
        }
        Err(e) => service_error(e),
    }
}
async fn cancel(State(s): State<HostedState>, h: HeaderMap, Form(q): Form<CancelForm>) -> Response {
    if !same_origin_post(&h, &s.config) {
        return failure(StatusCode::FORBIDDEN);
    }
    let Some(cookie) = browser_cookie(&h, &s.config.cookie_name(q.transaction_id)) else {
        return failure(StatusCode::BAD_REQUEST);
    };
    let Some(service) = s.services.get(&q.client_id).cloned() else {
        return failure(StatusCode::BAD_REQUEST);
    };
    let proof = HostedBrowserProof {
        id: q.transaction_id,
        cookie,
        csrf: SecretString::new(q.csrf),
    };
    match call(move || service.cancel(proof)).await {
        Ok(()) => {
            let mut r = Html(document(
                "zh-CN",
                "已取消登录",
                "#405b83",
                "<h1>已取消登录</h1><p>现在可以关闭此页，或返回产品重新登录。</p>",
            ))
            .into_response();
            r.headers_mut().insert(
                header::SET_COOKIE,
                s.config
                    .cookie(q.transaction_id, "", 0)
                    .expect("static clear-cookie"),
            );
            r
        }
        Err(e) => service_error(e),
    }
}
fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && path.split('/').all(|p| p != "." && p != "..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.-~".contains(&b))
}
struct HostedForm<'a> {
    client: &'a str,
    id: Uuid,
    csrf: &'a str,
    name: &'a str,
    aliases: bool,
    signup: Option<&'a str>,
    theme: &'a HostedLoginTheme,
    invalid: bool,
}
fn render(config: &HostedLoginHttpConfig, f: &HostedForm<'_>) -> String {
    let t = f.theme;
    let en = t
        .language
        .as_deref()
        .is_some_and(|v| matches!(v, "en" | "en-US" | "en-GB"));
    let text = |zh, en_text| if en { en_text } else { zh };
    let title = text("登录", "Sign in");
    let name = t
        .display_name
        .as_deref()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or(f.name);
    let mut body = String::from("<header>");
    if let Some(path) = t.logo_path.as_deref().filter(|p| valid_path(p)) {
        body.push_str(&format!(
            "<img alt=\"\" class=\"logo\" src=\"{}\">",
            escape(path)
        ));
    }
    if !name.is_empty() {
        body.push_str(&format!("<p class=\"product\">{}</p>", escape(name)));
    }
    body.push_str(&format!("</header><h1>{title}</h1>"));
    if let Some(description) = t.description.as_deref() {
        body.push_str(&format!("<p>{}</p>", escape(description)));
    }
    if f.invalid {
        body.push_str(&format!(
            "<p role=\"alert\">{}</p>",
            text(
                "账号或密码不正确，请再试一次。",
                "Check your account and password, then try again."
            )
        ));
    }
    let prefix = escape(&config.prefix);
    let hidden = format!(
        r#"<input type="hidden" name="client_id" value="{}"><input type="hidden" name="transaction_id" value="{}"><input type="hidden" name="csrf" value="{}">"#,
        escape(f.client),
        f.id,
        escape(f.csrf)
    );
    let identifier = if f.aliases {
        text("邮箱或租户用户名", "Email or tenant username")
    } else {
        text("邮箱", "Email")
    };
    let pw = text("密码", "Password");
    let cancel = text("取消", "Cancel");
    body.push_str(&format!(r#"<form method="post" action="{prefix}/auth/hosted/login">{hidden}
        <label for="identifier">{identifier}</label><input id="identifier" name="identifier" autocomplete="username" required maxlength="254">
        <label for="password">{pw}</label><input id="password" type="password" name="password" autocomplete="current-password" required maxlength="128">
        <button type="submit">{title}</button></form><form method="post" action="{prefix}/auth/hosted/cancel">{hidden}<button type="submit" class="cancel">{cancel}</button></form>"#));
    if let Some(path) = f.signup.filter(|path| valid_path(path)) {
        let register = text("注册租户账号", "Create a tenant account");
        body.push_str(&format!(r#"<footer><a href="{prefix}{path}" target="_blank" rel="noopener noreferrer">{register}</a></footer>"#));
    }
    let accent = t
        .primary_color
        .as_deref()
        .filter(|c| {
            c.len() == 7
                && c.starts_with('#')
                && c.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit)
        })
        .unwrap_or("#405b83");
    document(if en { "en" } else { "zh-CN" }, title, accent, &body)
}
fn document(lang: &str, title: &str, accent: &str, body: &str) -> String {
    let stylesheet = include_str!("hosted_login.css");
    format!(
        r#"<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>
    <style>{stylesheet}</style></head><body><main style="--brand:{accent}">{body}</main></body></html>"#
    )
}
