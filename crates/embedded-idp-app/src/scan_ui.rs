//! Deliberately small same-origin reference UI for the optional scan-login
//! routes. Real hosts provide their own business UI and device presentation.
use axum::{
    extract::Path,
    http::{header::CONTENT_TYPE, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get,
    Router,
};

include!(concat!(env!("OUT_DIR"), "/scan_code_assets.rs"));

pub(crate) fn scan_reference_ui_router(
    config: embedded_idp_axum::BrowserSessionClientConfig,
) -> Router {
    scan_reference_ui_router_for_entry(config, "")
}

pub(crate) fn scan_reference_ui_router_for_entry(
    config: embedded_idp_axum::BrowserSessionClientConfig,
    mount_prefix: &str,
) -> Router {
    let browser_root = format!("{mount_prefix}/auth/browser/device-scan");
    let ui_root = format!("{browser_root}/ui");
    let client_base = if mount_prefix.is_empty() {
        "/"
    } else {
        mount_prefix
    };
    let page = PAGE
        .replace("/* scan styles */", include_str!("scan_ui.css"))
        .replace(
            "<!--browser-config-->",
            &crate::admin_ui::browser_config_meta(&config),
        )
        .replace(
            "__SCAN_ASSET_URL__",
            &script_json_string(&format!("{ui_root}/assets/scan-code.js")),
        )
        .replace("__SCAN_BASE_URL__", &script_json_string(client_base))
        .replace("__SCAN_BROWSER_ROOT__", &script_json_string(&browser_root));
    Router::new()
        .route(
            "/",
            get(move || {
                let page = page.clone();
                async move { Html(page) }
            }),
        )
        .route("/assets/:asset", get(asset))
}

fn script_json_string(value: &str) -> String {
    serde_json::to_string(value)
        .expect("string serialization is infallible")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

async fn asset(Path(asset): Path<String>) -> Response {
    if asset.contains('/') || asset.contains('\\') || asset != "scan-code.js" {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some((_, bytes)) = SCAN_CODE_ASSETS.iter().find(|(name, _)| *name == asset) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut response = (StatusCode::OK, *bytes).into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    response
}

const PAGE: &str = r#"<!doctype html>
<html lang="en"><meta charset="utf-8"><!--browser-config--><meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Device scan login reference</title>
<style>/* scan styles */</style>
<main>
<header><div class="masthead"><h1>Device scan login</h1>
  <div class="account-menu" hidden id="account"><button type="button" class="secondary" id="accountName" aria-haspopup="menu" aria-controls="accountActions" aria-expanded="false">My account</button>
    <div role="menu" id="accountActions" aria-labelledby="accountName" hidden><button type="button" role="menuitem" class="secondary" id="signOut">Sign out</button></div>
  </div></div><p id="mode"></p></header>
<section id="login">
  <h2>Business sign-in</h2>
  <p>Sign in with your employee account to authorize a device.</p>
  <form id="businessLogin">
    <label for="email">Email or username</label><input id="email" autocomplete="username" required>
    <label for="password">Password</label><input id="password" type="password" autocomplete="current-password" required>
    <button id="signIn" type="submit">Sign in</button>
  </form>
</section>
<section id="tenant" hidden><h2>Choose tenant</h2>
  <form id="tenantChoice"><label for="tenantId">Tenant ID</label><input id="tenantId" autocomplete="off" required><button id="chooseTenant" type="submit">Continue</button></form>
</section>
<div id="workspace" hidden>
  <section><h2>Current session</h2><pre id="identity"></pre></section>
  <section><h2>Scan a device display code</h2><label for="display">Device code</label><input id="display" autocomplete="off" placeholder="D1.…"><button id="attach">Show device and confirm</button></section>
  <section><h2>Show a phone code to a device</h2><button id="phone">Create phone display code</button><pre id="code"></pre>
    <div id="qr" aria-label="QR code"></div><div id="barcode" aria-label="Code 128 barcode"></div>
  </section>
  <section id="confirm" hidden><h2>Confirm target</h2><pre id="details"></pre><div class="actions"><button id="approve">Approve this exact device</button><button class="secondary" id="deny">Deny</button><button class="secondary" id="cancel">Cancel this authorization</button><button class="secondary" id="status">Refresh status</button></div></section>
  <section id="pending" hidden><div class="actions"><button id="inspect">Check the scanned target, then confirm</button><button class="secondary" id="pendingCancel">Cancel this authorization</button></div></section>
</div>
<pre id="result" aria-live="polite"></pre>
</main>
<script type="module">
import __SCAN_ASSET_URL__;
const {EmbeddedIdentityClient,secureRandomUuid:uuid}=window.EmbeddedIdpScanCode;
const browserConfig=JSON.parse(document.querySelector('meta[name="idp-browser-config"]').content);
const client=new EmbeddedIdentityClient(__SCAN_BASE_URL__,undefined,{mode:browserConfig.mode,browserConfig});
const root=__SCAN_BROWSER_ROOT__, h={'content-type':'application/json','x-embedded-idp-browser':'1'};
let expected, confirmation, entryId, grantId, blocked=false;
const out=x=>document.querySelector('#result').textContent=typeof x==='string'?x:JSON.stringify(x,null,2);
function clearTarget(){confirmation=undefined;grantId=undefined;document.querySelector('#confirm').hidden=true;document.querySelector('#pending').hidden=true;for(const id of ['qr','barcode'])window.EmbeddedIdpScanCode.clear(document.querySelector('#'+id));for(const id of ['code','details'])document.querySelector('#'+id).replaceChildren();}
function requireLogin(){document.querySelector('#account').hidden=true;setMenu(false);document.querySelector('#workspace').hidden=true;blocked=true;expected=undefined;clearTarget();document.querySelector('#identity').textContent='Business sign-in is required.';document.querySelector('#login').hidden=false;}
client.subscribe(()=>{const snapshot=client.getSnapshot();if(JSON.stringify(expected)!==JSON.stringify(snapshot.session)){clearTarget();expected=snapshot.session;}document.querySelector('#tenant').hidden=!snapshot.selecting;if(snapshot.selecting)document.querySelector('#login').hidden=true;if(!snapshot.session&&!snapshot.selecting)requireLogin();});
async function post(path,body={}) {
  if(blocked||!expected)throw new Error('Business sign-in is required.');
  await client.accessToken(); // Enforces the local access deadline, without refreshing in development mode.
  const original=expected;
  const r=await fetch(root+path,{method:'POST',headers:h,credentials:'same-origin',cache:'no-store',redirect:'error',body:JSON.stringify({...body,expected_session:original})});
  const x=await r.json().catch(()=>({}));
  if(expected!==original||blocked)throw new Error('Browser session changed; sign in again.');
  if(!r.ok){if(r.status===401||x.error==='browser_session_changed')requireLogin();throw new Error(x.error||'request rejected');}
  return x;
}
async function loadContext() {
  const x=await post('/context');
  if(!expected||['tenant_id','account_id','session_id','client_id'].some(k=>x[k]!==expected[k])){requireLogin();throw new Error('Browser identity mismatch.');}
  entryId=x.entry?.entry_id;
  document.querySelector('#accountName').textContent=client.getSnapshot().loginName || 'My account';
  document.querySelector('#account').hidden=false;
  document.querySelector('#identity').textContent=`Current person: ${x.account_id}\nTenant: ${x.tenant_id}\nSource client: ${x.client_id}\nAllowed modes: ${(x.entry?.modes||[]).join(', ')}`;
  document.querySelector('#login').hidden=true;document.querySelector('#tenant').hidden=true;document.querySelector('#workspace').hidden=false;
}
async function signedIn(){expected=client.getSnapshot().session;blocked=!expected;if(expected)await loadContext();}
const act=operation=>async event=>{event.preventDefault();try{await operation()}catch(e){out(e.message)}};
document.querySelector('#mode').textContent=client.isDevelopmentMode()?'Local HTTP development login: reload or expiry requires sign-in. Use the phone system scanner to open a device link.':'Full browser session mode.';
document.querySelector('#businessLogin').onsubmit=act(async()=>{await client.login(document.querySelector('#email').value,document.querySelector('#password').value);document.querySelector('#password').value='';await signedIn()});
document.querySelector('#tenantChoice').onsubmit=act(async()=>{await client.selectTenant(document.querySelector('#tenantId').value);await signedIn()});
function setMenu(open) {
  const trigger=document.querySelector('#accountName');
  trigger.setAttribute('aria-expanded',String(open));
  document.querySelector('#accountActions').hidden=!open;
  if(open)document.querySelector('#signOut').focus();
}
const accountMenu=document.querySelector('#account'), accountTrigger=document.querySelector('#accountName');
accountTrigger.onclick=()=>setMenu(accountTrigger.getAttribute('aria-expanded')!=='true');
accountMenu.onkeydown=event=>{
  if(event.key==='Escape'){setMenu(false);accountTrigger.focus();}
  if(event.target===accountTrigger && ['ArrowDown','ArrowUp'].includes(event.key)){event.preventDefault();setMenu(true);}
};
accountMenu.onfocusout=event=>{if(!accountMenu.contains(event.relatedTarget))setMenu(false)};
document.addEventListener('pointerdown',event=>{if(!accountMenu.contains(event.target))setMenu(false)});
document.querySelector('#signOut').onclick=act(async()=>{setMenu(false);await client.logout();requireLogin();out('Signed out.');});
const fragment=new URLSearchParams(location.hash.slice(1));const fragmentCode=fragment.get('code');if(fragmentCode&&fragmentCode.startsWith('D1.')){document.querySelector('#display').value=fragmentCode;history.replaceState(null,'',location.pathname+location.search);}
await client.loadCapabilities();
if(client.supportsRestore()){try{await client.restore();await signedIn()}catch{requireLogin();}}
document.querySelector('#attach').onclick=act(async()=>{confirmation=await post('/attach',{operation_id:uuid(),display_code:document.querySelector('#display').value});grantId=confirmation.progress.grant_id;show(confirmation)});
document.querySelector('#phone').onclick=act(async()=>{const x=await post('/phone-codes',{operation_id:uuid(),entry_id:entryId});grantId=x.progress.grant_id;document.querySelector('#code').textContent=`Scan code: ${x.scan_code}`;window.EmbeddedIdpScanCode.render(document.querySelector('#qr'),x.scan_code,'qr');window.EmbeddedIdpScanCode.render(document.querySelector('#barcode'),x.scan_code,'barcode');document.querySelector('#pending').hidden=false;out(x.progress)});
function show(x){document.querySelector('#confirm').hidden=false;document.querySelector('#details').textContent=JSON.stringify({current_person:x.source?.display_name||x.source?.account_id,target:x.target},null,2)}
document.querySelector('#approve').onclick=act(async()=>{out(await post('/approve',{operation_id:uuid(),grant_id:grantId,confirmation_revision:confirmation?.confirmation_revision}));clearTarget()});
for(const action of ['deny','cancel'])document.querySelector('#'+action).onclick=act(async()=>{out(await post('/'+action,{operation_id:uuid(),grant_id:grantId}));clearTarget()});
document.querySelector('#status').onclick=act(async()=>out(await post('/status',{grant_id:grantId})));
document.querySelector('#inspect').onclick=act(async()=>{confirmation=await post('/inspect',{grant_id:grantId});show(confirmation);document.querySelector('#pending').hidden=true});
document.querySelector('#pendingCancel').onclick=act(async()=>{out(await post('/cancel',{operation_id:uuid(),grant_id:grantId}));clearTarget()});
</script></html>"#;

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        Router,
    };
    use tower::ServiceExt;

    use super::{scan_reference_ui_router, scan_reference_ui_router_for_entry};

    fn browser_config() -> embedded_idp_axum::BrowserSessionClientConfig {
        embedded_idp_axum::BrowserSessionHttpConfig::new(
            "http://localhost",
            "test",
            "/auth/browser",
            embedded_idp_core::AccessTokenPurpose::Business,
        )
        .unwrap()
        .client_config()
    }

    async fn get(app: Router, path: &str) -> axum::response::Response {
        app.oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn body(response: axum::response::Response) -> String {
        String::from_utf8(
            axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn reference_ui_serves_only_its_bundled_scan_renderer() {
        let app = scan_reference_ui_router(browser_config());
        let response = app
            .clone()
            .oneshot(
                Request::get("/assets/scan-code.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .oneshot(
                Request::get("/assets/../scan-code.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn reference_ui_uses_each_entry_prefix_for_page_and_asset_urls() {
        for prefix in ["/one", "/two"] {
            let ui = scan_reference_ui_router_for_entry(browser_config(), prefix);
            let app = Router::new().nest(&format!("{prefix}/auth/browser/device-scan/ui"), ui);
            let page_path = format!("{prefix}/auth/browser/device-scan/ui");
            let response = get(app.clone(), &page_path).await;
            assert_eq!(response.status(), StatusCode::OK);
            let page = body(response).await;
            let expected_root = format!("{prefix}/auth/browser/device-scan");
            assert!(page.contains(&format!(
                "import \"{expected_root}/ui/assets/scan-code.js\""
            )));
            assert!(page.contains(&format!("EmbeddedIdentityClient(\"{prefix}\"")));
            assert!(page.contains(&format!("const root=\"{expected_root}\"")));

            let asset_path = format!("{prefix}/auth/browser/device-scan/ui/assets/scan-code.js");
            assert_eq!(get(app, &asset_path).await.status(), StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn legacy_prefix_and_dynamic_script_values_remain_safe() {
        let legacy = scan_reference_ui_router(browser_config());
        let legacy_page = body(get(legacy, "/").await).await;
        assert!(legacy_page.contains("import \"/auth/browser/device-scan/ui/assets/scan-code.js\""));
        assert!(legacy_page.contains("EmbeddedIdentityClient(\"/\","));
        assert!(legacy_page.contains("const root=\"/auth/browser/device-scan\""));

        let injected = "</script><script>alert(1)</script>";
        let page = body(
            get(
                scan_reference_ui_router_for_entry(browser_config(), injected),
                "/",
            )
            .await,
        )
        .await;
        assert!(!page.contains(injected));
        assert!(page.contains("\\u003c/script\\u003e\\u003cscript\\u003e"));
    }
}
