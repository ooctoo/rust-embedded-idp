use crate::{ClientValidationError, OidcClient, OidcClientType};
use std::{collections::HashSet, net::IpAddr};
use url::{Host, Url};

/// Platform verified registration. Current callbacks and origins may be narrowed
/// by the delegated tenant. Every comparison uses the complete registered text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcLoginProfile {
    pub tenant_id: String,
    pub client_id: String,
    pub login_entry: String,
    pub issuer: String,
    pub channel: OidcLoginChannel,
    /// Operator-verified native application identity, e.g. Apple team/bundle or Android package/signature.
    pub application_identity: Option<String>,
    pub approved_redirect_uris: Vec<String>,
    pub approved_browser_origins: Vec<String>,
    pub redirect_uris: Vec<String>,
    pub browser_origins: Vec<String>,
    pub enabled: bool,
    pub version: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OidcLoginChannel {
    WebBff,
    WebSpa,
    IosHttps,
    AndroidHttps,
    NativePrivate,
    DesktopLoopback,
}

impl OidcLoginChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WebBff => "web_bff",
            Self::WebSpa => "web_spa",
            Self::IosHttps => "ios_https",
            Self::AndroidHttps => "android_https",
            Self::NativePrivate => "native_private",
            Self::DesktopLoopback => "desktop_loopback",
        }
    }
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "web_bff" => Self::WebBff,
            "web_spa" => Self::WebSpa,
            "ios_https" => Self::IosHttps,
            "android_https" => Self::AndroidHttps,
            "native_private" => Self::NativePrivate,
            "desktop_loopback" => Self::DesktopLoopback,
            _ => return None,
        })
    }
    pub fn valid_redirect(self, raw: &str) -> bool {
        let Some(uri) = parsed(raw) else {
            return false;
        };
        match self {
            Self::WebBff | Self::WebSpa | Self::IosHttps | Self::AndroidHttps => {
                uri.scheme() == "https" && uri.host().is_some() && raw.starts_with("https://")
            }
            Self::DesktopLoopback => loopback(&uri, raw),
            Self::NativePrivate => {
                let scheme = uri.scheme();
                scheme.contains('.')
                    && scheme.split('.').all(|part| {
                        !part.is_empty()
                            && part
                                .bytes()
                                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    })
                    && uri.host().is_none()
                    && raw.starts_with(&format!("{scheme}:/"))
                    && !raw.starts_with(&format!("{scheme}://"))
                    && uri.path().len() > 1
            }
        }
    }
}
fn parsed(raw: &str) -> Option<Url> {
    if raw.is_empty()
        || raw.len() > 2048
        || !raw.is_ascii()
        || raw.bytes().any(|b| b <= b' ' || b == 127)
        || raw.contains(['*', '#', '\\'])
        || raw.split_once("://").is_some_and(|(_, rest)| {
            rest.split(['/', '?'])
                .next()
                .is_some_and(|authority| authority.contains('@'))
        })
    {
        return None;
    }
    let uri = Url::parse(raw).ok()?;
    if matches!(uri.scheme(), "https" | "http") {
        let authority = raw.split_once("://")?.1.split(['/', '?']).next()?;
        if authority.is_empty() {
            return None;
        }
    }
    if !uri.username().is_empty() || uri.password().is_some() {
        return None;
    }
    Some(uri)
}
fn loopback(uri: &Url, raw: &str) -> bool {
    let Some(host) = uri.host() else {
        return false;
    };
    let ip = match host {
        Host::Ipv4(ip) => IpAddr::V4(ip),
        Host::Ipv6(ip) => IpAddr::V6(ip),
        Host::Domain(_) => return false,
    };
    let Some(rest) = raw.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let literal = uri.host_str().unwrap_or_default();
    uri.scheme() == "http"
        && ip.is_loopback()
        && (authority == literal
            || authority
                .strip_prefix(literal)
                .and_then(|rest| rest.strip_prefix(':'))
                .is_some_and(|port| {
                    !port.is_empty()
                        && !port.starts_with('0')
                        && port.bytes().all(|b| b.is_ascii_digit())
                        && port.parse::<u16>().is_ok()
                }))
}
fn valid_issuer(raw: &str) -> bool {
    parsed(raw).is_some_and(|url| {
        url.query().is_none()
            && (url.scheme() == "https" && url.host().is_some()
                || url.scheme() == "http"
                    && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
    })
}
fn valid_origin(raw: &str) -> bool {
    parsed(raw).is_some_and(|u| {
        u.scheme() == "https"
            && u.host().is_some()
            && u.path() == "/"
            && u.query().is_none()
            && u.origin().ascii_serialization() == raw
    })
}
fn valid_app_identity(channel: OidcLoginChannel, identity: &str) -> bool {
    let package = |s: &str| {
        s.contains('.')
            && s.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
    };
    match channel {
        OidcLoginChannel::IosHttps => identity.split_once('.').is_some_and(|(team, bundle)| {
            team.len() == 10
                && team
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                && package(bundle)
        }),
        OidcLoginChannel::AndroidHttps => identity.split_once('@').is_some_and(|(app, digest)| {
            package(app) && digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
        }),
        OidcLoginChannel::NativePrivate => package(identity),
        _ => false,
    }
}
fn unique(values: &[String]) -> bool {
    values.len() <= 32 && values.iter().collect::<HashSet<_>>().len() == values.len()
}

impl OidcLoginProfile {
    pub fn validate(&self, client: &OidcClient) -> Result<(), ClientValidationError> {
        let expected = if self.channel == OidcLoginChannel::WebBff {
            OidcClientType::ProfileConfidential
        } else {
            OidcClientType::ProfilePublic
        };
        let native = matches!(
            self.channel,
            OidcLoginChannel::IosHttps
                | OidcLoginChannel::AndroidHttps
                | OidcLoginChannel::NativePrivate
        );
        let text =
            |s: &str| !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(char::is_control);
        if self.client_id != client.client_id
            || client.client_type != expected
            || !client.pkce_required
            || (expected == OidcClientType::ProfilePublic && client.client_secret_hash.is_some())
            || !text(&self.tenant_id)
            || self.tenant_id == "0"
            || !text(&self.login_entry)
            || self.version == 0
            || !valid_issuer(&self.issuer)
            || native != self.application_identity.is_some()
            || self
                .application_identity
                .as_deref()
                .is_some_and(|v| !text(v) || !valid_app_identity(self.channel, v))
            || self.approved_redirect_uris.is_empty()
            || self.enabled && self.redirect_uris.is_empty()
            || [
                &self.redirect_uris,
                &self.approved_redirect_uris,
                &self.browser_origins,
                &self.approved_browser_origins,
            ]
            .iter()
            .any(|v| !unique(v))
            || self
                .approved_redirect_uris
                .iter()
                .any(|u| !self.channel.valid_redirect(u) || !client.redirect_uris.contains(u))
            || self
                .redirect_uris
                .iter()
                .any(|v| !self.approved_redirect_uris.contains(v))
            || self
                .browser_origins
                .iter()
                .any(|v| !self.approved_browser_origins.contains(v))
            || self
                .approved_browser_origins
                .iter()
                .any(|v| !valid_origin(v))
            || (self.channel != OidcLoginChannel::WebSpa
                && !self.approved_browser_origins.is_empty())
            || (self.enabled
                && self.channel == OidcLoginChannel::WebSpa
                && self.browser_origins.is_empty())
        {
            return Err(ClientValidationError::InvalidLoginProfile);
        }
        client.validate()
    }
    pub fn permits_redirect(&self, raw: &str) -> bool {
        if !self.enabled || !self.channel.valid_redirect(raw) {
            return false;
        }
        if self
            .redirect_uris
            .iter()
            .any(|registered| registered == raw)
        {
            return true;
        }
        if self.channel != OidcLoginChannel::DesktopLoopback {
            return false;
        }
        let Some(candidate) = raw.strip_prefix("http://") else {
            return false;
        };
        let authority_end = candidate.find(['/', '?']).unwrap_or(candidate.len());
        let Some(uri) = parsed(raw) else { return false };
        let literal = uri.host_str().unwrap_or_default();
        // A registered port is exact. Omitting it explicitly permits ephemeral ports.
        let registered = format!("http://{literal}{}", &candidate[authority_end..]);
        self.redirect_uris.contains(&registered)
    }
}

/// Conservative operator inventory. An existing HTTPS registration alone
/// supplies no proof of native application ownership or trusted browser origin.
pub fn classify_legacy_callback(uri: &str) -> &'static str {
    let Some(parsed) = parsed(uri) else {
        return "invalid";
    };
    if OidcLoginChannel::DesktopLoopback.valid_redirect(uri) {
        return "loopback_ip";
    }
    if OidcLoginChannel::WebBff.valid_redirect(uri) {
        return "https_requires_channel_approval";
    }
    if OidcLoginChannel::NativePrivate.valid_redirect(uri) {
        return "reverse_domain_scheme_requires_approval";
    }
    if parsed.scheme() == "http" && parsed.host_str() == Some("localhost") {
        return "legacy_localhost_review";
    }
    if !matches!(parsed.scheme(), "http" | "https") && uri.contains("://") {
        return "legacy_private_scheme_review";
    }
    "invalid"
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oidc_login_channel_rejects_ambiguous_redirects_and_checks_exact_loopback() {
        for uri in [
            "http://127.0.0.1.evil.test/cb",
            "http://localhost/cb",
            "http://2130706433/cb",
            "http://127.0.0.1:0/cb",
            "http://127.0.0.1@evil.test/cb",
        ] {
            assert!(
                !OidcLoginChannel::DesktopLoopback.valid_redirect(uri),
                "{uri}"
            );
        }
        for uri in [
            "https://a.test/cb#f",
            "https://x@y.test/cb",
            "https://@y.test/cb",
            "https://a.test/*",
            "http://a.test/cb",
        ] {
            assert!(!OidcLoginChannel::WebSpa.valid_redirect(uri), "{uri}");
        }
        assert!(OidcLoginChannel::NativePrivate.valid_redirect("com.example.app:/oidc/callback"));
        assert!(!OidcLoginChannel::NativePrivate.valid_redirect("applink://callback"));
        assert_eq!(
            classify_legacy_callback("applink://callback"),
            "legacy_private_scheme_review"
        );
        assert!(valid_issuer("https://idp.test/auth"));
        assert!(valid_issuer("http://127.0.0.1:8080"));
        assert!(!valid_issuer("http://localhost.other.test"));
        assert!(!valid_issuer("https://idp.test/path?query=true"));
        assert!(valid_origin("https://example.test:8443"));
        assert!(!valid_origin("https://example.test:8443/path"));
        let p = OidcLoginProfile {
            tenant_id: "a".into(),
            client_id: "desktop".into(),
            login_entry: "login".into(),
            issuer: "https://idp.test".into(),
            channel: OidcLoginChannel::DesktopLoopback,
            application_identity: None,
            approved_redirect_uris: vec![],
            approved_browser_origins: vec![],
            redirect_uris: vec!["http://[::1]/code".into()],
            browser_origins: vec![],
            enabled: true,
            version: 1,
        };
        assert!(p.permits_redirect("http://[::1]:49152/code"));
        assert!(!p.permits_redirect("http://[::1]:49152/other"));
        assert!(!p.permits_redirect("http://127.0.0.1:49152/code"));
    }
}
