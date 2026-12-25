use std::time::SystemTime;

pub type AccountId = String;
pub type SessionId = String;
pub type DeviceId = String;
pub type AccountDeviceBindingId = String;
pub type DeviceNonceId = String;
pub type ClientId = String;
pub type AuthorizationCodeId = String;
pub type RefreshTokenId = String;
pub type EmailVerificationId = String;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub id: AccountId,
    pub email: String,
    pub password_hash: String,
    pub display_name: Option<String>,
    pub status: AccountStatus,
    pub created_at: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountStatus {
    PendingVerification,
    Active,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailVerificationCode {
    pub id: EmailVerificationId,
    pub account_id: AccountId,
    pub email: String,
    pub code: String,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
    pub consumed_at: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    pub id: DeviceId,
    pub client_id: ClientId,
    pub device_name: String,
    pub proof_key_id: Option<String>,
    pub status: DeviceStatus,
    pub registered_at: SystemTime,
    pub last_seen_at: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProofKeyRecord {
    pub key_id: String,
    pub device_id: DeviceId,
    pub algorithm: DeviceProofAlgorithm,
    pub public_jwk: String,
    pub version: u64,
    pub status: DeviceProofKeyStatus,
    pub registered_at: SystemTime,
    pub retired_at: Option<SystemTime>,
}

impl DeviceProofKeyRecord {
    pub fn validate(&self) -> Result<(), DeviceProofKeyValidationError> {
        if self.key_id.len() != 43 {
            return Err(DeviceProofKeyValidationError::InvalidKeyId);
        }
        if self.device_id.trim().is_empty() {
            return Err(DeviceProofKeyValidationError::MissingDeviceId);
        }
        if self.version == 0 {
            return Err(DeviceProofKeyValidationError::InvalidVersion);
        }
        match (&self.status, self.retired_at) {
            (DeviceProofKeyStatus::Active, None) | (DeviceProofKeyStatus::Retired, Some(_)) => {
                Ok(())
            }
            _ => Err(DeviceProofKeyValidationError::InvalidRetirementState),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceProofAlgorithm {
    Ed25519,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceProofKeyStatus {
    Active,
    Retired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceProofKeyValidationError {
    InvalidKeyId,
    MissingDeviceId,
    InvalidVersion,
    InvalidRetirementState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceStatus {
    Pending,
    Active,
    Disabled,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDeviceBinding {
    pub id: AccountDeviceBindingId,
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub status: AccountDeviceBindingStatus,
    pub bound_at: SystemTime,
    pub unbound_at: Option<SystemTime>,
    pub last_authenticated_at: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountDeviceBindingStatus {
    Active,
    Unbound,
    Suspended,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceNonceRecord {
    pub id: DeviceNonceId,
    pub device_id: DeviceId,
    pub challenge: String,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
    pub consumed_at: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProofChallengeRecord {
    pub id: DeviceNonceId,
    pub device_id: DeviceId,
    pub purpose: crate::DeviceProofPurpose,
    pub challenge_digest: [u8; 32],
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
    pub consumed_at: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSession {
    pub id: SessionId,
    pub account_id: AccountId,
    pub client_id: ClientId,
    pub device_id: Option<DeviceId>,
    pub status: SessionStatus,
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
    pub refresh_token_version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionStatus {
    Pending,
    Active,
    Revoked,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshTokenRecord {
    pub id: RefreshTokenId,
    pub session_id: SessionId,
    pub token_digest: [u8; 32],
    pub token_version: u64,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
    pub revoked_at: Option<SystemTime>,
    pub revocation_reason: Option<RefreshTokenRevocationReason>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshTokenRevocationReason {
    Rotated,
    ReuseDetected,
    Logout,
    ClientRevocation,
    Administrative,
    SecurityCutover,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationCodeRecord {
    pub code: AuthorizationCodeId,
    pub account_id: AccountId,
    pub client_id: ClientId,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<PkceChallengeMethod>,
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
    pub consumed_at: Option<SystemTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkceChallengeMethod {
    Plain,
    S256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcClient {
    pub client_id: ClientId,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub client_type: OidcClientType,
    pub pkce_required: bool,
    pub client_secret_hash: Option<String>,
}

impl OidcClient {
    pub fn validate(&self) -> Result<(), ClientValidationError> {
        if self.client_id.trim().is_empty() {
            return Err(ClientValidationError::MissingClientId);
        }

        if self.redirect_uris.is_empty() {
            return Err(ClientValidationError::MissingRedirectUri);
        }

        match self.client_type {
            OidcClientType::PublicDesktop => {
                if !self.pkce_required {
                    return Err(ClientValidationError::PublicClientMustRequirePkce);
                }
                if self
                    .client_secret_hash
                    .as_deref()
                    .is_some_and(|value| !value.trim().is_empty())
                {
                    return Err(ClientValidationError::PublicClientCannotHaveClientSecret);
                }
            }
            OidcClientType::ConfidentialWeb => {
                if self
                    .client_secret_hash
                    .as_deref()
                    .is_none_or(|value| value.trim().is_empty())
                {
                    return Err(ClientValidationError::ConfidentialClientRequiresSecret);
                }
            }
        }

        for uri in &self.redirect_uris {
            let valid = match self.client_type {
                OidcClientType::PublicDesktop => {
                    is_loopback_redirect(uri) || is_private_use_uri(uri)
                }
                OidcClientType::ConfidentialWeb => {
                    is_https_redirect(uri) || is_loopback_redirect(uri)
                }
            };

            if !valid {
                return Err(ClientValidationError::InvalidRedirectUri(uri.clone()));
            }
        }

        Ok(())
    }

    /// Matches a runtime `redirect_uri` against this client's registered URIs,
    /// allowing any valid ephemeral non-zero port (`1..=65535`) for registered
    /// portless loopback IP (`127.0.0.1` / `[::1]`) URIs per RFC 8252 §7.3.
    pub fn matches_redirect_uri(&self, requested: &str) -> bool {
        if has_forbidden_redirect_chars(requested) {
            return false;
        }
        self.redirect_uris
            .iter()
            .any(|registered| redirect_uri_matches(registered, requested))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidcClientType {
    PublicDesktop,
    ConfidentialWeb,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientValidationError {
    MissingClientId,
    MissingRedirectUri,
    PublicClientMustRequirePkce,
    PublicClientCannotHaveClientSecret,
    ConfidentialClientRequiresSecret,
    InvalidRedirectUri(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopbackHost {
    Ipv4,
    Ipv6,
    Localhost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedLoopbackUri<'a> {
    host: LoopbackHost,
    port: Option<u16>,
    suffix: &'a str,
}

fn has_forbidden_redirect_chars(value: &str) -> bool {
    value.is_empty()
        || value
            .chars()
            .any(|ch| ch == '#' || ch == '*' || ch.is_whitespace() || ch.is_control())
}

fn parse_non_zero_port(value: &str) -> Option<u16> {
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u16>().ok().filter(|&port| port > 0)
}

fn parse_loopback_redirect(value: &str) -> Option<ParsedLoopbackUri<'_>> {
    if has_forbidden_redirect_chars(value) {
        return None;
    }
    let rest = value.strip_prefix("http://")?;
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(authority_end);
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }

    let (host, port_part) = if let Some(after_ipv6) = authority.strip_prefix("[::1]") {
        let port_part = if after_ipv6.is_empty() {
            None
        } else {
            Some(after_ipv6.strip_prefix(':')?)
        };
        (LoopbackHost::Ipv6, port_part)
    } else {
        let (host_str, port_part) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        let host = match host_str {
            "127.0.0.1" => LoopbackHost::Ipv4,
            "localhost" => LoopbackHost::Localhost,
            _ => return None,
        };
        (host, port_part)
    };

    let port = match port_part {
        Some(raw) => Some(parse_non_zero_port(raw)?),
        None => None,
    };

    Some(ParsedLoopbackUri { host, port, suffix })
}

fn redirect_uri_matches(registered: &str, requested: &str) -> bool {
    if registered == requested {
        return true;
    }
    let (Some(reg), Some(req)) = (
        parse_loopback_redirect(registered),
        parse_loopback_redirect(requested),
    ) else {
        return false;
    };
    matches!(reg.host, LoopbackHost::Ipv4 | LoopbackHost::Ipv6)
        && reg.port.is_none()
        && req.port.is_some()
        && reg.host == req.host
        && reg.suffix == req.suffix
}

fn is_loopback_redirect(value: &str) -> bool {
    parse_loopback_redirect(value).is_some()
}

fn is_https_redirect(value: &str) -> bool {
    if has_forbidden_redirect_chars(value) {
        return false;
    }
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    !authority.is_empty() && !authority.contains('@') && !authority.contains('\\')
}

fn is_rfc8252_dotted_lowercase_scheme(scheme: &str) -> bool {
    if !scheme.contains('.')
        || !scheme
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase())
    {
        return false;
    }
    scheme.split('.').all(|segment| {
        !segment.is_empty()
            && !segment.starts_with('-')
            && !segment.ends_with('-')
            && segment
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn is_private_use_uri(value: &str) -> bool {
    if has_forbidden_redirect_chars(value) {
        return false;
    }
    if let Some((scheme, rest)) = value.split_once("://") {
        return !rest.is_empty()
            && !scheme.is_empty()
            && !scheme.eq_ignore_ascii_case("http")
            && !scheme.eq_ignore_ascii_case("https")
            && scheme
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    }
    if let Some((scheme, rest)) = value.split_once(":/") {
        return !rest.is_empty()
            && !rest.starts_with('/')
            && is_rfc8252_dotted_lowercase_scheme(scheme);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{ClientValidationError, OidcClient, OidcClientType};

    #[test]
    fn public_desktop_client_accepts_loopback_and_custom_scheme_redirects() {
        let client = OidcClient {
            client_id: "desktop-app".to_string(),
            client_name: "Desktop App".to_string(),
            redirect_uris: vec![
                "http://127.0.0.1:49152/callback".to_string(),
                "myapp://auth/callback".to_string(),
            ],
            client_type: OidcClientType::PublicDesktop,
            pkce_required: true,
            client_secret_hash: None,
        };

        assert_eq!(client.validate(), Ok(()));
    }

    #[test]
    fn public_desktop_client_rejects_https_redirect_without_pkce_rule() {
        let client = OidcClient {
            client_id: "desktop-app".to_string(),
            client_name: "Desktop App".to_string(),
            redirect_uris: vec!["https://example.com/callback".to_string()],
            client_type: OidcClientType::PublicDesktop,
            pkce_required: false,
            client_secret_hash: None,
        };

        assert_eq!(
            client.validate(),
            Err(ClientValidationError::PublicClientMustRequirePkce)
        );
    }

    #[test]
    fn confidential_client_rejects_non_https_non_loopback_redirects() {
        let client = OidcClient {
            client_id: "web-app".to_string(),
            client_name: "Web App".to_string(),
            redirect_uris: vec!["custom://callback".to_string()],
            client_type: OidcClientType::ConfidentialWeb,
            pkce_required: false,
            client_secret_hash: Some("secret-hash".to_string()),
        };

        assert_eq!(
            client.validate(),
            Err(ClientValidationError::InvalidRedirectUri(
                "custom://callback".to_string()
            ))
        );
    }

    #[test]
    fn confidential_client_requires_stored_secret_hash() {
        let client = OidcClient {
            client_id: "web-app".to_string(),
            client_name: "Web App".to_string(),
            redirect_uris: vec!["https://example.com/callback".to_string()],
            client_type: OidcClientType::ConfidentialWeb,
            pkce_required: false,
            client_secret_hash: None,
        };

        assert_eq!(
            client.validate(),
            Err(ClientValidationError::ConfidentialClientRequiresSecret)
        );
    }

    #[test]
    fn public_client_rejects_secret_hash_configuration() {
        let client = OidcClient {
            client_id: "desktop-app".to_string(),
            client_name: "Desktop App".to_string(),
            redirect_uris: vec!["http://127.0.0.1:49152/callback".to_string()],
            client_type: OidcClientType::PublicDesktop,
            pkce_required: true,
            client_secret_hash: Some("secret-hash".to_string()),
        };

        assert_eq!(
            client.validate(),
            Err(ClientValidationError::PublicClientCannotHaveClientSecret)
        );
    }

    #[test]
    fn private_use_uri_supports_rfc8252_dotted_single_slash_and_rejects_forbidden_inputs() {
        let valid_uris = vec![
            "myapp://auth/callback".to_string(),
            "com.example.desktop://oauth/callback".to_string(),
            "custom+app-1.0://callback".to_string(),
            "com.example.desktop:/oauth/callback".to_string(),
            "org.example.app-2:/callback".to_string(),
            "net.example:/cb?mode=native".to_string(),
        ];
        let client = OidcClient {
            client_id: "desktop-app".to_string(),
            client_name: "Desktop App".to_string(),
            redirect_uris: valid_uris,
            client_type: OidcClientType::PublicDesktop,
            pkce_required: true,
            client_secret_hash: None,
        };
        assert_eq!(client.validate(), Ok(()));

        let invalid_uris = [
            "com.example.desktop:/oauth/callback#frag",
            "myapp://callback#frag",
            "com.example.desktop:/oauth/*",
            "myapp://callback/*",
            "com.example.desktop:/oauth/cb with space",
            "myapp://callback\t",
            "com.example.desktop:/oauth/cb\r\n",
            "com.example.desktop:/oauth/cb\x00",
            "myapp://cb\x1f",
            "myapp://cb\x7f",
            "desktop:/oauth/callback",
            "http:/callback",
            "https:/callback",
            "Com.Example.Desktop:/oauth/callback",
            ".example.desktop:/cb",
            "com.example.:/cb",
            "com..example:/cb",
            "com.-example:/cb",
            "com.example-:/cb",
            "1com.example:/cb",
            "com.example_app:/cb",
            "com.example.desktop:/",
            "com.example.desktop:",
            "myapp://",
            "http://example.com/callback",
            "HTTP://example.com/callback",
            "https://example.com/callback",
            "HTTPS://example.com/callback",
            "javascript:alert(1)",
        ];
        for uri in invalid_uris {
            let candidate = OidcClient {
                client_id: "desktop-app".to_string(),
                client_name: "Desktop App".to_string(),
                redirect_uris: vec![uri.to_string()],
                client_type: OidcClientType::PublicDesktop,
                pkce_required: true,
                client_secret_hash: None,
            };
            assert_eq!(
                candidate.validate(),
                Err(ClientValidationError::InvalidRedirectUri(uri.to_string())),
                "expected private-use URI to be rejected: {uri:?}"
            );
        }
    }

    #[test]
    fn loopback_redirect_enforces_exact_host_and_non_zero_port_boundaries() {
        let valid_loopbacks = vec![
            "http://127.0.0.1/callback".to_string(),
            "http://127.0.0.1:1/callback".to_string(),
            "http://127.0.0.1:49152/callback".to_string(),
            "http://127.0.0.1:65535/callback".to_string(),
            "http://127.0.0.1".to_string(),
            "http://[::1]/callback".to_string(),
            "http://[::1]:1/callback".to_string(),
            "http://[::1]:49152/callback".to_string(),
            "http://[::1]:65535/callback".to_string(),
            "http://[::1]".to_string(),
            "http://localhost/callback".to_string(),
            "http://localhost:3000/callback".to_string(),
        ];

        let desktop = OidcClient {
            client_id: "desktop-app".to_string(),
            client_name: "Desktop App".to_string(),
            redirect_uris: valid_loopbacks.clone(),
            client_type: OidcClientType::PublicDesktop,
            pkce_required: true,
            client_secret_hash: None,
        };
        assert_eq!(desktop.validate(), Ok(()));

        let web = OidcClient {
            client_id: "web-app".to_string(),
            client_name: "Web App".to_string(),
            redirect_uris: valid_loopbacks,
            client_type: OidcClientType::ConfidentialWeb,
            pkce_required: true,
            client_secret_hash: Some("secret-hash".to_string()),
        };
        assert_eq!(web.validate(), Ok(()));

        let invalid_loopbacks = [
            "http://localhost.example.com/cb",
            "http://127.0.0.1.example.com/cb",
            "http://[::1].example.com/cb",
            "http://127.0.0.1@example.com/cb",
            "http://user@127.0.0.1/cb",
            "http://[::1]@example.com/cb",
            "http://localhost@example.com/cb",
            "http://127.0.0.1\\@example.com/cb",
            "http://127.0.0.1:0/cb",
            "http://[::1]:0/cb",
            "http://localhost:0/cb",
            "http://127.0.0.1:08080/cb",
            "http://127.0.0.1:65536/cb",
            "http://127.0.0.1:/cb",
            "http://[::1]:/cb",
            "http://127.0.0.1:8080:9090/cb",
            "http://127.0.0.1:*/cb",
            "http://127.0.0.1:8080/*",
            "http://[::1]:*/cb",
            "http://127.0.0.1:8080/cb#frag",
            "http://[::1]/cb#frag",
            "http://localhost/cb#frag",
            "http://127.0.0.1:8080/cb with space",
            "http://127.0.0.1:8080/cb\n",
            "http://127.0.0.2/cb",
            "http://LOCALHOST/cb",
        ];

        for uri in invalid_loopbacks {
            let desktop_candidate = OidcClient {
                client_id: "desktop-app".to_string(),
                client_name: "Desktop App".to_string(),
                redirect_uris: vec![uri.to_string()],
                client_type: OidcClientType::PublicDesktop,
                pkce_required: true,
                client_secret_hash: None,
            };
            assert_eq!(
                desktop_candidate.validate(),
                Err(ClientValidationError::InvalidRedirectUri(uri.to_string())),
                "expected loopback URI to be rejected for public client: {uri:?}"
            );

            let web_candidate = OidcClient {
                client_id: "web-app".to_string(),
                client_name: "Web App".to_string(),
                redirect_uris: vec![uri.to_string()],
                client_type: OidcClientType::ConfidentialWeb,
                pkce_required: true,
                client_secret_hash: Some("secret-hash".to_string()),
            };
            assert_eq!(
                web_candidate.validate(),
                Err(ClientValidationError::InvalidRedirectUri(uri.to_string())),
                "expected loopback URI to be rejected for confidential client: {uri:?}"
            );
        }
    }

    #[test]
    fn redirect_uri_matching_allows_ephemeral_ports_only_for_portless_loopback_ips() {
        let portless_ip_client = OidcClient {
            client_id: "desktop-app".to_string(),
            client_name: "Desktop App".to_string(),
            redirect_uris: vec![
                "http://127.0.0.1/callback".to_string(),
                "http://[::1]/callback".to_string(),
                "com.example.desktop:/oauth/callback".to_string(),
            ],
            client_type: OidcClientType::PublicDesktop,
            pkce_required: true,
            client_secret_hash: None,
        };
        assert!(portless_ip_client.matches_redirect_uri("http://127.0.0.1/callback"));
        assert!(portless_ip_client.matches_redirect_uri("http://127.0.0.1:1/callback"));
        assert!(portless_ip_client.matches_redirect_uri("http://127.0.0.1:49152/callback"));
        assert!(portless_ip_client.matches_redirect_uri("http://127.0.0.1:65535/callback"));
        assert!(portless_ip_client.matches_redirect_uri("http://[::1]/callback"));
        assert!(portless_ip_client.matches_redirect_uri("http://[::1]:54321/callback"));
        assert!(portless_ip_client.matches_redirect_uri("com.example.desktop:/oauth/callback"));

        assert!(!portless_ip_client.matches_redirect_uri("http://127.0.0.1:0/callback"));
        assert!(!portless_ip_client.matches_redirect_uri("http://127.0.0.1:65536/callback"));
        assert!(!portless_ip_client.matches_redirect_uri("http://127.0.0.1:49152/other"));
        assert!(!portless_ip_client.matches_redirect_uri("http://127.0.0.1:49152/callback?a=1"));
        assert!(!portless_ip_client.matches_redirect_uri("https://127.0.0.1:49152/callback"));
        assert!(!portless_ip_client.matches_redirect_uri("http://127.0.0.1:49152/callback#frag"));
        assert!(!portless_ip_client.matches_redirect_uri("http://localhost:49152/callback"));
        assert!(!portless_ip_client.matches_redirect_uri("com.example.desktop:/oauth/other"));

        let fixed_port_client = OidcClient {
            client_id: "desktop-app".to_string(),
            client_name: "Desktop App".to_string(),
            redirect_uris: vec![
                "http://127.0.0.1:8080/callback".to_string(),
                "http://[::1]:8080/callback".to_string(),
                "http://localhost/callback".to_string(),
            ],
            client_type: OidcClientType::PublicDesktop,
            pkce_required: true,
            client_secret_hash: None,
        };
        assert!(fixed_port_client.matches_redirect_uri("http://127.0.0.1:8080/callback"));
        assert!(!fixed_port_client.matches_redirect_uri("http://127.0.0.1:9090/callback"));
        assert!(!fixed_port_client.matches_redirect_uri("http://127.0.0.1/callback"));
        assert!(fixed_port_client.matches_redirect_uri("http://[::1]:8080/callback"));
        assert!(!fixed_port_client.matches_redirect_uri("http://[::1]:9090/callback"));
        assert!(fixed_port_client.matches_redirect_uri("http://localhost/callback"));
        assert!(!fixed_port_client.matches_redirect_uri("http://localhost:49152/callback"));
    }
}
