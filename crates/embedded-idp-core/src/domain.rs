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
            OidcClientType::PublicDesktop | OidcClientType::ProfilePublic => {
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
            OidcClientType::ConfidentialWeb | OidcClientType::ProfileConfidential => {
                if self
                    .client_secret_hash
                    .as_deref()
                    .is_none_or(|value| value.trim().is_empty())
                {
                    return Err(ClientValidationError::ConfidentialClientRequiresSecret);
                }
            }
        }

        if self.client_type.requires_profile() && !self.pkce_required {
            return Err(ClientValidationError::PublicClientMustRequirePkce);
        }
        for uri in &self.redirect_uris {
            let valid = match self.client_type {
                OidcClientType::ProfilePublic => [
                    crate::OidcLoginChannel::WebSpa,
                    crate::OidcLoginChannel::NativePrivate,
                    crate::OidcLoginChannel::DesktopLoopback,
                ]
                .iter()
                .any(|channel| channel.valid_redirect(uri)),
                OidcClientType::ProfileConfidential => {
                    crate::OidcLoginChannel::WebBff.valid_redirect(uri)
                }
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

    /// Checks whether a runtime `redirect_uri` is permitted by this client's
    /// registered `redirect_uris`, including RFC 8252 Section 7.3 ephemeral
    /// loopback IP port matching (`127.0.0.1` / `[::1]` registered without a port).
    pub fn permits_redirect_uri(&self, redirect_uri: &str) -> bool {
        if has_forbidden_redirect_chars(redirect_uri) {
            return false;
        }
        if self
            .redirect_uris
            .iter()
            .any(|registered| registered == redirect_uri)
        {
            return true;
        }
        let Some(candidate) = parse_loopback_redirect(redirect_uri) else {
            return false;
        };
        if !candidate.host.is_ip_literal() || candidate.port.is_none() {
            return false;
        }
        self.redirect_uris.iter().any(|registered| {
            parse_loopback_redirect(registered).is_some_and(|reg| {
                reg.host == candidate.host
                    && reg.port.is_none()
                    && reg.path_and_query == candidate.path_and_query
            })
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidcClientType {
    PublicDesktop,
    ConfidentialWeb,
    ProfilePublic,
    ProfileConfidential,
}
impl OidcClientType {
    pub fn requires_profile(self) -> bool {
        matches!(self, Self::ProfilePublic | Self::ProfileConfidential)
    }
    pub fn is_confidential(self) -> bool {
        matches!(self, Self::ConfidentialWeb | Self::ProfileConfidential)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PublicDesktop => "public_desktop",
            Self::ConfidentialWeb => "confidential_web",
            Self::ProfilePublic => "profile_public",
            Self::ProfileConfidential => "profile_confidential",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientValidationError {
    MissingClientId,
    MissingRedirectUri,
    PublicClientMustRequirePkce,
    PublicClientCannotHaveClientSecret,
    ConfidentialClientRequiresSecret,
    InvalidRedirectUri(String),
    InvalidLoginProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopbackHost {
    Ipv4,
    Ipv6,
    Localhost,
}

impl LoopbackHost {
    fn is_ip_literal(self) -> bool {
        matches!(self, Self::Ipv4 | Self::Ipv6)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedLoopbackRedirect<'a> {
    host: LoopbackHost,
    port: Option<u16>,
    path_and_query: &'a str,
}

fn has_forbidden_redirect_chars(value: &str) -> bool {
    value.is_empty()
        || value.len() > 2048
        || value.bytes().any(|b| b <= b' ' || b == 0x7f)
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        || value.contains(['#', '*', '\\'])
}

fn parse_strict_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok().filter(|&port| port > 0)
}

fn parse_loopback_redirect(value: &str) -> Option<ParsedLoopbackRedirect<'_>> {
    if has_forbidden_redirect_chars(value) {
        return None;
    }
    let rest = value.strip_prefix("http://")?;
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let path_and_query = &rest[authority_end..];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    let (host, port) = if let Some(after_ipv6) = authority.strip_prefix("[::1]") {
        let port = if after_ipv6.is_empty() {
            None
        } else if let Some(raw_port) = after_ipv6.strip_prefix(':') {
            Some(parse_strict_port(raw_port)?)
        } else {
            return None;
        };
        (LoopbackHost::Ipv6, port)
    } else if authority.starts_with('[') {
        return None;
    } else {
        let (raw_host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(parse_strict_port(p)?)),
            None => (authority, None),
        };
        let host = match raw_host {
            "127.0.0.1" => LoopbackHost::Ipv4,
            "localhost" => LoopbackHost::Localhost,
            _ => return None,
        };
        (host, port)
    };

    let parsed = url::Url::parse(value).ok()?;
    if parsed.scheme() != "http"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }

    Some(ParsedLoopbackRedirect {
        host,
        port,
        path_and_query,
    })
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
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    url::Url::parse(value).is_ok_and(|parsed| {
        parsed.scheme() == "https"
            && parsed.host().is_some()
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.fragment().is_none()
    })
}

fn is_private_use_uri(value: &str) -> bool {
    if has_forbidden_redirect_chars(value) {
        return false;
    }
    let Some((scheme, after_colon)) = value.split_once(':') else {
        return false;
    };
    if scheme.is_empty()
        || scheme.eq_ignore_ascii_case("http")
        || scheme.eq_ignore_ascii_case("https")
    {
        return false;
    }

    if let Some(rest) = after_colon.strip_prefix("//") {
        !rest.is_empty()
            && scheme
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            && url::Url::parse(value).is_ok_and(|parsed| parsed.fragment().is_none())
    } else if let Some(rest) = after_colon.strip_prefix('/') {
        let path_part = rest.split('?').next().unwrap_or("");
        scheme.contains('.')
            && scheme
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase())
            && scheme.split('.').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            && !path_part.is_empty()
            && url::Url::parse(value).is_ok_and(|parsed| {
                parsed.host().is_none() && parsed.fragment().is_none() && parsed.path().len() > 1
            })
    } else {
        false
    }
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
    fn public_desktop_accepts_rfc8252_private_use_and_strict_loopback_redirects() {
        let client = OidcClient {
            client_id: "desktop-app".to_string(),
            client_name: "Desktop App".to_string(),
            redirect_uris: vec![
                "com.example.desktop:/oauth/callback".to_string(),
                "org.example.app-1:/cb?mode=native".to_string(),
                "com.example.desktop:/oauth?next=https://example.com".to_string(),
                "myapp://auth/callback".to_string(),
                "com.example.desktop://oauth/callback".to_string(),
                "http://127.0.0.1/callback".to_string(),
                "http://127.0.0.1:1/callback".to_string(),
                "http://127.0.0.1:65535/callback".to_string(),
                "http://[::1]/callback".to_string(),
                "http://[::1]:49152/callback".to_string(),
                "http://localhost/callback".to_string(),
                "http://localhost:8080/callback".to_string(),
            ],
            client_type: OidcClientType::PublicDesktop,
            pkce_required: true,
            client_secret_hash: None,
        };

        assert_eq!(client.validate(), Ok(()));
    }

    #[test]
    fn private_use_and_loopback_redirects_reject_security_boundary_violations() {
        let invalid_public_redirects = [
            // Host boundary & non-exact loopback bypasses
            "http://localhost.evil.example.com/cb",
            "http://127.0.0.1.evil.example.com/cb",
            "http://[::1].evil.example.com/cb",
            "http://2130706433/cb",
            "http://127.0.0.2/cb",
            "http://127.1/cb",
            "http://0177.0.0.1/cb",
            "http://[::0:1]/cb",
            // Userinfo (@) smuggling
            "http://127.0.0.1@evil.example.com/cb",
            "http://localhost@evil.example.com/cb",
            "http://user:pass@127.0.0.1/cb",
            "http://@127.0.0.1/cb",
            // Invalid ports including :0, overflow, leading zero, signed, empty
            "http://127.0.0.1:0/cb",
            "http://[::1]:0/cb",
            "http://localhost:0/cb",
            "http://127.0.0.1:65536/cb",
            "http://127.0.0.1:08080/cb",
            "http://127.0.0.1:+80/cb",
            "http://127.0.0.1:/cb",
            // Wildcards, fragments, whitespace, control characters, backslash
            "http://127.0.0.1/cb*",
            "http://127.0.0.1/cb#frag",
            "http://[::1]:8080/cb#frag",
            "http://127.0.0.1/call back",
            "http://127.0.0.1/cb\n",
            "http://127.0.0.1\\@evil.example.com/cb",
            // Invalid private-use URIs
            "com.example.desktop:/oauth/callback#frag",
            "myapp://auth/callback#frag",
            "com.example.desktop:/oauth/*",
            "myapp://auth/*",
            "com.example.desktop:/oauth/call back",
            "myapp://auth/call\tback",
            "myapp://auth/callback\n",
            "myapp://auth/callback\x7f",
            "COM.example.desktop:/oauth/callback",
            "nodot:/oauth/callback",
            "com..example:/oauth/callback",
            ".com.example:/oauth/callback",
            "com.example.:/oauth/callback",
            "1com.example:/oauth/callback",
            "com.example.desktop:/",
            "com.example.desktop:/?a=1",
            "com.example.desktop:oauth/callback",
            "javascript:alert(1)",
            "HTTP://example.com/cb",
            "HTTPS://example.com/cb",
            "myapp://",
        ];

        for uri in invalid_public_redirects {
            let client = OidcClient {
                client_id: "desktop-app".to_string(),
                client_name: "Desktop App".to_string(),
                redirect_uris: vec![uri.to_string()],
                client_type: OidcClientType::PublicDesktop,
                pkce_required: true,
                client_secret_hash: None,
            };
            assert_eq!(
                client.validate(),
                Err(ClientValidationError::InvalidRedirectUri(uri.to_string())),
                "expected invalid public redirect to be rejected: {uri}"
            );
        }

        let invalid_web_redirects = [
            "http://localhost.evil.example.com/cb",
            "http://127.0.0.1.evil.example.com/cb",
            "http://127.0.0.1@evil.example.com/cb",
            "http://127.0.0.1:0/cb",
            "https://example.com/cb#frag",
            "https://example.com/*",
            "https://user@example.com/cb",
            "https://example.com/call back",
        ];
        for uri in invalid_web_redirects {
            let client = OidcClient {
                client_id: "web-app".to_string(),
                client_name: "Web App".to_string(),
                redirect_uris: vec![uri.to_string()],
                client_type: OidcClientType::ConfidentialWeb,
                pkce_required: false,
                client_secret_hash: Some("secret-hash".to_string()),
            };
            assert_eq!(
                client.validate(),
                Err(ClientValidationError::InvalidRedirectUri(uri.to_string())),
                "expected invalid confidential redirect to be rejected: {uri}"
            );
        }
    }

    #[test]
    fn permits_redirect_uri_enforces_rfc8252_ephemeral_loopback_ip_ports() {
        let dynamic_client = OidcClient {
            client_id: "desktop-app".to_string(),
            client_name: "Desktop App".to_string(),
            redirect_uris: vec![
                "http://127.0.0.1/callback".to_string(),
                "http://[::1]/callback".to_string(),
                "http://localhost/callback".to_string(),
                "com.example.desktop:/oauth/callback".to_string(),
            ],
            client_type: OidcClientType::PublicDesktop,
            pkce_required: true,
            client_secret_hash: None,
        };
        assert_eq!(dynamic_client.validate(), Ok(()));

        // Registered portless loopback IPs permit any valid non-zero port
        for allowed in [
            "http://127.0.0.1/callback",
            "http://127.0.0.1:1/callback",
            "http://127.0.0.1:49152/callback",
            "http://127.0.0.1:65535/callback",
            "http://[::1]/callback",
            "http://[::1]:1/callback",
            "http://[::1]:54321/callback",
            "http://[::1]:65535/callback",
            "http://localhost/callback",
            "com.example.desktop:/oauth/callback",
        ] {
            assert!(
                dynamic_client.permits_redirect_uri(allowed),
                "expected redirect to be permitted: {allowed}"
            );
        }

        // Reject invalid ports, path/query/scheme/host mismatches, and localhost dynamic ports
        for rejected in [
            "http://127.0.0.1:0/callback",
            "http://127.0.0.1:65536/callback",
            "http://[::1]:0/callback",
            "http://127.0.0.1:49152/other",
            "http://127.0.0.1:49152/callback?extra=1",
            "http://[::1]:49152/other",
            "https://127.0.0.1:49152/callback",
            "http://127.0.0.1:49152/callback#frag",
            "http://127.0.0.1.evil.example.com:49152/callback",
            "http://localhost:8080/callback",
            "com.example.desktop:/oauth/other",
        ] {
            assert!(
                !dynamic_client.permits_redirect_uri(rejected),
                "expected redirect to be rejected: {rejected}"
            );
        }

        // Fixed registered port must never allow switching ports
        let fixed_port_client = OidcClient {
            client_id: "desktop-app".to_string(),
            client_name: "Desktop App".to_string(),
            redirect_uris: vec!["http://127.0.0.1:8080/callback".to_string()],
            client_type: OidcClientType::PublicDesktop,
            pkce_required: true,
            client_secret_hash: None,
        };
        assert!(fixed_port_client.permits_redirect_uri("http://127.0.0.1:8080/callback"));
        assert!(!fixed_port_client.permits_redirect_uri("http://127.0.0.1:9090/callback"));
        assert!(!fixed_port_client.permits_redirect_uri("http://127.0.0.1/callback"));
    }
}
