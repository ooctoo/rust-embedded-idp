use std::time::{Duration, UNIX_EPOCH};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use embedded_idp_core::{
    AccessTokenIssuer, AccessTokenPurpose, AccessTokenValidator, OidcMetadataService,
};
use embedded_idp_security::{JwtService, JwtSigningAlgorithm, JwtSigningKey, ProductionJwtConfig};
use serde_json::Value;

fn config() -> ProductionJwtConfig {
    ProductionJwtConfig {
        issuer: "https://example.test".into(),
        audience: "api".into(),
        scope: "openid".into(),
        access_token_ttl_secs: 300,
        refresh_token_ttl_secs: 3600,
        clock_skew_secs: 0,
    }
}
fn key(n: u8) -> JwtSigningKey {
    JwtSigningKey::from_bytes(JwtSigningAlgorithm::MlDsa44, vec![n; 32]).unwrap()
}
fn token(service: &JwtService) -> String {
    service
        .issue_access_token(
            "t1",
            "session",
            "account",
            "web",
            UNIX_EPOCH + Duration::from_secs(1000),
        )
        .unwrap()
        .token
        .expose_secret()
        .to_owned()
}
fn verifies(service: &JwtService, token: &str) -> bool {
    service
        .validate_access_token(token, UNIX_EPOCH + Duration::from_secs(1001))
        .unwrap()
        .is_some()
}

#[test]
fn explicit_pq_issues_akp_signed_tokens_and_rejects_downgrade_and_tampering() {
    assert_eq!(JwtSigningAlgorithm::default(), JwtSigningAlgorithm::Rs256);
    assert!("none".parse::<JwtSigningAlgorithm>().is_err());
    assert!("".parse::<JwtSigningAlgorithm>().is_err());
    let rsa_bytes =
        Base64::decode_vec(include_str!("fixtures/rsa_3072_key_1.pk8.b64").trim()).unwrap();
    assert!(JwtSigningKey::from_bytes(JwtSigningAlgorithm::MlDsa44, rsa_bytes.clone()).is_err());
    assert!(JwtSigningKey::from_bytes(JwtSigningAlgorithm::default(), vec![1; 32]).is_err());
    let pq = JwtService::from_signing_key(config(), key(7), AccessTokenPurpose::Business).unwrap();
    let rsa = JwtService::from_signing_key(
        config(),
        JwtSigningKey::from_bytes(JwtSigningAlgorithm::default(), rsa_bytes).unwrap(),
        AccessTokenPurpose::Business,
    )
    .unwrap();
    let signed = token(&pq);
    assert!(verifies(&pq, &signed));
    assert!(!verifies(&pq, &token(&rsa)));
    assert!(!verifies(&rsa, &signed));

    let parts: Vec<&str> = signed.split('.').collect();
    let header: Value =
        serde_json::from_slice(&Base64UrlUnpadded::decode_vec(parts[0]).unwrap()).unwrap();
    assert_eq!(header["alg"], "ML-DSA-44");
    let jwks = pq.jwks_document().unwrap();
    let jwk = &jwks.keys[0];
    assert_eq!(jwk.algorithm, "ML-DSA-44");
    assert_eq!(jwk.key_type, "AKP");
    assert_eq!(jwk.key_id, header["kid"]);
    assert!(jwk.modulus.is_none());
    assert_eq!(
        Base64UrlUnpadded::decode_vec(jwk.akp_public_key().unwrap())
            .unwrap()
            .len(),
        1312
    );
    let mut signature = Base64UrlUnpadded::decode_vec(parts[2]).unwrap();
    assert_eq!(signature.len(), 2420);
    signature[0] ^= 1;
    assert!(!verifies(
        &pq,
        &format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            Base64UrlUnpadded::encode_string(&signature)
        )
    ));
    for (field, value) in [("alg", "RS256"), ("kid", "unknown-key")] {
        let mut bad_header = header.clone();
        bad_header[field] = value.into();
        assert!(!verifies(
            &pq,
            &format!(
                "{}.{}.{}",
                Base64UrlUnpadded::encode_string(&serde_json::to_vec(&bad_header).unwrap()),
                parts[1],
                parts[2]
            )
        ));
    }
}

#[test]
fn ml_dsa_rotation_and_management_are_separate_policy() {
    let old = JwtService::from_signing_key(config(), key(1), AccessTokenPurpose::Business).unwrap();
    let public = old.active_ml_dsa_public_key_config().unwrap();
    assert!(JwtService::new_ml_dsa(
        config(),
        key(1),
        vec![public.clone()],
        AccessTokenPurpose::Business
    )
    .is_err());
    let rotated =
        JwtService::new_ml_dsa(config(), key(2), vec![public], AccessTokenPurpose::Business)
            .unwrap();
    assert_ne!(old.jwks_etag(), rotated.jwks_etag());
    assert!(verifies(&rotated, &token(&old)));
    assert!(verifies(&rotated, &token(&rotated)));
    assert!(!verifies(&old, &token(&rotated)));
    let management =
        JwtService::from_signing_key(config(), key(1), AccessTokenPurpose::Management).unwrap();
    assert!(!verifies(&old, &token(&management)));
    assert!(!verifies(&management, &token(&old)));
}

#[test]
#[ignore = "requires OpenSSL 3.5+ ML-DSA support"]
fn openssl_independently_verifies_the_exact_jws_signing_input() {
    use ml_dsa::{pkcs8::EncodePublicKey, Keypair, MlDsa44, SigningKey};
    use std::{fs, process::Command};
    let dir = tempfile::tempdir().unwrap();
    let public = SigningKey::<MlDsa44>::from_seed(&[11; 32].into())
        .verifying_key()
        .to_public_key_der()
        .unwrap();
    fs::write(dir.path().join("public.der"), public.as_bytes()).unwrap();
    let service =
        JwtService::from_signing_key(config(), key(11), AccessTokenPurpose::Business).unwrap();
    let signed = token(&service);
    let (input, signature) = signed.rsplit_once('.').unwrap();
    fs::write(dir.path().join("input"), input).unwrap();
    fs::write(
        dir.path().join("sig"),
        Base64UrlUnpadded::decode_vec(signature).unwrap(),
    )
    .unwrap();
    let output = Command::new("openssl")
        .current_dir(dir.path())
        .args([
            "pkeyutl",
            "-verify",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            "public.der",
            "-rawin",
            "-in",
            "input",
            "-sigfile",
            "sig",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn id_token_nonce_and_audience_are_verified_with_ml_dsa() {
    use embedded_idp_core::{IdTokenClaims, IdTokenIssuer};
    let now = UNIX_EPOCH + Duration::from_secs(1000);
    let service =
        JwtService::from_signing_key(config(), key(6), AccessTokenPurpose::Business).unwrap();
    let token = service
        .issue_id_token(&IdTokenClaims {
            tenant_id: "t1".into(),
            issuer: "https://example.test".into(),
            subject_account_id: "account".into(),
            audience: "web".into(),
            nonce: Some("nonce".into()),
            issued_at: now,
            expires_at: now + Duration::from_secs(60),
            auth_time: now,
        })
        .unwrap();
    assert!(service
        .validate_id_token(token.expose_secret(), now, "web", Some("nonce"))
        .is_some());
    assert!(service
        .validate_id_token(token.expose_secret(), now, "web", Some("wrong"))
        .is_none());
    assert!(service
        .validate_id_token(token.expose_secret(), now, "other", Some("nonce"))
        .is_none());
    assert!(!verifies(&service, token.expose_secret()));
}
