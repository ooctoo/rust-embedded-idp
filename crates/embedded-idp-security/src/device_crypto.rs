use base64ct::{Base64UrlUnpadded, Encoding};
use embedded_idp_core::{
    DeviceProofPublicKey, DevicePublicJwkParser, DevicePublicJwkValidator, DeviceSignatureVerifier,
    SecurityContractError, ValidatedDevicePublicJwk, ValidatedProofPublicJwk,
};
use ml_dsa::{EncodedVerifyingKey, MlDsa44, Signature, Verifier, VerifyingKey};
use serde::Deserialize;

use crate::{jwt::ml_dsa_thumbprint, Ed25519PublicJwkParser, RingEd25519Verifier};

/// Configured by the host; incoming keys and signatures cannot select legacy mode.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum DeviceProofCrypto {
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    #[default]
    #[serde(rename = "Ed25519")]
    Ed25519,
}

impl std::str::FromStr for DeviceProofCrypto {
    type Err = SecurityContractError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "ML-DSA-44" => Ok(Self::MlDsa44),
            "Ed25519" => Ok(Self::Ed25519),
            _ => Err(SecurityContractError::InvalidKeyId),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AkpPublicJwk {
    alg: String,
    kty: String,
    kid: String,
    #[serde(rename = "pub")]
    public: String,
}

impl DevicePublicJwkValidator for DeviceProofCrypto {
    fn validate_proof_public_jwk(
        &self,
        json: &str,
    ) -> Result<ValidatedProofPublicJwk, SecurityContractError> {
        if *self == Self::Ed25519 {
            return Ed25519PublicJwkParser.validate_proof_public_jwk(json);
        }
        let invalid = SecurityContractError::InvalidKeyId;
        // 1312-byte public key plus bounded JWK syntax and thumbprint.
        if json.len() > 4096 {
            return Err(invalid);
        }
        let jwk: AkpPublicJwk = serde_json::from_str(json).map_err(|_| invalid.clone())?;
        if jwk.alg != "ML-DSA-44"
            || jwk.kty != "AKP"
            || jwk.public.len() != 1750
            || !jwk.public.is_ascii()
        {
            return Err(invalid);
        }
        let bytes = Base64UrlUnpadded::decode_vec(&jwk.public).map_err(|_| invalid.clone())?;
        if Base64UrlUnpadded::encode_string(&bytes) != jwk.public
            || ml_dsa_thumbprint(&jwk.public) != jwk.kid
        {
            return Err(invalid);
        }
        let key: [u8; 1312] = bytes.try_into().map_err(|_| invalid)?;
        let canonical_public_jwk =
            serde_json::json!({"alg":"ML-DSA-44","kty":"AKP","kid":jwk.kid,"pub":jwk.public})
                .to_string();
        Ok(ValidatedProofPublicJwk {
            key_id: jwk.kid,
            public_key: DeviceProofPublicKey::MlDsa44(Box::new(key)),
            canonical_public_jwk,
        })
    }

    fn validate_ed25519_public_jwk(
        &self,
        json: &str,
    ) -> Result<ValidatedDevicePublicJwk, SecurityContractError> {
        if *self != Self::Ed25519 {
            return Err(SecurityContractError::InvalidKeyId);
        }
        Ed25519PublicJwkParser.validate_ed25519_public_jwk(json)
    }
}

impl DevicePublicJwkParser for DeviceProofCrypto {
    fn parse_ed25519_public_key(&self, jwk: &str) -> Result<[u8; 32], SecurityContractError> {
        self.validate_ed25519_public_jwk(jwk)
            .map(|key| key.public_key)
    }
}

impl DeviceSignatureVerifier for DeviceProofCrypto {
    fn verify_ed25519(
        &self,
        key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), SecurityContractError> {
        if *self != Self::Ed25519 {
            return Err(SecurityContractError::InvalidSignature);
        }
        RingEd25519Verifier.verify_ed25519(key, message, signature)
    }

    fn verify_ml_dsa_44(
        &self,
        key: &[u8; 1312],
        message: &[u8],
        signature: &[u8; 2420],
    ) -> Result<(), SecurityContractError> {
        let invalid = SecurityContractError::InvalidSignature;
        if *self != Self::MlDsa44 {
            return Err(invalid);
        }
        let encoded = EncodedVerifyingKey::<MlDsa44>::try_from(key.as_slice())
            .map_err(|_| invalid.clone())?;
        let signature =
            Signature::<MlDsa44>::try_from(signature.as_slice()).map_err(|_| invalid.clone())?;
        VerifyingKey::decode(&encoded)
            .verify(message, &signature)
            .map_err(|_| invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{Keypair, Signer, SigningKey};

    #[test]
    fn proof_suite_is_explicit_and_wire_cannot_choose_legacy() {
        let sk = SigningKey::<MlDsa44>::from_seed(&[8; 32].into());
        let public = Base64UrlUnpadded::encode_string(&sk.verifying_key().encode());
        let jwk = serde_json::json!({"alg":"ML-DSA-44","kty":"AKP","pub":public,"kid":ml_dsa_thumbprint(&public)});
        let pq = DeviceProofCrypto::MlDsa44;
        assert_eq!(DeviceProofCrypto::default(), DeviceProofCrypto::Ed25519);
        let key = pq.validate_proof_public_jwk(&jwk.to_string()).unwrap();
        let signature: Signature<MlDsa44> = sk.sign(b"registration-proof");
        let signature = Base64UrlUnpadded::encode_string(&signature.encode());
        assert!(pq
            .verify_proof(&key.public_key, b"registration-proof", &signature)
            .is_ok());
        assert!(pq
            .verify_proof(&key.public_key, b"changed", &signature)
            .is_err());
        assert!(pq
            .verify_proof(
                &key.public_key,
                b"registration-proof",
                &Base64UrlUnpadded::encode_string(&[0; 64])
            )
            .is_err());
        assert!(DeviceProofCrypto::default()
            .validate_proof_public_jwk(&jwk.to_string())
            .is_err());
        let mut bad = jwk.clone();
        bad["priv"] = "not allowed".into();
        assert!(pq.validate_proof_public_jwk(&bad.to_string()).is_err());
        let x = Base64UrlUnpadded::encode_string(&[7; 32]);
        let mut old = format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{x}","kid":""}}"#);
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#));
        old = old.replace(
            r#""kid":"""#,
            &format!(r#""kid":"{}""#, Base64UrlUnpadded::encode_string(&digest)),
        );
        assert!(pq.validate_proof_public_jwk(&old).is_err());
        assert!(DeviceProofCrypto::default()
            .validate_proof_public_jwk(&old)
            .is_ok());
    }
}
