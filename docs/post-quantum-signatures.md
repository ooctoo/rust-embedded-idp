# Opt-in post-quantum signatures (3.1.0)

3.1.0 keeps the 3.0 defaults: RS256 for access, ID and management JWTs,
Ed25519 for tenant-device proof, and the existing DER key path and
`tenant_v6` schema. Neither key format nor untrusted traffic selects a
policy. Switching defaults is planned for 4.0, not part of this release.

The JWT and device-proof settings are independent:

| Setting | Reference environment | Explicit JSON `runtime` | Default |
| --- | --- | --- | --- |
| JWT signing and verification | `EMBEDDED_IDP_APP_SIGNING_ALGORITHM=ML-DSA-44` | `"signing_algorithm": "ML-DSA-44"` | RS256 |
| Tenant-device proof | `EMBEDDED_IDP_APP_DEVICE_PROOF_ALGORITHM=ML-DSA-44` | `"device_proof_crypto": "ML-DSA-44"` | Ed25519 |

- To try ML-DSA JWTs, set the signing algorithm and a new
  `EMBEDDED_IDP_APP_SIGNING_KEY_FILE` (or JSON `signing_key_file`) before
  running `key-init`. It creates an owner-only 32-byte seed and never
  overwrites the existing RSA key. The tenant-host sample uses the
  `TENANT_HOST_SIGNING_ALGORITHM` and `TENANT_HOST_SIGNING_KEY_FILE`
  names. Embedded Rust hosts pass `JwtSigningAlgorithm::MlDsa44` to
  `JwtSigningKey::from_bytes`. Invalid selectors and mismatched keys fail.
- For ML-DSA device proofs, select a **new** schema, set the device
  algorithm, and run `db-init` to create `tenant_v7`, then bootstrap
  and enroll matching devices. Embedders can call
  `initialize_access_schema_with_device_pqc`, open the store with
  `PostgresAccessStore::new_with_device_pqc(adapter, mode, true)` after
  bootstrap, and use `DeviceProofCrypto::MlDsa44` for both the public-key
  parser and signature verifier. Normal 3.1.0 initialization
  creates `tenant_v6`, keeps existing v6 intact, and requires no migration.
  Enabling device PQ on v6 fails at startup; there is no in-place v6 to v7
  migration. JWT-only opt-in can continue to use v6.
- For device clients, pass `algorithm: "ML-DSA-44"` in registration and
  rotation options or on the scan signer. Use
  `SCAN_DEVICE_PROOF_ALGORITHM=ML-DSA-44` for the native example, with
  Node.js with ML-DSA and raw public-key export (tested on 24.22.3) and a matching ML-DSA PKCS#8 PEM device key (not the JWT seed).
  Hosts supply a signer. ML-DSA uses public AKP JWKs (`alg`, `kty`, `pub`,
  `kid`) and 2420-byte signatures over the existing canonical proof bytes.
- Neither policy accepts the other algorithm as fallback. A switch requires
  reissuance of JWTs or enrollment of matching device keys as applicable.
  Compact JWS and JWK thumbprints follow RFC 9964. An ML-DSA-44 signature
  occupies 3,227 base64url characters (2,715 more than an RSA-3072
  signature). Allow for the larger bearer token or proof header at each proxy.
- OIDC Discovery 1.0 requires support for RS256. Strict ML-DSA-only
  discovery deliberately does not claim that compatibility; keep the
  default for clients requiring it.
- RustCrypto `ml-dsa` is third-party. Its upstream README notes the lack of
  an independent audit; the integration tests are not a certification.

See [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final),
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html), and
[OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata).

## What is and is not upgraded

| Area | Status in this branch |
| --- | --- |
| Access, ID and management JWTs, JWKS | RS256 by default; ML-DSA-44 is opt-in |
| Tenant device enrollment, rotation, login, refresh and request proofs (including scan login) | Ed25519 by default; ML-DSA-44 is opt-in |
| Native scan CLI and embedded SDK clients | Ed25519 by default; the opt-in CLI uses Node's signing APIs and the SDK delegates signing to the host |
| Old single-domain device services and historical/browser fixture demos | Ed25519-only compatibility code, not mounted by the current reference host by default; callers must explicitly opt into its adapters, and fixture demos select Ed25519 explicitly |
| Stored scan delivery bundle | AES-256-GCM with a separately provisioned symmetric key; no public-key wrapping |
| Passwords and confidential-client secrets; token digests, PKCE and fingerprints | Argon2id and SHA-256/S256 as applicable; unchanged, not asymmetric algorithms |
| HTTP TLS | Terminated by the embedding host or proxy, not by the reference listener; this branch does not add ML-KEM |
| PostgreSQL and SMTP TLS clients | Existing native-tls and rustls/ring connectors respectively; this branch does not enforce PQ key exchange or forbid classical negotiation |

ML-DSA protects the authenticity of signed data; it does not make JWT claims
confidential. Do not claim end-to-end post-quantum transport from this change.
If PQ transport is required, set and test a separate key-exchange policy
against each peer; merely preferring a hybrid group does not forbid fallback.
