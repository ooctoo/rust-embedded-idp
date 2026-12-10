# A04-B Host Integration: Device Registration, Signer, Admission & Recovery

[English](a04-b-integration.md) | [简体中文](a04-b-integration.zh-CN.md)

> The classical algorithms in these integration notes describe the default
> Ed25519 profile. For opt-in ML-DSA-44 key formats and options, see
> [post-quantum signatures](post-quantum-signatures.md).

Corresponding Chinese engineering records:
[technical design](a04-b-technical-design.md),
[implementation plan](a04-b-implementation-plan.md), and
[implementation result](a04-b-implementation-result.md).

The `@embedded-idp/react` main entry exports `DeviceRegistrationClient`,
`DeviceRegistration`, and `buildDeviceRegistrationProofBytes` without
requiring a user login session. Completing registration activates the device
proof key; binding a person still requires a subsequent key-proven login.

## Host responsibilities

Create `new DeviceRegistrationClient({ target, signer, admission, store, transport? })`
and pass it to `<DeviceRegistration client={client} />`. `target` fixes
`baseUrl`, `tenant_id`, `client_id`, `entry_id`, and `device_id`. Separate
server security domains must use separate clients; `baseUrl` must be a
same-origin root path, HTTPS, or localhost HTTP.

- **`signer`**: `prepare({ target, registration_request_id })` must durably
  persist the candidate private key before returning its opaque handle, public
  JWK, and key ID (RFC 7638 thumbprint / AKP for ML-DSA-44). The SDK never
  stores private keys. `signRegistration` validates target/request/handle and
  signs canonical `REGISTRATION-V2` bytes (`buildDeviceRegistrationProofBytes`
  is exported for reuse). `activate` and `discard` must be idempotent.
- **`admission`**: `authorize` re-checks business ownership and expiry on every
  call and returns `credential`, `registration_scope`, and
  `expires_at_unix_secs` (sent via `x-embedded-idp-device-admission`). The
  credential may refresh, but `registration_scope` must stay constant.
- **`store`**: `withLock` must serialize all instances/tabs touching the same
  device; `load`/`save` must be atomic and durable. Records hold opaque handles
  and public JWKs only — never private keys, admission credentials, or
  signatures. Do not expose the registration UI without production-grade
  keystore, durable store, and cross-process locking adapters.

## Recovery workflow

Call `load()` before use to recover any local journal:
- Only an empty journal can call `prepare(name)`.
- `provision()` submits with the original `device_id` / request / handle. On
  uncertain responses, call `recover()` or `retryProvision()` (which queries
  registration status first and retries only on `404`).
- `complete()` checks status, fetches a fresh challenge, invokes the signer,
  persists `unknown` *before* sending, then re-checks status before activating.
  Never generate a new request ID or discard the key on timeout / `403` / `404`
  / consumed nonce.
- `discard()` is allowed only for `prepared` candidates with zero remote write
  attempts. Calling `dispose()` unsubscribes UI listeners without cancelling
  in-flight server writes or deleting the durable journal.
