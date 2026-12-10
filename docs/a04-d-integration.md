# A04-D Host Integration: Optional Scan-Login Components

[English](a04-d-integration.md) | [简体中文](a04-d-integration.zh-CN.md)

This page covers the optional device-side React components for two-way scan
login; the phone side continues using the reference host's
`/auth/browser/device-scan/ui`. Both directions require explicit phone
confirmation of the target device. Client components never replace server-side
admission or device proof verification.

## Components and dependencies

Import `DeviceScanClient`, `DeviceScanLogin`, `ScanSourceEntry`, and
`buildDeviceScanProofBytes` from `@embedded-idp/react` along with
`@embedded-idp/react/style.css`. Host React 19 is reused; no `/admin` sub-entry,
Ant Design, or Node key code is imported. Inject an optional QR / CODE128
`renderer` prop, or omit it to display short codes and phone links without
requiring camera permissions. Hardware barcode scanners can pass raw `P1.…`
codes directly to `client.claim(code)`.

## Required security adapters

- **`target`**: fixed `baseUrl`, `tenant_id`, `client_id`, `entry_id`,
  `device_id`, `audience`, and `verification_uri` matching server route config
  (HTTPS in production).
- **`signer.signRequest(input)`**: validates target, action, purpose, raw body,
  external path, and challenge, then signs canonical `SCAN-V2` bytes
  (`buildDeviceScanProofBytes({ ...input, key_id })`) inside the device key
  boundary. Fetch a fresh challenge per request; never reuse signatures.
- **`store` (`withLock` / `load` / `save`)**: cross-instance and cross-process
  mutex shared with registration/rotation on the same device, using a separate
  scan journal namespace. `save` must be atomic and protected (journals contain
  `delivery_secret`, `P1`/`D1` codes, and Pending tokens — never place them in
  plain `localStorage`, diagnostic logs, or URLs).
- **`sessions.activate({ target, issuance_operation_id, bundle })`**:
  idempotently installs the session after ACK and verifies live server session
  state before allowing business access (JWT signature verification alone is
  insufficient).
- **`sessions.discard({ target, issuance_operation_id? })`**: clears only this
  scan flow's Pending cache without signing out existing ordinary sessions.

Do not construct a client without real adapters; `<DeviceScanLogin />` renders
an unavailable state rather than falling back to unsigned or in-memory storage.

## Usage and recovery

- **Device-display (`device_display`)**: `create()` returns a `D1.…` code;
  phone scans/enters it on the H5 confirmation page (`attach`/`inspect`/`approve`),
  then the device polls status.
- **Phone-display (`phone_display`)**: phone H5 issues a `P1.…` code; device
  calls `claim(code)`; phone inspects and explicitly approves the linked device.
- **Exchange & ACK**: once approved, `exchange()` saves the Pending bundle
  durably before calling `acknowledge()`, activating only after ACK succeeds.
- **Recovery & cancellation**: `lookup()` and `retryOrigin()` recover
  `origin-unknown` (a `404 scan_not_found` is non-terminal — never change
  `operation_id` or drop the journal). `cancel()` persists `closing`, aborts
  any Pending delivery, and calls `close-origin`; if the server reports
  `already_acknowledged` / `already_activated`, transition to confirmation and
  activation rather than deleting active credentials (use normal logout to end
  an active session).

Snapshots exposed to UI never include tokens, `delivery_secret`,
`receipt_nonce`, or signatures. Related Chinese design records:
[technical design](a04-d-technical-design.md),
[implementation plan](a04-d-implementation-plan.md), and
[implementation result](a04-d-implementation-result.md).
