# A04-C Host Integration: Dual-Signed Key Rotation

[English](a04-c-integration.md) | [简体中文](a04-c-integration.zh-CN.md)

> The classical algorithms in these integration notes describe the default
> Ed25519 profile. For opt-in ML-DSA-44 key formats and options, see
> [post-quantum signatures](post-quantum-signatures.md).

Corresponding Chinese engineering records:
[technical design](a04-c-technical-design.md),
[implementation plan](a04-c-implementation-plan.md), and
[implementation result](a04-c-implementation-result.md).

The `@embedded-idp/react` main entry exports `DeviceKeyRotationClient`,
`DeviceKeyRotation`, `buildDeviceKeyRotationProofBytes`, and host adapter
types.

## Wiring

Pass an authenticated `EmbeddedDeviceClient` into
`new DeviceKeyRotationClient({ devices, target, signer, store })` and render
`<DeviceKeyRotation client={client} />`. `target.baseUrl` must match the
identity client's actual entry. The UI stays disabled without secure adapters
or an active user session and never exposes a private-key input. Bearer
sessions stay inside `EmbeddedIdentityClient` (Cookie mode does not provide
this Bearer capability).

- **`store`**: `withLock(target, op)`, `load(target)`, `save(record)`. Use a
  separate journal namespace from A04-B registration, but **share the same
  host mutex per device across registration and rotation**. Terminal records
  remain until archived by the host; the SDK never auto-starts a second
  rotation.
- **`signer`**: `prepare` checks ownership of the current key, durably stores
  the candidate key, and returns `current_handle`, `handle`, `public_jwk`, and
  `key_id`. `signRotation` dual-signs the exact same canonical
  `DEVICE-KEY-ROTATION-V2` bytes (`buildDeviceKeyRotationProofBytes`) with both
  keys, returning `current_key_signature` and `proposed_key_signature`. Never
  expose an arbitrary-bytes signing primitive.
- **`activate` / `discard`**: `activate` must be idempotent and keep the old
  key; `discard` removes only candidates confirmed to have zero remote write
  attempts and never deletes `current_handle`. Private keys never enter the
  SDK, React state, journals, or logs.

## Recovery

`load()` restores local state; `prepare()` reads device/key details and pins
the original binding and versions; `rotate()` re-checks state, obtains a fresh
challenge, dual-signs, persists `rotate-unknown` *before* sending, then submits.
Because seeing the old key still active does not prove the original request is
not in flight, `rotate-unknown` cannot be discarded — only an explicit
`rotate()` retry with the same candidate and a fresh challenge is allowed.

Key rotation has no operation receipt: `recover()` reads the current proof-key
pointer metadata and re-reads device detail, activating locally only when the
candidate is active, the original binding is unchanged, and key/device versions
each advanced by exactly one. Any concurrent rotation, deactivation, binding
change, or owner change stops automatic activation and retains both keys for
host reconciliation.
