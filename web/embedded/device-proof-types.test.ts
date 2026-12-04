// Compile-only fixture included in tsconfig.app.json, not a bundle entry.
import {
  DeviceRegistrationClient, DeviceKeyRotationClient,
  type DeviceRegistrationClientOptions, type DeviceRegistrationContext,
  type DeviceKeyRotationClientOptions, type DeviceKeyRotationContext,
  type MlDsa44DevicePublicJwk,
} from "./index";

declare const registration: DeviceRegistrationClientOptions;
declare const rotation: DeviceKeyRotationClientOptions;
declare const registrationProof: DeviceRegistrationContext;
declare const rotationProof: DeviceKeyRotationContext;
declare const pqRegistration: DeviceRegistrationClientOptions<MlDsa44DevicePublicJwk>;
declare const pqRotation: DeviceKeyRotationClientOptions<MlDsa44DevicePublicJwk>;

const existingKeyCoordinates: string[] = [registrationProof.public_jwk.x, rotationProof.public_jwk.x];
void existingKeyCoordinates;
new DeviceRegistrationClient(registration);
new DeviceKeyRotationClient(rotation);
new DeviceRegistrationClient({ ...pqRegistration, algorithm: "ML-DSA-44" });
new DeviceKeyRotationClient({ ...pqRotation, algorithm: "ML-DSA-44" });

// @ts-expect-error A PQ signer cannot select an algorithm just by returning its key type.
new DeviceRegistrationClient(pqRegistration);
// @ts-expect-error A PQ signer cannot select an algorithm just by returning its key type.
new DeviceKeyRotationClient(pqRotation);
