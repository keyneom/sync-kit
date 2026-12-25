// Internal: hashing and pinning of a dataset's access-control history, shared
// by the envelope verifier and the controller. Not a public subpath.
import { SyncKitError } from "../core/errors.js";
import { bytesToBase64Url } from "../crypto/base64url.js";
import { canonicalAad } from "../crypto/canonical.js";
import { copyBuffer } from "../crypto/runtime.js";
import type {
  SharedBackupAccessV1,
  SharedBackupEnvelopeV1,
  SharingPublicKeyV1,
} from "./index.js";

export type SharedAccessHistoryPin = { sequence: number; hash: string };

export async function accessControlHash(
  entry: SharedBackupAccessV1,
  cryptoImplementation: Crypto,
): Promise<string> {
  return bytesToBase64Url(
    new Uint8Array(
      await cryptoImplementation.subtle.digest(
        "SHA-256",
        copyBuffer(canonicalAad(entry)),
      ),
    ),
  );
}

/** The newest entry of a verified history. Each entry's hash covers all before it. */
export async function accessHistoryPin(
  envelope: SharedBackupEnvelopeV1,
  cryptoImplementation: Crypto,
): Promise<SharedAccessHistoryPin> {
  const latest = envelope.accessControl.at(-1);
  if (!latest) {
    throw new SyncKitError("compatibility", "The dataset has no access history.");
  }
  return {
    sequence: latest.sequence,
    hash: await accessControlHash(latest, cryptoImplementation),
  };
}

/**
 * Whether a verified envelope's history still contains the pinned entry. A
 * history that validates on its own can still be an older one with removed or
 * demoted participants back in place; only a remembered entry reveals that.
 */
export async function extendsAccessHistoryPin(
  envelope: SharedBackupEnvelopeV1,
  pin: SharedAccessHistoryPin,
  cryptoImplementation: Crypto,
): Promise<boolean> {
  const entry = envelope.accessControl[pin.sequence];
  return (
    entry !== undefined &&
    (await accessControlHash(entry, cryptoImplementation)) === pin.hash
  );
}

/**
 * Every key that has owned a verified envelope's dataset, oldest first. A key
 * rotation or an ownership transfer adds one; a key can appear twice when
 * ownership came back to it.
 */
export function ownerSuccession(
  envelope: SharedBackupEnvelopeV1,
): SharingPublicKeyV1[] {
  const owners: SharingPublicKeyV1[] = [];
  for (const entry of envelope.accessControl) {
    const owner = entry.participants.find(
      (participant) => participant.role === "owner",
    );
    if (!owner) {
      throw new SyncKitError("compatibility", "An access-control entry has no owner.");
    }
    if (owners.at(-1)?.keyId === owner.keyId) continue;
    owners.push({
      keyId: owner.keyId,
      encryptionAlgorithm: owner.encryptionAlgorithm,
      encryptionPublicKey: owner.encryptionPublicKey,
      signatureAlgorithm: owner.signatureAlgorithm,
      signingPublicKey: owner.signingPublicKey,
    });
  }
  return owners;
}
