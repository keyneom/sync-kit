import { SyncKitError } from "../core/errors.js";
import { rejectNewerVersion } from "../core/format-version.js";
import { base64UrlToBytes } from "../crypto/base64url.js";
import { compareUtf16CodeUnits } from "../crypto/canonical.js";

export const SHARING_KEY_KIND = "sync-kit-public-key" as const;
export const SHARING_INVITATION_KIND = "sync-kit-share-invitation" as const;
export const SHARING_OWNERSHIP_TRANSFER_KIND =
  "sync-kit-ownership-transfer" as const;
export const SHARED_BACKUP_KIND = "sync-kit-shared-backup" as const;
export const SHARING_ENCRYPTION_ALGORITHM = "ECDH-P256" as const;
export const SHARING_SIGNATURE_ALGORITHM =
  "ECDSA-P256-SHA256-P1363" as const;
export const SHARING_CONTENT_ALGORITHM =
  "AES-256-GCM+ECDH-P256+HKDF-SHA256" as const;
export const SHARED_BACKUP_MAX_REVISION_ANCESTORS = 256;
/**
 * Upper bound on additional keys one participant may hold in a dataset. Bounds
 * envelope growth: every key receives a content-key grant on every revision.
 */
export const SHARED_BACKUP_MAX_ADDITIONAL_KEYS_PER_PARTICIPANT = 8;
export const PARTICIPANT_KEY_ADDITION_KIND =
  "sync-kit-participant-key-addition" as const;
export const PARTICIPANT_KEY_REMOVAL_KIND =
  "sync-kit-participant-key-removal" as const;
export const PARTICIPANT_KEY_ROTATION_KIND =
  "sync-kit-participant-key-rotation" as const;

export type SharingRole = "owner" | "admin" | "writer" | "viewer";

export type SharingPublicKeyV1 = {
  keyId: string;
  encryptionAlgorithm: typeof SHARING_ENCRYPTION_ALGORITHM;
  encryptionPublicKey: string;
  signatureAlgorithm: typeof SHARING_SIGNATURE_ALGORITHM;
  signingPublicKey: string;
};

export type SharingPasskeyAssertionV1 = {
  credentialId: string;
  credentialPublicKey: JsonWebKey;
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
};

export type SharingAccountBindingV1 = {
  schemaVersion: 1;
  kind: "sync-kit-sharing-account-binding";
  challenge: string;
  googleIdToken: string;
  passkey: SharingPasskeyAssertionV1;
};

export type SharingPublicKeyResponseV1 = SharingPublicKeyV1 & {
  schemaVersion: 1;
  kind: typeof SHARING_KEY_KIND;
  appId: string;
  exchangeId: string;
  createdAt: string;
  accountBinding?: SharingAccountBindingV1;
  proof: string;
};

export type SharingDatasetGrantV1 = {
  datasetId: string;
  role: Exclude<SharingRole, "owner">;
};

export type SharingInvitationV1 = {
  schemaVersion: 1;
  kind: typeof SHARING_INVITATION_KIND;
  appId: string;
  appFolderId: string;
  exchangeId: string;
  recipientDrivePermissionId: string;
  requestedGrants: SharingDatasetGrantV1[];
  trustedOwnerKeyId: string;
  createdAt: string;
  expiresAt?: string;
  owner: SharingPublicKeyV1;
  signature: string;
};

export type SharingAcceptanceProvenanceV1 = {
  exchangeId: string;
  drivePermissionId: string;
  acceptedAt: string;
  acceptedByKeyId: string;
  googleSubject?: string;
};

export type SharedBackupParticipantV1 = SharingPublicKeyV1 & {
  role: SharingRole;
  accepted?: SharingAcceptanceProvenanceV1;
};

export type SharedBackupOwnershipTransferDatasetV1 = {
  datasetId: string;
  revisionId: string;
  accessControlHash: string;
  providerPermissionId: string;
};

export type SharedBackupOwnershipTransferProviderObjectV1 = {
  kind: "app-folder" | "exchanges-folder";
  fileId: string;
  providerPermissionId: string;
};

/**
 * A profile-scoped ownership handoff signed by both the current and proposed
 * owners. `ownerProof` is created first; `newOwnerProof` is added only after
 * the recipient has explicitly accepted the exact dataset-head manifest.
 */
export type SharedBackupOwnershipTransferV1 = {
  schemaVersion: 1;
  kind: typeof SHARING_OWNERSHIP_TRANSFER_KIND;
  transferId: string;
  appId: string;
  fromKeyId: string;
  toKeyId: string;
  previousOwnerRole: "admin" | "writer";
  datasets: SharedBackupOwnershipTransferDatasetV1[];
  providerObjects: SharedBackupOwnershipTransferProviderObjectV1[];
  createdAt: string;
  expiresAt?: string;
  ownerProof: string;
  newOwnerProof?: string;
};

/** Why a participant holds an additional key. Informational; rules are identical. */
export type SharedBackupAdditionalKeyPurpose = "recovery" | "device";

/**
 * A recovery key's private keys, sealed under a key derived from a generated
 * recovery code and stored in the dataset itself, so a single data file plus
 * the code is enough to recover. See docs/participant-keys.md.
 */
export type SharedBackupSealedKeyV1 = {
  kdf: "HKDF-SHA256";
  kdfSalt: string;
  nonce: string;
  encryptedPrivateKeys: string;
};

/**
 * A key a participant (its principal) holds in addition to their primary key.
 * It receives the content key on every revision and acts only for its
 * principal, never with a role of its own. See docs/participant-keys.md.
 */
export type SharedBackupAdditionalKeyV1 = SharingPublicKeyV1 & {
  principalKeyId: string;
  purpose: SharedBackupAdditionalKeyPurpose;
  addedByKeyId: string;
  /** Signature by `addedByKeyId`, a key of the principal, over the addition. */
  addition: string;
  /** Signature by this key over the addition: proves the holder has it. */
  possession: string;
  sealedPrivateKeys?: SharedBackupSealedKeyV1;
};

/**
 * A participant's signed request to replace their primary key, authorized by
 * one of their additional keys. `to` carries the replacement's public key so
 * any writer can apply it.
 */
export type SharedBackupAuthorizedKeyRotationV1 = {
  fromKeyId: string;
  to: SharingPublicKeyV1;
  newKeyProof: string;
  authorizedByKeyId: string;
  authorization: string;
};

/** Proof that a principal removed one of its own additional keys. */
export type SharedBackupKeyRemovalV1 = {
  keyId: string;
  removedByKeyId: string;
  removal: string;
};

export type SharedBackupAccessV1 = {
  sequence: number;
  appId?: string;
  backupId?: string;
  previousHash?: string;
  authorKeyId: string;
  participants: SharedBackupParticipantV1[];
  keyRotation?: {
    fromKeyId: string;
    toKeyId: string;
    newKeyProof: string;
    /**
     * Present when an additional key of `fromKeyId`'s principal authorized the
     * rotation — replacing a lost primary key. `newKeyProof` then signs the
     * app-scoped rotation statement instead of this entry.
     */
    authorizedByKeyId?: string;
    authorization?: string;
  };
  ownershipTransfer?: SharedBackupOwnershipTransferV1;
  /** Opt-in per dataset. Absent means no participant may hold additional keys. */
  participantKeysPolicy?: "enabled";
  additionalKeys?: SharedBackupAdditionalKeyV1[];
  removedAdditionalKeys?: SharedBackupKeyRemovalV1[];
  signature: string;
};

export type SharedBackupKeyGrantV1 = {
  recipientKeyId: string;
  ephemeralPublicKey: string;
  kdfSalt: string;
  nonce: string;
  wrappedContentKey: string;
};

export type SharedBackupEnvelopeV1 = {
  /**
   * 2 once the access-control history has ever used participant keys, so
   * readers without support fail closed; 1 otherwise. The format is otherwise
   * identical.
   */
  schemaVersion: 1 | 2;
  kind: typeof SHARED_BACKUP_KIND;
  algorithm: typeof SHARING_CONTENT_ALGORITHM;
  appId: string;
  backupId: string;
  revisionId: string;
  parentRevisionId?: string;
  revisionAncestors?: string[];
  createdAt: string;
  authorKeyId: string;
  accessControl: SharedBackupAccessV1[];
  keyGrants: SharedBackupKeyGrantV1[];
  payloadNonce: string;
  ciphertext: string;
  signature: string;
};

export type SharedBackupCodec<T> = {
  serialize(value: T): unknown;
  parse(value: unknown): T;
};

export function canReadSharedBackup(role: SharingRole): boolean {
  return role === "owner" || role === "admin" || role === "writer" || role === "viewer";
}

export function canWriteSharedBackup(role: SharingRole): boolean {
  return role === "owner" || role === "admin" || role === "writer";
}

export function canAdministerSharedBackup(role: SharingRole): boolean {
  return role === "owner" || role === "admin";
}

export function parseSharingPublicKeyResponseV1(
  value: unknown,
): SharingPublicKeyResponseV1 {
  const parsed = parseObject(value, "public-key response");
  assertExact(parsed.kind, SHARING_KEY_KIND, "kind");
  assertVersion(parsed.schemaVersion, 1, "public-key response");
  assertNonEmptyStrings(parsed, [
    "appId",
    "exchangeId",
    "createdAt",
    "keyId",
    "encryptionPublicKey",
    "signingPublicKey",
    "proof",
  ]);
  assertExact(
    parsed.encryptionAlgorithm,
    SHARING_ENCRYPTION_ALGORITHM,
    "encryptionAlgorithm",
  );
  assertExact(
    parsed.signatureAlgorithm,
    SHARING_SIGNATURE_ALGORITHM,
    "signatureAlgorithm",
  );
  validatePublicKey(parsed.encryptionPublicKey as string, "encryptionPublicKey");
  validatePublicKey(parsed.signingPublicKey as string, "signingPublicKey");
  validateBytes(parsed.keyId as string, 32, "keyId");
  validateBytes(parsed.proof as string, 64, "proof");
  validateTimestamp(parsed.createdAt as string, "createdAt");
  if (parsed.accountBinding !== undefined) {
    parseSharingAccountBinding(parsed.accountBinding);
  }
  return parsed as SharingPublicKeyResponseV1;
}

export function parseSharingInvitationV1(value: unknown): SharingInvitationV1 {
  const parsed = parseObject(value, "sharing invitation");
  assertExact(parsed.kind, SHARING_INVITATION_KIND, "kind");
  assertVersion(parsed.schemaVersion, 1, "sharing invitation");
  assertNonEmptyStrings(parsed, [
    "appId",
    "appFolderId",
    "exchangeId",
    "recipientDrivePermissionId",
    "trustedOwnerKeyId",
    "createdAt",
    "signature",
  ]);
  validateBytes(
    parsed.trustedOwnerKeyId as string,
    32,
    "trustedOwnerKeyId",
  );
  if (parsed.expiresAt !== undefined && !nonEmpty(parsed.expiresAt)) {
    throw compatibility("expiresAt must be a non-empty string.");
  }
  if (
    !Array.isArray(parsed.requestedGrants) ||
    parsed.requestedGrants.length === 0
  ) {
    throw compatibility("requestedGrants must not be empty.");
  }
  const datasetIds = new Set<string>();
  for (const input of parsed.requestedGrants) {
    const grant = parseObject(input, "requested dataset grant");
    assertNonEmptyStrings(grant, ["datasetId", "role"]);
    if (!isRole(grant.role) || grant.role === "owner") {
      throw compatibility("An invitation has an unsupported requested role.");
    }
    const datasetId = grant.datasetId as string;
    if (datasetIds.has(datasetId)) {
      throw compatibility(`Duplicate requested dataset ${datasetId}.`);
    }
    datasetIds.add(datasetId);
  }
  const owner = parseObject(parsed.owner, "invitation owner");
  assertNonEmptyStrings(owner, [
    "keyId",
    "encryptionPublicKey",
    "signingPublicKey",
  ]);
  assertExact(
    owner.encryptionAlgorithm,
    SHARING_ENCRYPTION_ALGORITHM,
    "encryptionAlgorithm",
  );
  assertExact(
    owner.signatureAlgorithm,
    SHARING_SIGNATURE_ALGORITHM,
    "signatureAlgorithm",
  );
  validatePublicKey(owner.encryptionPublicKey as string, "encryptionPublicKey");
  validatePublicKey(owner.signingPublicKey as string, "signingPublicKey");
  validateBytes(owner.keyId as string, 32, "owner keyId");
  validateBytes(parsed.signature as string, 64, "signature");
  validateTimestamp(parsed.createdAt as string, "createdAt");
  if (parsed.expiresAt) {
    validateTimestamp(parsed.expiresAt, "expiresAt");
  }
  return parsed as SharingInvitationV1;
}

export function parseSharedBackupEnvelopeV1(
  value: unknown,
): SharedBackupEnvelopeV1 {
  const parsed = parseObject(value, "shared-backup envelope");
  assertExact(parsed.kind, SHARED_BACKUP_KIND, "kind");
  assertVersion(parsed.schemaVersion, 2, "shared backup");
  assertExact(parsed.algorithm, SHARING_CONTENT_ALGORITHM, "algorithm");
  assertNonEmptyStrings(parsed, [
    "appId",
    "backupId",
    "revisionId",
    "createdAt",
    "authorKeyId",
    "payloadNonce",
    "ciphertext",
    "signature",
  ]);
  if (
    parsed.parentRevisionId !== undefined &&
    !nonEmpty(parsed.parentRevisionId)
  ) {
    throw compatibility("parentRevisionId must be a non-empty string.");
  }
  if (parsed.revisionAncestors !== undefined) {
    if (
      !Array.isArray(parsed.revisionAncestors) ||
      !parsed.revisionAncestors.every(nonEmpty)
    ) {
      throw compatibility("revisionAncestors must contain revision IDs.");
    }
    const ancestors = parsed.revisionAncestors;
    if (ancestors.length > SHARED_BACKUP_MAX_REVISION_ANCESTORS) {
      throw compatibility(
        `revisionAncestors must contain at most ${SHARED_BACKUP_MAX_REVISION_ANCESTORS} revision IDs.`,
      );
    }
    if (
      new Set(ancestors).size !== ancestors.length ||
      ancestors.includes(parsed.revisionId as string)
    ) {
      throw compatibility("revisionAncestors contains a duplicate or cycle.");
    }
    if (
      parsed.parentRevisionId &&
      ancestors.at(-1) !== parsed.parentRevisionId
    ) {
      throw compatibility(
        "parentRevisionId must be the last revision ancestor.",
      );
    }
    if (!parsed.parentRevisionId && ancestors.length > 0) {
      throw compatibility("A genesis revision cannot have ancestors.");
    }
  }
  if (!Array.isArray(parsed.accessControl) || parsed.accessControl.length === 0) {
    throw compatibility("accessControl must not be empty.");
  }
  if (!Array.isArray(parsed.keyGrants) || parsed.keyGrants.length === 0) {
    throw compatibility("keyGrants must not be empty.");
  }

  for (const [index, input] of parsed.accessControl.entries()) {
    parseAccessEntry(input, index);
  }
  const accessControl = parsed.accessControl as SharedBackupAccessV1[];
  const usesParticipantKeys = accessControlUsesParticipantKeys(accessControl);
  if (usesParticipantKeys !== (parsed.schemaVersion === 2)) {
    throw compatibility(
      usesParticipantKeys
        ? "A shared backup that uses participant keys must declare schemaVersion 2."
        : "schemaVersion 2 is reserved for shared backups that use participant keys.",
    );
  }
  const participants = accessControl.at(-1)?.participants;
  if (!participants) throw compatibility("accessControl must not be empty.");
  const participantIds = new Set(
    participants.map((participant) => participant.keyId),
  );
  const recipientIds = new Set([
    ...participantIds,
    ...(accessControl.at(-1)?.additionalKeys ?? []).map((key) => key.keyId),
  ]);
  if (!participantIds.has(parsed.authorKeyId as string)) {
    throw compatibility("The revision author is not a participant.");
  }

  const grantIds = new Set<string>();
  for (const input of parsed.keyGrants) {
    const grant = parseObject(input, "key grant");
    assertNonEmptyStrings(grant, [
      "recipientKeyId",
      "ephemeralPublicKey",
      "kdfSalt",
      "nonce",
      "wrappedContentKey",
    ]);
    const recipientKeyId = grant.recipientKeyId as string;
    if (!recipientIds.has(recipientKeyId)) {
      throw compatibility("A key grant references a non-participant.");
    }
    if (grantIds.has(recipientKeyId)) {
      throw compatibility(`Duplicate key grant for ${recipientKeyId}.`);
    }
    grantIds.add(recipientKeyId);
    validatePublicKey(
      grant.ephemeralPublicKey as string,
      "ephemeralPublicKey",
    );
    validateBytes(grant.kdfSalt as string, 32, "kdfSalt");
    validateBytes(grant.nonce as string, 12, "key-grant nonce");
    base64UrlToBytes(grant.wrappedContentKey as string);
  }
  if (grantIds.size !== recipientIds.size) {
    throw compatibility("Every participant key must have exactly one key grant.");
  }
  validateBytes(parsed.payloadNonce as string, 12, "payload nonce");
  base64UrlToBytes(parsed.ciphertext as string);
  validateBytes(parsed.signature as string, 64, "signature");
  validateTimestamp(parsed.createdAt as string, "createdAt");
  return parsed as SharedBackupEnvelopeV1;
}

export function sharedBackupParticipants(
  envelope: SharedBackupEnvelopeV1,
): SharedBackupParticipantV1[] {
  const participants = envelope.accessControl.at(-1)?.participants;
  if (!participants) {
    throw compatibility("accessControl must not be empty.");
  }
  return participants;
}

export function sharedBackupParticipant(
  envelope: SharedBackupEnvelopeV1,
  keyId: string,
): SharedBackupParticipantV1 | null {
  return sharedBackupParticipants(envelope).find(
    (participant) => participant.keyId === keyId,
  ) ?? null;
}

/** Additional keys in the current revision. Empty unless the dataset opted in. */
export function sharedBackupAdditionalKeys(
  envelope: SharedBackupEnvelopeV1,
): SharedBackupAdditionalKeyV1[] {
  return envelope.accessControl.at(-1)?.additionalKeys ?? [];
}

/** Whether the dataset currently lets participants hold additional keys. */
export function sharedBackupParticipantKeysEnabled(
  envelope: SharedBackupEnvelopeV1,
): boolean {
  return envelope.accessControl.at(-1)?.participantKeysPolicy === "enabled";
}

/**
 * Resolves any key that can read the current revision to the participant it
 * acts for: a participant's own primary key, or one of their additional keys.
 */
export function sharedBackupKeyHolder(
  envelope: SharedBackupEnvelopeV1,
  keyId: string,
): {
  participant: SharedBackupParticipantV1;
  additionalKey: SharedBackupAdditionalKeyV1 | null;
} | null {
  const participant = sharedBackupParticipant(envelope, keyId);
  if (participant) return { participant, additionalKey: null };
  const additionalKey = sharedBackupAdditionalKeys(envelope).find(
    (candidate) => candidate.keyId === keyId,
  );
  if (!additionalKey) return null;
  const principal = sharedBackupParticipant(envelope, additionalKey.principalKeyId);
  return principal ? { participant: principal, additionalKey } : null;
}

/** Whether an access-control history has ever used participant keys (schemaVersion 2). */
export function accessControlUsesParticipantKeys(
  accessControl: SharedBackupAccessV1[],
): boolean {
  return accessControl.some(usesParticipantKeyFields);
}

function usesParticipantKeyFields(entry: SharedBackupAccessV1): boolean {
  return (
    entry.participantKeysPolicy !== undefined ||
    entry.additionalKeys !== undefined ||
    entry.removedAdditionalKeys !== undefined ||
    entry.keyRotation?.authorizedByKeyId !== undefined
  );
}

function parseAccessEntry(input: unknown, index: number): void {
  const entry = parseObject(input, "access-control entry");
  if (!Number.isSafeInteger(entry.sequence) || entry.sequence !== index) {
    throw compatibility("Access-control sequence is invalid.");
  }
  assertNonEmptyStrings(entry, ["authorKeyId", "signature"]);
  if (entry.appId !== undefined || entry.backupId !== undefined) {
    assertNonEmptyStrings(entry, ["appId", "backupId"]);
  }
  validateBytes(entry.authorKeyId as string, 32, "access author keyId");
  validateBytes(entry.signature as string, 64, "access signature");
  if (index === 0) {
    if (entry.previousHash !== undefined) {
      throw compatibility("The first access-control entry cannot have a previousHash.");
    }
  } else {
    if (!nonEmpty(entry.previousHash)) {
      throw compatibility("An access-control entry is missing previousHash.");
    }
    validateBytes(entry.previousHash, 32, "access previousHash");
  }
  if (!Array.isArray(entry.participants) || entry.participants.length === 0) {
    throw compatibility("Access-control participants must not be empty.");
  }
  const participantIds = new Set<string>();
  let ownerCount = 0;
  for (const inputParticipant of entry.participants) {
    const participant = parseObject(inputParticipant, "participant");
    assertNonEmptyStrings(participant, [
      "keyId",
      "encryptionPublicKey",
      "signingPublicKey",
      "role",
    ]);
    assertExact(
      participant.encryptionAlgorithm,
      SHARING_ENCRYPTION_ALGORITHM,
      "encryptionAlgorithm",
    );
    assertExact(
      participant.signatureAlgorithm,
      SHARING_SIGNATURE_ALGORITHM,
      "signatureAlgorithm",
    );
    if (!isRole(participant.role)) {
      throw compatibility("A participant has an unsupported role.");
    }
    if (participant.accepted !== undefined) {
      parseAcceptanceProvenance(participant.accepted);
    }
    validatePublicKey(
      participant.encryptionPublicKey as string,
      "encryptionPublicKey",
    );
    validatePublicKey(
      participant.signingPublicKey as string,
      "signingPublicKey",
    );
    const keyId = participant.keyId as string;
    validateBytes(keyId, 32, "participant keyId");
    if (participantIds.has(keyId)) {
      throw compatibility(`Duplicate participant ${keyId}.`);
    }
    participantIds.add(keyId);
    if (participant.role === "owner") ownerCount += 1;
  }
  if (ownerCount !== 1) {
    throw compatibility("An access-control entry must have exactly one owner.");
  }
  if (entry.keyRotation !== undefined) {
    const rotation = parseObject(entry.keyRotation, "key rotation");
    assertNonEmptyStrings(rotation, [
      "fromKeyId",
      "toKeyId",
      "newKeyProof",
    ]);
    validateBytes(rotation.fromKeyId as string, 32, "rotation fromKeyId");
    validateBytes(rotation.toKeyId as string, 32, "rotation toKeyId");
    validateBytes(rotation.newKeyProof as string, 64, "rotation proof");
    if (rotation.fromKeyId === rotation.toKeyId) {
      throw compatibility("A key rotation must change the key ID.");
    }
    if (
      (rotation.authorizedByKeyId === undefined) !==
      (rotation.authorization === undefined)
    ) {
      throw compatibility(
        "An authorized key rotation needs both authorizedByKeyId and authorization.",
      );
    }
    if (rotation.authorizedByKeyId !== undefined) {
      assertNonEmptyStrings(rotation, ["authorizedByKeyId", "authorization"]);
      validateBytes(rotation.authorizedByKeyId as string, 32, "rotation authorizedByKeyId");
      validateBytes(rotation.authorization as string, 64, "rotation authorization");
    }
  }
  parseParticipantKeyFields(entry, participantIds);
  if (entry.ownershipTransfer !== undefined) {
    parseSharedBackupOwnershipTransferV1(entry.ownershipTransfer, true);
    if (entry.keyRotation !== undefined) {
      throw compatibility(
        "An access-control entry cannot rotate a key and transfer ownership.",
      );
    }
  }
}

function parseParticipantKeyFields(
  entry: Record<string, unknown>,
  participantIds: Set<string>,
): void {
  if (entry.participantKeysPolicy !== undefined) {
    assertExact(entry.participantKeysPolicy, "enabled", "participantKeysPolicy");
  }
  const additionalIds = new Set<string>();
  if (entry.additionalKeys !== undefined) {
    if (entry.participantKeysPolicy !== "enabled") {
      throw compatibility(
        "Additional participant keys require the dataset's participant-keys policy.",
      );
    }
    if (!Array.isArray(entry.additionalKeys) || entry.additionalKeys.length === 0) {
      throw compatibility("additionalKeys must be omitted when empty.");
    }
    const perPrincipal = new Map<string, number>();
    let priorKeyId: string | undefined;
    for (const input of entry.additionalKeys) {
      const key = parseObject(input, "additional key");
      assertNonEmptyStrings(key, [
        "keyId",
        "encryptionPublicKey",
        "signingPublicKey",
        "principalKeyId",
        "purpose",
        "addedByKeyId",
        "addition",
        "possession",
      ]);
      assertExact(key.encryptionAlgorithm, SHARING_ENCRYPTION_ALGORITHM, "encryptionAlgorithm");
      assertExact(key.signatureAlgorithm, SHARING_SIGNATURE_ALGORITHM, "signatureAlgorithm");
      validatePublicKey(key.encryptionPublicKey as string, "encryptionPublicKey");
      validatePublicKey(key.signingPublicKey as string, "signingPublicKey");
      const keyId = key.keyId as string;
      validateBytes(keyId, 32, "additional keyId");
      validateBytes(key.principalKeyId as string, 32, "additional principalKeyId");
      validateBytes(key.addedByKeyId as string, 32, "additional addedByKeyId");
      validateBytes(key.addition as string, 64, "additional-key addition");
      validateBytes(key.possession as string, 64, "additional-key possession");
      if (key.purpose !== "recovery" && key.purpose !== "device") {
        throw compatibility("An additional key has an unsupported purpose.");
      }
      if (participantIds.has(keyId) || additionalIds.has(keyId)) {
        throw compatibility(`Duplicate participant key ${keyId}.`);
      }
      if (priorKeyId !== undefined && compareUtf16CodeUnits(priorKeyId, keyId) >= 0) {
        throw compatibility("additionalKeys must be ordered by keyId.");
      }
      priorKeyId = keyId;
      if (!participantIds.has(key.principalKeyId as string)) {
        throw compatibility("An additional key belongs to a non-participant.");
      }
      const count = (perPrincipal.get(key.principalKeyId as string) ?? 0) + 1;
      if (count > SHARED_BACKUP_MAX_ADDITIONAL_KEYS_PER_PARTICIPANT) {
        throw compatibility(
          `A participant may hold at most ${SHARED_BACKUP_MAX_ADDITIONAL_KEYS_PER_PARTICIPANT} additional keys.`,
        );
      }
      perPrincipal.set(key.principalKeyId as string, count);
      if (key.sealedPrivateKeys !== undefined) {
        const sealed = parseObject(key.sealedPrivateKeys, "sealed private keys");
        assertExact(sealed.kdf, "HKDF-SHA256", "sealed kdf");
        assertNonEmptyStrings(sealed, ["kdfSalt", "nonce", "encryptedPrivateKeys"]);
        validateBytes(sealed.kdfSalt as string, 32, "sealed kdfSalt");
        validateBytes(sealed.nonce as string, 12, "sealed nonce");
        base64UrlToBytes(sealed.encryptedPrivateKeys as string);
      }
      additionalIds.add(keyId);
    }
  }
  if (entry.removedAdditionalKeys !== undefined) {
    if (
      !Array.isArray(entry.removedAdditionalKeys) ||
      entry.removedAdditionalKeys.length === 0
    ) {
      throw compatibility("removedAdditionalKeys must be omitted when empty.");
    }
    const removedIds = new Set<string>();
    for (const input of entry.removedAdditionalKeys) {
      const removal = parseObject(input, "additional-key removal");
      assertNonEmptyStrings(removal, ["keyId", "removedByKeyId", "removal"]);
      validateBytes(removal.keyId as string, 32, "removed keyId");
      validateBytes(removal.removedByKeyId as string, 32, "removedByKeyId");
      validateBytes(removal.removal as string, 64, "additional-key removal");
      if (removedIds.has(removal.keyId as string) || additionalIds.has(removal.keyId as string)) {
        throw compatibility("An additional-key removal is duplicated or still present.");
      }
      removedIds.add(removal.keyId as string);
    }
  }
}

export function parseSharedBackupOwnershipTransferV1(
  value: unknown,
  requireAccepted = false,
): SharedBackupOwnershipTransferV1 {
  const parsed = parseObject(value, "ownership transfer");
  assertVersion(parsed.schemaVersion, 1, "ownership transfer");
  assertExact(parsed.kind, SHARING_OWNERSHIP_TRANSFER_KIND, "ownership transfer kind");
  assertNonEmptyStrings(parsed, [
    "transferId",
    "appId",
    "fromKeyId",
    "toKeyId",
    "previousOwnerRole",
    "createdAt",
    "ownerProof",
  ]);
  validateBytes(parsed.fromKeyId as string, 32, "transfer fromKeyId");
  validateBytes(parsed.toKeyId as string, 32, "transfer toKeyId");
  if (parsed.fromKeyId === parsed.toKeyId) {
    throw compatibility("An ownership transfer must change the owner key.");
  }
  if (
    parsed.previousOwnerRole !== "admin" &&
    parsed.previousOwnerRole !== "writer"
  ) {
    throw compatibility("previousOwnerRole must be admin or writer.");
  }
  if (!Array.isArray(parsed.datasets) || parsed.datasets.length === 0) {
    throw compatibility("An ownership transfer must include datasets.");
  }
  let priorDatasetId: string | undefined;
  for (const input of parsed.datasets) {
    const dataset = parseObject(input, "ownership transfer dataset");
    assertNonEmptyStrings(dataset, [
      "datasetId",
      "revisionId",
      "accessControlHash",
      "providerPermissionId",
    ]);
    validateBytes(dataset.accessControlHash as string, 32, "transfer accessControlHash");
    if (
      priorDatasetId !== undefined &&
      compareUtf16CodeUnits(priorDatasetId, dataset.datasetId as string) >= 0
    ) {
      throw compatibility(
        "Ownership-transfer datasets must be unique and canonically ordered.",
      );
    }
    priorDatasetId = dataset.datasetId as string;
  }
  if (!Array.isArray(parsed.providerObjects) || parsed.providerObjects.length !== 2) {
    throw compatibility(
      "An ownership transfer must include the app and exchanges folders.",
    );
  }
  const expectedProviderKinds = ["app-folder", "exchanges-folder"];
  const providerFileIds = new Set<string>();
  for (const [index, input] of parsed.providerObjects.entries()) {
    const providerObject = parseObject(input, "ownership transfer provider object");
    assertNonEmptyStrings(providerObject, [
      "kind",
      "fileId",
      "providerPermissionId",
    ]);
    if (providerObject.kind !== expectedProviderKinds[index]) {
      throw compatibility(
        "Ownership-transfer provider objects must contain the app and exchanges folders in canonical order.",
      );
    }
    if (providerFileIds.has(providerObject.fileId as string)) {
      throw compatibility("Ownership-transfer provider file IDs must be unique.");
    }
    providerFileIds.add(providerObject.fileId as string);
  }
  validateTimestamp(parsed.createdAt as string, "createdAt");
  if (parsed.expiresAt !== undefined) {
    if (!nonEmpty(parsed.expiresAt)) {
      throw compatibility("expiresAt must be a non-empty string.");
    }
    validateTimestamp(parsed.expiresAt, "expiresAt");
  }
  validateBytes(parsed.ownerProof as string, 64, "ownerProof");
  if (parsed.newOwnerProof !== undefined) {
    validateBytes(parsed.newOwnerProof as string, 64, "newOwnerProof");
  } else if (requireAccepted) {
    throw compatibility("The ownership transfer has not been accepted.");
  }
  return parsed as SharedBackupOwnershipTransferV1;
}

function parseAcceptanceProvenance(input: unknown): void {
  const accepted = parseObject(input, "participant acceptance provenance");
  assertNonEmptyStrings(accepted, [
    "exchangeId",
    "drivePermissionId",
    "acceptedAt",
    "acceptedByKeyId",
  ]);
  if (
    accepted.googleSubject !== undefined &&
    !nonEmpty(accepted.googleSubject)
  ) {
    throw compatibility("googleSubject must be a non-empty string.");
  }
  validateBytes(
    accepted.acceptedByKeyId as string,
    32,
    "acceptedByKeyId",
  );
  validateTimestamp(accepted.acceptedAt as string, "acceptedAt");
}

function parseSharingAccountBinding(input: unknown): void {
  const binding = parseObject(input, "sharing account binding");
  assertVersion(binding.schemaVersion, 1, "sharing account binding");
  assertExact(
    binding.kind,
    "sync-kit-sharing-account-binding",
    "account binding kind",
  );
  assertNonEmptyStrings(binding, ["challenge", "googleIdToken"]);
  validateBytes(binding.challenge as string, 32, "account binding challenge");
  const passkey = parseObject(binding.passkey, "passkey assertion");
  assertNonEmptyStrings(passkey, [
    "credentialId",
    "authenticatorData",
    "clientDataJSON",
    "signature",
  ]);
  base64UrlToBytes(passkey.credentialId as string);
  base64UrlToBytes(passkey.authenticatorData as string);
  base64UrlToBytes(passkey.clientDataJSON as string);
  base64UrlToBytes(passkey.signature as string);
  if (
    !passkey.credentialPublicKey ||
    typeof passkey.credentialPublicKey !== "object" ||
    Array.isArray(passkey.credentialPublicKey)
  ) {
    throw compatibility("credentialPublicKey must be a JWK object.");
  }
}

function parseObject(value: unknown, label: string): Record<string, unknown> {
  let parsed = value;
  if (typeof value === "string") {
    try {
      parsed = JSON.parse(value) as unknown;
    } catch (error) {
      throw new SyncKitError(
        "compatibility",
        `The ${label} is not valid JSON.`,
        { cause: error },
      );
    }
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw compatibility(`The ${label} must be an object.`);
  }
  return parsed as Record<string, unknown>;
}

function assertNonEmptyStrings(
  value: Record<string, unknown>,
  fields: string[],
): void {
  for (const field of fields) {
    if (!nonEmpty(value[field])) {
      throw compatibility(`${field} must be a non-empty string.`);
    }
  }
}

/** Accepts versions 1 to `newest`, and tells a newer one apart from a malformed one. */
function assertVersion(value: unknown, newest: number, what: string): void {
  rejectNewerVersion(value, newest, what);
  if (!Number.isSafeInteger(value) || (value as number) < 1) {
    throw compatibility(`The ${what} schemaVersion is not supported.`);
  }
}

function assertExact(value: unknown, expected: unknown, field: string): void {
  if (value !== expected) {
    throw compatibility(`${field} is not supported.`);
  }
}

function validatePublicKey(value: string, field: string): void {
  validateBytes(value, 65, field);
  if (base64UrlToBytes(value)[0] !== 4) {
    throw compatibility(`${field} is not an uncompressed P-256 public key.`);
  }
}

function validateBytes(value: string, length: number, field: string): void {
  if (base64UrlToBytes(value).length !== length) {
    throw compatibility(`${field} has an invalid length.`);
  }
}

function validateTimestamp(value: string, field: string): void {
  if (!Number.isFinite(Date.parse(value))) {
    throw compatibility(`${field} is not a valid timestamp.`);
  }
}

function isRole(value: unknown): value is SharingRole {
  return (
    value === "owner" ||
    value === "admin" ||
    value === "writer" ||
    value === "viewer"
  );
}

function nonEmpty(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function compatibility(message: string): SyncKitError {
  return new SyncKitError("compatibility", message);
}

export type {
  SharedDatasetHead,
  SharingChangeDetectionResult,
  SharingNotificationEvent,
  SharingSyncCheckpoint,
} from "./checkpoint.js";
export {
  SharingChangeDetector,
  createSharingChangeDetectorFromTransport,
  detectSharingChanges,
} from "./change-detector.js";
export type {
  SharedBackupStorage,
  SharedBackupTransport,
  SharedDatasetFile,
  SharedDatasetDrivePermission,
  SharedDatasetPermission,
  SharedExchangeFile,
  SharedKeyResponseFile,
  VersionedSharedDataset,
} from "./transport.js";
export {
  appendSharingJoinParams,
  buildSharingJoinSearchParams,
  findSharingJoinInvitation,
  formatSharingInviteEmailMessage,
  parseSharingJoinParams,
  resolveSharingJoinInvitation,
  SHARING_JOIN_EXCHANGE_PARAM,
  SHARING_JOIN_FOLDER_PARAM,
  SHARING_JOIN_MARKER_PARAM,
  SHARING_JOIN_SHORT_EXCHANGE_PARAM,
  SHARING_JOIN_SHORT_FOLDER_PARAM,
  SHARING_JOIN_SHORT_MARKER_PARAM,
  SHARING_JOIN_SHORT_MARKER_VALUE,
  type SharingJoinInvitationMatch,
  type SharingJoinParamStyle,
  type SharingJoinParams,
} from "./join.js";
export {
  buildSharingJoinLinkV1,
  buildSharingResponseLinkV1,
  createSharingLinkPermissionIdV1,
  decodeSharingDatasetFilesV1,
  decodeSharingInvitationV1,
  decodeSharingPublicKeyResponseV1,
  encodeSharingDatasetFilesV1,
  encodeSharingInvitationV1,
  encodeSharingPublicKeyResponseV1,
  parseSharingJoinLinkV1,
  parseSharingResponseLinkV1,
  verifySharingLinkDatasetFilesV1,
  SHARING_JOIN_FILES_PARAM,
  SHARING_JOIN_INVITATION_PARAM,
  SHARING_RESPONSE_MARKER_PARAM,
  SHARING_RESPONSE_PAYLOAD_PARAM,
  type SharingDatasetFileV1,
  type SharingJoinLinkV1,
  type SharingResponseLinkV1,
} from "./link-exchange.js";
export * from "./control.js";
