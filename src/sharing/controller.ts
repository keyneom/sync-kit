import { SyncKitError } from "../core/errors.js";
import {
  canAdministerSharedBackup,
  parseSharedBackupEnvelopeV1,
  parseSharedBackupOwnershipTransferV1,
  sharedBackupAdditionalKeys,
  sharedBackupParticipant,
  sharedBackupParticipantKeysEnabled,
  sharedBackupParticipants,
  type SharedBackupAdditionalKeyV1,
  type SharedBackupAuthorizedKeyRotationV1,
  type SharedBackupCodec,
  type SharedBackupEnvelopeV1,
  type SharedBackupKeyRemovalV1,
  type SharingAccountBindingV1,
  type SharingDatasetGrantV1,
  type SharingInvitationV1,
  type SharingPublicKeyResponseV1,
  type SharingPublicKeyV1,
  type SharingRole,
  type SharedBackupParticipantV1,
  type SharedBackupOwnershipTransferV1,
} from "./index.js";
import {
  createSharingLinkPermissionIdV1,
  verifySharingLinkDatasetFilesV1,
  type SharingDatasetFileV1,
} from "./link-exchange.js";
import {
  accessHistoryPin,
  extendsAccessHistoryPin,
  ownerSuccession,
  type SharedAccessHistoryPin,
} from "./access-history.js";
import { canonicalSignature } from "./participant-key-statements.js";
import type {
  SharedBackupStorage,
  SharedBackupTransport,
  SharedDatasetDrivePermission,
  SharedDatasetFile,
  SharedExchangeFile,
  VersionedSharedDataset,
} from "./transport.js";
import {
  acceptSharedBackupOwnershipTransferV1,
  acceptSharingPublicKeyResponseV1,
  createSharedBackupOwnershipTransferProposalV1,
  createSharedBackupEnvelopeV1,
  createSharingInvitationV1,
  createSharingPublicKeyResponseV1,
  decryptSharedBackupEnvelopeV1,
  verifySharedBackupEnvelopeV1,
  verifySharingInvitationV1,
  type SharedBackupParticipantInput,
  type SharedBackupParticipantKeyChanges,
  type WebCryptoSharingIdentity,
  type WebCryptoSharingOptions,
} from "./web-crypto.js";
import { openSharingRecoveryKeyFromEnvelopeV1 } from "./participant-keys.js";
import { formatSharingInviteEmailMessage, appendSharingJoinParams } from "./join.js";
export { IndexedDbSharedBackupRegistry } from "./registry-indexeddb.js";

/**
 * Merge and fingerprint policy for one dataset. `fingerprint` runs on every
 * write, so an implementation that accidentally recurses fails on the sync
 * path rather than at construction.
 */
export type SharedBackupControllerCodec<T> = SharedBackupCodec<T> & {
  merge(local: T, remote: T): T;
  fingerprint(value: T): string;
};

export type SharedDatasetRegistryRecord = {
  datasetId: string;
  fileId?: string;
  trustedOwnerKeyId: string;
  lastRevisionId?: string;
  seenRevisionIds?: string[];
  /**
   * The newest access-control entry this device has verified. Every later
   * history must contain it, so removed or demoted access cannot be brought
   * back by an older history. A registry that copies fields one by one must
   * store this one too; without it that protection is off.
   */
  accessHistoryPin?: SharedAccessHistoryPin;
  participantPermissionIds?: Record<string, string>;
};

export interface SharedBackupRegistry {
  get(datasetId: string): Promise<SharedDatasetRegistryRecord | null>;
  set(record: SharedDatasetRegistryRecord): Promise<void>;
  delete(datasetId: string): Promise<void>;
}

export class MemorySharedBackupRegistry implements SharedBackupRegistry {
  private readonly records = new Map<string, SharedDatasetRegistryRecord>();

  get(datasetId: string): Promise<SharedDatasetRegistryRecord | null> {
    const record = this.records.get(datasetId);
    return Promise.resolve(record ? structuredClone(record) : null);
  }

  set(record: SharedDatasetRegistryRecord): Promise<void> {
    this.records.set(record.datasetId, structuredClone(record));
    return Promise.resolve();
  }

  delete(datasetId: string): Promise<void> {
    this.records.delete(datasetId);
    return Promise.resolve();
  }
}

/**
 * Read-modify-write hooks for {@link SharedBackupController.syncDataset}.
 *
 * The controller serializes dataset operations, so a value captured at the
 * call site can be arbitrarily stale by the time the sync actually runs.
 * These hooks close that window: `read` is invoked inside the serialized turn,
 * immediately before the merge, so it always observes the newest local state.
 *
 * `apply` receives the merged value and must commit it under whatever lock or
 * transaction guards the consumer's local store. It runs after the network
 * write, so local state may have moved on since `read` — the merge is a
 * read-modify-write against live local state, not a value assignment. Re-merge
 * inside the lock and return what was actually committed.
 *
 * The controller checks that the committed value subsumes the merged value
 * (merging `merged` into it adds nothing) and throws a `state` error
 * otherwise, so an apply that silently drops the merge fails loudly instead of
 * diverging from the cloud. Folding in edits newer than `read` is expected and
 * passes; the cloud picks them up on the next sync. Consumers with no local
 * mirror (a purely remote-derived dataset) may return `merged` unchanged.
 */
export type SharedDatasetMutator<T> = {
  read(): Promise<T> | T;
  apply(merged: T): Promise<T> | T;
};

export type SharedDatasetResult<T> = {
  datasetId: string;
  fileId: string;
  revisionId: string;
  value: T;
  outcome: "created" | "adopted" | "loaded" | "updated" | "unchanged";
};

export type SharingInvitationResult = {
  invitation: SharingInvitationV1;
  invitationFileId: string;
  drivePermissionId: string;
};

export type AcceptedDatasetResult = {
  datasetId: string;
  fileId?: string;
  revisionId?: string;
  permissionId?: string;
  status: "accepted" | "failed";
  error?: unknown;
};

export type RotatedDatasetResult = {
  datasetId: string;
  status: "rotated" | "failed";
  revisionId?: string;
  error?: unknown;
};

/** Per-dataset outcome of `replicateParticipantKeys`. */
export type ParticipantKeyReplication = {
  datasetId: string;
  /**
   * `updated`: operations were applied. `unchanged`: nothing to apply.
   * `policy-disabled`: the dataset's owner has not allowed participant keys,
   * so nothing is applied — that is the owner's per-dataset decision.
   */
  status: "updated" | "unchanged" | "policy-disabled" | "failed";
  applied: { additions: number; removals: number; rotations: number };
  error?: unknown;
};

/** Whether a participant key protects one dataset. See `participantKeyCoverage`. */
export type ParticipantKeyCoverage = {
  datasetId: string;
  /** The dataset lets participants hold additional keys. */
  policyEnabled: boolean;
  /** The key is in the current revision, so it can read the latest data. */
  protected: boolean;
  error?: unknown;
};

export type OwnershipTransferDatasetResult = {
  datasetId: string;
  status: "transferred" | "already-transferred" | "failed";
  revisionId?: string;
  error?: unknown;
};

export type DrivePermissionReconciliationAction =
  | {
      kind: "granted" | "updated";
      keyId: string;
      permissionId: string;
      role: "reader" | "writer";
    }
  | { kind: "removed"; permissionId: string }
  | { kind: "unchanged"; keyId: string }
  | { kind: "skipped"; keyId: string; reason: string };

export type DrivePermissionReconciliationResult = {
  datasetId: string;
  actions: DrivePermissionReconciliationAction[];
};

export type SharedBackupControllerOptions<T> = {
  appId: string;
  codec: SharedBackupControllerCodec<T>;
  /**
   * Optional codec override selected by dataset ID for every operation that
   * serializes, parses, merges, fingerprints, or republishes that dataset.
   * Unknown dataset IDs fall back to `codec`. This lets one controller safely
   * coordinate application datasets and protocol-owned companions such as a
   * sharing control ledger without ever parsing with one codec and rewriting
   * with another.
   */
  codecForDataset?(datasetId: string): SharedBackupControllerCodec<unknown> | undefined;
  identity(): Promise<WebCryptoSharingIdentity>;
  transport: SharedBackupTransport;
  registry: SharedBackupRegistry;
  crypto?: Crypto;
  now?: () => Date;
  randomUUID?: () => string;
  createAccountBinding?(context: {
    appId: string;
    exchangeId: string;
    sharingKeyId: string;
  }): Promise<SharingAccountBindingV1>;
  verifyAccountBinding?(
    binding: SharingAccountBindingV1,
    context: {
      appId: string;
      exchangeId: string;
      sharingKeyId: string;
      credentialId: string;
    },
  ): Promise<{ subject: string }>;
  requireAccountBinding?: boolean;
  resolveFork?(context: {
    datasetId: string;
    lastVerifiedRevisionId: string;
    remoteRevisionId: string;
    localValue: T;
    remoteValue: T;
  }): Promise<"merge" | "reject">;
};

/**
 * Headless, backend-independent sharing orchestration. Consumers own UI,
 * persistence, lifecycle policy, and conflict resolution.
 */
export class SharedBackupController<T> {
  private queue: Promise<void> = Promise.resolve();

  constructor(private readonly options: SharedBackupControllerOptions<T>) {
    if (!options.appId.trim()) throw new TypeError("appId must not be empty.");
  }

  ensureStorage(): Promise<SharedBackupStorage> {
    return this.options.transport.ensureStorage();
  }

  listDatasets(): Promise<SharedDatasetFile[]> {
    return this.options.transport.listDatasets();
  }

  /** Returns the locally pinned genesis owner for a previously trusted dataset. */
  async getDatasetTrust(datasetId: string): Promise<{ trustedOwnerKeyId: string }> {
    const record = await this.requiredRegistry(datasetId);
    return { trustedOwnerKeyId: record.trustedOwnerKeyId };
  }

  /**
   * Reads the verified cryptographic membership for a dataset. This is useful
   * for a companion control ledger that mirrors key provenance and user-facing
   * contact metadata without making application payloads authoritative.
   */
  async getDatasetParticipants(datasetId: string): Promise<{
    trustedOwnerKeyId: string;
    participants: SharedBackupParticipantV1[];
  }> {
    const stored = await this.readDatasetById(datasetId);
    const record = await this.requiredRegistry(datasetId);
    await this.verifyHead(stored, record);
    return {
      trustedOwnerKeyId: record.trustedOwnerKeyId,
      participants: sharedBackupParticipants(stored.envelope),
    };
  }

  createDataset(
    datasetId: string,
    value: T,
  ): Promise<SharedDatasetResult<T>> {
    return this.serialized(async () => {
      requireNonEmpty(datasetId, "datasetId");
      const duplicate = (await this.options.transport.listDatasets()).find(
        (dataset) => dataset.datasetId === datasetId,
      );
      if (duplicate) {
        throw new SyncKitError(
          "conflict",
          `Dataset ${datasetId} already exists.`,
        );
      }
      const codec = this.codecForDataset(datasetId);
      const identity = await this.options.identity();
      const envelope = await createSharedBackupEnvelopeV1(
        value,
        codec,
        identity,
        {
          appId: this.options.appId,
          backupId: datasetId,
          participants: [
            { publicKey: identity.publicKey, role: "owner" },
          ],
        },
        this.cryptoOptions(),
      );
      const stored = await this.options.transport.createDataset(
        datasetId,
        envelope,
      );
      await this.persistHead(stored, identity.publicKey.keyId);
      return result(stored, value, "created");
    });
  }

  /**
   * Reconnect to an existing dataset this identity can already decrypt —
   * e.g. after a reinstall, or when an interrupted setup left the remote
   * file without a local registry record. The owner key is pinned from the
   * envelope itself (trust-on-first-use), so callers recovering their own
   * dataset should pass `requireOwned` to insist this identity is the
   * dataset's owner.
   *
   * A dataset whose access history no longer contains what this device last
   * verified is refused with a `conflict`. Pass `acceptRewrittenAccessHistory`
   * only after a person has reviewed who has access now: it is the way back in
   * when two simultaneous writes really did drop an access change.
   */
  adoptDataset(
    datasetId: string,
    options?: { requireOwned?: boolean; acceptRewrittenAccessHistory?: boolean },
  ): Promise<SharedDatasetResult<T>> {
    return this.serialized(async () => {
      const stored = await this.readDatasetById(datasetId);
      const previous = await this.options.registry.get(datasetId);
      const record = previous ?? this.initialOwnerRecord(stored);
      await this.verifyStored(stored, record, options?.acceptRewrittenAccessHistory);
      const identity = await this.options.identity();
      const codec = this.codecForDataset(datasetId);
      if (options?.requireOwned) {
        const self = sharedBackupParticipant(
          stored.envelope,
          identity.publicKey.keyId,
        );
        if (self?.role !== "owner") {
          throw new SyncKitError(
            "authorization",
            `This identity does not own dataset ${datasetId}.`,
          );
        }
      }
      const value = await decryptSharedBackupEnvelopeV1(
        stored.envelope,
        codec,
        identity,
        this.crypto(),
        { trustedOwnerKeyId: record.trustedOwnerKeyId },
      );
      await this.persistHead(
        stored,
        record.trustedOwnerKeyId,
        previous ?? undefined,
      );
      return result(stored, value, "adopted");
    });
  }

  /** Delete a dataset file from the transport and forget its local record. */
  deleteDataset(datasetId: string): Promise<void> {
    return this.serialized(async () => {
      requireNonEmpty(datasetId, "datasetId");
      const stored = await this.readDatasetById(datasetId);
      const record = await this.requiredRegistry(datasetId);
      await this.verifyHead(stored, record);
      await this.requireDatasetOwner(stored);
      if (!this.options.transport.deleteDataset) {
        throw new SyncKitError(
          "state",
          "This transport does not support deleting datasets.",
        );
      }
      await this.options.transport.deleteDataset(stored.fileId);
      await this.options.registry.delete(datasetId);
    });
  }

  /**
   * Move a dataset file to the provider's trash and forget its local record.
   * The recovery-safe disposal for a topology migration's retired source
   * file: the owner can still restore it during the provider's grace window,
   * but it stops resolving as a live dataset
   * (docs/sharing-control-datasets.md, hard-cutover step 5).
   */
  trashDataset(datasetId: string): Promise<void> {
    return this.serialized(async () => {
      requireNonEmpty(datasetId, "datasetId");
      const stored = await this.readDatasetById(datasetId);
      const record = await this.requiredRegistry(datasetId);
      await this.verifyHead(stored, record);
      await this.requireDatasetOwner(stored);
      if (!this.options.transport.trashDataset) {
        throw new SyncKitError(
          "state",
          "This transport does not support trashing datasets.",
        );
      }
      await this.options.transport.trashDataset(stored.fileId);
      await this.options.registry.delete(datasetId);
    });
  }

  private async requireDatasetOwner(
    stored: VersionedSharedDataset,
  ): Promise<void> {
    const currentIdentity = await this.options.identity();
    const participant = sharedBackupParticipant(
      stored.envelope,
      currentIdentity.publicKey.keyId,
    );
    if (participant?.role !== "owner") {
      throw new SyncKitError(
        "authorization",
        `Only the cryptographic owner may dispose of dataset ${stored.datasetId}.`,
      );
    }
  }

  async loadDataset(datasetId: string): Promise<SharedDatasetResult<T>> {
    return (await this.loadDatasetWithOwners(datasetId)).dataset;
  }

  /**
   * Loads a dataset together with every key that has owned it, oldest first,
   * as its verified access history proves. The last one is the current owner.
   * The control ledger uses this to follow a key rotation or a transfer.
   */
  loadDatasetWithOwners(
    datasetId: string,
  ): Promise<{ dataset: SharedDatasetResult<T>; owners: SharingPublicKeyV1[] }> {
    return this.serialized(async () => {
      const stored = await this.readDatasetById(datasetId);
      const record = await this.requiredRegistry(datasetId);
      await this.verifyHead(stored, record);
      const codec = this.codecForDataset(datasetId);
      const value = await decryptSharedBackupEnvelopeV1(
        stored.envelope,
        codec,
        await this.options.identity(),
        this.crypto(),
        { trustedOwnerKeyId: record.trustedOwnerKeyId },
      );
      await this.persistHead(stored, record.trustedOwnerKeyId, record);
      return {
        dataset: result(stored, value, "loaded"),
        owners: ownerSuccession(stored.envelope),
      };
    });
  }

  /**
   * Merge local state into the shared dataset and publish the result.
   *
   * `mutator` owns both ends of the read-modify-write: its `read` runs inside
   * this serialized turn so the merge input is never stale, and its `apply`
   * commits the merged value under the consumer's own lock. See
   * {@link SharedDatasetMutator}.
   */
  syncDataset(
    datasetId: string,
    mutator: SharedDatasetMutator<T>,
  ): Promise<SharedDatasetResult<T>> {
    return this.serialized(async () => {
      const stored = await this.readDatasetById(datasetId);
      const record = await this.requiredRegistry(datasetId);
      const forked = await this.verifyHead(stored, record, true);
      const identity = await this.options.identity();
      const codec = this.codecForDataset(datasetId);
      const remoteValue = await decryptSharedBackupEnvelopeV1(
        stored.envelope,
        codec,
        identity,
        this.crypto(),
        { trustedOwnerKeyId: record.trustedOwnerKeyId },
      );
      const localValue = await mutator.read();
      if (forked) {
        const decision = await this.options.resolveFork?.({
          datasetId,
          lastVerifiedRevisionId: record.lastRevisionId ?? "",
          remoteRevisionId: stored.envelope.revisionId,
          localValue,
          remoteValue,
        });
        if (decision !== "merge") {
          throw new SyncKitError(
            "conflict",
            `Dataset ${datasetId} has a divergent signed head.`,
          );
        }
      }
      const merged = codec.merge(localValue, remoteValue);
      if (
        codec.fingerprint(merged) ===
        codec.fingerprint(remoteValue)
      ) {
        await this.persistHead(stored, record.trustedOwnerKeyId, record);
        return result(
          stored,
          await commitMerged(codec, datasetId, merged, mutator),
          "unchanged",
        );
      }
      const next = await createSharedBackupEnvelopeV1(
        merged,
        codec,
        identity,
        {
          appId: this.options.appId,
          backupId: datasetId,
          participants: participantInputs(stored.envelope),
          previous: stored.envelope,
        },
        this.cryptoOptions(),
      );
      const updated = await this.options.transport.writeDataset(stored, next);
      await this.persistHead(updated, record.trustedOwnerKeyId, record);
      return result(
        updated,
        await commitMerged(codec, datasetId, merged, mutator),
        "updated",
      );
    });
  }

  /**
   * Allow — or stop allowing — participants to hold additional keys in this
   * dataset, such as recovery keys. Owner or admin only; off by default.
   * Turning it off removes every additional key in the same revision.
   *
   * Enabling it moves the dataset to schemaVersion 2, which participants on
   * sync-kit before 0.5.0 cannot read. Enable it only once every participant
   * runs a version that supports it. See docs/participant-keys.md.
   */
  setParticipantKeysPolicy(input: {
    datasetId: string;
    enabled: boolean;
  }): Promise<SharedDatasetResult<T>> {
    return this.serialized(async () => {
      const identity = await this.options.identity();
      return await this.rewriteParticipantKeys(input.datasetId, identity, identity, {
        policy: input.enabled,
      });
    });
  }

  /**
   * Apply participant-signed key additions (`createParticipantKeyAdditionV1`).
   * Any writer may carry them, including on behalf of a viewer, who cannot
   * write; each addition proves itself.
   */
  addParticipantKeys(input: {
    datasetId: string;
    additions: SharedBackupAdditionalKeyV1[];
  }): Promise<SharedDatasetResult<T>> {
    return this.serialized(async () => {
      const identity = await this.options.identity();
      return await this.rewriteParticipantKeys(input.datasetId, identity, identity, {
        add: input.additions,
      });
    });
  }

  /**
   * Apply key removals: participant-signed (`createParticipantKeyRemovalV1`),
   * or bare key IDs when this identity is an owner or admin. Remove a lost or
   * compromised key from every dataset; until then it still grants access.
   */
  removeParticipantKeys(input: {
    datasetId: string;
    removals: (SharedBackupKeyRemovalV1 | { keyId: string })[];
  }): Promise<SharedDatasetResult<T>> {
    return this.serialized(async () => {
      const identity = await this.options.identity();
      return await this.rewriteParticipantKeys(input.datasetId, identity, identity, {
        remove: input.removals,
      });
    });
  }

  /**
   * Replace a participant's lost primary key with `rotation.to`, authorized by
   * one of their additional keys (`createAuthorizedKeyRotationV1`).
   *
   * To recover yourself, pass `recovery`: the replacement identity writes the
   * revision, and the recovery key signs the access change and reads the
   * current data. This works on a fresh device before the dataset is
   * registered — its first owner is pinned as the trust root, as in
   * `adoptDataset`. Omit `recovery` to carry someone else's rotation with this
   * controller's identity, which must be able to write the dataset.
   */
  rotateWithAdditionalKey(input: {
    datasetId: string;
    rotation: SharedBackupAuthorizedKeyRotationV1;
    recovery?: {
      replacement: WebCryptoSharingIdentity;
      key: WebCryptoSharingIdentity;
    };
  }): Promise<SharedDatasetResult<T>> {
    return this.serialized(async () => {
      if (
        input.recovery &&
        input.recovery.replacement.publicKey.keyId !== input.rotation.to.keyId
      ) {
        throw new SyncKitError(
          "configuration",
          "The replacement identity does not match the rotation.",
        );
      }
      const author = input.recovery?.replacement ?? (await this.options.identity());
      const reader = input.recovery?.key ?? author;
      return await this.rewriteParticipantKeys(
        input.datasetId,
        author,
        reader,
        {
          rotation: input.rotation,
          ...(input.recovery ? { accessAuthor: input.recovery.key } : {}),
        },
        { allowUnregistered: input.recovery !== undefined },
      );
    });
  }

  /**
   * Unseal the recovery key `code` opens in this dataset. Reads the dataset
   * file directly, so it works on a fresh device before anything is adopted.
   */
  openRecoveryKey(input: {
    datasetId: string;
    code: string;
  }): Promise<{ identity: WebCryptoSharingIdentity; key: SharedBackupAdditionalKeyV1 }> {
    return this.serialized(async () => {
      const stored = await this.readDatasetById(input.datasetId);
      const record =
        (await this.options.registry.get(input.datasetId)) ??
        this.initialOwnerRecord(stored);
      await verifySharedBackupEnvelopeV1(stored.envelope, this.crypto(), {
        trustedOwnerKeyId: record.trustedOwnerKeyId,
      });
      return await openSharingRecoveryKeyFromEnvelopeV1(
        { code: input.code, envelope: stored.envelope },
        this.cryptoOptions(),
      );
    });
  }

  /** The dataset's participant-keys policy and current additional keys. */
  getDatasetParticipantKeys(datasetId: string): Promise<{
    enabled: boolean;
    keys: SharedBackupAdditionalKeyV1[];
  }> {
    return this.serialized(async () => {
      const stored = await this.readDatasetById(datasetId);
      const record = await this.requiredRegistry(datasetId);
      await this.verifyHead(stored, record);
      return {
        enabled: sharedBackupParticipantKeysEnabled(stored.envelope),
        keys: sharedBackupAdditionalKeys(stored.envelope),
      };
    });
  }

  /**
   * Whether `keyId` protects each dataset — present in its current revision.
   * A key only takes effect from a dataset's next write onward, and a viewer's
   * keys wait until a writer carries them, so "set up" and "protected" differ;
   * report this rather than assuming it.
   */
  participantKeyCoverage(input: {
    keyId: string;
    datasetIds: string[];
  }): Promise<ParticipantKeyCoverage[]> {
    return this.serialized(async () => {
      const coverage: ParticipantKeyCoverage[] = [];
      for (const datasetId of input.datasetIds) {
        try {
          const stored = await this.readDatasetById(datasetId);
          const record = await this.requiredRegistry(datasetId);
          await this.verifyHead(stored, record);
          coverage.push({
            datasetId,
            policyEnabled: sharedBackupParticipantKeysEnabled(stored.envelope),
            protected: sharedBackupAdditionalKeys(stored.envelope).some(
              (key) => key.keyId === input.keyId,
            ),
          });
        } catch (error) {
          coverage.push({ datasetId, policyEnabled: false, protected: false, error });
        }
      }
      return coverage;
    });
  }

  /**
   * Carry participants' own key operations from `sourceDatasetId` into each of
   * `datasetIds` this identity can write — additions, signed removals, and
   * recovery rotations, replayed in the order they happened.
   *
   * This is how a viewer's keys reach datasets the viewer cannot write. Use the
   * profile's control dataset as the source: its participants are writers even
   * where they only view the data, so a viewer applies its own operations
   * there, and any writer's or admin's app carries them onward — for example on
   * every sync. Every operation is signed by the participant it concerns, so
   * nothing here can be forged by the carrier or the source's other writers.
   *
   * Idempotent: operations already reflected in a dataset are skipped, so it
   * is safe to run repeatedly. A dataset whose owner has not enabled
   * participant keys is left alone. After a rotation lands in the control
   * dataset, the owner's `synchronizeMembers` picks up the new key.
   */
  replicateParticipantKeys(input: {
    sourceDatasetId: string;
    datasetIds: string[];
  }): Promise<ParticipantKeyReplication[]> {
    return this.serialized(async () => {
      const identity = await this.options.identity();
      const source = await this.readDatasetById(input.sourceDatasetId);
      await this.verifyHead(source, await this.requiredRegistry(input.sourceDatasetId));
      const operations = participantKeyOperations(source.envelope);
      const results: ParticipantKeyReplication[] = [];
      for (const datasetId of input.datasetIds) {
        if (datasetId === input.sourceDatasetId) continue;
        const applied = { additions: 0, removals: 0, rotations: 0 };
        try {
          const stored = await this.readDatasetById(datasetId);
          await this.verifyHead(stored, await this.requiredRegistry(datasetId));
          if (!sharedBackupParticipantKeysEnabled(stored.envelope)) {
            results.push({ datasetId, status: "policy-disabled", applied });
            continue;
          }
          const batches = planParticipantKeyReplication(stored.envelope, operations);
          for (const changes of batches) {
            await this.rewriteParticipantKeys(datasetId, identity, identity, changes);
            applied.additions += changes.add?.length ?? 0;
            applied.removals += changes.remove?.length ?? 0;
            applied.rotations += changes.rotation ? 1 : 0;
          }
          results.push({
            datasetId,
            status: batches.length > 0 ? "updated" : "unchanged",
            applied,
          });
        } catch (error) {
          results.push({ datasetId, status: "failed", applied, error });
        }
      }
      return results;
    });
  }

  private async rewriteParticipantKeys(
    datasetId: string,
    author: WebCryptoSharingIdentity,
    reader: WebCryptoSharingIdentity,
    changes: SharedBackupParticipantKeyChanges,
    options: { allowUnregistered?: boolean } = {},
  ): Promise<SharedDatasetResult<T>> {
    requireNonEmpty(datasetId, "datasetId");
    const stored = await this.readDatasetById(datasetId);
    const registered = await this.options.registry.get(datasetId);
    if (!registered && !options.allowUnregistered) {
      await this.requiredRegistry(datasetId);
    }
    const record = registered ?? this.initialOwnerRecord(stored);
    if (registered) {
      await this.verifyHead(stored, registered);
    } else {
      await verifySharedBackupEnvelopeV1(stored.envelope, this.crypto(), {
        trustedOwnerKeyId: record.trustedOwnerKeyId,
      });
    }
    const codec = this.codecForDataset(datasetId);
    const value = await decryptSharedBackupEnvelopeV1(
      stored.envelope,
      codec,
      reader,
      this.crypto(),
      { trustedOwnerKeyId: record.trustedOwnerKeyId },
    );
    const next = await createSharedBackupEnvelopeV1(
      value,
      codec,
      author,
      {
        appId: this.options.appId,
        backupId: datasetId,
        participants: participantInputs(stored.envelope),
        previous: stored.envelope,
        participantKeys: changes,
      },
      this.cryptoOptions(),
    );
    const updated = await this.options.transport.writeDataset(stored, next);
    // A rotation keeps a participant's Drive permission under their new key.
    const fromKeyId = changes.rotation?.fromKeyId;
    const toKeyId = changes.rotation?.to.keyId;
    const permissions = Object.fromEntries(
      Object.entries(record.participantPermissionIds ?? {}).map(([keyId, permissionId]) => [
        keyId === fromKeyId && toKeyId ? toKeyId : keyId,
        permissionId,
      ]),
    );
    await this.persistHead(updated, record.trustedOwnerKeyId, {
      ...record,
      ...(record.participantPermissionIds ? { participantPermissionIds: permissions } : {}),
    });
    return result(updated, value, "updated");
  }

  inviteParticipant(input: {
    emailAddress: string;
    requestedGrants: SharingDatasetGrantV1[];
    expiresAt?: string;
    sendNotificationEmail?: boolean;
    emailMessage?: string;
  /** Consumer landing URL; folder ID is appended before the Drive notification. */
    joinLandingUrl?: string;
    /** Fully built join URL; must already include the app folder ID when used. */
    joinUrl?: string;
    appDisplayName?: string;
  }): Promise<SharingInvitationResult> {
    return this.serialized(async () => {
      const identity = await this.options.identity();
      const trustedOwnerKeyIds = new Set<string>();
      for (const grant of input.requestedGrants) {
        const stored = await this.readDatasetById(grant.datasetId);
        const record = await this.requiredRegistry(grant.datasetId);
        await this.verifyStored(stored, record);
        const actor = sharedBackupParticipant(
          stored.envelope,
          identity.publicKey.keyId,
        );
        if (!actor || !canAdministerSharedBackup(actor.role)) {
          throw new SyncKitError(
            "authorization",
            `This identity cannot invite participants to ${grant.datasetId}.`,
          );
        }
        trustedOwnerKeyIds.add(record.trustedOwnerKeyId);
      }
      if (trustedOwnerKeyIds.size !== 1) {
        throw new SyncKitError(
          "configuration",
          "One invitation cannot combine datasets with different owner trust roots.",
        );
      }
      const trustedOwnerKeyId = [...trustedOwnerKeyIds][0];
      if (!trustedOwnerKeyId) {
        throw new SyncKitError(
          "state",
          "The invitation has no owner trust root.",
        );
      }
      const storage = await this.options.transport.ensureStorage();
      const appDisplayName = input.appDisplayName?.trim() ?? this.options.appId;
      const emailMessage =
        input.emailMessage ??
        (input.joinLandingUrl
          ? formatSharingInviteEmailMessage({
              joinUrl: appendSharingJoinParams(input.joinLandingUrl, {
                appFolderId: storage.appFolderId,
              }),
              appDisplayName,
            })
          : input.joinUrl
            ? formatSharingInviteEmailMessage({
                joinUrl: input.joinUrl,
                appDisplayName,
              })
            : undefined);
      const access = await this.options.transport.grantExchangeAccess(
        input.emailAddress,
        {
          ...(input.sendNotificationEmail === undefined
            ? {}
            : { sendNotificationEmail: input.sendNotificationEmail }),
          ...(emailMessage ? { emailMessage } : {}),
        },
      );
      const invitation = await createSharingInvitationV1(
        identity,
        {
          appId: this.options.appId,
          appFolderId: access.appFolderId,
          recipientDrivePermissionId: access.drivePermissionId,
          requestedGrants: input.requestedGrants,
          trustedOwnerKeyId,
          ...(input.expiresAt ? { expiresAt: input.expiresAt } : {}),
        },
        this.cryptoOptions(),
      );
      return {
        invitation,
        invitationFileId:
          await this.options.transport.createInvitation(invitation),
        drivePermissionId: access.drivePermissionId,
      };
    });
  }

  listExchanges(options?: {
    exchangeId?: string;
    kind?: SharedExchangeFile["kind"];
  }): Promise<SharedExchangeFile[]> {
    return this.options.transport.listExchanges(options);
  }

  submitKeyResponse(
    invitationFileId: string,
  ): Promise<{ responseFileId: string; exchangeId: string }> {
    return this.serialized(async () => {
      const invitation = await verifySharingInvitationV1(
        await this.options.transport.readInvitation(invitationFileId),
        {
          crypto: this.crypto(),
          ...(this.options.now ? { now: this.options.now } : {}),
        },
      );
      const storage = await this.options.transport.ensureStorage();
      if (
        invitation.appId !== this.options.appId ||
        invitation.appFolderId !== storage.appFolderId
      ) {
        throw new SyncKitError(
          "compatibility",
          "The invitation belongs to another app storage hierarchy.",
        );
      }
      const identity = await this.options.identity();
      const accountBinding = await this.options.createAccountBinding?.({
        appId: this.options.appId,
        exchangeId: invitation.exchangeId,
        sharingKeyId: identity.publicKey.keyId,
      });
      const response = await createSharingPublicKeyResponseV1(
        identity,
        {
          appId: this.options.appId,
          exchangeId: invitation.exchangeId,
          ...(accountBinding ? { accountBinding } : {}),
        },
        this.cryptoOptions(),
      );
      const datasets = await this.options.transport.listDatasets();
      const registrations = await Promise.all(
        invitation.requestedGrants.map(async (grant) => {
          const file = datasets.find(
            (dataset) => dataset.datasetId === grant.datasetId,
          );
          const existing = await this.options.registry.get(grant.datasetId);
          return { grant, file, existing };
        }),
      );
      for (const { grant, existing } of registrations) {
        if (
          existing &&
          existing.trustedOwnerKeyId !== invitation.trustedOwnerKeyId
        ) {
          throw new SyncKitError(
            "conflict",
            `Dataset ${grant.datasetId} is already pinned to another owner key.`,
          );
        }
      }
      for (const { grant, file, existing } of registrations) {
        await this.options.registry.set(
          existing
            ? {
                ...existing,
                ...(file ? { fileId: file.fileId } : {}),
              }
            : {
                datasetId: grant.datasetId,
                ...(file ? { fileId: file.fileId } : {}),
                trustedOwnerKeyId: invitation.trustedOwnerKeyId,
              },
        );
      }
      return {
        responseFileId:
          await this.options.transport.createKeyResponse(response),
        exchangeId: invitation.exchangeId,
      };
    });
  }

  acceptKeyResponse(input: {
    invitation: SharingInvitationV1;
    responseFileId: string;
    recipientEmailAddress: string;
  }): Promise<AcceptedDatasetResult[]> {
    return this.serialized(async () => {
      this.requireConfiguredAccountBindingVerifier();
      const identity = await this.options.identity();
      const responseFile = await this.options.transport.readKeyResponse(
        input.responseFileId,
        input.invitation.recipientDrivePermissionId,
      );
      const binding = responseFile.response.accountBinding;
      if (this.options.requireAccountBinding && !binding) {
        throw new SyncKitError(
          "authorization",
          "The key response has no required Google/passkey account binding.",
        );
      }
      const verifiedAccount =
        binding && this.options.verifyAccountBinding
          ? await this.options.verifyAccountBinding(binding, {
              appId: this.options.appId,
              exchangeId: input.invitation.exchangeId,
              sharingKeyId: responseFile.response.keyId,
              credentialId: binding.passkey.credentialId,
            })
          : undefined;
      const accepted = await acceptSharingPublicKeyResponseV1(
        input.invitation,
        responseFile.response,
        {
          acceptedByKeyId: identity.publicKey.keyId,
          drivePermissionId: responseFile.ownerPermissionId,
          ...(verifiedAccount
            ? { googleSubject: verifiedAccount.subject }
            : {}),
        },
        this.cryptoOptions(),
      );
      const results = await this.applyAcceptedGrants(
        accepted,
        input.invitation.owner.keyId,
        identity,
        input.recipientEmailAddress,
      );
      // The response goes only once every grant has landed. Deleting it first
      // would leave a failed grant with nothing to retry from.
      if (
        verifiedAccount &&
        results.every((grant) => grant.status === "accepted")
      ) {
        await this.options.transport.deleteExchange(input.responseFileId);
      }
      return results;
    });
  }

  /**
   * Applies verified acceptance grants to each dataset: add the participant,
   * re-encrypt, write, and per-email-share the dataset file. Shared by the
   * Drive-file accept path and the link-payload accept path.
   *
   * An invitation's signature proves which key made it, not that the key may
   * invite: any participant can sign one. Its issuer must administer each
   * dataset now, not only when it was sent.
   */
  private async applyAcceptedGrants(
    accepted: Awaited<ReturnType<typeof acceptSharingPublicKeyResponseV1>>,
    issuerKeyId: string,
    identity: WebCryptoSharingIdentity,
    recipientEmailAddress: string,
  ): Promise<AcceptedDatasetResult[]> {
    const results: AcceptedDatasetResult[] = [];
    for (const grant of accepted) {
      try {
        const stored = await this.readDatasetById(grant.datasetId);
        const record =
          (await this.options.registry.get(grant.datasetId)) ??
          this.initialOwnerRecord(stored);
        await this.verifyHead(stored, record);
        const issuer = sharedBackupParticipant(stored.envelope, issuerKeyId);
        if (!issuer || !canAdministerSharedBackup(issuer.role)) {
          throw new SyncKitError(
            "authorization",
            `This invitation to ${grant.datasetId} was not made by a current owner or admin. Send a new one.`,
          );
        }
        const { updated, permissionId } =
          await this.upsertDatasetParticipant({
            datasetId: grant.datasetId,
            participant: grant.participant,
            emailAddress: recipientEmailAddress,
            identity,
            stored,
            record,
          });
        results.push({
          datasetId: grant.datasetId,
          fileId: updated.fileId,
          revisionId: updated.envelope.revisionId,
          ...(permissionId ? { permissionId } : {}),
          status: "accepted",
        });
      } catch (error) {
        results.push({
          datasetId: grant.datasetId,
          status: "failed",
          error,
        });
      }
    }
    return results;
  }

  /**
   * Owner side of the link-carried exchange. Shares each granted dataset file
   * with the recipient's email (so it lands in their Picker) and returns the
   * signed invitation plus the file list to embed in the join link. Unlike
   * {@link inviteParticipant} it writes no Drive `exchanges/` invitation file.
   */
  inviteParticipantForLink(input: {
    emailAddress: string;
    requestedGrants: SharingDatasetGrantV1[];
    expiresAt?: string;
  }): Promise<{
    invitation: SharingInvitationV1;
    files: SharingDatasetFileV1[];
  }> {
    return this.serialized(async () => {
      const identity = await this.options.identity();
      const trustedOwnerKeyIds = new Set<string>();
      const files: SharingDatasetFileV1[] = [];
      for (const grant of input.requestedGrants) {
        const stored = await this.readDatasetById(grant.datasetId);
        const record = await this.requiredRegistry(grant.datasetId);
        await this.verifyStored(stored, record);
        const actor = sharedBackupParticipant(
          stored.envelope,
          identity.publicKey.keyId,
        );
        if (!actor || !canAdministerSharedBackup(actor.role)) {
          throw new SyncKitError(
            "authorization",
            `This identity cannot invite participants to ${grant.datasetId}.`,
          );
        }
        trustedOwnerKeyIds.add(record.trustedOwnerKeyId);
        await this.options.transport.setDatasetPermission(
          stored.fileId,
          input.emailAddress,
          "viewer",
          { hasInheritedReadAccess: false },
        );
        files.push({
          datasetId: grant.datasetId,
          fileId: stored.fileId,
          role: grant.role,
        });
      }
      if (trustedOwnerKeyIds.size !== 1) {
        throw new SyncKitError(
          "configuration",
          "One invitation cannot combine datasets with different owner trust roots.",
        );
      }
      const trustedOwnerKeyId = [...trustedOwnerKeyIds][0];
      if (!trustedOwnerKeyId) {
        throw new SyncKitError("state", "The invitation has no owner trust root.");
      }
      const storage = await this.options.transport.ensureStorage();
      const invitation = await createSharingInvitationV1(
        identity,
        {
          appId: this.options.appId,
          appFolderId: storage.appFolderId,
          recipientDrivePermissionId:
            await createSharingLinkPermissionIdV1(files, this.crypto()),
          requestedGrants: input.requestedGrants,
          trustedOwnerKeyId,
          ...(input.expiresAt ? { expiresAt: input.expiresAt } : {}),
        },
        this.cryptoOptions(),
      );
      return { invitation, files };
    });
  }

  /**
   * Recipient side of the link-carried exchange. Verifies the invitation carried
   * in the join link, registers the granted datasets with their file ids (so
   * later reads/writes resolve without listing the owner's folder), and returns
   * a signed key response to send back to the owner. Reads/writes no Drive
   * `exchanges/` file.
   */
  submitKeyResponseFromInvitation(
    invitation: SharingInvitationV1,
    datasetFiles: SharingDatasetFileV1[],
  ): Promise<SharingPublicKeyResponseV1> {
    return this.serialized(async () => {
      const verified = await verifySharingInvitationV1(invitation, {
        crypto: this.crypto(),
        ...(this.options.now ? { now: this.options.now } : {}),
      });
      if (verified.appId !== this.options.appId) {
        throw new SyncKitError(
          "compatibility",
          "The invitation belongs to another app.",
        );
      }
      const verifiedFiles = await verifySharingLinkDatasetFilesV1(
        verified,
        datasetFiles,
        this.crypto(),
      );
      const identity = await this.options.identity();
      const accountBinding = await this.options.createAccountBinding?.({
        appId: this.options.appId,
        exchangeId: verified.exchangeId,
        sharingKeyId: identity.publicKey.keyId,
      });
      const response = await createSharingPublicKeyResponseV1(
        identity,
        {
          appId: this.options.appId,
          exchangeId: verified.exchangeId,
          ...(accountBinding ? { accountBinding } : {}),
        },
        this.cryptoOptions(),
      );
      const fileById = new Map(
        verifiedFiles.map((file) => [file.datasetId, file.fileId]),
      );
      for (const grant of verified.requestedGrants) {
        const existing = await this.options.registry.get(grant.datasetId);
        if (
          existing &&
          existing.trustedOwnerKeyId !== verified.trustedOwnerKeyId
        ) {
          throw new SyncKitError(
            "conflict",
            `Dataset ${grant.datasetId} is already pinned to another owner key.`,
          );
        }
        const fileId = fileById.get(grant.datasetId);
        await this.options.registry.set(
          existing
            ? { ...existing, ...(fileId ? { fileId } : {}) }
            : {
                datasetId: grant.datasetId,
                ...(fileId ? { fileId } : {}),
                trustedOwnerKeyId: verified.trustedOwnerKeyId,
              },
        );
      }
      return response;
    });
  }

  /**
   * Owner side. Accepts a key response carried in a response link (no Drive
   * `exchanges/` read), adds the recipient to each granted dataset, and
   * per-email shares the dataset files (re-affirming the invite-time share).
   * The invitation must be supplied by the caller (persisted at invite time,
   * keyed by exchange id).
   */
  acceptKeyResponseFromPayload(input: {
    invitation: SharingInvitationV1;
    response: SharingPublicKeyResponseV1;
    recipientEmailAddress: string;
  }): Promise<AcceptedDatasetResult[]> {
    return this.serialized(async () => {
      this.requireConfiguredAccountBindingVerifier();
      const identity = await this.options.identity();
      const binding = input.response.accountBinding;
      if (this.options.requireAccountBinding && !binding) {
        throw new SyncKitError(
          "authorization",
          "The key response has no required account binding.",
        );
      }
      const verifiedAccount =
        binding && this.options.verifyAccountBinding
          ? await this.options.verifyAccountBinding(binding, {
              appId: this.options.appId,
              exchangeId: input.invitation.exchangeId,
              sharingKeyId: input.response.keyId,
              credentialId: binding.passkey.credentialId,
            })
          : undefined;
      const accepted = await acceptSharingPublicKeyResponseV1(
        input.invitation,
        input.response,
        {
          acceptedByKeyId: identity.publicKey.keyId,
          drivePermissionId: input.invitation.recipientDrivePermissionId,
          ...(verifiedAccount ? { googleSubject: verifiedAccount.subject } : {}),
        },
        this.cryptoOptions(),
      );
      return this.applyAcceptedGrants(
        accepted,
        input.invitation.owner.keyId,
        identity,
        input.recipientEmailAddress,
      );
    });
  }

  private requireConfiguredAccountBindingVerifier(): void {
    if (
      this.options.requireAccountBinding &&
      !this.options.verifyAccountBinding
    ) {
      throw new SyncKitError(
        "configuration",
        "Account binding is required but no verifier is configured.",
      );
    }
  }

  /**
   * Grant a dataset to a participant whose sharing public key this identity
   * already holds — no invitation/response exchange. This is how a topology
   * migration "shares each target with its intended recipients"
   * (docs/sharing-control-datasets.md, hard-cutover step 2), and how an
   * owner adds a dataset to someone who joined before that dataset existed:
   * the content key is wrapped to the participant's existing public key and
   * the file is per-email shared on the transport.
   *
   * Upsert semantics: re-running with the same participant updates their
   * role instead of failing, so interrupted migrations can simply run the
   * grant phase again.
   */
  addDatasetParticipant(input: {
    datasetId: string;
    participant: {
      publicKey: SharedBackupParticipantInput["publicKey"];
      role: Exclude<SharingRole, "owner">;
    };
    emailAddress: string;
  }): Promise<SharedDatasetResult<T>> {
    return this.serialized(async () => {
      requireNonEmpty(input.datasetId, "datasetId");
      requireNonEmpty(input.emailAddress, "emailAddress");
      requireNonEmpty(input.participant.publicKey.keyId, "participant keyId");
      const stored = await this.readDatasetById(input.datasetId);
      const record = await this.requiredRegistry(input.datasetId);
      await this.verifyHead(stored, record);
      const identity = await this.options.identity();
      const actor = sharedBackupParticipant(
        stored.envelope,
        identity.publicKey.keyId,
      );
      if (!actor || !canAdministerSharedBackup(actor.role)) {
        throw new SyncKitError(
          "authorization",
          "Only a current owner or admin can grant dataset access.",
        );
      }
      const { updated, value } = await this.upsertDatasetParticipant({
        datasetId: input.datasetId,
        participant: input.participant,
        emailAddress: input.emailAddress,
        identity,
        stored,
        record,
      });
      return result(updated, value as T, "updated");
    });
  }

  setDatasetRole(input: {
    datasetId: string;
    keyId: string;
    role: Exclude<SharingRole, "owner">;
    emailAddress: string;
  }): Promise<SharedDatasetResult<T>> {
    return this.serialized(async () => {
      requireNonEmpty(input.datasetId, "datasetId");
      requireNonEmpty(input.keyId, "keyId");
      requireNonEmpty(input.emailAddress, "emailAddress");
      const stored = await this.readDatasetById(input.datasetId);
      const record = await this.requiredRegistry(input.datasetId);
      await this.verifyHead(stored, record);
      const identity = await this.options.identity();
      const actor = sharedBackupParticipant(
        stored.envelope,
        identity.publicKey.keyId,
      );
      if (!actor || !canAdministerSharedBackup(actor.role)) {
        throw new SyncKitError(
          "authorization",
          "Only a current owner or admin can change dataset access.",
        );
      }
      const codec = this.codecForDataset(input.datasetId);
      const value = await decryptSharedBackupEnvelopeV1(
        stored.envelope,
        codec,
        identity,
        this.crypto(),
        { trustedOwnerKeyId: record.trustedOwnerKeyId },
      );
      const participants = participantInputs(stored.envelope);
      const participant = participants.find(
        (candidate) => candidate.publicKey.keyId === input.keyId,
      );
      if (!participant) {
        throw new SyncKitError(
          "not-found",
          `Participant ${input.keyId} is not in this dataset.`,
        );
      }
      participant.role = input.role;
      const existingPermission = await this.findDirectDatasetPermission(
        stored.fileId,
        record.participantPermissionIds?.[input.keyId],
        input.emailAddress,
      );
      const permission = await this.options.transport.setDatasetPermission(
        stored.fileId,
        input.emailAddress,
        input.role,
        {
          ...(existingPermission
            ? { existingDirectPermissionId: existingPermission.permissionId }
            : {}),
          ...(input.role === "viewer"
            ? { hasInheritedReadAccess: true }
            : {}),
        },
      );
      const participantPermissionIds = permission.permissionId
        ? {
            ...record.participantPermissionIds,
            [input.keyId]: permission.permissionId,
          }
        : Object.fromEntries(
            Object.entries(record.participantPermissionIds ?? {}).filter(
              ([keyId]) => keyId !== input.keyId,
            ),
          );
      const next = await createSharedBackupEnvelopeV1(
        value,
        codec,
        identity,
        {
          appId: this.options.appId,
          backupId: input.datasetId,
          participants,
          previous: stored.envelope,
        },
        this.cryptoOptions(),
      );
      const updated = await this.options.transport.writeDataset(stored, next);
      await this.persistHead(updated, record.trustedOwnerKeyId, {
        ...record,
        participantPermissionIds,
      });
      return result(updated, value, "updated");
    });
  }

  revokeDatasetKey(input: {
    datasetId: string;
    keyId: string;
    emailAddress?: string;
  }): Promise<SharedDatasetResult<T>> {
    return this.serialized(async () => {
      const stored = await this.readDatasetById(input.datasetId);
      const record = await this.requiredRegistry(input.datasetId);
      await this.verifyHead(stored, record);
      const identity = await this.options.identity();
      const actor = sharedBackupParticipant(
        stored.envelope,
        identity.publicKey.keyId,
      );
      if (!actor || !canAdministerSharedBackup(actor.role)) {
        throw new SyncKitError(
          "authorization",
          "Only a current owner or admin can change dataset access.",
        );
      }
      const codec = this.codecForDataset(input.datasetId);
      const value = await decryptSharedBackupEnvelopeV1(
        stored.envelope,
        codec,
        identity,
        this.crypto(),
        { trustedOwnerKeyId: record.trustedOwnerKeyId },
      );
      const participant = sharedBackupParticipant(stored.envelope, input.keyId);
      if (!participant) {
        const permission = await this.findDirectDatasetPermission(
          stored.fileId,
          record.participantPermissionIds?.[input.keyId],
          input.emailAddress,
        );
        if (permission) {
          await this.options.transport.removeDatasetPermission(
            stored.fileId,
            permission.permissionId,
          );
        }
        await this.options.registry.set({
          ...record,
          participantPermissionIds: Object.fromEntries(
            Object.entries(record.participantPermissionIds ?? {}).filter(
              ([keyId]) => keyId !== input.keyId,
            ),
          ),
        });
        return result(stored, value, "unchanged");
      }
      if (participant.role === "owner") {
        throw new SyncKitError(
          "authorization",
          "Owner transfer or removal is not supported by sharing v1.",
        );
      }
      const permission = await this.findDirectDatasetPermission(
        stored.fileId,
        record.participantPermissionIds?.[input.keyId],
        input.emailAddress,
      );
      if (permission) {
        await this.options.transport.removeDatasetPermission(
          stored.fileId,
          permission.permissionId,
        );
      }
      const participants = participantInputs(stored.envelope).filter(
        (candidate) => candidate.publicKey.keyId !== input.keyId,
      );
      const next = await createSharedBackupEnvelopeV1(
        value,
        codec,
        identity,
        {
          appId: this.options.appId,
          backupId: input.datasetId,
          participants,
          previous: stored.envelope,
        },
        this.cryptoOptions(),
      );
      const updated = await this.options.transport.writeDataset(stored, next);
      await this.persistHead(
        updated,
        record.trustedOwnerKeyId,
        {
          ...record,
          participantPermissionIds: Object.fromEntries(
            Object.entries(record.participantPermissionIds ?? {}).filter(
              ([keyId]) => keyId !== input.keyId,
            ),
          ),
        },
      );
      return result(updated, value, "updated");
    });
  }

  private async findDirectDatasetPermission(
    fileId: string,
    permissionId?: string,
    emailAddress?: string,
  ): Promise<SharedDatasetDrivePermission | undefined> {
    const directPermissions = (
      await this.options.transport.listDatasetPermissions(fileId)
    ).filter((permission) => !permission.inherited);
    if (permissionId) {
      const byId = directPermissions.find(
        (permission) => permission.permissionId === permissionId,
      );
      if (byId) return byId;
    }
    const normalizedEmail = emailAddress?.trim().toLowerCase();
    if (!normalizedEmail) return undefined;
    return directPermissions.find(
      (permission) =>
        permission.emailAddress?.toLowerCase() === normalizedEmail,
    );
  }

  /**
   * Common participant upsert used by both verified invitation acceptance and
   * direct grants to already-known keys. Build and publish the signed envelope
   * before changing the provider ACL so a failed crypto/write step cannot
   * leave an untracked writer permission behind.
   */
  private async upsertDatasetParticipant(input: {
    datasetId: string;
    participant: SharedBackupParticipantInput;
    emailAddress: string;
    identity: WebCryptoSharingIdentity;
    stored: VersionedSharedDataset;
    record: SharedDatasetRegistryRecord;
  }): Promise<{
    updated: VersionedSharedDataset;
    value: unknown;
    permissionId?: string;
  }> {
    const codec = this.codecForDataset(input.datasetId);
    const value = await decryptSharedBackupEnvelopeV1(
      input.stored.envelope,
      codec,
      input.identity,
      this.crypto(),
      { trustedOwnerKeyId: input.record.trustedOwnerKeyId },
    );
    const participants = participantInputs(input.stored.envelope).filter(
      (candidate) =>
        candidate.publicKey.keyId !== input.participant.publicKey.keyId,
    );
    participants.push(input.participant);
    const next = await createSharedBackupEnvelopeV1(
      value,
      codec,
      input.identity,
      {
        appId: this.options.appId,
        backupId: input.datasetId,
        participants,
        previous: input.stored.envelope,
      },
      this.cryptoOptions(),
    );
    const updated = await this.options.transport.writeDataset(
      input.stored,
      next,
    );
    const existingPermission = await this.findDirectDatasetPermission(
      input.stored.fileId,
      input.record.participantPermissionIds?.[
        input.participant.publicKey.keyId
      ],
      input.emailAddress,
    );
    const driveRole =
      input.participant.role === "owner" ? "admin" : input.participant.role;
    const permission = await this.options.transport.setDatasetPermission(
      input.stored.fileId,
      input.emailAddress,
      driveRole,
      {
        ...(existingPermission
          ? { existingDirectPermissionId: existingPermission.permissionId }
          : {}),
        ...(driveRole === "viewer"
          ? { hasInheritedReadAccess: true }
          : {}),
      },
    );
    const participantPermissionIds = permission.permissionId
      ? {
          ...input.record.participantPermissionIds,
          [input.participant.publicKey.keyId]: permission.permissionId,
        }
      : Object.fromEntries(
          Object.entries(input.record.participantPermissionIds ?? {}).filter(
            ([keyId]) => keyId !== input.participant.publicKey.keyId,
          ),
        );
    await this.persistHead(updated, input.record.trustedOwnerKeyId, {
      ...input.record,
      participantPermissionIds,
    });
    return {
      updated,
      value,
      ...(permission.permissionId
        ? { permissionId: permission.permissionId }
        : {}),
    };
  }

  rotateLocalKey(
    replacementIdentity: WebCryptoSharingIdentity,
    datasetIds: string[],
  ): Promise<RotatedDatasetResult[]> {
    return this.serialized(async () => {
      const currentIdentity = await this.options.identity();
      const results: RotatedDatasetResult[] = [];
      for (const datasetId of datasetIds) {
        try {
          const stored = await this.readDatasetById(datasetId);
          const record = await this.requiredRegistry(datasetId);
          await this.verifyHead(stored, record);
          const current = sharedBackupParticipant(
            stored.envelope,
            currentIdentity.publicKey.keyId,
          );
          if (!current || current.role === "viewer") {
            throw new SyncKitError(
              "authorization",
              "Only a current owner, admin, or writer can rotate its own key.",
            );
          }
          const codec = this.codecForDataset(datasetId);
          const value = await decryptSharedBackupEnvelopeV1(
            stored.envelope,
            codec,
            currentIdentity,
            this.crypto(),
            { trustedOwnerKeyId: record.trustedOwnerKeyId },
          );
          const participants = participantInputs(stored.envelope).map(
            (participant) =>
              participant.publicKey.keyId === currentIdentity.publicKey.keyId
                ? {
                    publicKey: replacementIdentity.publicKey,
                    role: participant.role,
                    ...(participant.accepted
                      ? { accepted: participant.accepted }
                      : {}),
                  }
                : participant,
          );
          const next = await createSharedBackupEnvelopeV1(
            value,
            codec,
            replacementIdentity,
            {
              appId: this.options.appId,
              backupId: datasetId,
              participants,
              previous: stored.envelope,
              keyRotation: { previousIdentity: currentIdentity },
            },
            this.cryptoOptions(),
          );
          const updated = await this.options.transport.writeDataset(
            stored,
            next,
          );
          const permission =
            record.participantPermissionIds?.[
              currentIdentity.publicKey.keyId
            ];
          const permissions = Object.fromEntries(
            Object.entries(record.participantPermissionIds ?? {}).filter(
              ([keyId]) => keyId !== currentIdentity.publicKey.keyId,
            ),
          );
          if (permission) {
            permissions[replacementIdentity.publicKey.keyId] = permission;
          }
          await this.persistHead(
            updated,
            record.trustedOwnerKeyId,
            {
              ...record,
              participantPermissionIds: permissions,
            },
          );
          results.push({
            datasetId,
            status: "rotated",
            revisionId: updated.envelope.revisionId,
          });
        } catch (error) {
          results.push({ datasetId, status: "failed", error });
        }
      }
      return results;
    });
  }

  /**
   * Owner-side phase 1. Signs the exact multi-dataset head manifest and asks
   * the storage provider to mark the fully enrolled recipient as pending
   * owner on every dataset. The cryptographic owner is unchanged.
   */
  prepareOwnershipTransfer(input: {
    datasetIds: string[];
    toKeyId: string;
    recipientEmailAddress: string;
    previousOwnerRole?: "admin" | "writer";
    expiresAt?: string;
  }): Promise<SharedBackupOwnershipTransferV1> {
    return this.serialized(async () => {
      requireNonEmpty(input.toKeyId, "toKeyId");
      requireNonEmpty(input.recipientEmailAddress, "recipientEmailAddress");
      const datasetIds = uniqueDatasetIds(input.datasetIds);
      if (!this.options.transport.requestOwnershipTransfer) {
        throw new SyncKitError(
          "state",
          "This transport does not support ownership-transfer requests.",
        );
      }
      const identity = await this.options.identity();
      const storage = await this.options.transport.ensureStorage();
      const prepared: {
        stored: VersionedSharedDataset;
        record: SharedDatasetRegistryRecord;
      }[] = [];
      for (const datasetId of datasetIds) {
        const stored = await this.readDatasetById(datasetId);
        const record = await this.requiredRegistry(datasetId);
        await this.verifyHead(stored, record);
        const owner = sharedBackupParticipant(
          stored.envelope,
          identity.publicKey.keyId,
        );
        const recipient = sharedBackupParticipant(stored.envelope, input.toKeyId);
        if (owner?.role !== "owner") {
          throw new SyncKitError(
            "authorization",
            `Only the current owner can transfer dataset ${datasetId}.`,
          );
        }
        if (!recipient?.accepted) {
          throw new SyncKitError(
            "authorization",
            `The proposed owner is not fully enrolled in dataset ${datasetId}.`,
          );
        }
        prepared.push({ stored, record });
      }
      const providerPermissionIds: Record<string, string> = {};
      for (const item of prepared) {
        const existing = await this.findDirectDatasetPermission(
          item.stored.fileId,
          item.record.participantPermissionIds?.[input.toKeyId],
          input.recipientEmailAddress,
        );
        const permissionId = existing?.permissionId ??
          (
            await this.options.transport.setDatasetPermission(
              item.stored.fileId,
              input.recipientEmailAddress,
              "admin",
            )
          ).permissionId;
        if (!permissionId) {
          throw new SyncKitError(
            "provider",
            `Dataset ${item.stored.datasetId} has no direct recipient permission to transfer.`,
          );
        }
        await this.options.registry.set({
          ...item.record,
          participantPermissionIds: {
            ...item.record.participantPermissionIds,
            [input.toKeyId]: permissionId,
          },
        });
        providerPermissionIds[item.stored.datasetId] = permissionId;
      }
      const providerObjects: SharedBackupOwnershipTransferV1["providerObjects"] = [];
      for (const providerObject of [
        { kind: "app-folder" as const, fileId: storage.appFolderId },
        { kind: "exchanges-folder" as const, fileId: storage.exchangesFolderId },
      ]) {
        const existing = await this.findDirectDatasetPermission(
          providerObject.fileId,
          undefined,
          input.recipientEmailAddress,
        );
        const permissionId = existing?.permissionId ??
          (
            await this.options.transport.setDatasetPermission(
              providerObject.fileId,
              input.recipientEmailAddress,
              "admin",
            )
          ).permissionId;
        if (!permissionId) {
          throw new SyncKitError(
            "provider",
            `The ${providerObject.kind} has no direct recipient permission to transfer.`,
          );
        }
        providerObjects.push({ ...providerObject, providerPermissionId: permissionId });
      }
      const proposal = await createSharedBackupOwnershipTransferProposalV1(
        prepared.map(({ stored }) => stored.envelope),
        identity,
        {
          toKeyId: input.toKeyId,
          previousOwnerRole: input.previousOwnerRole ?? "admin",
          providerPermissionIds,
          providerObjects,
          ...(input.expiresAt ? { expiresAt: input.expiresAt } : {}),
        },
        this.cryptoOptions(),
      );
      for (const providerObject of proposal.providerObjects) {
        await this.options.transport.requestOwnershipTransfer(
          providerObject.fileId,
          providerObject.providerPermissionId,
        );
      }
      for (const item of prepared) {
        const permissionId = providerPermissionIds[item.stored.datasetId];
        if (!permissionId) {
          throw new SyncKitError(
            "state",
            `Dataset ${item.stored.datasetId} lost its prepared provider permission.`,
          );
        }
        await this.options.transport.requestOwnershipTransfer(
          item.stored.fileId,
          permissionId,
        );
      }
      return proposal;
    });
  }

  /** Recipient-side phase 2. Adds acceptance without mutating Drive or data. */
  acceptOwnershipTransferProposal(
    input: unknown,
  ): Promise<SharedBackupOwnershipTransferV1> {
    return this.serialized(async () => {
      const proposal = parseSharedBackupOwnershipTransferV1(input);
      const storage = await this.options.transport.ensureStorage();
      if (
        proposal.providerObjects[0]?.fileId !== storage.appFolderId ||
        proposal.providerObjects[1]?.fileId !== storage.exchangesFolderId
      ) {
        throw new SyncKitError(
          "compatibility",
          "The ownership transfer references another sharing storage root.",
        );
      }
      if (!this.options.transport.ownershipTransferState) {
        throw new SyncKitError(
          "state",
          "This transport cannot verify pending ownership transfers.",
        );
      }
      const envelopes: SharedBackupEnvelopeV1[] = [];
      for (const dataset of proposal.datasets) {
        const stored = await this.readDatasetById(dataset.datasetId);
        const record = await this.requiredRegistry(dataset.datasetId);
        await this.verifyHead(stored, record);
        const state = await this.options.transport.ownershipTransferState(
          stored.fileId,
          dataset.providerPermissionId,
        );
        if (state !== "pending" && state !== "owner") {
          throw new SyncKitError(
            "provider",
            `Dataset ${dataset.datasetId} is not pending transfer to this identity.`,
          );
        }
        envelopes.push(stored.envelope);
      }
      for (const providerObject of proposal.providerObjects) {
        const state = await this.options.transport.ownershipTransferState(
          providerObject.fileId,
          providerObject.providerPermissionId,
        );
        if (state !== "pending" && state !== "owner") {
          throw new SyncKitError(
            "provider",
            `The ${providerObject.kind} is not pending transfer to this identity.`,
          );
        }
      }
      return acceptSharedBackupOwnershipTransferV1(
        proposal,
        envelopes,
        await this.options.identity(),
        this.cryptoOptions(),
      );
    });
  }

  /**
   * Recipient-side phase 3. Prebuilds every signed revision, accepts provider
   * ownership, then conditionally publishes each dataset. The same accepted
   * artifact can be retried after interruption; completed datasets are
   * recognized by transfer ID.
   */
  finalizeOwnershipTransfer(
    input: unknown,
  ): Promise<OwnershipTransferDatasetResult[]> {
    return this.serialized(async () => {
      const transfer = parseSharedBackupOwnershipTransferV1(input, true);
      const storage = await this.options.transport.ensureStorage();
      if (
        transfer.providerObjects[0]?.fileId !== storage.appFolderId ||
        transfer.providerObjects[1]?.fileId !== storage.exchangesFolderId
      ) {
        throw new SyncKitError(
          "compatibility",
          "The ownership transfer references another sharing storage root.",
        );
      }
      if (
        !this.options.transport.acceptOwnershipTransfer ||
        !this.options.transport.ownershipTransferState ||
        !this.options.transport.setWritersCanShare
      ) {
        throw new SyncKitError(
          "state",
          "This transport does not support ownership-transfer acceptance.",
        );
      }
      const identity = await this.options.identity();
      if (identity.publicKey.keyId !== transfer.toKeyId) {
        throw new SyncKitError(
          "authorization",
          "Only the accepted new owner can finalize this ownership transfer.",
        );
      }
      const pending: {
        stored: VersionedSharedDataset;
        record: SharedDatasetRegistryRecord;
        next: SharedBackupEnvelopeV1;
        permissionId: string;
      }[] = [];
      const results: OwnershipTransferDatasetResult[] = [];
      for (const dataset of transfer.datasets) {
        try {
          const stored = await this.readDatasetById(dataset.datasetId);
          const record = await this.requiredRegistry(dataset.datasetId);
          await this.verifyHead(stored, record);
          const completedTransfer = stored.envelope.accessControl.find(
            (entry) =>
              entry.ownershipTransfer?.transferId === transfer.transferId,
          )?.ownershipTransfer;
          if (
            completedTransfer !== undefined &&
            sharedBackupParticipant(stored.envelope, transfer.toKeyId)?.role === "owner"
          ) {
            results.push({
              datasetId: dataset.datasetId,
              status: "already-transferred",
              revisionId: stored.envelope.revisionId,
            });
            continue;
          }
          const recipient = sharedBackupParticipant(stored.envelope, transfer.toKeyId);
          if (!recipient?.accepted) {
            throw new SyncKitError(
              "authorization",
              `The proposed owner is not enrolled in dataset ${dataset.datasetId}.`,
            );
          }
          const codec = this.codecForDataset(dataset.datasetId);
          const value = await decryptSharedBackupEnvelopeV1(
            stored.envelope,
            codec,
            identity,
            this.crypto(),
            { trustedOwnerKeyId: record.trustedOwnerKeyId },
          );
          const participants = participantInputs(stored.envelope).map((participant) => ({
            ...participant,
            role:
              participant.publicKey.keyId === transfer.fromKeyId
                ? transfer.previousOwnerRole
                : participant.publicKey.keyId === transfer.toKeyId
                  ? "owner" as const
                  : participant.role,
          }));
          const next = await createSharedBackupEnvelopeV1(
            value,
            codec,
            identity,
            {
              appId: this.options.appId,
              backupId: dataset.datasetId,
              participants,
              previous: stored.envelope,
              ownershipTransfer: transfer,
            },
            this.cryptoOptions(),
          );
          pending.push({
            stored,
            record,
            next,
            permissionId: dataset.providerPermissionId,
          });
        } catch (error) {
          results.push({ datasetId: dataset.datasetId, status: "failed", error });
        }
      }
      if (results.some(({ status }) => status === "failed")) return results;
      for (const item of pending) {
        try {
          const providerState = await this.options.transport.ownershipTransferState(
            item.stored.fileId,
            item.permissionId,
          );
          if (providerState === "pending") {
            await this.options.transport.acceptOwnershipTransfer(
              item.stored.fileId,
              item.permissionId,
            );
          } else if (providerState !== "owner") {
            throw new SyncKitError(
              "provider",
              `Dataset ${item.stored.datasetId} is not pending transfer to this identity.`,
            );
          }
          await this.options.transport.setWritersCanShare(
            item.stored.fileId,
            true,
          );
          const updated = await this.options.transport.writeDataset(
            item.stored,
            item.next,
          );
          await this.persistHead(
            updated,
            item.record.trustedOwnerKeyId,
            item.record,
          );
          results.push({
            datasetId: item.stored.datasetId,
            status: "transferred",
            revisionId: updated.envelope.revisionId,
          });
        } catch (error) {
          results.push({
            datasetId: item.stored.datasetId,
            status: "failed",
            error,
          });
        }
      }
      if (!results.some(({ status }) => status === "failed")) {
        for (const providerObject of transfer.providerObjects) {
          const state = await this.options.transport.ownershipTransferState(
            providerObject.fileId,
            providerObject.providerPermissionId,
          );
          if (state === "pending") {
            await this.options.transport.acceptOwnershipTransfer(
              providerObject.fileId,
              providerObject.providerPermissionId,
            );
          } else if (state !== "owner") {
            throw new SyncKitError(
              "provider",
              `The ${providerObject.kind} is not pending transfer to this identity.`,
            );
          }
          await this.options.transport.setWritersCanShare(
            providerObject.fileId,
            true,
          );
        }
      }
      return results.sort((left, right) =>
        compareDatasetIds(left.datasetId, right.datasetId),
      );
    });
  }

  reconcileDrivePermissions(input: {
    datasetId: string;
    participantEmails: Record<string, string>;
  }): Promise<DrivePermissionReconciliationResult> {
    return this.serialized(async () => {
      const stored = await this.readDatasetById(input.datasetId);
      const record = await this.requiredRegistry(input.datasetId);
      await this.verifyHead(stored, record);
      const identity = await this.options.identity();
      const actor = sharedBackupParticipant(
        stored.envelope,
        identity.publicKey.keyId,
      );
      if (!actor || !canAdministerSharedBackup(actor.role)) {
        throw new SyncKitError(
          "authorization",
          "Only a current owner or admin can reconcile Drive permissions.",
        );
      }
      const livePermissions = await this.options.transport.listDatasetPermissions(
        stored.fileId,
      );
      const directPermissions = livePermissions.filter(
        (permission) => !permission.inherited,
      );
      const actions: DrivePermissionReconciliationAction[] = [];
      const expectedPermissionIds = new Set<string>();
      let participantPermissionIds = {
        ...record.participantPermissionIds,
      };
      const participants = sharedBackupParticipants(stored.envelope).filter(
        (participant): participant is typeof participant & {
          role: Exclude<SharingRole, "owner">;
        } => participant.role !== "owner",
      );
      for (const participant of participants) {
        const emailAddress = input.participantEmails[participant.keyId]?.trim();
        const expectedRole = sharingRoleToDriveRole(participant.role);
        const permissionId = participantPermissionIds[participant.keyId];
        const live = permissionId
          ? directPermissions.find(
              (permission) => permission.permissionId === permissionId,
            )
          : emailAddress
            ? directPermissions.find(
                (permission) =>
                  permission.emailAddress?.toLowerCase() ===
                  emailAddress.toLowerCase(),
              )
            : undefined;
        if (
          participant.role === "viewer" &&
          !permissionId &&
          !emailAddress &&
          livePermissions.some(
            (permission) =>
              permission.inherited && permission.role === "reader",
          )
        ) {
          actions.push({
            kind: "unchanged",
            keyId: participant.keyId,
          });
          continue;
        }
        if (!emailAddress) {
          if (live?.role === expectedRole) {
            expectedPermissionIds.add(live.permissionId);
            actions.push({ kind: "unchanged", keyId: participant.keyId });
          } else {
            actions.push({
              kind: "skipped",
              keyId: participant.keyId,
              reason: "No email address was provided for reconciliation.",
            });
            if (live) {
              expectedPermissionIds.add(live.permissionId);
            }
          }
          continue;
        }
        if (live?.role === expectedRole) {
          expectedPermissionIds.add(live.permissionId);
          if (permissionId !== live.permissionId) {
            participantPermissionIds = {
              ...participantPermissionIds,
              [participant.keyId]: live.permissionId,
            };
          }
          actions.push({ kind: "unchanged", keyId: participant.keyId });
          continue;
        }
        const permission = await this.options.transport.setDatasetPermission(
          stored.fileId,
          emailAddress,
          participant.role,
          {
            ...(live?.permissionId
              ? { existingDirectPermissionId: live.permissionId }
              : {}),
            ...(participant.role === "viewer"
              ? { hasInheritedReadAccess: true }
              : {}),
          },
        );
        if (!permission.permissionId) {
          actions.push({
            kind: "unchanged",
            keyId: participant.keyId,
          });
          continue;
        }
        expectedPermissionIds.add(permission.permissionId);
        participantPermissionIds = {
          ...participantPermissionIds,
          [participant.keyId]: permission.permissionId,
        };
        actions.push({
          kind: live ? "updated" : "granted",
          keyId: participant.keyId,
          permissionId: permission.permissionId,
          role: permission.role,
        });
      }
      if (
        JSON.stringify(participantPermissionIds) !==
        JSON.stringify(record.participantPermissionIds ?? {})
      ) {
        await this.options.registry.set({
          ...record,
          participantPermissionIds,
        });
      }
      const removedPermissionIds = new Set<string>();
      for (const permission of directPermissions) {
        const tracked = Object.values(participantPermissionIds).includes(
          permission.permissionId,
        );
        if (
          tracked &&
          !expectedPermissionIds.has(permission.permissionId)
        ) {
          await this.options.transport.removeDatasetPermission(
            stored.fileId,
            permission.permissionId,
          );
          removedPermissionIds.add(permission.permissionId);
          actions.push({
            kind: "removed",
            permissionId: permission.permissionId,
          });
        }
      }
      if (removedPermissionIds.size > 0) {
        participantPermissionIds = Object.fromEntries(
          Object.entries(participantPermissionIds).filter(
            ([, permissionId]) => !removedPermissionIds.has(permissionId),
          ),
        );
        await this.options.registry.set({
          ...record,
          participantPermissionIds,
        });
      }
      return { datasetId: input.datasetId, actions };
    });
  }

  private async readDatasetById(
    datasetId: string,
  ): Promise<VersionedSharedDataset> {
    requireNonEmpty(datasetId, "datasetId");
    const record = await this.options.registry.get(datasetId);
    const file =
      record?.fileId ??
      (await this.options.transport.listDatasets()).find(
        (candidate) => candidate.datasetId === datasetId,
      )?.fileId;
    if (!file) {
      throw new SyncKitError(
        "not-found",
        `Dataset ${datasetId} was not found.`,
      );
    }
    return this.options.transport.readDataset(file);
  }

  private async requiredRegistry(
    datasetId: string,
  ): Promise<SharedDatasetRegistryRecord> {
    const record = await this.options.registry.get(datasetId);
    if (!record) {
      throw new SyncKitError(
        "state",
        `Dataset ${datasetId} has no pinned owner key. Open it from a verified invitation first.`,
      );
    }
    return record;
  }

  /** Verifies the envelope and that its access history extends the pinned one. */
  private async verifyStored(
    stored: VersionedSharedDataset,
    record: SharedDatasetRegistryRecord,
    acceptRewrittenAccessHistory = false,
  ): Promise<void> {
    await verifySharedBackupEnvelopeV1(stored.envelope, this.crypto(), {
      trustedOwnerKeyId: record.trustedOwnerKeyId,
    });
    if (
      record.accessHistoryPin &&
      !acceptRewrittenAccessHistory &&
      !(await extendsAccessHistoryPin(
        stored.envelope,
        record.accessHistoryPin,
        this.crypto(),
      ))
    ) {
      throw new SyncKitError(
        "conflict",
        `Dataset ${stored.datasetId} has an access history that drops changes this device already verified.`,
      );
    }
  }

  private async verifyHead(
    stored: VersionedSharedDataset,
    record: SharedDatasetRegistryRecord,
    allowFork = false,
  ): Promise<boolean> {
    // Before any fork handling: merging content must never merge access back in.
    await this.verifyStored(stored, record);
    if (!record.lastRevisionId) return false;
    if (
      stored.envelope.revisionId !== record.lastRevisionId &&
      record.seenRevisionIds?.includes(stored.envelope.revisionId)
    ) {
      throw new SyncKitError(
        "conflict",
        `Dataset ${stored.datasetId} rolled back to a previously verified revision.`,
      );
    }
    if (
      stored.envelope.revisionId === record.lastRevisionId ||
      stored.envelope.parentRevisionId === record.lastRevisionId ||
      stored.envelope.revisionAncestors?.includes(record.lastRevisionId)
    ) {
      return false;
    }
    if (allowFork) return true;
    throw new SyncKitError(
      "conflict",
      `Dataset ${stored.datasetId} has a divergent signed head.`,
    );
  }

  private initialOwnerRecord(
    stored: VersionedSharedDataset,
  ): SharedDatasetRegistryRecord {
    // Pin the first owner, as every other device does: the signed history then
    // proves each later key rotation or ownership transfer.
    const owner = stored.envelope.accessControl[0]?.participants.find(
      (participant) => participant.role === "owner",
    );
    if (!owner) {
      throw new SyncKitError(
        "compatibility",
        "The dataset has no owner.",
      );
    }
    return {
      datasetId: stored.datasetId,
      fileId: stored.fileId,
      trustedOwnerKeyId: owner.keyId,
    };
  }

  private async persistHead(
    stored: VersionedSharedDataset,
    trustedOwnerKeyId: string,
    previous?: SharedDatasetRegistryRecord,
  ): Promise<SharedDatasetRegistryRecord> {
    const record: SharedDatasetRegistryRecord = {
      datasetId: stored.datasetId,
      fileId: stored.fileId,
      trustedOwnerKeyId,
      lastRevisionId: stored.envelope.revisionId,
      seenRevisionIds: [
        ...new Set([
          ...(previous?.seenRevisionIds ?? []),
          ...(previous?.lastRevisionId ? [previous.lastRevisionId] : []),
          stored.envelope.revisionId,
        ]),
      ].slice(-256),
      accessHistoryPin: await accessHistoryPin(stored.envelope, this.crypto()),
      ...(previous?.participantPermissionIds
        ? { participantPermissionIds: previous.participantPermissionIds }
        : {}),
    };
    await this.options.registry.set(record);
    return record;
  }

  private crypto(): Crypto {
    const implementation = this.options.crypto ?? globalThis.crypto;
    if (!implementation?.subtle) {
      throw new SyncKitError(
        "configuration",
        "WebCrypto is required by the sharing controller.",
      );
    }
    return implementation;
  }

  private codecForDataset(datasetId: string): SharedBackupControllerCodec<T> {
    return (this.options.codecForDataset?.(datasetId) ??
      this.options.codec) as SharedBackupControllerCodec<T>;
  }

  private cryptoOptions(): WebCryptoSharingOptions {
    return {
      crypto: this.crypto(),
      ...(this.options.now ? { now: this.options.now } : {}),
      ...(this.options.randomUUID
        ? { randomUUID: this.options.randomUUID }
        : {}),
    };
  }

  private serialized<R>(operation: () => Promise<R>): Promise<R> {
    const run = this.queue.then(operation, operation);
    this.queue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }
}

export function createSharedBackupController<T>(
  options: SharedBackupControllerOptions<T>,
): SharedBackupController<T> {
  return new SharedBackupController(options);
}

function sharingRoleToDriveRole(
  role: Exclude<SharingRole, "owner">,
): "reader" | "writer" {
  return role === "viewer" ? "reader" : "writer";
}

function compareDatasetIds(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function uniqueDatasetIds(input: string[]): string[] {
  if (input.length === 0) {
    throw new SyncKitError(
      "configuration",
      "Ownership transfer requires at least one dataset.",
    );
  }
  const datasetIds = input.map((datasetId) => {
    requireNonEmpty(datasetId, "datasetId");
    return datasetId;
  }).sort(compareDatasetIds);
  if (new Set(datasetIds).size !== datasetIds.length) {
    throw new SyncKitError(
      "configuration",
      "Ownership-transfer dataset IDs must be unique.",
    );
  }
  return datasetIds;
}

function participantInputs(
  envelope: SharedBackupEnvelopeV1,
): SharedBackupParticipantInput[] {
  return sharedBackupParticipants(envelope).map((participant) => ({
    publicKey: {
      keyId: participant.keyId,
      encryptionAlgorithm: participant.encryptionAlgorithm,
      encryptionPublicKey: participant.encryptionPublicKey,
      signatureAlgorithm: participant.signatureAlgorithm,
      signingPublicKey: participant.signingPublicKey,
    },
    role: participant.role,
    ...(participant.accepted ? { accepted: participant.accepted } : {}),
  }));
}

type ParticipantKeyOperation =
  | { kind: "add"; key: SharedBackupAdditionalKeyV1 }
  | { kind: "remove"; removal: SharedBackupKeyRemovalV1 }
  | { kind: "rotate"; rotation: SharedBackupAuthorizedKeyRotationV1 };

/**
 * Participants' own key operations in a dataset's history, in order: each key
 * as it was first added (so its signatures verify anywhere), every signed
 * removal, and every recovery rotation. Owner or admin removals carry no
 * participant signature and are not portable.
 */
function participantKeyOperations(envelope: SharedBackupEnvelopeV1): ParticipantKeyOperation[] {
  const operations: ParticipantKeyOperation[] = [];
  let previousKeyIds = new Set<string>();
  for (const entry of envelope.accessControl) {
    for (const removal of entry.removedAdditionalKeys ?? []) {
      operations.push({ kind: "remove", removal });
    }
    for (const key of entry.additionalKeys ?? []) {
      if (!previousKeyIds.has(key.keyId)) operations.push({ kind: "add", key });
    }
    const rotation = entry.keyRotation;
    if (rotation?.authorizedByKeyId && rotation.authorization) {
      const to = entry.participants.find((participant) => participant.keyId === rotation.toKeyId);
      if (to) {
        operations.push({
          kind: "rotate",
          rotation: {
            fromKeyId: rotation.fromKeyId,
            to: {
              keyId: to.keyId,
              encryptionAlgorithm: to.encryptionAlgorithm,
              encryptionPublicKey: to.encryptionPublicKey,
              signatureAlgorithm: to.signatureAlgorithm,
              signingPublicKey: to.signingPublicKey,
            },
            newKeyProof: rotation.newKeyProof,
            authorizedByKeyId: rotation.authorizedByKeyId,
            authorization: rotation.authorization,
          },
        });
      }
    }
    previousKeyIds = new Set((entry.additionalKeys ?? []).map((key) => key.keyId));
  }
  return operations;
}

/**
 * The writes that bring `target` up to date with `operations`, skipping any
 * already reflected there or not applicable to it. Additions and removals
 * batch together; each rotation is its own write, in order, because later
 * operations may be signed by the key it introduces.
 */
function planParticipantKeyReplication(
  target: SharedBackupEnvelopeV1,
  operations: ParticipantKeyOperation[],
): SharedBackupParticipantKeyChanges[] {
  const participants = new Set(sharedBackupParticipants(target).map((participant) => participant.keyId));
  const keys = new Map(sharedBackupAdditionalKeys(target).map((key) => [key.keyId, key]));
  const revoked = new Set<string>();
  let previous: SharedBackupAdditionalKeyV1[] = [];
  for (const entry of target.accessControl) {
    const current = new Set((entry.additionalKeys ?? []).map((key) => key.keyId));
    for (const key of previous) if (!current.has(key.keyId)) revoked.add(canonicalSignature(key.addition));
    previous = entry.additionalKeys ?? [];
  }
  const batches: SharedBackupParticipantKeyChanges[] = [];
  let additions: SharedBackupAdditionalKeyV1[] = [];
  let removals: SharedBackupKeyRemovalV1[] = [];
  const flush = (): void => {
    if (additions.length > 0 || removals.length > 0) {
      batches.push({
        ...(additions.length > 0 ? { add: additions } : {}),
        ...(removals.length > 0 ? { remove: removals } : {}),
      });
    }
    additions = [];
    removals = [];
  };
  for (const operation of operations) {
    if (operation.kind === "add") {
      const key = operation.key;
      if (
        participants.has(key.principalKeyId) &&
        !participants.has(key.keyId) &&
        !keys.has(key.keyId) &&
        !revoked.has(canonicalSignature(key.addition))
      ) {
        additions.push(key);
        keys.set(key.keyId, key);
      }
    } else if (operation.kind === "remove") {
      const key = keys.get(operation.removal.keyId);
      if (!key) continue;
      const pending = additions.findIndex((candidate) => candidate.keyId === key.keyId);
      // Added and removed within one batch: the net effect is nothing.
      if (pending >= 0) additions.splice(pending, 1);
      else removals.push(operation.removal);
      keys.delete(key.keyId);
      revoked.add(canonicalSignature(key.addition));
    } else {
      const { rotation } = operation;
      const authorizer = keys.get(rotation.authorizedByKeyId);
      if (
        participants.has(rotation.fromKeyId) &&
        !participants.has(rotation.to.keyId) &&
        !keys.has(rotation.to.keyId) &&
        authorizer?.principalKeyId === rotation.fromKeyId
      ) {
        flush();
        batches.push({ rotation });
        participants.delete(rotation.fromKeyId);
        participants.add(rotation.to.keyId);
        for (const [keyId, key] of keys) {
          if (key.principalKeyId === rotation.fromKeyId) {
            keys.set(keyId, { ...key, principalKeyId: rotation.to.keyId });
          }
        }
      }
    }
  }
  flush();
  return batches;
}

function result<T>(
  stored: VersionedSharedDataset,
  value: T,
  outcome: SharedDatasetResult<T>["outcome"],
): SharedDatasetResult<T> {
  const envelope = parseSharedBackupEnvelopeV1(stored.envelope);
  return {
    datasetId: stored.datasetId,
    fileId: stored.fileId,
    revisionId: envelope.revisionId,
    value,
    outcome,
  };
}

async function commitMerged<T>(
  codec: SharedBackupControllerCodec<T>,
  datasetId: string,
  merged: T,
  mutator: SharedDatasetMutator<T>,
): Promise<T> {
  const committed = await mutator.apply(merged);
  // `apply` runs after the network write, so local state may have moved on
  // since `read`. Folding those newer edits in is correct and expected; what
  // is never acceptable is dropping part of the merge. Subsumption, not
  // equality: merging `merged` into what was committed must add nothing.
  if (
    codec.fingerprint(codec.merge(merged, committed)) !==
    codec.fingerprint(committed)
  ) {
    throw new SyncKitError(
      "state",
      `apply() for dataset ${datasetId} committed a value that drops part of ` +
        `the merge. Re-merge the merged value with live local state inside ` +
        `the lock that guards local edits, then return what was stored.`,
    );
  }
  return committed;
}

function requireNonEmpty(value: string, name: string): void {
  if (!value.trim()) throw new TypeError(`${name} must not be empty.`);
}
