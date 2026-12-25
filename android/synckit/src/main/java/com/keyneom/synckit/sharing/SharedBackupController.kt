package com.keyneom.synckit.sharing

import com.keyneom.synckit.core.SyncKitError
import com.keyneom.synckit.core.SyncKitErrorCode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

interface SharedBackupControllerCodec<T> : SharedBackupCodec<T> {
    fun merge(local: T, remote: T): T

    /**
     * Stable fingerprint used to decide whether a write is needed and to verify
     * that `apply` did not drop the merge.
     *
     * Beware delegating to a top-level function of the same name. Inside an
     * `object : SharedBackupControllerCodec<T>` body the member shadows it, so
     * `override fun fingerprint(value: T) = fingerprint(value)` calls itself.
     * The resulting `StackOverflowError` is an [Error], not an [Exception], so
     * a consumer's `catch (e: Exception)` never sees it and every write fails
     * silently. Qualify the delegate — `MyCodecKt.fingerprint(value)`, an
     * import alias, or a differently named helper.
     */
    fun fingerprint(value: T): String
}

data class SharedDatasetResult<T>(
    val datasetId: String,
    val fileId: String,
    val revisionId: String,
    val value: T,
    val outcome: String,
)

/** A loaded dataset and every key that has owned it, oldest first. */
data class SharedDatasetWithOwners<T>(
    val dataset: SharedDatasetResult<T>,
    val owners: List<SharingPublicKeyV1>,
)

/**
 * Read-modify-write hooks for [SharedBackupController.syncDataset].
 *
 * The controller serializes dataset operations, so a value captured at the
 * call site can be arbitrarily stale by the time the sync actually runs.
 * These hooks close that window: [read] is invoked inside the serialized
 * turn, immediately before the merge, so it always observes the newest local
 * state.
 *
 * [apply] receives the merged value and must commit it under whatever lock or
 * transaction guards the consumer's local store. It runs after the network
 * write, so local state may have moved on since [read] — the merge is a
 * read-modify-write against live local state, not a value assignment.
 * Re-merge inside the lock and return what was actually committed.
 *
 * The controller checks that the committed value subsumes the merged value
 * (merging the merged value into it adds nothing) and raises
 * [SyncKitErrorCode.STATE] otherwise, so an apply that silently drops the
 * merge fails loudly instead of diverging from the cloud. Folding in edits
 * newer than [read] is expected and passes; the cloud picks them up on the
 * next sync. Consumers with no local mirror (a purely remote-derived dataset)
 * may return the merged value unchanged.
 */
interface SharedDatasetMutator<T> {
    suspend fun read(): T

    suspend fun apply(merged: T): T
}

/** Builds a [SharedDatasetMutator] from two lambdas. */
fun <T> sharedDatasetMutator(
    read: suspend () -> T,
    apply: suspend (T) -> T,
): SharedDatasetMutator<T> = object : SharedDatasetMutator<T> {
    override suspend fun read(): T = read.invoke()

    override suspend fun apply(merged: T): T = apply.invoke(merged)
}

data class DatasetTrust(val trustedOwnerKeyId: String)

data class DatasetParticipants(
    val trustedOwnerKeyId: String,
    val participants: List<SharedBackupParticipantV1>,
)

data class SharingInvitationResult(
    val invitation: SharingInvitationV1,
    val invitationFileId: String,
    val drivePermissionId: String,
)

data class AcceptedDatasetResult(
    val datasetId: String,
    val fileId: String? = null,
    val revisionId: String? = null,
    val permissionId: String? = null,
    val status: String,
    val error: Throwable? = null,
)

/** Self-recovery: the replacement identity writes; the recovery key authorizes and reads. */
data class ParticipantKeyRecovery(
    val replacement: SharingIdentity,
    val key: SharingIdentity,
)

/** A dataset's participant-keys policy and current additional keys. */
data class DatasetParticipantKeys(
    val enabled: Boolean,
    val keys: List<SharedBackupAdditionalKeyV1>,
)

/** Operations `replicateParticipantKeys` applied to one dataset. */
data class ReplicatedParticipantKeys(
    val additions: Int = 0,
    val removals: Int = 0,
    val rotations: Int = 0,
)

/**
 * Per-dataset outcome of `replicateParticipantKeys`. [status] is `updated`,
 * `unchanged`, `policy-disabled` — the owner has not allowed participant keys
 * there, which is the owner's per-dataset decision — or `failed`.
 */
data class ParticipantKeyReplication(
    val datasetId: String,
    val status: String,
    val applied: ReplicatedParticipantKeys,
    val error: Throwable? = null,
)

/** Whether a participant key protects one dataset. See `participantKeyCoverage`. */
data class ParticipantKeyCoverage(
    val datasetId: String,
    /** The dataset lets participants hold additional keys. */
    val policyEnabled: Boolean,
    /** The key is in the current revision, so it can read the latest data. */
    val protected: Boolean,
    val error: Throwable? = null,
)

data class RotatedDatasetResult(
    val datasetId: String,
    val status: String,
    val revisionId: String? = null,
    val error: Throwable? = null,
)

data class OwnershipTransferDatasetResult(
    val datasetId: String,
    val status: String,
    val revisionId: String? = null,
    val error: Throwable? = null,
)

sealed class DrivePermissionReconciliationAction {
    data class GrantedOrUpdated(
        val kind: String,
        val keyId: String,
        val permissionId: String,
        val role: String,
    ) : DrivePermissionReconciliationAction()

    data class Removed(val permissionId: String) : DrivePermissionReconciliationAction()
    data class Unchanged(val keyId: String) : DrivePermissionReconciliationAction()
    data class Skipped(val keyId: String, val reason: String) : DrivePermissionReconciliationAction()
}

data class DrivePermissionReconciliationResult(
    val datasetId: String,
    val actions: List<DrivePermissionReconciliationAction>,
)

data class InviteParticipantInput(
    val emailAddress: String,
    val requestedGrants: List<SharingDatasetGrantV1>,
    val expiresAt: String? = null,
    val sendNotificationEmail: Boolean? = null,
    val emailMessage: String? = null,
    val joinLandingUrl: String? = null,
    val joinUrl: String? = null,
    val appDisplayName: String? = null,
)

class SharedBackupController<T>(
    private val appId: String,
    private val codec: SharedBackupControllerCodec<T>,
    private val codecForDataset: ((String) -> SharedBackupControllerCodec<*>?)? = null,
    private val identity: suspend () -> SharingIdentity,
    private val transport: SharedBackupTransport,
    private val registry: SharedBackupRegistry,
    private val cryptoOptions: SharingCryptoOptions = SharingCryptoOptions(),
    private val createAccountBinding: (suspend (AccountBindingContext) -> SharingAccountBindingV1)? = null,
    private val verifyAccountBinding: (suspend (SharingAccountBindingV1, VerifiedAccountBindingContext) -> VerifiedAccount)? = null,
    private val requireAccountBinding: Boolean = false,
    private val resolveFork: (suspend (ForkContext<T>) -> String)? = null,
) {
    private data class ParticipantUpsertResult<T>(
        val updated: VersionedSharedDataset,
        val value: T,
        val permissionId: String?,
    )

    private data class PendingOwnershipTransfer(
        val stored: VersionedSharedDataset,
        val record: SharedDatasetRegistryRecord,
        val next: SharedBackupEnvelopeV1,
        val permissionId: String,
    )

    init {
        require(appId.isNotBlank()) { "appId must not be empty." }
    }

    private val mutex = Mutex()

    suspend fun ensureStorage(): SharedBackupStorage = transport.ensureStorage()

    suspend fun listDatasets(): List<SharedDatasetFile> = transport.listDatasets()

    /** Returns the locally pinned genesis owner for a previously trusted dataset. */
    suspend fun getDatasetTrust(datasetId: String): DatasetTrust {
        val record = requiredRegistry(datasetId)
        return DatasetTrust(record.trustedOwnerKeyId)
    }

    /** Returns verified cryptographic membership, including acceptance provenance. */
    suspend fun getDatasetParticipants(datasetId: String): DatasetParticipants = serialized {
        val stored = readDatasetById(datasetId)
        val record = requiredRegistry(datasetId)
        verifyHead(stored, record)
        DatasetParticipants(record.trustedOwnerKeyId, sharedBackupParticipants(stored.envelope))
    }

    suspend fun createDataset(datasetId: String, value: T): SharedDatasetResult<T> = serialized {
        requireNonEmpty(datasetId, "datasetId")
        if (transport.listDatasets().any { it.datasetId == datasetId }) {
            throw SyncKitError(SyncKitErrorCode.CONFLICT, "Dataset $datasetId already exists.")
        }
        val currentIdentity = identity()
        val selectedCodec = codecFor(datasetId)
        val envelope = SharingCrypto.createSharedBackupEnvelopeV1(
            value = value,
            codec = selectedCodec,
            identity = currentIdentity,
            input = CreateSharedBackupEnvelopeInput(
                appId = appId,
                backupId = datasetId,
                participants = listOf(
                    SharedBackupParticipantInput(
                        publicKey = currentIdentity.publicKey,
                        role = SharingRole.OWNER,
                    ),
                ),
            ),
            options = cryptoOptions,
        )
        val stored = transport.createDataset(datasetId, envelope)
        persistHead(stored, currentIdentity.publicKey.keyId)
        result(stored, value, "created")
    }

    /**
     * Reconnect to an existing dataset this identity can already decrypt —
     * e.g. after a reinstall, or when an interrupted setup left the Drive
     * file without a local registry record. The owner key is pinned from the
     * envelope itself (trust-on-first-use), so callers recovering their own
     * dataset should pass [requireOwned] to insist this identity is the
     * dataset's owner.
     *
     * A dataset whose access history no longer contains what this device last
     * verified is refused with a `CONFLICT`. Pass [acceptRewrittenAccessHistory]
     * only after a person has reviewed who has access now: it is the way back in
     * when two simultaneous writes really did drop an access change.
     */
    suspend fun adoptDataset(
        datasetId: String,
        requireOwned: Boolean = false,
        acceptRewrittenAccessHistory: Boolean = false,
    ): SharedDatasetResult<T> = serialized {
        val stored = readDatasetById(datasetId)
        val previous = registry.get(datasetId)
        val record = previous ?: initialOwnerRecord(stored)
        verifyStored(stored, record, acceptRewrittenAccessHistory)
        val currentIdentity = identity()
        val selectedCodec = codecFor(datasetId)
        if (requireOwned) {
            val self = sharedBackupParticipant(stored.envelope, currentIdentity.publicKey.keyId)
            if (self == null || self.role != SharingRole.OWNER) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "This identity does not own dataset $datasetId.",
                )
            }
        }
        val value = SharingCrypto.decryptSharedBackupEnvelopeV1(
            stored.envelope,
            selectedCodec,
            currentIdentity,
            VerifySharedBackupOptions(trustedOwnerKeyId = record.trustedOwnerKeyId),
        )
        persistHead(stored, record.trustedOwnerKeyId, previous)
        result(stored, value, "adopted")
    }

    /** Delete a dataset file from the transport and forget its local record. */
    suspend fun deleteDataset(datasetId: String): Unit = serialized {
        requireNonEmpty(datasetId, "datasetId")
        val stored = readDatasetById(datasetId)
        val record = requiredRegistry(datasetId)
        verifyHead(stored, record)
        requireDatasetOwner(stored)
        transport.deleteDataset(stored.fileId)
        registry.delete(datasetId)
    }

    /**
     * Move a dataset file to the provider's trash and forget its local
     * record. The recovery-safe disposal for a topology migration's retired
     * source file: the owner can still restore it during the provider's
     * grace window, but it stops resolving as a live dataset
     * (docs/sharing-control-datasets.md, hard-cutover step 5).
     */
    suspend fun trashDataset(datasetId: String): Unit = serialized {
        requireNonEmpty(datasetId, "datasetId")
        val stored = readDatasetById(datasetId)
        val record = requiredRegistry(datasetId)
        verifyHead(stored, record)
        requireDatasetOwner(stored)
        transport.trashDataset(stored.fileId)
        registry.delete(datasetId)
    }

    private suspend fun requireDatasetOwner(stored: VersionedSharedDataset) {
        val currentIdentity = identity()
        val participant = sharedBackupParticipant(stored.envelope, currentIdentity.publicKey.keyId)
        if (participant?.role != SharingRole.OWNER) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "Only the cryptographic owner may dispose of dataset ${stored.datasetId}.",
            )
        }
    }

    suspend fun loadDataset(datasetId: String): SharedDatasetResult<T> =
        loadDatasetWithOwners(datasetId).dataset

    /**
     * Loads a dataset together with every key that has owned it, oldest first,
     * as its verified access history proves. The last one is the current
     * owner. The control ledger uses this to follow a key rotation or a
     * transfer.
     */
    suspend fun loadDatasetWithOwners(datasetId: String): SharedDatasetWithOwners<T> = serialized {
        val stored = readDatasetById(datasetId)
        val record = requiredRegistry(datasetId)
        verifyHead(stored, record)
        val selectedCodec = codecFor(datasetId)
        val value = SharingCrypto.decryptSharedBackupEnvelopeV1(
            stored.envelope,
            selectedCodec,
            identity(),
            VerifySharedBackupOptions(trustedOwnerKeyId = record.trustedOwnerKeyId),
        )
        persistHead(stored, record.trustedOwnerKeyId, record)
        SharedDatasetWithOwners(result(stored, value, "loaded"), SharingCrypto.ownerSuccession(stored.envelope))
    }

    /**
     * Merge local state into the shared dataset and publish the result.
     *
     * [mutator] owns both ends of the read-modify-write: its `read` runs
     * inside this serialized turn so the merge input is never stale, and its
     * `apply` commits the merged value under the consumer's own lock. See
     * [SharedDatasetMutator].
     */
    suspend fun syncDataset(datasetId: String, mutator: SharedDatasetMutator<T>): SharedDatasetResult<T> = serialized {
        val stored = readDatasetById(datasetId)
        val record = requiredRegistry(datasetId)
        val forked = verifyHead(stored, record, allowFork = true)
        val currentIdentity = identity()
        val selectedCodec = codecFor(datasetId)
        val remoteValue = SharingCrypto.decryptSharedBackupEnvelopeV1(
            stored.envelope,
            selectedCodec,
            currentIdentity,
            VerifySharedBackupOptions(trustedOwnerKeyId = record.trustedOwnerKeyId),
        )
        val localValue = mutator.read()
        if (forked) {
            val decision = resolveFork?.invoke(
                ForkContext(
                    datasetId = datasetId,
                    lastVerifiedRevisionId = record.lastRevisionId.orEmpty(),
                    remoteRevisionId = stored.envelope.revisionId,
                    localValue = localValue,
                    remoteValue = remoteValue,
                ),
            )
            if (decision != "merge") {
                throw SyncKitError(
                    SyncKitErrorCode.CONFLICT,
                    "Dataset $datasetId has a divergent signed head.",
                )
            }
        }
        val merged = selectedCodec.merge(localValue, remoteValue)
        if (selectedCodec.fingerprint(merged) == selectedCodec.fingerprint(remoteValue)) {
            persistHead(stored, record.trustedOwnerKeyId, record)
            return@serialized result(stored, commitMerged(selectedCodec, datasetId, merged, mutator), "unchanged")
        }
        val next = SharingCrypto.createSharedBackupEnvelopeV1(
            value = merged,
            codec = selectedCodec,
            identity = currentIdentity,
            input = CreateSharedBackupEnvelopeInput(
                appId = appId,
                backupId = datasetId,
                participants = participantInputs(stored.envelope),
                previous = stored.envelope,
            ),
            options = cryptoOptions,
        )
        val updated = transport.writeDataset(stored, next)
        persistHead(updated, record.trustedOwnerKeyId, record)
        result(updated, commitMerged(selectedCodec, datasetId, merged, mutator), "updated")
    }

    private suspend fun commitMerged(
        selectedCodec: SharedBackupControllerCodec<T>,
        datasetId: String,
        merged: T,
        mutator: SharedDatasetMutator<T>,
    ): T {
        val committed = mutator.apply(merged)
        // `apply` runs after the network write, so local state may have moved
        // on since `read`. Folding those newer edits in is correct and
        // expected; what is never acceptable is dropping part of the merge.
        // Subsumption, not equality: merging `merged` into what was committed
        // must add nothing.
        if (selectedCodec.fingerprint(selectedCodec.merge(merged, committed)) !=
            selectedCodec.fingerprint(committed)
        ) {
            throw SyncKitError(
                SyncKitErrorCode.STATE,
                "apply() for dataset $datasetId committed a value that drops part of the merge. " +
                    "Re-merge the merged value with live local state inside the lock that guards " +
                    "local edits, then return what was stored.",
            )
        }
        return committed
    }

    /**
     * Replace this identity's own key with [replacementIdentity] in each of
     * [datasetIds], signed by both keys. Only an owner, admin, or writer can
     * rotate its own key. Its role, acceptance, Drive permission, and any
     * additional keys move to the replacement, and an owner's rotation leaves
     * the dataset's trust root unchanged. Results are per dataset, so one
     * failure does not stop the rest; retry the failed ones with the same pair.
     */
    suspend fun rotateLocalKey(
        replacementIdentity: SharingIdentity,
        datasetIds: List<String>,
    ): List<RotatedDatasetResult> = serialized {
        val currentIdentity = identity()
        datasetIds.map { datasetId ->
            try {
                val stored = readDatasetById(datasetId)
                val record = requiredRegistry(datasetId)
                verifyHead(stored, record)
                val current = sharedBackupParticipant(stored.envelope, currentIdentity.publicKey.keyId)
                if (current == null || current.role == SharingRole.VIEWER) {
                    throw SyncKitError(
                        SyncKitErrorCode.AUTHORIZATION,
                        "Only a current owner, admin, or writer can rotate its own key.",
                    )
                }
                val selectedCodec = codecFor(datasetId)
                val value = SharingCrypto.decryptSharedBackupEnvelopeV1(
                    stored.envelope,
                    selectedCodec,
                    currentIdentity,
                    VerifySharedBackupOptions(trustedOwnerKeyId = record.trustedOwnerKeyId),
                )
                val participants = participantInputs(stored.envelope).map {
                    if (it.publicKey.keyId == currentIdentity.publicKey.keyId) {
                        it.copy(publicKey = replacementIdentity.publicKey)
                    } else {
                        it
                    }
                }
                val next = SharingCrypto.createSharedBackupEnvelopeV1(
                    value = value,
                    codec = selectedCodec,
                    identity = replacementIdentity,
                    input = CreateSharedBackupEnvelopeInput(
                        appId = appId,
                        backupId = datasetId,
                        participants = participants,
                        previous = stored.envelope,
                        keyRotationPreviousIdentity = currentIdentity,
                    ),
                    options = cryptoOptions,
                )
                val updated = transport.writeDataset(stored, next)
                val permissions = record.participantPermissionIds?.mapKeys { (keyId, _) ->
                    if (keyId == currentIdentity.publicKey.keyId) replacementIdentity.publicKey.keyId else keyId
                }
                persistHead(updated, record.trustedOwnerKeyId, record.copy(participantPermissionIds = permissions))
                RotatedDatasetResult(datasetId, "rotated", updated.envelope.revisionId)
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                RotatedDatasetResult(datasetId, "failed", error = error)
            }
        }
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
    suspend fun setParticipantKeysPolicy(datasetId: String, enabled: Boolean): SharedDatasetResult<T> = serialized {
        val current = identity()
        rewriteParticipantKeys(datasetId, current, current, SharedBackupParticipantKeyChanges(policy = enabled))
    }

    /**
     * Apply participant-signed key additions ([ParticipantKeys.createAddition]).
     * Any writer may carry them, including on behalf of a viewer, who cannot
     * write; each addition proves itself.
     */
    suspend fun addParticipantKeys(
        datasetId: String,
        additions: List<SharedBackupAdditionalKeyV1>,
    ): SharedDatasetResult<T> = serialized {
        val current = identity()
        rewriteParticipantKeys(datasetId, current, current, SharedBackupParticipantKeyChanges(add = additions))
    }

    /**
     * Apply key removals: participant-signed ([ParticipantKeys.createRemoval]),
     * or [ParticipantKeyRemoval.ByAdministrator] when this identity is an owner
     * or admin. Remove a lost or compromised key from every dataset; until then
     * it still grants access.
     */
    suspend fun removeParticipantKeys(
        datasetId: String,
        removals: List<ParticipantKeyRemoval>,
    ): SharedDatasetResult<T> = serialized {
        val current = identity()
        rewriteParticipantKeys(datasetId, current, current, SharedBackupParticipantKeyChanges(remove = removals))
    }

    /**
     * Replace a participant's lost primary key with `rotation.to`, authorized by
     * one of its additional keys ([ParticipantKeys.createAuthorizedRotation]).
     *
     * To recover yourself, pass [recovery]: the replacement identity writes the
     * revision, and the recovery key signs the access change and reads the
     * current data. This works on a fresh device before the dataset is
     * registered — its first owner is pinned as the trust root, as in
     * [adoptDataset]. Omit [recovery] to carry someone else's rotation with this
     * controller's identity, which must be able to write the dataset.
     */
    suspend fun rotateWithAdditionalKey(
        datasetId: String,
        rotation: SharedBackupAuthorizedKeyRotationV1,
        recovery: ParticipantKeyRecovery? = null,
    ): SharedDatasetResult<T> = serialized {
        if (recovery != null && recovery.replacement.publicKey.keyId != rotation.to.keyId) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "The replacement identity does not match the rotation.",
            )
        }
        val author = recovery?.replacement ?: identity()
        rewriteParticipantKeys(
            datasetId = datasetId,
            author = author,
            reader = recovery?.key ?: author,
            changes = SharedBackupParticipantKeyChanges(rotation = rotation, accessAuthor = recovery?.key),
            allowUnregistered = recovery != null,
        )
    }

    /**
     * Unseal the recovery key [code] opens in this dataset. Reads the dataset
     * file directly, so it works on a fresh device before anything is adopted.
     */
    suspend fun openRecoveryKey(datasetId: String, code: String): OpenedRecoveryKey = serialized {
        val stored = readDatasetById(datasetId)
        val record = registry.get(datasetId) ?: initialOwnerRecord(stored)
        SharingCrypto.verifySharedBackupEnvelopeV1(
            stored.envelope,
            VerifySharedBackupOptions(trustedOwnerKeyId = record.trustedOwnerKeyId),
        )
        ParticipantKeys.openRecoveryKeyFromEnvelope(code, stored.envelope)
    }

    /** The dataset's participant-keys policy and current additional keys. */
    suspend fun getDatasetParticipantKeys(datasetId: String): DatasetParticipantKeys = serialized {
        val stored = readDatasetById(datasetId)
        verifyHead(stored, requiredRegistry(datasetId))
        DatasetParticipantKeys(
            enabled = sharedBackupParticipantKeysEnabled(stored.envelope),
            keys = sharedBackupAdditionalKeys(stored.envelope),
        )
    }

    /**
     * Whether [keyId] protects each dataset — present in its current revision.
     * A key only takes effect from a dataset's next write onward, and a viewer's
     * keys wait until a writer carries them, so "set up" and "protected" differ;
     * report this rather than assuming it.
     */
    suspend fun participantKeyCoverage(keyId: String, datasetIds: List<String>): List<ParticipantKeyCoverage> =
        serialized {
            datasetIds.map { datasetId ->
                try {
                    val stored = readDatasetById(datasetId)
                    verifyHead(stored, requiredRegistry(datasetId))
                    ParticipantKeyCoverage(
                        datasetId = datasetId,
                        policyEnabled = sharedBackupParticipantKeysEnabled(stored.envelope),
                        protected = sharedBackupAdditionalKeys(stored.envelope).any { it.keyId == keyId },
                    )
                } catch (error: CancellationException) {
                    throw error
                } catch (error: Exception) {
                    ParticipantKeyCoverage(datasetId, policyEnabled = false, protected = false, error = error)
                }
            }
        }

    /**
     * Carry participants' own key operations from [sourceDatasetId] into each
     * of [datasetIds] this identity can write — additions, signed removals, and
     * recovery rotations, replayed in the order they happened.
     *
     * This is how a viewer's keys reach datasets the viewer cannot write. Use
     * the profile's control dataset as the source: its participants are writers
     * even where they only view the data, so a viewer applies its own operations
     * there, and any writer's or admin's app carries them onward — for example
     * on every sync. Every operation is signed by the participant it concerns,
     * so neither the carrier nor the source's other writers can forge one.
     *
     * Idempotent: operations already reflected in a dataset are skipped. A
     * dataset whose owner has not enabled participant keys is left alone. After
     * a rotation lands in the control dataset, the owner's `synchronizeMembers`
     * picks up the new key.
     */
    suspend fun replicateParticipantKeys(
        sourceDatasetId: String,
        datasetIds: List<String>,
    ): List<ParticipantKeyReplication> = serialized {
        val current = identity()
        val source = readDatasetById(sourceDatasetId)
        verifyHead(source, requiredRegistry(sourceDatasetId))
        val operations = participantKeyOperations(source.envelope)
        datasetIds.filter { it != sourceDatasetId }.map { datasetId ->
            var applied = ReplicatedParticipantKeys()
            try {
                val stored = readDatasetById(datasetId)
                verifyHead(stored, requiredRegistry(datasetId))
                if (!sharedBackupParticipantKeysEnabled(stored.envelope)) {
                    return@map ParticipantKeyReplication(datasetId, "policy-disabled", applied)
                }
                val batches = planParticipantKeyReplication(stored.envelope, operations)
                for (changes in batches) {
                    rewriteParticipantKeys(datasetId, current, current, changes)
                    applied = ReplicatedParticipantKeys(
                        additions = applied.additions + changes.add.size,
                        removals = applied.removals + changes.remove.size,
                        rotations = applied.rotations + if (changes.rotation != null) 1 else 0,
                    )
                }
                ParticipantKeyReplication(datasetId, if (batches.isEmpty()) "unchanged" else "updated", applied)
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                ParticipantKeyReplication(datasetId, "failed", applied, error)
            }
        }
    }

    private sealed interface ParticipantKeyOperation {
        data class Add(val key: SharedBackupAdditionalKeyV1) : ParticipantKeyOperation
        data class Remove(val removal: SharedBackupKeyRemovalV1) : ParticipantKeyOperation
        data class Rotate(val rotation: SharedBackupAuthorizedKeyRotationV1) : ParticipantKeyOperation
    }

    /**
     * Participants' own key operations in a dataset's history, in order: each
     * key as it was first added (so its signatures verify anywhere), every
     * signed removal, and every recovery rotation. Owner or admin removals carry
     * no participant signature and are not portable.
     */
    private fun participantKeyOperations(envelope: SharedBackupEnvelopeV1): List<ParticipantKeyOperation> {
        val operations = mutableListOf<ParticipantKeyOperation>()
        var previousKeyIds = emptySet<String>()
        for (entry in envelope.accessControl) {
            entry.removedAdditionalKeys.orEmpty().forEach { operations += ParticipantKeyOperation.Remove(it) }
            entry.additionalKeys.orEmpty()
                .filter { it.keyId !in previousKeyIds }
                .forEach { operations += ParticipantKeyOperation.Add(it) }
            val rotation = entry.keyRotation
            val authorizedByKeyId = rotation?.authorizedByKeyId
            val authorization = rotation?.authorization
            if (rotation != null && authorizedByKeyId != null && authorization != null) {
                entry.participants.find { it.keyId == rotation.toKeyId }?.let { to ->
                    operations += ParticipantKeyOperation.Rotate(
                        SharedBackupAuthorizedKeyRotationV1(
                            fromKeyId = rotation.fromKeyId,
                            to = SharingPublicKeyV1(
                                keyId = to.keyId,
                                encryptionAlgorithm = to.encryptionAlgorithm,
                                encryptionPublicKey = to.encryptionPublicKey,
                                signatureAlgorithm = to.signatureAlgorithm,
                                signingPublicKey = to.signingPublicKey,
                            ),
                            newKeyProof = rotation.newKeyProof,
                            authorizedByKeyId = authorizedByKeyId,
                            authorization = authorization,
                        ),
                    )
                }
            }
            previousKeyIds = entry.additionalKeys.orEmpty().map { it.keyId }.toSet()
        }
        return operations
    }

    /**
     * The writes that bring [target] up to date with [operations], skipping any
     * already reflected there or not applicable to it. Additions and removals
     * batch together; each rotation is its own write, in order, because later
     * operations may be signed by the key it introduces.
     */
    private fun planParticipantKeyReplication(
        target: SharedBackupEnvelopeV1,
        operations: List<ParticipantKeyOperation>,
    ): List<SharedBackupParticipantKeyChanges> {
        val participants = sharedBackupParticipants(target).map { it.keyId }.toMutableSet()
        val keys = sharedBackupAdditionalKeys(target).associateBy { it.keyId }.toMutableMap()
        val revoked = mutableSetOf<String>()
        var previous = emptyList<SharedBackupAdditionalKeyV1>()
        for (entry in target.accessControl) {
            val currentIds = entry.additionalKeys.orEmpty().map { it.keyId }.toSet()
            previous.filter { it.keyId !in currentIds }.forEach { revoked += ParticipantKeys.canonicalSignature(it.addition) }
            previous = entry.additionalKeys.orEmpty()
        }
        val batches = mutableListOf<SharedBackupParticipantKeyChanges>()
        val additions = mutableListOf<SharedBackupAdditionalKeyV1>()
        val removals = mutableListOf<ParticipantKeyRemoval>()
        fun flush() {
            if (additions.isNotEmpty() || removals.isNotEmpty()) {
                batches += SharedBackupParticipantKeyChanges(add = additions.toList(), remove = removals.toList())
            }
            additions.clear()
            removals.clear()
        }
        for (operation in operations) {
            when (operation) {
                is ParticipantKeyOperation.Add -> {
                    val key = operation.key
                    if (key.principalKeyId in participants && key.keyId !in participants &&
                        key.keyId !in keys && ParticipantKeys.canonicalSignature(key.addition) !in revoked
                    ) {
                        additions += key
                        keys[key.keyId] = key
                    }
                }
                is ParticipantKeyOperation.Remove -> {
                    val key = keys[operation.removal.keyId] ?: continue
                    // Added and removed within one batch: the net effect is nothing.
                    if (!additions.removeAll { it.keyId == key.keyId }) {
                        removals += ParticipantKeyRemoval.Signed(operation.removal)
                    }
                    keys.remove(key.keyId)
                    revoked += ParticipantKeys.canonicalSignature(key.addition)
                }
                is ParticipantKeyOperation.Rotate -> {
                    val rotation = operation.rotation
                    if (rotation.fromKeyId in participants && rotation.to.keyId !in participants &&
                        rotation.to.keyId !in keys &&
                        keys[rotation.authorizedByKeyId]?.principalKeyId == rotation.fromKeyId
                    ) {
                        flush()
                        batches += SharedBackupParticipantKeyChanges(rotation = rotation)
                        participants -= rotation.fromKeyId
                        participants += rotation.to.keyId
                        for ((keyId, key) in keys.toMap()) {
                            if (key.principalKeyId == rotation.fromKeyId) {
                                keys[keyId] = key.copy(principalKeyId = rotation.to.keyId)
                            }
                        }
                    }
                }
            }
        }
        flush()
        return batches
    }

    private suspend fun rewriteParticipantKeys(
        datasetId: String,
        author: SharingIdentity,
        reader: SharingIdentity,
        changes: SharedBackupParticipantKeyChanges,
        allowUnregistered: Boolean = false,
    ): SharedDatasetResult<T> {
        val stored = readDatasetById(datasetId)
        val registered = registry.get(datasetId)
        if (registered == null && !allowUnregistered) requiredRegistry(datasetId)
        val record = registered ?: initialOwnerRecord(stored)
        if (registered != null) {
            verifyHead(stored, registered)
        } else {
            SharingCrypto.verifySharedBackupEnvelopeV1(
                stored.envelope,
                VerifySharedBackupOptions(trustedOwnerKeyId = record.trustedOwnerKeyId),
            )
        }
        val selectedCodec = codecFor(datasetId)
        val value = SharingCrypto.decryptSharedBackupEnvelopeV1(
            stored.envelope,
            selectedCodec,
            reader,
            VerifySharedBackupOptions(trustedOwnerKeyId = record.trustedOwnerKeyId),
        )
        val next = SharingCrypto.createSharedBackupEnvelopeV1(
            value = value,
            codec = selectedCodec,
            identity = author,
            input = CreateSharedBackupEnvelopeInput(
                appId = appId,
                backupId = datasetId,
                participants = participantInputs(stored.envelope),
                previous = stored.envelope,
                participantKeys = changes,
            ),
            options = cryptoOptions,
        )
        val updated = transport.writeDataset(stored, next)
        // A rotation keeps a participant's Drive permission under its new key.
        val fromKeyId = changes.rotation?.fromKeyId
        val toKeyId = changes.rotation?.to?.keyId
        val permissions = record.participantPermissionIds?.mapKeys { (keyId, _) ->
            if (keyId == fromKeyId && toKeyId != null) toKeyId else keyId
        }
        persistHead(updated, record.trustedOwnerKeyId, record.copy(participantPermissionIds = permissions))
        return result(updated, value, "updated")
    }

    suspend fun inviteParticipant(input: InviteParticipantInput): SharingInvitationResult = serialized {
        val currentIdentity = identity()
        val trustedOwnerKeyIds = mutableSetOf<String>()
        for (grant in input.requestedGrants) {
            val stored = readDatasetById(grant.datasetId)
            val record = requiredRegistry(grant.datasetId)
            verifyStored(stored, record)
            val actor = sharedBackupParticipant(stored.envelope, currentIdentity.publicKey.keyId)
            if (actor == null || !canAdministerSharedBackup(actor.role)) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "This identity cannot invite participants to ${grant.datasetId}.",
                )
            }
            trustedOwnerKeyIds += record.trustedOwnerKeyId
        }
        if (trustedOwnerKeyIds.size != 1) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "One invitation cannot combine datasets with different owner trust roots.",
            )
        }
        val trustedOwnerKeyId = trustedOwnerKeyIds.first()
        val storage = transport.ensureStorage()
        val appDisplayName = input.appDisplayName?.trim()?.takeIf { it.isNotEmpty() } ?: appId
        val emailMessage = input.emailMessage ?: when {
            input.joinLandingUrl != null -> formatSharingInviteEmailMessage(
                joinUrl = appendSharingJoinParams(
                    input.joinLandingUrl,
                    SharingJoinParams(appFolderId = storage.appFolderId),
                ),
                appDisplayName = appDisplayName,
            )
            input.joinUrl != null -> formatSharingInviteEmailMessage(
                joinUrl = input.joinUrl,
                appDisplayName = appDisplayName,
            )
            else -> null
        }
        val access = transport.grantExchangeAccess(
            emailAddress = input.emailAddress,
            sendNotificationEmail = input.sendNotificationEmail,
            emailMessage = emailMessage,
        )
        val invitation = SharingCrypto.createSharingInvitationV1(
            identity = currentIdentity,
            input = CreateSharingInvitationInput(
                appId = appId,
                appFolderId = access.appFolderId,
                recipientDrivePermissionId = access.drivePermissionId,
                requestedGrants = input.requestedGrants,
                trustedOwnerKeyId = trustedOwnerKeyId,
                expiresAt = input.expiresAt,
            ),
            options = cryptoOptions,
        )
        SharingInvitationResult(
            invitation = invitation,
            invitationFileId = transport.createInvitation(invitation),
            drivePermissionId = access.drivePermissionId,
        )
    }

    suspend fun listExchanges(
        exchangeId: String? = null,
        kind: String? = null,
    ): List<SharedExchangeFile> = transport.listExchanges(exchangeId, kind)

    suspend fun submitKeyResponse(
        invitationFileId: String,
    ): Pair<String, String> = serialized {
        val invitation = SharingCrypto.verifySharingInvitationV1(
            transport.readInvitation(invitationFileId),
            cryptoOptions,
        )
        val storage = transport.ensureStorage()
        if (invitation.appId != appId || invitation.appFolderId != storage.appFolderId) {
            throw SyncKitError(
                SyncKitErrorCode.COMPATIBILITY,
                "The invitation belongs to another app storage hierarchy.",
            )
        }
        val currentIdentity = identity()
        val accountBinding = createAccountBinding?.invoke(
            AccountBindingContext(
                appId = appId,
                exchangeId = invitation.exchangeId,
                sharingKeyId = currentIdentity.publicKey.keyId,
            ),
        )
        val response = SharingCrypto.createSharingPublicKeyResponseV1(
            identity = currentIdentity,
            appId = appId,
            exchangeId = invitation.exchangeId,
            options = cryptoOptions,
            accountBinding = accountBinding,
        )
        val datasets = transport.listDatasets()
        for (grant in invitation.requestedGrants) {
            val existing = registry.get(grant.datasetId)
            if (existing != null && existing.trustedOwnerKeyId != invitation.trustedOwnerKeyId) {
                throw SyncKitError(
                    SyncKitErrorCode.CONFLICT,
                    "Dataset ${grant.datasetId} is already pinned to another owner key.",
                )
            }
        }
        for (grant in invitation.requestedGrants) {
            val file = datasets.find { it.datasetId == grant.datasetId }
            val existing = registry.get(grant.datasetId)
            registry.set(
                existing?.copy(fileId = file?.fileId ?: existing.fileId)
                    ?: SharedDatasetRegistryRecord(
                        datasetId = grant.datasetId,
                        fileId = file?.fileId,
                        trustedOwnerKeyId = invitation.trustedOwnerKeyId,
                    ),
            )
        }
        transport.createKeyResponse(response) to invitation.exchangeId
    }

    suspend fun acceptKeyResponse(
        invitation: SharingInvitationV1,
        responseFileId: String,
        recipientEmailAddress: String,
    ): List<AcceptedDatasetResult> = serialized {
        requireConfiguredAccountBindingVerifier()
        val currentIdentity = identity()
        val responseFile = transport.readKeyResponse(
            responseFileId,
            invitation.recipientDrivePermissionId,
        )
        val binding = responseFile.response.accountBinding
        if (requireAccountBinding && binding == null) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "The key response has no required Google/passkey account binding.",
            )
        }
        val verifiedAccount = if (binding != null && verifyAccountBinding != null) {
            verifyAccountBinding.invoke(
                binding,
                VerifiedAccountBindingContext(
                    appId = appId,
                    exchangeId = invitation.exchangeId,
                    sharingKeyId = responseFile.response.keyId,
                    credentialId = binding.passkey.credentialId,
                ),
            )
        } else {
            null
        }
        val accepted = SharingCrypto.acceptSharingPublicKeyResponseV1(
            invitation = invitation,
            response = responseFile.response,
            acceptedByKeyId = currentIdentity.publicKey.keyId,
            drivePermissionId = responseFile.ownerPermissionId,
            options = cryptoOptions,
            googleSubject = verifiedAccount?.subject,
        )
        val results = applyAcceptedGrants(
            accepted,
            invitation.owner.keyId,
            currentIdentity,
            recipientEmailAddress,
        )
        // The response goes only once every grant has landed. Deleting it first
        // would leave a failed grant with nothing to retry from.
        if (verifiedAccount != null && results.all { it.status == "accepted" }) {
            transport.deleteExchange(responseFileId)
        }
        results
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
    private suspend fun applyAcceptedGrants(
        accepted: List<AcceptedSharingGrantV1>,
        issuerKeyId: String,
        currentIdentity: SharingIdentity,
        recipientEmailAddress: String,
    ): List<AcceptedDatasetResult> =
        accepted.map { grant ->
            try {
                val stored = readDatasetById(grant.datasetId)
                val record = registry.get(grant.datasetId) ?: initialOwnerRecord(stored)
                verifyHead(stored, record)
                val issuer = sharedBackupParticipant(stored.envelope, issuerKeyId)
                if (issuer == null || !canAdministerSharedBackup(issuer.role)) {
                    throw SyncKitError(
                        SyncKitErrorCode.AUTHORIZATION,
                        "This invitation to ${grant.datasetId} was not made by a current owner or admin. Send a new one.",
                    )
                }
                val upserted = upsertDatasetParticipant(
                    datasetId = grant.datasetId,
                    participant = grant.participant,
                    emailAddress = recipientEmailAddress,
                    currentIdentity = currentIdentity,
                    stored = stored,
                    record = record,
                )
                AcceptedDatasetResult(
                    datasetId = grant.datasetId,
                    fileId = upserted.updated.fileId,
                    revisionId = upserted.updated.envelope.revisionId,
                    permissionId = upserted.permissionId,
                    status = "accepted",
                )
            } catch (error: Throwable) {
                AcceptedDatasetResult(
                    datasetId = grant.datasetId,
                    status = "failed",
                    error = error,
                )
            }
        }

    /**
     * Owner side of the link-carried exchange. Per-email shares each granted
     * dataset file (so it lands in the recipient's Picker) and returns the signed
     * invitation + file list to embed in the join link. Writes no Drive
     * `exchanges/` invitation file.
     */
    suspend fun inviteParticipantForLink(
        emailAddress: String,
        requestedGrants: List<SharingDatasetGrantV1>,
        expiresAt: String? = null,
    ): SharingLinkInvite = serialized {
        val currentIdentity = identity()
        val trustedOwnerKeyIds = mutableSetOf<String>()
        val files = mutableListOf<SharingDatasetFileV1>()
        for (grant in requestedGrants) {
            val stored = readDatasetById(grant.datasetId)
            val record = requiredRegistry(grant.datasetId)
            verifyStored(stored, record)
            val actor = sharedBackupParticipant(stored.envelope, currentIdentity.publicKey.keyId)
            if (actor == null || !canAdministerSharedBackup(actor.role)) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "This identity cannot invite participants to ${grant.datasetId}.",
                )
            }
            trustedOwnerKeyIds += record.trustedOwnerKeyId
            transport.setDatasetPermission(
                fileId = stored.fileId,
                emailAddress = emailAddress,
                role = SharingRole.VIEWER,
                hasInheritedReadAccess = false,
            )
            files += SharingDatasetFileV1(grant.datasetId, stored.fileId, grant.role)
        }
        if (trustedOwnerKeyIds.size != 1) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "One invitation cannot combine datasets with different owner trust roots.",
            )
        }
        val storage = transport.ensureStorage()
        val invitation = SharingCrypto.createSharingInvitationV1(
            identity = currentIdentity,
            input = CreateSharingInvitationInput(
                appId = appId,
                appFolderId = storage.appFolderId,
                recipientDrivePermissionId = createSharingLinkPermissionIdV1(files),
                requestedGrants = requestedGrants,
                trustedOwnerKeyId = trustedOwnerKeyIds.first(),
                expiresAt = expiresAt,
            ),
            options = cryptoOptions,
        )
        SharingLinkInvite(invitation, files)
    }

    /**
     * Recipient side. Verifies the invitation carried in the join link, registers
     * the granted datasets with their file ids (so later reads/writes resolve
     * without listing the owner's folder), and returns a signed key response to
     * send back to the owner. Reads/writes no Drive `exchanges/` file.
     */
    suspend fun submitKeyResponseFromInvitation(
        invitation: SharingInvitationV1,
        datasetFiles: List<SharingDatasetFileV1>,
    ): SharingPublicKeyResponseV1 = serialized {
        val verified = SharingCrypto.verifySharingInvitationV1(invitation, cryptoOptions)
        if (verified.appId != appId) {
            throw SyncKitError(
                SyncKitErrorCode.COMPATIBILITY,
                "The invitation belongs to another app.",
            )
        }
        val verifiedFiles = verifySharingLinkDatasetFilesV1(verified, datasetFiles)
        val currentIdentity = identity()
        val accountBinding = createAccountBinding?.invoke(
            AccountBindingContext(
                appId = appId,
                exchangeId = verified.exchangeId,
                sharingKeyId = currentIdentity.publicKey.keyId,
            ),
        )
        val response = SharingCrypto.createSharingPublicKeyResponseV1(
            identity = currentIdentity,
            appId = appId,
            exchangeId = verified.exchangeId,
            options = cryptoOptions,
            accountBinding = accountBinding,
        )
        val fileById = verifiedFiles.associate { it.datasetId to it.fileId }
        for (grant in verified.requestedGrants) {
            val existing = registry.get(grant.datasetId)
            if (existing != null && existing.trustedOwnerKeyId != verified.trustedOwnerKeyId) {
                throw SyncKitError(
                    SyncKitErrorCode.CONFLICT,
                    "Dataset ${grant.datasetId} is already pinned to another owner key.",
                )
            }
            val fileId = fileById[grant.datasetId]
            registry.set(
                existing?.copy(fileId = fileId ?: existing.fileId)
                    ?: SharedDatasetRegistryRecord(
                        datasetId = grant.datasetId,
                        fileId = fileId,
                        trustedOwnerKeyId = verified.trustedOwnerKeyId,
                    ),
            )
        }
        response
    }

    /**
     * Owner side. Accepts a key response carried in a response link (no Drive
     * `exchanges/` read), adds the recipient to each granted dataset, and
     * per-email shares the dataset files. The invitation must be supplied by the
     * caller (persisted at invite time, keyed by exchange id).
     */
    suspend fun acceptKeyResponseFromPayload(
        invitation: SharingInvitationV1,
        response: SharingPublicKeyResponseV1,
        recipientEmailAddress: String,
    ): List<AcceptedDatasetResult> = serialized {
        requireConfiguredAccountBindingVerifier()
        val currentIdentity = identity()
        val binding = response.accountBinding
        if (requireAccountBinding && binding == null) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "The key response has no required account binding.",
            )
        }
        val verifiedAccount = if (binding != null && verifyAccountBinding != null) {
            verifyAccountBinding.invoke(
                binding,
                VerifiedAccountBindingContext(
                    appId = appId,
                    exchangeId = invitation.exchangeId,
                    sharingKeyId = response.keyId,
                    credentialId = binding.passkey.credentialId,
                ),
            )
        } else {
            null
        }
        val accepted = SharingCrypto.acceptSharingPublicKeyResponseV1(
            invitation = invitation,
            response = response,
            acceptedByKeyId = currentIdentity.publicKey.keyId,
            drivePermissionId = invitation.recipientDrivePermissionId,
            options = cryptoOptions,
            googleSubject = verifiedAccount?.subject,
        )
        applyAcceptedGrants(accepted, invitation.owner.keyId, currentIdentity, recipientEmailAddress)
    }

    private fun requireConfiguredAccountBindingVerifier() {
        if (requireAccountBinding && verifyAccountBinding == null) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "Account binding is required but no verifier is configured.",
            )
        }
    }

    suspend fun prepareOwnershipTransfer(
        datasetIds: List<String>,
        toKeyId: String,
        recipientEmailAddress: String,
        previousOwnerRole: SharingRole = SharingRole.ADMIN,
        expiresAt: String? = null,
    ): SharedBackupOwnershipTransferV1 = serialized {
        requireNonEmpty(toKeyId, "toKeyId")
        requireNonEmpty(recipientEmailAddress, "recipientEmailAddress")
        if (previousOwnerRole != SharingRole.ADMIN && previousOwnerRole != SharingRole.WRITER) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "The previous owner must become an admin or writer.",
            )
        }
        val normalizedIds = uniqueDatasetIds(datasetIds)
        val currentIdentity = identity()
        val storage = transport.ensureStorage()
        val prepared = normalizedIds.map { datasetId ->
            val stored = readDatasetById(datasetId)
            val record = requiredRegistry(datasetId)
            verifyHead(stored, record)
            val owner = sharedBackupParticipant(stored.envelope, currentIdentity.publicKey.keyId)
            val recipient = sharedBackupParticipant(stored.envelope, toKeyId)
            if (owner?.role != SharingRole.OWNER) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "Only the current owner can transfer dataset $datasetId.",
                )
            }
            if (recipient?.accepted == null) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "The proposed owner is not fully enrolled in dataset $datasetId.",
                )
            }
            stored to record
        }
        val providerPermissionIds = mutableMapOf<String, String>()
        prepared.forEach { (stored, record) ->
            val existing = findDirectDatasetPermission(
                stored.fileId,
                record.participantPermissionIds?.get(toKeyId),
                recipientEmailAddress,
            )
            val permissionId = existing?.permissionId ?: transport.setDatasetPermission(
                fileId = stored.fileId,
                emailAddress = recipientEmailAddress,
                role = SharingRole.ADMIN,
            ).permissionId
                ?: throw SyncKitError(
                    SyncKitErrorCode.STATE,
                    "Dataset ${stored.datasetId} has no direct recipient permission to transfer.",
                )
            registry.set(
                record.copy(
                    participantPermissionIds = record.participantPermissionIds.orEmpty() +
                        (toKeyId to permissionId),
                ),
            )
            providerPermissionIds[stored.datasetId] = permissionId
        }
        val providerObjects = listOf(
            SharedBackupOwnershipTransferProviderObjectV1(
                kind = "app-folder",
                fileId = storage.appFolderId,
                providerPermissionId = "",
            ),
            SharedBackupOwnershipTransferProviderObjectV1(
                kind = "exchanges-folder",
                fileId = storage.exchangesFolderId,
                providerPermissionId = "",
            ),
        ).map { providerObject ->
            val existing = findDirectDatasetPermission(
                providerObject.fileId,
                null,
                recipientEmailAddress,
            )
            val permissionId = existing?.permissionId ?: transport.setDatasetPermission(
                fileId = providerObject.fileId,
                emailAddress = recipientEmailAddress,
                role = SharingRole.ADMIN,
            ).permissionId
                ?: throw SyncKitError(
                    SyncKitErrorCode.STATE,
                    "The ${providerObject.kind} has no direct recipient permission to transfer.",
                )
            providerObject.copy(providerPermissionId = permissionId)
        }
        val proposal = SharingCrypto.createSharedBackupOwnershipTransferProposalV1(
            prepared.map { it.first.envelope },
            currentIdentity,
            SharedBackupOwnershipTransferInput(
                toKeyId = toKeyId,
                previousOwnerRole = previousOwnerRole,
                providerPermissionIds = providerPermissionIds,
                providerObjects = providerObjects,
                expiresAt = expiresAt,
            ),
            cryptoOptions,
        )
        proposal.providerObjects.forEach { providerObject ->
            transport.requestOwnershipTransfer(
                providerObject.fileId,
                providerObject.providerPermissionId,
            )
        }
        prepared.forEach { (stored, _) ->
            transport.requestOwnershipTransfer(
                stored.fileId,
                providerPermissionIds.getValue(stored.datasetId),
            )
        }
        proposal
    }

    suspend fun acceptOwnershipTransferProposal(
        proposal: SharedBackupOwnershipTransferV1,
    ): SharedBackupOwnershipTransferV1 = serialized {
        val parsed = SharingParsing.parseSharedBackupOwnershipTransferV1(proposal)
        val storage = transport.ensureStorage()
        if (
            parsed.providerObjects[0].fileId != storage.appFolderId ||
            parsed.providerObjects[1].fileId != storage.exchangesFolderId
        ) {
            throw SyncKitError(
                SyncKitErrorCode.COMPATIBILITY,
                "The ownership transfer references another sharing storage root.",
            )
        }
        val envelopes = parsed.datasets.map { dataset ->
            val stored = readDatasetById(dataset.datasetId)
            val record = requiredRegistry(dataset.datasetId)
            verifyHead(stored, record)
            when (transport.ownershipTransferState(stored.fileId, dataset.providerPermissionId)) {
                ProviderOwnershipTransferState.PENDING,
                ProviderOwnershipTransferState.OWNER -> Unit
                ProviderOwnershipTransferState.OTHER -> throw SyncKitError(
                    SyncKitErrorCode.STATE,
                    "Dataset ${dataset.datasetId} is not pending transfer to this identity.",
                )
            }
            stored.envelope
        }
        parsed.providerObjects.forEach { providerObject ->
            when (
                transport.ownershipTransferState(
                    providerObject.fileId,
                    providerObject.providerPermissionId,
                )
            ) {
                ProviderOwnershipTransferState.PENDING,
                ProviderOwnershipTransferState.OWNER -> Unit
                ProviderOwnershipTransferState.OTHER -> throw SyncKitError(
                    SyncKitErrorCode.STATE,
                    "The ${providerObject.kind} is not pending transfer to this identity.",
                )
            }
        }
        SharingCrypto.acceptSharedBackupOwnershipTransferV1(
            parsed,
            envelopes,
            identity(),
            cryptoOptions,
        )
    }

    suspend fun finalizeOwnershipTransfer(
        acceptedTransfer: SharedBackupOwnershipTransferV1,
    ): List<OwnershipTransferDatasetResult> = serialized {
        val transfer = SharingParsing.parseSharedBackupOwnershipTransferV1(
            acceptedTransfer,
            requireAccepted = true,
        )
        val storage = transport.ensureStorage()
        if (
            transfer.providerObjects[0].fileId != storage.appFolderId ||
            transfer.providerObjects[1].fileId != storage.exchangesFolderId
        ) {
            throw SyncKitError(
                SyncKitErrorCode.COMPATIBILITY,
                "The ownership transfer references another sharing storage root.",
            )
        }
        val currentIdentity = identity()
        if (currentIdentity.publicKey.keyId != transfer.toKeyId) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "Only the accepted new owner can finalize this ownership transfer.",
            )
        }
        val pending = mutableListOf<PendingOwnershipTransfer>()
        val results = mutableListOf<OwnershipTransferDatasetResult>()
        transfer.datasets.forEach { dataset ->
            try {
                val stored = readDatasetById(dataset.datasetId)
                val record = requiredRegistry(dataset.datasetId)
                verifyHead(stored, record)
                val completedTransfer = stored.envelope.accessControl.find {
                    it.ownershipTransfer?.transferId == transfer.transferId
                }?.ownershipTransfer
                if (
                    completedTransfer != null &&
                    sharedBackupParticipant(stored.envelope, transfer.toKeyId)?.role == SharingRole.OWNER
                ) {
                    results += OwnershipTransferDatasetResult(
                        dataset.datasetId,
                        "already-transferred",
                        stored.envelope.revisionId,
                    )
                    return@forEach
                }
                val recipient = sharedBackupParticipant(stored.envelope, transfer.toKeyId)
                    ?: throw SyncKitError(
                        SyncKitErrorCode.AUTHORIZATION,
                        "The proposed owner is not enrolled in dataset ${dataset.datasetId}.",
                    )
                val accepted = recipient.accepted ?: throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "The proposed owner is not enrolled in dataset ${dataset.datasetId}.",
                )
                val selectedCodec = codecFor(dataset.datasetId)
                val value = SharingCrypto.decryptSharedBackupEnvelopeV1(
                    stored.envelope,
                    selectedCodec,
                    currentIdentity,
                    VerifySharedBackupOptions(record.trustedOwnerKeyId),
                )
                val participants = participantInputs(stored.envelope).map { participant ->
                    participant.copy(
                        role = when (participant.publicKey.keyId) {
                            transfer.fromKeyId -> transfer.previousOwnerRole
                            transfer.toKeyId -> SharingRole.OWNER
                            else -> participant.role
                        },
                    )
                }
                val next = SharingCrypto.createSharedBackupEnvelopeV1(
                    value,
                    selectedCodec,
                    currentIdentity,
                    CreateSharedBackupEnvelopeInput(
                        appId = appId,
                        backupId = dataset.datasetId,
                        participants = participants,
                        previous = stored.envelope,
                        ownershipTransfer = transfer,
                    ),
                    cryptoOptions,
                )
                pending += PendingOwnershipTransfer(
                    stored,
                    record,
                    next,
                    dataset.providerPermissionId,
                )
            } catch (error: Throwable) {
                results += OwnershipTransferDatasetResult(
                    dataset.datasetId,
                    "failed",
                    error = error,
                )
            }
        }
        if (results.any { it.status == "failed" }) return@serialized results
        pending.forEach { item ->
            try {
                when (transport.ownershipTransferState(item.stored.fileId, item.permissionId)) {
                    ProviderOwnershipTransferState.PENDING ->
                        transport.acceptOwnershipTransfer(
                            item.stored.fileId,
                            item.permissionId,
                        )
                    ProviderOwnershipTransferState.OWNER -> Unit
                    ProviderOwnershipTransferState.OTHER -> throw SyncKitError(
                        SyncKitErrorCode.STATE,
                        "Dataset ${item.stored.datasetId} is not pending transfer to this identity.",
                    )
                }
                transport.setWritersCanShare(item.stored.fileId, true)
                val updated = transport.writeDataset(item.stored, item.next)
                persistHead(updated, item.record.trustedOwnerKeyId, item.record)
                results += OwnershipTransferDatasetResult(
                    item.stored.datasetId,
                    "transferred",
                    updated.envelope.revisionId,
                )
            } catch (error: Throwable) {
                results += OwnershipTransferDatasetResult(
                    item.stored.datasetId,
                    "failed",
                    error = error,
                )
            }
        }
        if (results.none { it.status == "failed" }) {
            transfer.providerObjects.forEach { providerObject ->
                when (
                    transport.ownershipTransferState(
                        providerObject.fileId,
                        providerObject.providerPermissionId,
                    )
                ) {
                    ProviderOwnershipTransferState.PENDING -> {
                        transport.acceptOwnershipTransfer(
                            providerObject.fileId,
                            providerObject.providerPermissionId,
                        )
                        transport.setWritersCanShare(providerObject.fileId, true)
                    }
                    ProviderOwnershipTransferState.OWNER ->
                        transport.setWritersCanShare(providerObject.fileId, true)
                    ProviderOwnershipTransferState.OTHER -> throw SyncKitError(
                        SyncKitErrorCode.STATE,
                        "The ${providerObject.kind} is not pending transfer to this identity.",
                    )
                }
            }
        }
        results.sortedWith { left, right ->
            com.keyneom.synckit.crypto.CanonicalJson.compareUtf16CodeUnits(
                left.datasetId,
                right.datasetId,
            )
        }
    }

    suspend fun reconcileDrivePermissions(
        datasetId: String,
        participantEmails: Map<String, String>,
    ): DrivePermissionReconciliationResult = serialized {
        val stored = readDatasetById(datasetId)
        val record = requiredRegistry(datasetId)
        verifyHead(stored, record)
        val currentIdentity = identity()
        val actor = sharedBackupParticipant(stored.envelope, currentIdentity.publicKey.keyId)
        if (actor == null || !canAdministerSharedBackup(actor.role)) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "Only a current owner or admin can reconcile Drive permissions.",
            )
        }
        val livePermissions = transport.listDatasetPermissions(stored.fileId)
        val directPermissions = livePermissions.filter { !it.inherited }
        val actions = mutableListOf<DrivePermissionReconciliationAction>()
        val expectedPermissionIds = mutableSetOf<String>()
        var participantPermissionIds = record.participantPermissionIds.orEmpty().toMutableMap()
        val participants = sharedBackupParticipants(stored.envelope)
            .filter { it.role != SharingRole.OWNER }
        for (participant in participants) {
            val emailAddress = participantEmails[participant.keyId]?.trim().orEmpty()
            val expectedRole = if (participant.role == SharingRole.VIEWER) "reader" else "writer"
            val permissionId = participantPermissionIds[participant.keyId]
            val live = when {
                permissionId != null -> directPermissions.find { it.permissionId == permissionId }
                emailAddress.isNotEmpty() -> directPermissions.find {
                    it.emailAddress?.lowercase() == emailAddress.lowercase()
                }
                else -> null
            }
            if (
                participant.role == SharingRole.VIEWER &&
                permissionId == null &&
                emailAddress.isEmpty() &&
                livePermissions.any { it.inherited && it.role == "reader" }
            ) {
                actions += DrivePermissionReconciliationAction.Unchanged(participant.keyId)
                continue
            }
            if (emailAddress.isEmpty()) {
                if (live?.role == expectedRole) {
                    expectedPermissionIds += live.permissionId
                    actions += DrivePermissionReconciliationAction.Unchanged(participant.keyId)
                } else {
                    actions += DrivePermissionReconciliationAction.Skipped(
                        participant.keyId,
                        "No email address was provided for reconciliation.",
                    )
                    if (live != null) {
                        expectedPermissionIds += live.permissionId
                    }
                }
                continue
            }
            if (live?.role == expectedRole) {
                expectedPermissionIds += live.permissionId
                if (permissionId != live.permissionId) {
                    participantPermissionIds[participant.keyId] = live.permissionId
                }
                actions += DrivePermissionReconciliationAction.Unchanged(participant.keyId)
                continue
            }
            val permission = transport.setDatasetPermission(
                fileId = stored.fileId,
                emailAddress = emailAddress,
                role = participant.role,
                existingDirectPermissionId = live?.permissionId,
                hasInheritedReadAccess = participant.role == SharingRole.VIEWER,
            )
            val grantedPermissionId = permission.permissionId
            if (grantedPermissionId == null) {
                actions += DrivePermissionReconciliationAction.Unchanged(participant.keyId)
                continue
            }
            expectedPermissionIds += grantedPermissionId
            participantPermissionIds[participant.keyId] = grantedPermissionId
            actions += DrivePermissionReconciliationAction.GrantedOrUpdated(
                kind = if (live != null) "updated" else "granted",
                keyId = participant.keyId,
                permissionId = grantedPermissionId,
                role = permission.role,
            )
        }
        if (participantPermissionIds != record.participantPermissionIds.orEmpty()) {
            registry.set(record.copy(participantPermissionIds = participantPermissionIds))
        }
        val removedPermissionIds = mutableSetOf<String>()
        for (permission in directPermissions) {
            val tracked = participantPermissionIds.values.contains(permission.permissionId)
            if (tracked && permission.permissionId !in expectedPermissionIds) {
                transport.removeDatasetPermission(stored.fileId, permission.permissionId)
                removedPermissionIds += permission.permissionId
                actions += DrivePermissionReconciliationAction.Removed(permission.permissionId)
            }
        }
        if (removedPermissionIds.isNotEmpty()) {
            participantPermissionIds = participantPermissionIds.filterValues {
                it !in removedPermissionIds
            }.toMutableMap()
            registry.set(record.copy(participantPermissionIds = participantPermissionIds))
        }
        DrivePermissionReconciliationResult(datasetId, actions)
    }

    /**
     * Changes one accepted participant's encrypted role and keeps its direct
     * Drive file permission aligned with that role.
     */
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
    suspend fun addDatasetParticipant(
        datasetId: String,
        publicKey: SharingPublicKeyV1,
        role: SharingRole,
        emailAddress: String,
    ): SharedDatasetResult<T> = serialized {
        requireNonEmpty(datasetId, "datasetId")
        requireNonEmpty(publicKey.keyId, "participant keyId")
        requireNonEmpty(emailAddress, "emailAddress")
        if (role == SharingRole.OWNER) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "Owner transfer is not supported by sharing v1.",
            )
        }
        val stored = readDatasetById(datasetId)
        val record = requiredRegistry(datasetId)
        verifyHead(stored, record)
        val currentIdentity = identity()
        val actor = sharedBackupParticipant(stored.envelope, currentIdentity.publicKey.keyId)
        if (actor == null || !canAdministerSharedBackup(actor.role)) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "Only a current owner or admin can grant dataset access.",
            )
        }
        val upserted = upsertDatasetParticipant(
            datasetId = datasetId,
            participant = SharedBackupParticipantInput(publicKey = publicKey, role = role),
            emailAddress = emailAddress,
            currentIdentity = currentIdentity,
            stored = stored,
            record = record,
        )
        result(upserted.updated, upserted.value, "updated")
    }

    suspend fun setDatasetRole(
        datasetId: String,
        keyId: String,
        role: SharingRole,
        emailAddress: String,
    ): SharedDatasetResult<T> = serialized {
        requireNonEmpty(datasetId, "datasetId")
        requireNonEmpty(keyId, "keyId")
        requireNonEmpty(emailAddress, "emailAddress")
        if (role == SharingRole.OWNER) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "Owner transfer is not supported by sharing v1.",
            )
        }
        val stored = readDatasetById(datasetId)
        val record = requiredRegistry(datasetId)
        verifyHead(stored, record)
        val currentIdentity = identity()
        val selectedCodec = codecFor(datasetId)
        val actor = sharedBackupParticipant(stored.envelope, currentIdentity.publicKey.keyId)
        if (actor == null || !canAdministerSharedBackup(actor.role)) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "Only a current owner or admin can change dataset access.",
            )
        }
        val value = SharingCrypto.decryptSharedBackupEnvelopeV1(
            stored.envelope,
            selectedCodec,
            currentIdentity,
            VerifySharedBackupOptions(trustedOwnerKeyId = record.trustedOwnerKeyId),
        )
        val participants = participantInputs(stored.envelope).map { participant ->
            if (participant.publicKey.keyId == keyId) participant.copy(role = role) else participant
        }
        if (participants.none { it.publicKey.keyId == keyId }) {
            throw SyncKitError(
                SyncKitErrorCode.NOT_FOUND,
                "Participant $keyId is not in this dataset.",
            )
        }
        val existingPermission = findDirectDatasetPermission(
            fileId = stored.fileId,
            permissionId = record.participantPermissionIds?.get(keyId),
            emailAddress = emailAddress,
        )
        val permission = transport.setDatasetPermission(
            fileId = stored.fileId,
            emailAddress = emailAddress,
            role = role,
            existingDirectPermissionId = existingPermission?.permissionId,
            hasInheritedReadAccess = role == SharingRole.VIEWER,
        )
        val participantPermissionIds = record.participantPermissionIds.orEmpty().toMutableMap()
        if (permission.permissionId != null) {
            participantPermissionIds[keyId] = permission.permissionId
        } else {
            participantPermissionIds.remove(keyId)
        }
        val next = SharingCrypto.createSharedBackupEnvelopeV1(
            value = value,
            codec = selectedCodec,
            identity = currentIdentity,
            input = CreateSharedBackupEnvelopeInput(
                appId = appId,
                backupId = datasetId,
                participants = participants,
                previous = stored.envelope,
            ),
            options = cryptoOptions,
        )
        val updated = transport.writeDataset(stored, next)
        persistHead(
            updated,
            record.trustedOwnerKeyId,
            record.copy(participantPermissionIds = participantPermissionIds),
        )
        result(updated, value, "updated")
    }

    /**
     * Removes a non-owner participant from new encrypted revisions and removes
     * the tracked direct Drive file permission for that participant.
     */
    suspend fun revokeDatasetKey(
        datasetId: String,
        keyId: String,
        emailAddress: String? = null,
    ): SharedDatasetResult<T> = serialized {
        requireNonEmpty(datasetId, "datasetId")
        requireNonEmpty(keyId, "keyId")
        val stored = readDatasetById(datasetId)
        val record = requiredRegistry(datasetId)
        verifyHead(stored, record)
        val currentIdentity = identity()
        val selectedCodec = codecFor(datasetId)
        val actor = sharedBackupParticipant(stored.envelope, currentIdentity.publicKey.keyId)
        if (actor == null || !canAdministerSharedBackup(actor.role)) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "Only a current owner or admin can change dataset access.",
            )
        }
        val participant = sharedBackupParticipant(stored.envelope, keyId)
        val value = SharingCrypto.decryptSharedBackupEnvelopeV1(
            stored.envelope,
            selectedCodec,
            currentIdentity,
            VerifySharedBackupOptions(trustedOwnerKeyId = record.trustedOwnerKeyId),
        )
        if (participant == null) {
            findDirectDatasetPermission(
                fileId = stored.fileId,
                permissionId = record.participantPermissionIds?.get(keyId),
                emailAddress = emailAddress,
            )?.let { permission ->
                transport.removeDatasetPermission(stored.fileId, permission.permissionId)
            }
            registry.set(
                record.copy(
                    participantPermissionIds = record.participantPermissionIds.orEmpty()
                        .filterKeys { it != keyId },
                ),
            )
            return@serialized result(stored, value, "unchanged")
        }
        if (participant.role == SharingRole.OWNER) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "Owner transfer or removal is not supported by sharing v1.",
            )
        }
        findDirectDatasetPermission(
            fileId = stored.fileId,
            permissionId = record.participantPermissionIds?.get(keyId),
            emailAddress = emailAddress,
        )?.let { permission ->
            transport.removeDatasetPermission(stored.fileId, permission.permissionId)
        }
        val participants = participantInputs(stored.envelope).filter {
            it.publicKey.keyId != keyId
        }
        val next = SharingCrypto.createSharedBackupEnvelopeV1(
            value = value,
            codec = selectedCodec,
            identity = currentIdentity,
            input = CreateSharedBackupEnvelopeInput(
                appId = appId,
                backupId = datasetId,
                participants = participants,
                previous = stored.envelope,
            ),
            options = cryptoOptions,
        )
        val updated = transport.writeDataset(stored, next)
        persistHead(
            updated,
            record.trustedOwnerKeyId,
            record.copy(
                participantPermissionIds = record.participantPermissionIds.orEmpty()
                    .filterKeys { it != keyId },
            ),
        )
        result(updated, value, "updated")
    }

    private suspend fun findDirectDatasetPermission(
        fileId: String,
        permissionId: String?,
        emailAddress: String?,
    ): SharedDatasetDrivePermission? {
        val directPermissions = transport.listDatasetPermissions(fileId).filter { !it.inherited }
        if (permissionId != null) {
            directPermissions.find { it.permissionId == permissionId }?.let { return it }
        }
        val normalizedEmail = emailAddress?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
            ?: return null
        return directPermissions.find {
            it.emailAddress?.lowercase() == normalizedEmail
        }
    }

    /**
     * Common participant upsert used by verified invitation acceptance and
     * direct grants to already-known keys. The signed envelope is created and
     * published before changing the provider ACL, preventing a failed crypto
     * or conditional-write step from leaving an untracked writer permission.
     */
    private suspend fun upsertDatasetParticipant(
        datasetId: String,
        participant: SharedBackupParticipantInput,
        emailAddress: String,
        currentIdentity: SharingIdentity,
        stored: VersionedSharedDataset,
        record: SharedDatasetRegistryRecord,
    ): ParticipantUpsertResult<T> {
        val selectedCodec = codecFor(datasetId)
        val value = SharingCrypto.decryptSharedBackupEnvelopeV1(
            stored.envelope,
            selectedCodec,
            currentIdentity,
            VerifySharedBackupOptions(trustedOwnerKeyId = record.trustedOwnerKeyId),
        )
        val participants = participantInputs(stored.envelope)
            .filter { it.publicKey.keyId != participant.publicKey.keyId } + participant
        val next = SharingCrypto.createSharedBackupEnvelopeV1(
            value = value,
            codec = selectedCodec,
            identity = currentIdentity,
            input = CreateSharedBackupEnvelopeInput(
                appId = appId,
                backupId = datasetId,
                participants = participants,
                previous = stored.envelope,
            ),
            options = cryptoOptions,
        )
        val updated = transport.writeDataset(stored, next)
        val existingPermission = findDirectDatasetPermission(
            fileId = stored.fileId,
            permissionId = record.participantPermissionIds?.get(participant.publicKey.keyId),
            emailAddress = emailAddress,
        )
        val permission = transport.setDatasetPermission(
            fileId = stored.fileId,
            emailAddress = emailAddress,
            role = participant.role,
            existingDirectPermissionId = existingPermission?.permissionId,
            hasInheritedReadAccess = participant.role == SharingRole.VIEWER,
        )
        val participantPermissionIds = record.participantPermissionIds.orEmpty().toMutableMap()
        if (permission.permissionId != null) {
            participantPermissionIds[participant.publicKey.keyId] = permission.permissionId
        } else {
            participantPermissionIds.remove(participant.publicKey.keyId)
        }
        persistHead(
            updated,
            record.trustedOwnerKeyId,
            record.copy(participantPermissionIds = participantPermissionIds),
        )
        return ParticipantUpsertResult(updated, value, permission.permissionId)
    }

    private suspend fun readDatasetById(datasetId: String): VersionedSharedDataset {
        requireNonEmpty(datasetId, "datasetId")
        val record = registry.get(datasetId)
        val fileId = record?.fileId
            ?: transport.listDatasets().find { it.datasetId == datasetId }?.fileId
            ?: throw SyncKitError(SyncKitErrorCode.NOT_FOUND, "Dataset $datasetId was not found.")
        return transport.readDataset(fileId)
    }

    private suspend fun requiredRegistry(datasetId: String): SharedDatasetRegistryRecord =
        registry.get(datasetId)
            ?: throw SyncKitError(
                SyncKitErrorCode.STATE,
                "Dataset $datasetId has no pinned owner key. Open it from a verified invitation first.",
            )

    /** Verifies the envelope and that its access history extends the pinned one. */
    private fun verifyStored(
        stored: VersionedSharedDataset,
        record: SharedDatasetRegistryRecord,
        acceptRewrittenAccessHistory: Boolean = false,
    ) {
        SharingCrypto.verifySharedBackupEnvelopeV1(
            stored.envelope,
            VerifySharedBackupOptions(trustedOwnerKeyId = record.trustedOwnerKeyId),
        )
        val pin = record.accessHistoryPin
        if (
            pin != null &&
            !acceptRewrittenAccessHistory &&
            !SharingCrypto.extendsAccessHistoryPin(stored.envelope, pin)
        ) {
            throw SyncKitError(
                SyncKitErrorCode.CONFLICT,
                "Dataset ${stored.datasetId} has an access history that drops changes this device already verified.",
            )
        }
    }

    private suspend fun verifyHead(
        stored: VersionedSharedDataset,
        record: SharedDatasetRegistryRecord,
        allowFork: Boolean = false,
    ): Boolean {
        // Before any fork handling: merging content must never merge access back in.
        verifyStored(stored, record)
        if (record.lastRevisionId == null) return false
        if (
            stored.envelope.revisionId != record.lastRevisionId &&
            record.seenRevisionIds?.contains(stored.envelope.revisionId) == true
        ) {
            throw SyncKitError(
                SyncKitErrorCode.CONFLICT,
                "Dataset ${stored.datasetId} rolled back to a previously verified revision.",
            )
        }
        if (
            stored.envelope.revisionId == record.lastRevisionId ||
            stored.envelope.parentRevisionId == record.lastRevisionId ||
            stored.envelope.revisionAncestors?.contains(record.lastRevisionId) == true
        ) {
            return false
        }
        if (allowFork) return true
        throw SyncKitError(
            SyncKitErrorCode.CONFLICT,
            "Dataset ${stored.datasetId} has a divergent signed head.",
        )
    }

    private fun initialOwnerRecord(stored: VersionedSharedDataset): SharedDatasetRegistryRecord {
        // Pin the first owner, as every other device does: the signed history then
        // proves each later key rotation or ownership transfer.
        val owner = stored.envelope.accessControl.firstOrNull()?.participants?.find { it.role == SharingRole.OWNER }
            ?: throw SyncKitError(SyncKitErrorCode.COMPATIBILITY, "The dataset has no owner.")
        return SharedDatasetRegistryRecord(
            datasetId = stored.datasetId,
            fileId = stored.fileId,
            trustedOwnerKeyId = owner.keyId,
        )
    }

    private suspend fun persistHead(
        stored: VersionedSharedDataset,
        trustedOwnerKeyId: String,
        previous: SharedDatasetRegistryRecord? = null,
    ): SharedDatasetRegistryRecord {
        val record = SharedDatasetRegistryRecord(
            datasetId = stored.datasetId,
            fileId = stored.fileId,
            trustedOwnerKeyId = trustedOwnerKeyId,
            lastRevisionId = stored.envelope.revisionId,
            seenRevisionIds = buildList {
                previous?.seenRevisionIds?.let { addAll(it) }
                previous?.lastRevisionId?.let { add(it) }
                add(stored.envelope.revisionId)
            }.distinct().takeLast(256),
            participantPermissionIds = previous?.participantPermissionIds,
            accessHistoryPin = SharingCrypto.accessHistoryPin(stored.envelope),
        )
        registry.set(record)
        return record
    }

    private fun result(
        stored: VersionedSharedDataset,
        value: T,
        outcome: String,
    ): SharedDatasetResult<T> = SharedDatasetResult(
        datasetId = stored.datasetId,
        fileId = stored.fileId,
        revisionId = stored.envelope.revisionId,
        value = value,
        outcome = outcome,
    )

    private suspend fun <R> serialized(block: suspend () -> R): R =
        mutex.withLock { block() }

    @Suppress("UNCHECKED_CAST")
    private fun codecFor(datasetId: String): SharedBackupControllerCodec<T> =
        (codecForDataset?.invoke(datasetId) ?: codec) as SharedBackupControllerCodec<T>

    private fun participantInputs(envelope: SharedBackupEnvelopeV1): List<SharedBackupParticipantInput> =
        sharedBackupParticipants(envelope).map { participant ->
            SharedBackupParticipantInput(
                publicKey = SharingPublicKeyV1(
                    keyId = participant.keyId,
                    encryptionAlgorithm = participant.encryptionAlgorithm,
                    encryptionPublicKey = participant.encryptionPublicKey,
                    signatureAlgorithm = participant.signatureAlgorithm,
                    signingPublicKey = participant.signingPublicKey,
                ),
                role = participant.role,
                accepted = participant.accepted,
            )
        }

    private fun requireNonEmpty(value: String, name: String) {
        if (value.isBlank()) throw IllegalArgumentException("$name must not be empty.")
    }

    private fun uniqueDatasetIds(input: List<String>): List<String> {
        if (input.isEmpty()) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "Ownership transfer requires at least one dataset.",
            )
        }
        input.forEach { requireNonEmpty(it, "datasetId") }
        val sorted = input.sortedWith { left, right ->
            com.keyneom.synckit.crypto.CanonicalJson.compareUtf16CodeUnits(left, right)
        }
        if (sorted.distinct().size != sorted.size) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "Ownership-transfer dataset IDs must be unique.",
            )
        }
        return sorted
    }
}

data class AccountBindingContext(
    val appId: String,
    val exchangeId: String,
    val sharingKeyId: String,
)

data class VerifiedAccountBindingContext(
    val appId: String,
    val exchangeId: String,
    val sharingKeyId: String,
    val credentialId: String,
)

data class VerifiedAccount(val subject: String)

data class ForkContext<T>(
    val datasetId: String,
    val lastVerifiedRevisionId: String,
    val remoteRevisionId: String,
    val localValue: T,
    val remoteValue: T,
)
