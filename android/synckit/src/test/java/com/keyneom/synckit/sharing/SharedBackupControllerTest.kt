package com.keyneom.synckit.sharing

import com.keyneom.synckit.core.SyncKitError
import com.keyneom.synckit.core.SyncKitErrorCode
import com.keyneom.synckit.sharing.checkpoint.SharedDatasetHead
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.yield
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SharedBackupControllerTest {
    @Test
    fun matchesFixedTypeScriptControlMergeAndUtf16OrderingVector() {
        val fixture = checkNotNull(javaClass.classLoader?.getResourceAsStream("sharing-v1/control-merge.json"))
            .bufferedReader().use { Json.parseToJsonElement(it.readText()).jsonObject }
        val codec = createSharingControlCodec()
        val merged = codec.merge(
            codec.parse(fixture["local"]!!),
            codec.parse(fixture["remote"]!!),
        )
        assertEquals(
            fixture["expectedEventIds"]!!.jsonArray.map { it.jsonPrimitive.content },
            merged.events.map { it.eventId },
        )
    }

    @Test
    fun normalizesSetLikeMigrationArraysBeforeSigning() = runBlocking {
        val fixture = checkNotNull(
            javaClass.classLoader?.getResourceAsStream("sharing-v1/control-signing-normalization.json"),
        ).bufferedReader().use { Json.parseToJsonElement(it.readText()).jsonObject }
        fun strings(name: String) = fixture.getValue(name).jsonArray.map { it.jsonPrimitive.content }
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val registry = MemorySharedBackupRegistry()
        val control = controlDataset(owner, transport, registry, "normalization")
        control.create()
        control.addMember(SharingControlMemberV1(recipient.publicKey))

        control.announceMigration(
            SharingControlMigrationV1(
                migrationId = "normalize-before-signing",
                sourceDatasetIds = strings("sourceDatasetIds"),
                targets = strings("targetFileIds").mapIndexed { index, fileId ->
                    SharingControlMigrationTargetV1("target-$index", fileId)
                },
                requiredAcks = listOf(
                    SharingControlMigrationRequirementV1(
                        recipient.publicKey.keyId,
                        strings("targetFileIds"),
                    ),
                ),
            ),
        )

        val migration = control.read().migrations.getValue("normalize-before-signing")
        assertEquals(strings("expectedSourceDatasetIds"), migration.sourceDatasetIds)
        assertEquals(strings("expectedTargetFileIds"), migration.requiredAcks.single().targetFileIds)
    }

    @Test
    fun completesInviteResponseAcceptAndReadFlow() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerRegistry = MemorySharedBackupRegistry()
        val recipientRegistry = MemorySharedBackupRegistry()
        val ownerController = controller(owner, transport, ownerRegistry)
        val recipientController = controller(recipient, transport, recipientRegistry)

        ownerController.createDataset("tasks", Payload(listOf("owner")))
        val invited = ownerController.inviteParticipant(
            InviteParticipantInput(
                emailAddress = "recipient@example.com",
                requestedGrants = listOf(
                    SharingDatasetGrantV1("tasks", SharingRole.WRITER),
                ),
                expiresAt = "2026-07-08T12:00:00.000Z",
            ),
        )
        val (responseFileId, _) = recipientController.submitKeyResponse(
            invited.invitationFileId,
        )
        val accepted = ownerController.acceptKeyResponse(
            invitation = invited.invitation,
            responseFileId = responseFileId,
            recipientEmailAddress = "recipient@example.com",
        )

        assertEquals(1, accepted.size)
        assertEquals("tasks", accepted[0].datasetId)
        assertEquals("accepted", accepted[0].status)
        assertEquals("permission-recipient@example.com", accepted[0].permissionId)

        val loaded = recipientController.loadDataset("tasks")
        assertEquals(listOf("owner"), loaded.value.items)
        assertEquals("loaded", loaded.outcome)

        val store = LocalStore(Payload(listOf("owner", "recipient")))
        val synced = recipientController.syncDataset("tasks", store)
        assertEquals(listOf("owner", "recipient"), synced.value.items)
        assertEquals("updated", synced.outcome)
        assertEquals(listOf("owner", "recipient"), store.value.items)
    }

    @Test
    fun transfersMultiDatasetOwnershipAfterRecipientAndProviderAcceptance() = runBlocking {
        val fixture = checkNotNull(
            javaClass.classLoader?.getResourceAsStream("sharing-v1/ownership-transfer.json"),
        ).bufferedReader().use { Json.parseToJsonElement(it.readText()).jsonObject }
        val datasetIds = fixture.getValue("datasetIds").jsonArray.map {
            it.jsonPrimitive.content
        }
        val initialRoles = fixture.getValue("initialRecipientRoles").jsonObject.mapValues {
            SharingRole.valueOf(it.value.jsonPrimitive.content.uppercase())
        }
        val expectedRoles = fixture.getValue("expectedRoles").jsonObject.mapValues {
            SharingRole.valueOf(it.value.jsonPrimitive.content.uppercase())
        }
        val expectedStatuses = fixture.getValue("expectedStatuses").jsonArray.map {
            it.jsonPrimitive.content
        }
        val providerObjectIds = fixture.getValue("providerObjectIds").jsonArray.map {
            it.jsonPrimitive.content
        }
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
        val recipientController = controller(recipient, transport, MemorySharedBackupRegistry())
        datasetIds.forEach { datasetId ->
            ownerController.createDataset(datasetId, Payload(listOf(datasetId)))
        }
        val invite = ownerController.inviteParticipant(
            InviteParticipantInput(
                emailAddress = "recipient@example.com",
                requestedGrants = datasetIds.map { datasetId ->
                    SharingDatasetGrantV1(datasetId, initialRoles.getValue(datasetId))
                },
            ),
        )
        val response = recipientController.submitKeyResponse(invite.invitationFileId)
        ownerController.acceptKeyResponse(
            invite.invitation,
            response.first,
            "recipient@example.com",
        )

        val proposal = ownerController.prepareOwnershipTransfer(
            datasetIds = datasetIds,
            toKeyId = recipient.publicKey.keyId,
            recipientEmailAddress = "recipient@example.com",
            previousOwnerRole = SharingRole.valueOf(
                fixture.getValue("previousOwnerRole").jsonPrimitive.content.uppercase(),
            ),
        )
        assertEquals(providerObjectIds, proposal.providerObjects.map { it.fileId })
        assertEquals(
            setOf("app-folder", "exchanges-folder", "dataset-profile", "dataset-control"),
            transport.requestedOwnership,
        )
        val accepted = recipientController.acceptOwnershipTransferProposal(proposal)
        val finalized = recipientController.finalizeOwnershipTransfer(accepted)
        finalized.find { it.status == "failed" }?.error?.let { throw it }
        assertEquals(
            expectedStatuses,
            finalized.map { "${it.datasetId}:${it.status}" },
        )
        assertEquals(
            setOf("app-folder", "exchanges-folder", "dataset-profile", "dataset-control"),
            transport.acceptedOwnership,
        )
        assertEquals(
            setOf("app-folder", "exchanges-folder", "dataset-profile", "dataset-control"),
            transport.writerSharingEnabled,
        )
        datasetIds.forEach { datasetId ->
            val participants = recipientController.getDatasetParticipants(datasetId).participants
            assertEquals(
                expectedRoles.getValue("newOwner"),
                participants.single { it.keyId == recipient.publicKey.keyId }.role,
            )
            assertEquals(
                expectedRoles.getValue("previousOwner"),
                participants.single { it.keyId == owner.publicKey.keyId }.role,
            )
        }
        val laterParticipant = SharingCrypto.generateIdentity()
        ownerController.addDatasetParticipant(
            datasetId = "profile",
            publicKey = laterParticipant.publicKey,
            role = SharingRole.VIEWER,
            emailAddress = "later@example.com",
        )
        assertEquals(
            SharingRole.VIEWER,
            recipientController.getDatasetParticipants("profile").participants
                .single { it.keyId == laterParticipant.publicKey.keyId }.role,
        )
        assertEquals(
            listOf("already-transferred", "already-transferred"),
            recipientController.finalizeOwnershipTransfer(accepted).map { it.status },
        )

        // The new owner reinstalls the app and has no registry record left.
        val reinstalled = controller(recipient, transport, MemorySharedBackupRegistry())
        assertEquals("adopted", reinstalled.adoptDataset("profile", requireOwned = true).outcome)
        assertEquals(
            listOf(owner.publicKey, recipient.publicKey),
            reinstalled.loadDatasetWithOwners("profile").owners,
        )
    }

    @Test
    fun rejectsEveryRequiredBindingAcceptancePathWithoutAVerifier() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val binding = fixtureAccountBinding()
        val ownerController = controller(
            owner,
            transport,
            MemorySharedBackupRegistry(),
            requireAccountBinding = true,
        )
        val recipientController = controller(
            recipient,
            transport,
            MemorySharedBackupRegistry(),
            createAccountBinding = { binding },
        )
        ownerController.createDataset("tasks", Payload(listOf("owner")))

        val driveInvite = ownerController.inviteParticipant(
            InviteParticipantInput(
                emailAddress = "recipient@example.com",
                requestedGrants = listOf(SharingDatasetGrantV1("tasks", SharingRole.WRITER)),
            ),
        )
        val driveResponse = recipientController.submitKeyResponse(driveInvite.invitationFileId)
        val driveError = runCatching {
            ownerController.acceptKeyResponse(
                driveInvite.invitation,
                driveResponse.first,
                "recipient@example.com",
            )
        }.exceptionOrNull() as SyncKitError
        assertEquals(SyncKitErrorCode.CONFIGURATION, driveError.code)

        val linkInvite = ownerController.inviteParticipantForLink(
            emailAddress = "recipient@example.com",
            requestedGrants = listOf(SharingDatasetGrantV1("tasks", SharingRole.WRITER)),
        )
        val linkResponse = recipientController.submitKeyResponseFromInvitation(
            linkInvite.invitation,
            linkInvite.files,
        )
        val linkError = runCatching {
            ownerController.acceptKeyResponseFromPayload(
                linkInvite.invitation,
                linkResponse,
                "recipient@example.com",
            )
        }.exceptionOrNull() as SyncKitError
        assertEquals(SyncKitErrorCode.CONFIGURATION, linkError.code)

        assertEquals(
            listOf(owner.publicKey.keyId),
            ownerController.getDatasetParticipants("tasks").participants.map { it.keyId },
        )
    }

    @Test
    fun mixedCodecInvitationAcceptsAndReencryptsAppAndControlDatasets() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerRegistry = MemorySharedBackupRegistry()
        val recipientRegistry = MemorySharedBackupRegistry()
        val controlCodec = createSharingControlCodec()
        val ownerData = controller(owner, transport, ownerRegistry) { datasetId ->
            controlCodec.takeIf { datasetId == "profile-control" }
        }
        val recipientData = controller(recipient, transport, recipientRegistry) { datasetId ->
            controlCodec.takeIf { datasetId == "profile-control" }
        }
        val ownerControl = controlDataset(owner, transport, ownerRegistry, "owner")
        val recipientControl = controlDataset(recipient, transport, recipientRegistry, "recipient")

        val data = ownerData.createDataset("tasks", Payload(listOf("owner")))
        ownerControl.create(SharingControlMemberMetadataV1(email = "owner@example.test"))
        val invite = ownerData.inviteParticipantForLink(
            emailAddress = "recipient@example.test",
            requestedGrants = listOf(
                SharingDatasetGrantV1("tasks", SharingRole.VIEWER),
                SharingDatasetGrantV1("profile-control", SharingRole.WRITER),
            ),
        )
        val response = recipientData.submitKeyResponseFromInvitation(invite.invitation, invite.files)
        val accepted = ownerData.acceptKeyResponseFromPayload(
            invite.invitation,
            response,
            "recipient@example.test",
        )
        assertEquals(listOf("accepted", "accepted"), accepted.map { it.status })
        val cryptographicMember = ownerData.getDatasetParticipants("profile-control").participants
            .single { it.keyId == recipient.publicKey.keyId }
        assertEquals(invite.invitation.exchangeId, cryptographicMember.accepted?.exchangeId)
        assertEquals(invite.invitation.recipientDrivePermissionId, cryptographicMember.accepted?.drivePermissionId)

        ownerControl.synchronizeMembers(
            mapOf(recipient.publicKey.keyId to SharingControlMemberMetadataV1(email = "recipient@example.test")),
        )
        assertEquals(
            invite.invitation.recipientDrivePermissionId,
            recipientControl.read().members[recipient.publicKey.keyId]?.drivePermissionId,
        )
        ownerControl.announceMigration(
            SharingControlMigrationV1(
                migrationId = "split-tasks",
                sourceDatasetIds = listOf("tasks"),
                targets = listOf(SharingControlMigrationTargetV1("tasks", data.fileId, data.revisionId)),
                requiredAcks = listOf(
                    SharingControlMigrationRequirementV1(recipient.publicKey.keyId, listOf(data.fileId)),
                ),
            ),
        )
        val unauthorizedMember = runCatching {
            recipientControl.addMember(SharingControlMemberV1(SharingCrypto.generateIdentity().publicKey))
        }.exceptionOrNull()
        assertEquals(SyncKitErrorCode.AUTHORIZATION, (unauthorizedMember as SyncKitError).code)
        val unauthorizedMigration = runCatching {
            recipientControl.announceMigration(
                SharingControlMigrationV1("unauthorized", emptyList(), emptyList(), emptyList()),
            )
        }.exceptionOrNull()
        assertEquals(SyncKitErrorCode.AUTHORIZATION, (unauthorizedMigration as SyncKitError).code)
        val missing = runCatching { recipientControl.acknowledgeMigration("split-tasks", emptyList()) }.exceptionOrNull()
        assertEquals(SyncKitErrorCode.STATE, (missing as SyncKitError).code)
        val unexpected = runCatching {
            recipientControl.acknowledgeMigration("split-tasks", listOf(data.fileId, "other"))
        }.exceptionOrNull()
        assertEquals(SyncKitErrorCode.STATE, (unexpected as SyncKitError).code)
        val premature = runCatching { ownerControl.closeMigration("split-tasks") }.exceptionOrNull()
        assertEquals(SyncKitErrorCode.STATE, (premature as SyncKitError).code)

        assertEquals(listOf("owner"), recipientData.loadDataset("tasks").value.items)
        recipientControl.acknowledgeMigration("split-tasks", listOf(data.fileId))
        ownerControl.closeMigration("split-tasks")
        assertEquals(true, ownerControl.migrationStatus("split-tasks").closed)
        assertEquals(recipient.publicKey.keyId, ownerControl.read().members[recipient.publicKey.keyId]?.publicKey?.keyId)

        ownerControl.announceMigration(
            SharingControlMigrationV1(
                "forced-cutover",
                listOf("tasks"),
                listOf(SharingControlMigrationTargetV1("tasks", data.fileId)),
                listOf(SharingControlMigrationRequirementV1(owner.publicKey.keyId, listOf(data.fileId))),
            ),
        )
        val acknowledgementForAnotherKey = runCatching {
            recipientControl.acknowledgeMigration("forced-cutover", listOf(data.fileId))
        }.exceptionOrNull()
        assertEquals(SyncKitErrorCode.AUTHORIZATION, (acknowledgementForAnotherKey as SyncKitError).code)
        ownerControl.closeMigration("forced-cutover", force = true)
        assertEquals(true, ownerControl.migrationStatus("forced-cutover").closed)
    }

    @Test
    fun `routes ordinary dataset lifecycle through the dataset codec parity fixture`() = runBlocking {
        val fixture = checkNotNull(
            javaClass.classLoader?.getResourceAsStream("sharing-v1/dataset-codec-routing.json"),
        ).bufferedReader().use { Json.parseToJsonElement(it.readText()).jsonObject }
        val applicationDatasetId = fixture.getValue("applicationDatasetId").jsonPrimitive.content
        val controlDatasetId = fixture.getValue("controlDatasetId").jsonPrimitive.content
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val applicationCalls = CodecCallCounts()
        val controlCalls = CodecCallCounts()
        val applicationCodec = RoutedJsonCodec("application", applicationCalls)
        val controlCodec = RoutedJsonCodec("control", controlCalls)
        val ownerController = routedJsonController(
            owner,
            transport,
            MemorySharedBackupRegistry(),
            applicationCodec,
            controlCodec,
            controlDatasetId,
        )

        ownerController.createDataset(
            applicationDatasetId,
            fixture.getValue("applicationPayload"),
        )
        ownerController.createDataset(
            controlDatasetId,
            fixture.getValue("controlPayload"),
        )

        val recovered = routedJsonController(
            owner,
            transport,
            MemorySharedBackupRegistry(),
            applicationCodec,
            controlCodec,
            controlDatasetId,
        )
        recovered.adoptDataset(applicationDatasetId, requireOwned = true)
        recovered.adoptDataset(controlDatasetId, requireOwned = true)
        recovered.loadDataset(controlDatasetId)
        recovered.syncDataset(controlDatasetId, LocalStore(fixture.getValue("updatedControlPayload")))
        recovered.addDatasetParticipant(
            datasetId = controlDatasetId,
            publicKey = recipient.publicKey,
            role = SharingRole.VIEWER,
            emailAddress = "recipient@example.test",
        )
        recovered.setDatasetRole(
            datasetId = controlDatasetId,
            keyId = recipient.publicKey.keyId,
            role = SharingRole.WRITER,
            emailAddress = "recipient@example.test",
        )
        recovered.revokeDatasetKey(
            datasetId = controlDatasetId,
            keyId = recipient.publicKey.keyId,
            emailAddress = "recipient@example.test",
        )

        assertTrue(applicationCalls.serialize > 0)
        assertTrue(applicationCalls.parse > 0)
        assertTrue(controlCalls.serialize > 0)
        assertTrue(controlCalls.parse > 0)
        assertTrue(controlCalls.merge > 0)
        assertTrue(controlCalls.fingerprint > 0)
    }

    @Test
    fun addDatasetParticipantUsesTheMixedCodecControlDataset() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerRegistry = MemorySharedBackupRegistry()
        val recipientRegistry = MemorySharedBackupRegistry()
        val controlCodec = createSharingControlCodec()
        val ownerData = controller(owner, transport, ownerRegistry) { datasetId ->
            controlCodec.takeIf { datasetId == "profile-control" }
        }
        val recipientData = controller(recipient, transport, recipientRegistry) { datasetId ->
            controlCodec.takeIf { datasetId == "profile-control" }
        }
        val ownerControl = controlDataset(owner, transport, ownerRegistry, "owner-direct")
        val recipientControl = controlDataset(recipient, transport, recipientRegistry, "recipient-direct")
        ownerControl.create(SharingControlMemberMetadataV1(email = "owner@example.test"))

        ownerData.addDatasetParticipant(
            datasetId = "profile-control",
            publicKey = recipient.publicKey,
            role = SharingRole.WRITER,
            emailAddress = "recipient@example.test",
        )

        recipientData.adoptDataset("profile-control")
        assertEquals(owner.publicKey.keyId, recipientControl.read().ownerKeyId)
    }

    @Test
    fun controlVerificationRejectsTamperingWrongOwnerAndConflictingEvents() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val registry = MemorySharedBackupRegistry()
        val control = controlDataset(owner, transport, registry, "owner")
        control.create(SharingControlMemberMetadataV1(email = "owner@example.test"))
        val state = control.read().state
        val genesis = state.events.single() as SharingControlMemberUpsertEventV1
        val tampered = state.copy(events = listOf(genesis.copy(member = genesis.member.copy(email = "attacker@example.test"))))
        assertEquals(
            SyncKitErrorCode.CRYPTO,
            (runCatching { verifySharingControlStateV1(tampered, owner.publicKey.keyId) }.exceptionOrNull() as SyncKitError).code,
        )
        assertEquals(
            SyncKitErrorCode.AUTHORIZATION,
            (runCatching { verifySharingControlStateV1(state, "repinned-owner") }.exceptionOrNull() as SyncKitError).code,
        )
        val conflicting = genesis.copy(createdAt = "2026-07-09T12:00:01Z")
        assertEquals(
            SyncKitErrorCode.CONFLICT,
            (runCatching { mergeSharingControlStates(state, state.copy(events = listOf(conflicting))) }.exceptionOrNull() as SyncKitError).code,
        )
        val wrongProfile = state.copy(profileId = "other-profile")
        assertEquals(
            SyncKitErrorCode.COMPATIBILITY,
            (runCatching { verifySharingControlStateV1(wrongProfile) }.exceptionOrNull() as SyncKitError).code,
        )
    }

    private fun successionFixture() = checkNotNull(
        javaClass.classLoader?.getResourceAsStream("sharing-v1/control-owner-succession.json"),
    ).bufferedReader().use { Json.parseToJsonElement(it.readText()).jsonObject }

    private fun JsonObject.strings(name: String) = getValue(name).jsonArray.map { it.jsonPrimitive.content }

    private fun VerifiedSharingControlStateV1.rejectedIds() = rejectedEvents.map { it.event.eventId }

    @Test
    fun matchesFixedTypeScriptOwnerSuccessionVector() {
        val fixture = successionFixture()
        val expected = fixture.getValue("expected").jsonObject
        val state = parseSharingControlStateV1(fixture.getValue("state"))
        val owners = fixture.getValue("owners").jsonArray.map {
            Json.decodeFromJsonElement(SharingPublicKeyV1.serializer(), it)
        }
        val skipped = verifySharingControlStateV1(
            state,
            owners = owners,
            invalidEvents = SharingControlInvalidEvents.SKIP,
        )
        assertEquals(expected.getValue("ownerKeyId").jsonPrimitive.content, skipped.ownerKeyId)
        assertEquals(expected.getValue("currentOwnerKeyId").jsonPrimitive.content, skipped.currentOwnerKeyId)
        assertEquals(expected.strings("memberKeyIds"), skipped.members.keys.toList())
        assertEquals(
            expected.getValue("memberEmail").jsonPrimitive.content,
            skipped.members.getValue(expected.strings("memberKeyIds")[1]).email,
        )
        assertEquals(expected.strings("closedMigrationIds"), skipped.closedMigrations.toList())
        assertEquals(
            expected.strings("acknowledgedKeyIds"),
            skipped.acknowledgements["split"].orEmpty().keys.toList(),
        )
        assertEquals(expected.strings("rejectedEventIds"), skipped.rejectedIds())

        assertEquals(SyncKitErrorCode.CRYPTO, codeOf { verifySharingControlStateV1(state, owners = owners) })
        val valid = state.copy(events = state.events.filter { it.eventId !in fixture.strings("invalidEventIds") })
        val strict = verifySharingControlStateV1(valid, owners = owners)
        assertEquals(expected.strings("memberKeyIds"), strict.members.keys.toList())
        assertEquals(expected.strings("harmlessEventIds"), strict.rejectedIds())

        // A later owner counts only when the dataset's own history names it.
        assertEquals(SyncKitErrorCode.AUTHORIZATION, codeOf { verifySharingControlStateV1(valid) })
        assertEquals(
            SyncKitErrorCode.AUTHORIZATION,
            codeOf { verifySharingControlStateV1(valid, owners = owners.reversed()) },
        )

        // An event that sorts before the owner's first one is skipped; a missing first one never is.
        val genesis = state.events.first() as SharingControlMemberUpsertEventV1
        val forged = genesis.copy(eventId = "a-forged")
        fun skipping(events: List<SharingControlEventV1>) = verifySharingControlStateV1(
            state.copy(events = events),
            owners = owners,
            invalidEvents = SharingControlInvalidEvents.SKIP,
        )
        assertEquals(listOf("a-forged"), skipping(listOf(forged, genesis)).rejectedIds())
        assertEquals(SyncKitErrorCode.CRYPTO, codeOf { skipping(listOf(forged)) })
    }

    private inline fun codeOf(block: () -> Unit): SyncKitErrorCode? =
        (runCatching(block).exceptionOrNull() as? SyncKitError)?.code

    @Test
    fun anOwnerManagesTheLedgerAfterRotatingTheirKeyOnceAllowed() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val replacement = SharingCrypto.generateIdentity()
        val added = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerRegistry = MemorySharedBackupRegistry()
        val recipientRegistry = MemorySharedBackupRegistry()
        val routed: (String) -> SharedBackupControllerCodec<*>? = { createSharingControlCodec() }
        val ownerData = controller(owner, transport, ownerRegistry, codecForDataset = routed)
        controlDataset(owner, transport, ownerRegistry, "owner").create()
        ownerData.addDatasetParticipant("profile-control", recipient.publicKey, SharingRole.WRITER, "recipient@example.test")
        controller(recipient, transport, recipientRegistry, codecForDataset = routed).adoptDataset("profile-control")
        assertEquals("rotated", ownerData.rotateLocalKey(replacement, listOf("profile-control")).single().status)

        // 0.5.0 readers would refuse the whole ledger, so this is opt-in.
        val careful = controlDataset(replacement, transport, ownerRegistry, "careful")
        assertEquals(owner.publicKey.keyId, careful.read().ownerKeyId)
        assertEquals(replacement.publicKey.keyId, careful.read().currentOwnerKeyId)
        val refusal = runCatching { careful.addMember(SharingControlMemberV1(added.publicKey)) }.exceptionOrNull()
        assertTrue(refusal?.message.orEmpty().contains("allowOwnerSuccession"))

        // A reinstalled app has no registry record and pins the dataset again.
        val registry = MemorySharedBackupRegistry()
        controller(replacement, transport, registry, codecForDataset = routed)
            .adoptDataset("profile-control", requireOwned = true)
        val rotated = controlDataset(replacement, transport, registry, "rotated", allowOwnerSuccession = true)
        rotated.synchronizeMembers()
        rotated.addMember(SharingControlMemberV1(added.publicKey))

        val seen = controlDataset(recipient, transport, recipientRegistry, "reader").read()
        assertTrue(
            seen.members.keys.containsAll(listOf(replacement, recipient, added).map { it.publicKey.keyId }),
        )
        assertEquals(emptyList<String>(), seen.rejectedIds())
    }

    @Test
    fun theLedgerKeepsWorkingAroundAnInvalidEventWhenAskedToSkip() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val stranger = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val registry = MemorySharedBackupRegistry()
        val strict = controlDataset(owner, transport, registry, "strict")
        strict.create()
        val state = strict.read().state
        val bogus = (state.events.single() as SharingControlMemberUpsertEventV1).copy(
            eventId = "bogus",
            // Would leave no room for another event if it counted.
            sequence = 9_007_199_254_740_991L,
            member = SharingControlMemberV1(stranger.publicKey.copy(signingPublicKey = "AA")),
        )
        controlController(owner, transport, registry, "bogus")
            .syncDataset("profile-control", sharedDatasetMutator({ state.copy(events = state.events + bogus) }, { it }))

        assertEquals(
            SyncKitErrorCode.CRYPTO,
            (runCatching { strict.read() }.exceptionOrNull() as SyncKitError).code,
        )
        val tolerant = controlDataset(owner, transport, registry, "tolerant", SharingControlInvalidEvents.SKIP)
        assertEquals(listOf("bogus"), tolerant.read().rejectedIds())
        tolerant.addMember(SharingControlMemberV1(stranger.publicKey))
        assertTrue(tolerant.read().members.containsKey(stranger.publicKey.keyId))
        assertEquals(listOf("bogus"), tolerant.read().rejectedIds())
    }

    @Test
    fun completesLinkCarriedInviteResponseAndAcceptFlow() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerRegistry = MemorySharedBackupRegistry()
        val ownerController = controller(owner, transport, ownerRegistry)
        val recipientController = controller(recipient, transport, MemorySharedBackupRegistry())
        val landing = "https://keyneom.github.io/easy-bc/"

        ownerController.createDataset("tasks", Payload(listOf("owner")))

        // Owner: per-email share + signed invitation, embedded in a link.
        val invite = ownerController.inviteParticipantForLink(
            emailAddress = "recipient@example.com",
            requestedGrants = listOf(SharingDatasetGrantV1("tasks", SharingRole.WRITER)),
        )
        assertEquals(1, invite.files.size)
        assertEquals("tasks", invite.files[0].datasetId)
        assertEquals("reader", transport.listDatasetPermissions("dataset-tasks").single().role)
        val joinLink = buildSharingJoinLinkV1(landing, invite.invitation, invite.files)

        // Recipient: parse link, produce a response link. No Drive exchange read.
        val parsedJoin = parseSharingJoinLinkV1(joinLink)!!
        val response = recipientController.submitKeyResponseFromInvitation(
            parsedJoin.invitation,
            parsedJoin.files,
        )
        val responseLink = buildSharingResponseLinkV1(landing, response)

        // Owner: parse response link, accept (keyGrant + per-email share).
        val parsedResponse = parseSharingResponseLinkV1(responseLink)!!
        val accepted = ownerController.acceptKeyResponseFromPayload(
            invitation = invite.invitation,
            response = parsedResponse.response,
            recipientEmailAddress = "recipient@example.com",
        )
        assertEquals(1, accepted.size)
        assertEquals("accepted", accepted[0].status)
        assertEquals("writer", transport.listDatasetPermissions("dataset-tasks").single().role)

        // Recipient can now read and write the dataset — no exchange files touched.
        val loaded = recipientController.loadDataset("tasks")
        assertEquals(listOf("owner"), loaded.value.items)
        val store = LocalStore(Payload(listOf("owner", "recipient")))
        val synced = recipientController.syncDataset("tasks", store)
        assertEquals(listOf("owner", "recipient"), synced.value.items)
        assertEquals("updated", synced.outcome)
        assertEquals(listOf("owner", "recipient"), store.value.items)
    }

    @Test
    fun keepsLinkGrantsReadOnlyUntilVerifiedAcceptance() = runBlocking {
        for (role in listOf(SharingRole.VIEWER, SharingRole.WRITER, SharingRole.ADMIN)) {
            val owner = SharingCrypto.generateIdentity()
            val recipient = SharingCrypto.generateIdentity()
            val transport = MemorySharingTransport()
            val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
            val recipientController = controller(recipient, transport, MemorySharedBackupRegistry())
            ownerController.createDataset("tasks", Payload(listOf("owner")))

            val invite = ownerController.inviteParticipantForLink(
                emailAddress = "recipient@example.com",
                requestedGrants = listOf(SharingDatasetGrantV1("tasks", role)),
            )
            assertEquals("reader", transport.listDatasetPermissions("dataset-tasks").single().role)

            val response = recipientController.submitKeyResponseFromInvitation(
                invite.invitation,
                invite.files,
            )
            ownerController.acceptKeyResponseFromPayload(
                invite.invitation,
                response,
                "recipient@example.com",
            )

            assertEquals(
                if (role == SharingRole.VIEWER) "reader" else "writer",
                transport.listDatasetPermissions("dataset-tasks").single().role,
            )
        }
    }

    @Test
    fun rejectsUnauthenticatedOrAmbiguousLinkFilesBeforeRegistryWrites() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
        ownerController.createDataset("tasks", Payload(listOf("owner")))
        val invite = ownerController.inviteParticipantForLink(
            emailAddress = "recipient@example.com",
            requestedGrants = listOf(SharingDatasetGrantV1("tasks", SharingRole.WRITER)),
        )
        val valid = invite.files.single()
        val invalidManifests = listOf(
            emptyList(),
            listOf(valid, SharingDatasetFileV1("extra", "dataset-extra", SharingRole.VIEWER)),
            listOf(valid, valid),
            listOf(valid.copy(role = SharingRole.VIEWER)),
            listOf(valid.copy(fileId = "attacker-selected-file")),
        )

        for (files in invalidManifests) {
            val registry = MemorySharedBackupRegistry()
            val recipientController = controller(recipient, transport, registry)
            assertTrue(
                runCatching {
                    recipientController.submitKeyResponseFromInvitation(invite.invitation, files)
                }.exceptionOrNull() is SyncKitError,
            )
            assertEquals(null, registry.get("tasks"))
            assertEquals(null, registry.get("extra"))
        }
    }

    @Test
    fun changesParticipantRoleAndDrivePermissionTogether() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerRegistry = MemorySharedBackupRegistry()
        val ownerController = controller(owner, transport, ownerRegistry)
        val recipientController = controller(recipient, transport, MemorySharedBackupRegistry())

        ownerController.createDataset("tasks", Payload(listOf("owner")))
        val invite = ownerController.inviteParticipantForLink(
            emailAddress = "recipient@example.com",
            requestedGrants = listOf(SharingDatasetGrantV1("tasks", SharingRole.WRITER)),
        )
        val response = recipientController.submitKeyResponseFromInvitation(
            invite.invitation,
            invite.files,
        )
        ownerController.acceptKeyResponseFromPayload(
            invitation = invite.invitation,
            response = response,
            recipientEmailAddress = "recipient@example.com",
        )
        val registryRecord = ownerRegistry.get("tasks") ?: error("Expected owner registry record.")
        ownerRegistry.set(registryRecord.copy(participantPermissionIds = emptyMap()))

        ownerController.setDatasetRole(
            datasetId = "tasks",
            keyId = recipient.publicKey.keyId,
            role = SharingRole.VIEWER,
            emailAddress = "recipient@example.com",
        )

        val stored = transport.readDataset("dataset-tasks")
        assertEquals(
            SharingRole.VIEWER,
            sharedBackupParticipant(stored.envelope, recipient.publicKey.keyId)?.role,
        )
        assertEquals(
            "reader",
            transport.listDatasetPermissions(stored.fileId).single().role,
        )
    }

    @Test
    fun revokesParticipantKeyAndTrackedDrivePermissionTogether() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerRegistry = MemorySharedBackupRegistry()
        val ownerController = controller(owner, transport, ownerRegistry)
        val recipientController = controller(recipient, transport, MemorySharedBackupRegistry())

        ownerController.createDataset("tasks", Payload(listOf("owner")))
        val invite = ownerController.inviteParticipantForLink(
            emailAddress = "recipient@example.com",
            requestedGrants = listOf(SharingDatasetGrantV1("tasks", SharingRole.WRITER)),
        )
        val response = recipientController.submitKeyResponseFromInvitation(
            invite.invitation,
            invite.files,
        )
        ownerController.acceptKeyResponseFromPayload(
            invitation = invite.invitation,
            response = response,
            recipientEmailAddress = "recipient@example.com",
        )
        val registryRecord = ownerRegistry.get("tasks") ?: error("Expected owner registry record.")
        ownerRegistry.set(registryRecord.copy(participantPermissionIds = emptyMap()))

        ownerController.revokeDatasetKey(
            datasetId = "tasks",
            keyId = recipient.publicKey.keyId,
            emailAddress = "recipient@example.com",
        )

        val stored = transport.readDataset("dataset-tasks")
        assertEquals(
            null,
            sharedBackupParticipant(stored.envelope, recipient.publicKey.keyId),
        )
        assertEquals(emptyList<SharedDatasetDrivePermission>(), transport.listDatasetPermissions(stored.fileId))
        assertEquals(
            "unchanged",
            ownerController.revokeDatasetKey(
                datasetId = "tasks",
                keyId = recipient.publicKey.keyId,
            ).outcome,
        )
    }

    @Test
    fun removesDriveAccessBeforeWritingRevocationEnvelope() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
        val recipientController = controller(recipient, transport, MemorySharedBackupRegistry())

        ownerController.createDataset("tasks", Payload(listOf("owner")))
        val invite = ownerController.inviteParticipantForLink(
            emailAddress = "recipient@example.com",
            requestedGrants = listOf(SharingDatasetGrantV1("tasks", SharingRole.WRITER)),
        )
        val response = recipientController.submitKeyResponseFromInvitation(
            invite.invitation,
            invite.files,
        )
        ownerController.acceptKeyResponseFromPayload(
            invitation = invite.invitation,
            response = response,
            recipientEmailAddress = "recipient@example.com",
        )

        transport.conflictNextWrite = true
        val error = try {
            ownerController.revokeDatasetKey(
                datasetId = "tasks",
                keyId = recipient.publicKey.keyId,
                emailAddress = "recipient@example.com",
            )
            null
        } catch (error: SyncKitError) {
            error
        }
        assertEquals(SyncKitErrorCode.CONFLICT, error?.code)

        val stored = transport.readDataset("dataset-tasks")
        assertEquals(
            SharingRole.WRITER,
            sharedBackupParticipant(stored.envelope, recipient.publicKey.keyId)?.role,
        )
        assertEquals(emptyList<SharedDatasetDrivePermission>(), transport.listDatasetPermissions(stored.fileId))
    }

    @Test
    fun adoptDatasetRecoversAnOwnedDatasetWithoutARegistryRecord() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        controller(owner, transport, MemorySharedBackupRegistry())
            .createDataset("tasks", Payload(listOf("owner")))

        // Same identity, empty registry: an interrupted setup or reinstall.
        val adopted = controller(owner, transport, MemorySharedBackupRegistry())
            .adoptDataset("tasks", requireOwned = true)

        assertEquals(listOf("owner"), adopted.value.items)
        assertEquals("adopted", adopted.outcome)
    }

    @Test
    fun adoptDatasetRequireOwnedRejectsNonOwners() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val stranger = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        controller(owner, transport, MemorySharedBackupRegistry())
            .createDataset("tasks", Payload(listOf("owner")))

        val error = try {
            controller(stranger, transport, MemorySharedBackupRegistry())
                .adoptDataset("tasks", requireOwned = true)
            null
        } catch (error: SyncKitError) {
            error
        }
        assertEquals(SyncKitErrorCode.AUTHORIZATION, error?.code)
    }

    @Test
    fun deleteDatasetRemovesTheFileAndLocalRecord() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val registry = MemorySharedBackupRegistry()
        val ownerController = controller(owner, transport, registry)
        ownerController.createDataset("tasks", Payload(listOf("owner")))

        ownerController.deleteDataset("tasks")

        assertEquals(emptyList<SharedDatasetFile>(), ownerController.listDatasets())
        assertEquals(null, registry.get("tasks"))
    }

    @Test
    fun trashDatasetMovesTheFileToTrashAndForgetsTheRecord() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val registry = MemorySharedBackupRegistry()
        val ownerController = controller(owner, transport, registry)
        ownerController.createDataset("tasks", Payload(listOf("owner")))

        ownerController.trashDataset("tasks")

        assertEquals(emptyList<SharedDatasetFile>(), ownerController.listDatasets())
        assertEquals(null, registry.get("tasks"))
        assertEquals(setOf("dataset-tasks"), transport.trashed)
    }

    @Test
    fun rejectsDatasetDisposalByNonOwnerRoles() = runBlocking {
        for (role in listOf(SharingRole.VIEWER, SharingRole.WRITER, SharingRole.ADMIN)) {
            for (operation in listOf("delete", "trash")) {
                val owner = SharingCrypto.generateIdentity()
                val recipient = SharingCrypto.generateIdentity()
                val transport = MemorySharingTransport()
                val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
                val recipientRegistry = MemorySharedBackupRegistry()
                val recipientController = controller(recipient, transport, recipientRegistry)
                ownerController.createDataset("tasks", Payload(listOf("owner")))
                val invite = ownerController.inviteParticipantForLink(
                    emailAddress = "recipient@example.com",
                    requestedGrants = listOf(SharingDatasetGrantV1("tasks", role)),
                )
                val response = recipientController.submitKeyResponseFromInvitation(
                    invite.invitation,
                    invite.files,
                )
                ownerController.acceptKeyResponseFromPayload(
                    invite.invitation,
                    response,
                    "recipient@example.com",
                )

                val error = runCatching {
                    if (operation == "delete") {
                        recipientController.deleteDataset("tasks")
                    } else {
                        recipientController.trashDataset("tasks")
                    }
                }.exceptionOrNull() as SyncKitError

                assertEquals(SyncKitErrorCode.AUTHORIZATION, error.code)
                assertEquals("tasks", transport.readDataset("dataset-tasks").datasetId)
                assertTrue(recipientRegistry.get("tasks") != null)
            }
        }
    }

    @Test
    fun addDatasetParticipantGrantsAccessToKnownPublicKeyWithoutExchange() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
        ownerController.createDataset("tasks", Payload(listOf("owner")))

        ownerController.addDatasetParticipant(
            datasetId = "tasks",
            publicKey = recipient.publicKey,
            role = SharingRole.WRITER,
            emailAddress = "recipient@example.com",
        )

        val recipientController = controller(recipient, transport, MemorySharedBackupRegistry())
        val adopted = recipientController.adoptDataset("tasks")
        assertEquals(listOf("owner"), adopted.value.items)
        val stored = transport.readDataset("dataset-tasks")
        assertEquals(
            SharingRole.WRITER,
            sharedBackupParticipant(stored.envelope, recipient.publicKey.keyId)?.role,
        )
    }

    @Test
    fun addDatasetParticipantReusesInheritedReadAccessForViewers() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
        ownerController.createDataset("tasks", Payload(listOf("owner")))

        ownerController.addDatasetParticipant(
            datasetId = "tasks",
            publicKey = recipient.publicKey,
            role = SharingRole.VIEWER,
            emailAddress = "recipient@example.com",
        )

        assertEquals(emptyList<SharedDatasetDrivePermission>(), transport.listDatasetPermissions("dataset-tasks"))
        assertEquals(
            SharingRole.VIEWER,
            sharedBackupParticipant(
                transport.readDataset("dataset-tasks").envelope,
                recipient.publicKey.keyId,
            )?.role,
        )
    }

    @Test
    fun addDatasetParticipantDoesNotGrantDriveAclWhenSignedWriteFails() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
        ownerController.createDataset("tasks", Payload(listOf("owner")))
        transport.conflictNextWrite = true

        val error = runCatching {
            ownerController.addDatasetParticipant(
                datasetId = "tasks",
                publicKey = recipient.publicKey,
                role = SharingRole.WRITER,
                emailAddress = "recipient@example.com",
            )
        }.exceptionOrNull()

        assertEquals(SyncKitErrorCode.CONFLICT, (error as? SyncKitError)?.code)
        assertEquals(emptyList<SharedDatasetDrivePermission>(), transport.listDatasetPermissions("dataset-tasks"))
        assertEquals(
            null,
            sharedBackupParticipant(
                transport.readDataset("dataset-tasks").envelope,
                recipient.publicKey.keyId,
            ),
        )
    }

    @Test
    fun addDatasetParticipantUpsertsRoleWhenKeyAlreadyGranted() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
        ownerController.createDataset("tasks", Payload(listOf("owner")))
        ownerController.addDatasetParticipant(
            datasetId = "tasks",
            publicKey = recipient.publicKey,
            role = SharingRole.VIEWER,
            emailAddress = "recipient@example.com",
        )

        ownerController.addDatasetParticipant(
            datasetId = "tasks",
            publicKey = recipient.publicKey,
            role = SharingRole.WRITER,
            emailAddress = "recipient@example.com",
        )

        val stored = transport.readDataset("dataset-tasks")
        val granted = sharedBackupParticipants(stored.envelope)
            .filter { it.keyId == recipient.publicKey.keyId }
        assertEquals(1, granted.size)
        assertEquals(SharingRole.WRITER, granted.single().role)
    }

    @Test
    fun addDatasetParticipantRejectsNonAdministeringActor() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val stranger = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
        ownerController.createDataset("tasks", Payload(listOf("owner")))
        ownerController.addDatasetParticipant(
            datasetId = "tasks",
            publicKey = recipient.publicKey,
            role = SharingRole.VIEWER,
            emailAddress = "recipient@example.com",
        )

        val recipientController = controller(recipient, transport, MemorySharedBackupRegistry())
        recipientController.adoptDataset("tasks")
        val error = try {
            recipientController.addDatasetParticipant(
                datasetId = "tasks",
                publicKey = stranger.publicKey,
                role = SharingRole.VIEWER,
                emailAddress = "stranger@example.com",
            )
            null
        } catch (error: SyncKitError) {
            error
        }
        assertEquals(SyncKitErrorCode.AUTHORIZATION, error?.code)
    }

    @Test
    fun syncDatasetReadsLocalStateInsideTheSerializedTurn() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
        ownerController.createDataset("tasks", Payload(listOf("owner")))

        val store = LocalStore(Payload(listOf("owner", "first")))
        val turnOneApplied = CompletableDeferred<Unit>()
        val releaseTurnOne = CompletableDeferred<Unit>()
        val gated = object : SharedDatasetMutator<Payload> {
            override suspend fun read(): Payload = store.read()

            // Hold the queue open after committing, so the edit below lands
            // between the two turns rather than being clobbered by this one.
            override suspend fun apply(merged: Payload): Payload {
                val committed = store.apply(merged)
                turnOneApplied.complete(Unit)
                releaseTurnOne.await()
                return committed
            }
        }

        val first = async { ownerController.syncDataset("tasks", gated) }
        turnOneApplied.await()
        // The second sync is issued while the first still holds the queue.
        val second = async { ownerController.syncDataset("tasks", store) }
        yield()
        // This edit lands after the second sync was issued. Only a read that
        // runs inside the second turn can see it; a value bound at the call
        // site could not.
        store.value = Payload(store.value.items + "late")
        releaseTurnOne.complete(Unit)

        first.await()
        val synced = second.await()
        assertTrue(synced.value.items.contains("late"))
        assertTrue(store.value.items.contains("late"))
    }

    @Test
    fun syncDatasetAcceptsAnApplyThatFoldsInEditsNewerThanTheRead() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
        ownerController.createDataset("tasks", Payload(listOf("owner")))

        // A user edit landing during the network write: apply re-merges rather
        // than overwriting, so what it commits is ahead of the merged value.
        // That must be accepted — the guard is subsumption, not equality.
        val synced = ownerController.syncDataset(
            "tasks",
            sharedDatasetMutator(
                { Payload(listOf("owner", "from-read")) },
                { merged -> payloadCodec.merge(merged, Payload(listOf("during-write"))) },
            ),
        )

        assertTrue(synced.value.items.contains("from-read"))
        assertTrue(synced.value.items.contains("during-write"))
    }

    @Test
    fun syncDatasetRejectsAnApplyThatDropsTheMerge() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
        ownerController.createDataset("tasks", Payload(listOf("owner")))

        val error = try {
            ownerController.syncDataset(
                "tasks",
                sharedDatasetMutator(
                    { Payload(listOf("owner", "local")) },
                    // Commits nothing — the mistake the fingerprint check exists to catch.
                    { Payload(listOf("owner")) },
                ),
            )
            null
        } catch (error: SyncKitError) {
            error
        }
        assertEquals(SyncKitErrorCode.STATE, error?.code)
    }

    @Test
    fun syncDatasetCommitsTheMergeEvenWhenTheCloudIsUnchanged() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
        ownerController.createDataset("tasks", Payload(listOf("owner", "remote")))

        // Local is behind the cloud, so the merge changes local but not remote.
        val store = LocalStore(Payload(listOf("owner")))
        val synced = ownerController.syncDataset("tasks", store)

        assertEquals("unchanged", synced.outcome)
        assertEquals(1, store.applies)
        assertEquals(listOf("owner", "remote"), store.value.items.sorted())
    }

    @Test
    fun rotatesTheLocalOwnerIdentityWithoutChangingOwnership() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val replacement = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val registry = MemorySharedBackupRegistry()
        val original = controller(owner, transport, registry)
        original.createDataset("profile", Payload(listOf("one")))

        val results = original.rotateLocalKey(replacement, listOf("profile"))
        assertEquals("rotated", results.single().status)
        // The same registry still pins the first owner, and the replacement reads.
        assertEquals(listOf("one"), controller(replacement, transport, registry).loadDataset("profile").value.items)
        assertEquals(owner.publicKey.keyId, registry.get("profile")?.trustedOwnerKeyId)
    }

    @Test
    fun adoptsAnOwnedDatasetAfterItsOwnersKeyWasRotated() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val replacement = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val original = controller(owner, transport, MemorySharedBackupRegistry())
        original.createDataset("profile", Payload(listOf("one")))
        original.rotateLocalKey(replacement, listOf("profile"))

        val registry = MemorySharedBackupRegistry()
        val reinstalled = controller(replacement, transport, registry)
        val adopted = reinstalled.adoptDataset("profile", requireOwned = true)
        assertEquals("adopted", adopted.outcome)
        // The same pin as on a device that was there from the start.
        assertEquals(owner.publicKey.keyId, registry.get("profile")?.trustedOwnerKeyId)
        assertEquals(listOf("one"), reinstalled.loadDataset("profile").value.items)
    }

    @Test
    fun refusesToRotateAViewerAndReportsEachDatasetSeparately() = runBlocking {
        val vault = keyVault()
        val replacement = SharingCrypto.generateIdentity()
        vault.ownerController.createDataset("second", Payload(listOf("second")))
        val results = vault.viewerController.rotateLocalKey(replacement, listOf("vault", "second"))
        assertEquals(listOf("failed", "failed"), results.map { it.status })
        assertEquals(SyncKitErrorCode.AUTHORIZATION, (results.first().error as SyncKitError).code)
        assertEquals(SyncKitErrorCode.STATE, (results.last().error as SyncKitError).code)
    }

    @Test
    fun movesAWritersAdditionalKeysToItsRotatedKey() = runBlocking {
        val vault = keyVault()
        vault.ownerController.setParticipantKeysPolicy("vault", enabled = true)
        val recovery = keyRecoveryFor(vault.writer)
        vault.writerController.addParticipantKeys("vault", listOf(recovery.addition))
        val replacement = SharingCrypto.generateIdentity()
        assertEquals("rotated", vault.writerController.rotateLocalKey(replacement, listOf("vault")).single().status)
        assertEquals(
            replacement.publicKey.keyId,
            vault.ownerController.getDatasetParticipantKeys("vault").keys.single().principalKeyId,
        )
    }

    // --- Participant keys ------------------------------------------------------

    private class KeyVault(
        val owner: SharingIdentity,
        val viewer: SharingIdentity,
        val writer: SharingIdentity,
        val transport: MemorySharingTransport,
        val ownerController: SharedBackupController<Payload>,
        val viewerController: SharedBackupController<Payload>,
        val writerController: SharedBackupController<Payload>,
    )

    private suspend fun keyVault(): KeyVault {
        val owner = SharingCrypto.generateIdentity()
        val viewer = SharingCrypto.generateIdentity()
        val writer = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val ownerController = controller(owner, transport, MemorySharedBackupRegistry())
        ownerController.createDataset("vault", Payload(listOf("owner")))
        ownerController.addDatasetParticipant("vault", viewer.publicKey, SharingRole.VIEWER, "viewer@example.com")
        ownerController.addDatasetParticipant("vault", writer.publicKey, SharingRole.WRITER, "writer@example.com")
        val viewerController = controller(viewer, transport, MemorySharedBackupRegistry())
        val writerController = controller(writer, transport, MemorySharedBackupRegistry())
        viewerController.adoptDataset("vault")
        writerController.adoptDataset("vault")
        return KeyVault(owner, viewer, writer, transport, ownerController, viewerController, writerController)
    }

    private class KeyRecovery(val code: String, val addition: SharedBackupAdditionalKeyV1)

    private fun keyRecoveryFor(principal: SharingIdentity): KeyRecovery {
        val code = ParticipantKeys.generateRecoveryCode()
        val recovery = ParticipantKeys.createRecoveryKey("controller-test", code)
        return KeyRecovery(
            code,
            ParticipantKeys.createAddition(
                appId = "controller-test",
                principalKeyId = principal.publicKey.keyId,
                authorizer = principal,
                key = recovery.identity,
                purpose = "recovery",
                sealedPrivateKeys = recovery.sealedPrivateKeys,
            ),
        )
    }

    private suspend fun expectError(code: SyncKitErrorCode, block: suspend () -> Unit) {
        val error = try {
            block()
            null
        } catch (error: SyncKitError) {
            error
        }
        assertEquals(code, error?.code)
    }

    @Test
    fun participantKeysAreOffUntilAnOwnerOrAdminTurnsThemOn() = runBlocking {
        val vault = keyVault()
        val recovery = keyRecoveryFor(vault.viewer)
        expectError(SyncKitErrorCode.STATE) {
            vault.writerController.addParticipantKeys("vault", listOf(recovery.addition))
        }
        expectError(SyncKitErrorCode.AUTHORIZATION) {
            vault.writerController.setParticipantKeysPolicy("vault", enabled = true)
        }
        vault.ownerController.setParticipantKeysPolicy("vault", enabled = true)
        assertEquals(DatasetParticipantKeys(true, emptyList()), vault.ownerController.getDatasetParticipantKeys("vault"))
    }

    @Test
    fun recoversAViewerOnAFreshDeviceWithAWriterCarryingEachStep() = runBlocking {
        val vault = keyVault()
        vault.ownerController.setParticipantKeysPolicy("vault", enabled = true)
        val recovery = keyRecoveryFor(vault.viewer)
        // A viewer cannot write, even to add its own key; a writer carries it.
        expectError(SyncKitErrorCode.AUTHORIZATION) {
            vault.viewerController.addParticipantKeys("vault", listOf(recovery.addition))
        }
        vault.writerController.addParticipantKeys("vault", listOf(recovery.addition))
        assertEquals(
            listOf(ParticipantKeyCoverage("vault", policyEnabled = true, protected = true)),
            vault.viewerController.participantKeyCoverage(recovery.addition.keyId, listOf("vault")),
        )

        val replacement = SharingCrypto.generateIdentity()
        val freshDevice = controller(replacement, vault.transport, MemorySharedBackupRegistry())
        val opened = freshDevice.openRecoveryKey("vault", recovery.code)
        val rotation = ParticipantKeys.createAuthorizedRotation(
            "controller-test",
            vault.viewer.publicKey.keyId,
            opened.identity,
            replacement,
        )
        expectError(SyncKitErrorCode.AUTHORIZATION) {
            freshDevice.rotateWithAdditionalKey("vault", rotation, ParticipantKeyRecovery(replacement, opened.identity))
        }
        vault.writerController.rotateWithAdditionalKey("vault", rotation)

        freshDevice.adoptDataset("vault")
        assertEquals(listOf("owner"), freshDevice.loadDataset("vault").value.items)
        assertTrue(
            vault.ownerController.getDatasetParticipants("vault").participants
                .none { it.keyId == vault.viewer.publicKey.keyId },
        )
    }

    @Test
    fun recoversAWriterAloneOnAFreshDevice() = runBlocking {
        val vault = keyVault()
        vault.ownerController.setParticipantKeysPolicy("vault", enabled = true)
        val recovery = keyRecoveryFor(vault.writer)
        vault.writerController.addParticipantKeys("vault", listOf(recovery.addition))

        val replacement = SharingCrypto.generateIdentity()
        val freshDevice = controller(replacement, vault.transport, MemorySharedBackupRegistry())
        val opened = freshDevice.openRecoveryKey("vault", recovery.code)
        freshDevice.rotateWithAdditionalKey(
            "vault",
            ParticipantKeys.createAuthorizedRotation("controller-test", vault.writer.publicKey.keyId, opened.identity, replacement),
            ParticipantKeyRecovery(replacement, opened.identity),
        )
        val synced = freshDevice.syncDataset(
            "vault",
            sharedDatasetMutator({ Payload(listOf("owner", "recovered")) }, { merged -> merged }),
        )
        assertEquals("updated", synced.outcome)
        val keys = vault.ownerController.getDatasetParticipantKeys("vault").keys
        assertEquals(recovery.addition.keyId, keys.single().keyId)
        assertEquals(replacement.publicKey.keyId, keys.single().principalKeyId)
    }

    @Test
    fun removesOwnKeysAndEveryKeyWhenTurnedOff() = runBlocking {
        val vault = keyVault()
        vault.ownerController.setParticipantKeysPolicy("vault", enabled = true)
        val viewerRecovery = keyRecoveryFor(vault.viewer)
        val writerRecovery = keyRecoveryFor(vault.writer)
        vault.writerController.addParticipantKeys("vault", listOf(viewerRecovery.addition, writerRecovery.addition))
        val removal = ParticipantKeys.createRemoval("controller-test", vault.viewer, viewerRecovery.addition)
        vault.writerController.removeParticipantKeys("vault", listOf(ParticipantKeyRemoval.Signed(removal)))
        assertEquals(
            listOf(writerRecovery.addition.keyId),
            vault.ownerController.getDatasetParticipantKeys("vault").keys.map { it.keyId },
        )
        vault.ownerController.setParticipantKeysPolicy("vault", enabled = false)
        assertEquals(DatasetParticipantKeys(false, emptyList()), vault.ownerController.getDatasetParticipantKeys("vault"))
    }

    private suspend fun keyProfile(): KeyVault {
        val vault = keyVault()
        vault.ownerController.createDataset("control", Payload(listOf("control")))
        vault.ownerController.addDatasetParticipant("control", vault.viewer.publicKey, SharingRole.WRITER, "viewer@example.com")
        vault.ownerController.addDatasetParticipant("control", vault.writer.publicKey, SharingRole.WRITER, "writer@example.com")
        vault.viewerController.adoptDataset("control")
        vault.writerController.adoptDataset("control")
        for (datasetId in listOf("control", "vault")) vault.ownerController.setParticipantKeysPolicy(datasetId, enabled = true)
        return vault
    }

    @Test
    fun replicatesAViewersOwnKeyIntoDataItCanOnlyViewOnce() = runBlocking {
        val vault = keyProfile()
        val recovery = keyRecoveryFor(vault.viewer)
        vault.viewerController.addParticipantKeys("control", listOf(recovery.addition))
        assertEquals(
            listOf(ParticipantKeyReplication("vault", "updated", ReplicatedParticipantKeys(additions = 1))),
            vault.writerController.replicateParticipantKeys("control", listOf("vault")),
        )
        assertEquals(recovery.addition.keyId, vault.ownerController.getDatasetParticipantKeys("vault").keys.single().keyId)
        assertEquals("unchanged", vault.writerController.replicateParticipantKeys("control", listOf("vault")).single().status)
    }

    @Test
    fun replicatesAViewersRecoveryAndLaterRemoval() = runBlocking {
        val vault = keyProfile()
        val recovery = keyRecoveryFor(vault.viewer)
        vault.viewerController.addParticipantKeys("control", listOf(recovery.addition))
        vault.writerController.replicateParticipantKeys("control", listOf("vault"))

        val replacement = SharingCrypto.generateIdentity()
        val freshDevice = controller(replacement, vault.transport, MemorySharedBackupRegistry())
        val opened = freshDevice.openRecoveryKey("control", recovery.code)
        freshDevice.rotateWithAdditionalKey(
            "control",
            ParticipantKeys.createAuthorizedRotation("controller-test", vault.viewer.publicKey.keyId, opened.identity, replacement),
            ParticipantKeyRecovery(replacement, opened.identity),
        )
        assertEquals(1, vault.writerController.replicateParticipantKeys("control", listOf("vault")).single().applied.rotations)
        freshDevice.adoptDataset("vault")
        assertEquals(listOf("owner"), freshDevice.loadDataset("vault").value.items)

        freshDevice.removeParticipantKeys(
            "control",
            listOf(ParticipantKeyRemoval.Signed(ParticipantKeys.createRemoval("controller-test", replacement, recovery.addition))),
        )
        assertEquals(1, vault.writerController.replicateParticipantKeys("control", listOf("vault")).single().applied.removals)
        assertTrue(vault.ownerController.getDatasetParticipantKeys("vault").keys.isEmpty())
    }

    @Test
    fun leavesADatasetWhoseOwnerHasNotEnabledParticipantKeys() = runBlocking {
        val vault = keyProfile()
        vault.ownerController.setParticipantKeysPolicy("vault", enabled = false)
        vault.viewerController.addParticipantKeys("control", listOf(keyRecoveryFor(vault.viewer).addition))
        assertEquals("policy-disabled", vault.writerController.replicateParticipantKeys("control", listOf("vault")).single().status)
    }

    @Test
    fun dropsAParticipantsKeysWhenTheParticipantIsRevoked() = runBlocking {
        val vault = keyVault()
        vault.ownerController.setParticipantKeysPolicy("vault", enabled = true)
        val recovery = keyRecoveryFor(vault.viewer)
        vault.writerController.addParticipantKeys("vault", listOf(recovery.addition))
        vault.ownerController.revokeDatasetKey("vault", vault.viewer.publicKey.keyId, "viewer@example.com")
        assertEquals(DatasetParticipantKeys(true, emptyList()), vault.ownerController.getDatasetParticipantKeys("vault"))
    }

    // --- Access protections ----------------------------------------------------

    private class DemotedAdmin(
        val owner: SharingIdentity,
        val member: SharingIdentity,
        val transport: MemorySharingTransport,
        val registry: MemorySharedBackupRegistry,
        val sharing: SharedBackupController<Payload>,
        val asAdmin: SharedBackupEnvelopeV1,
    ) {
        suspend fun stored() = transport.readDataset("dataset-tasks")
    }

    private suspend fun demotedAdmin(): DemotedAdmin {
        val owner = SharingCrypto.generateIdentity()
        val member = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val registry = MemorySharedBackupRegistry()
        val sharing = controller(owner, transport, registry, resolveFork = { "merge" })
        sharing.createDataset("tasks", Payload(listOf("owner")))
        sharing.addDatasetParticipant("tasks", member.publicKey, SharingRole.ADMIN, "member@example.com")
        val asAdmin = transport.readDataset("dataset-tasks").envelope
        sharing.setDatasetRole("tasks", member.publicKey.keyId, SharingRole.WRITER, "member@example.com")
        return DemotedAdmin(owner, member, transport, registry, sharing, asAdmin)
    }

    /**
     * What a participant holding an older copy can build with the public API:
     * the current revision's lineage over the older copy's access history. Every
     * signature and hash in it is valid.
     */
    private suspend fun DemotedAdmin.rewindAccess(): SharedBackupEnvelopeV1 {
        val participants = sharedBackupParticipants(asAdmin).map {
            SharedBackupParticipantInput(
                SharingPublicKeyV1(
                    it.keyId,
                    it.encryptionAlgorithm,
                    it.encryptionPublicKey,
                    it.signatureAlgorithm,
                    it.signingPublicKey,
                ),
                it.role,
                it.accepted,
            )
        }
        fun next(previous: SharedBackupEnvelopeV1, revisionId: String? = null) =
            SharingCrypto.createSharedBackupEnvelopeV1(
                Payload(listOf("owner")),
                payloadCodec,
                member,
                CreateSharedBackupEnvelopeInput(
                    "controller-test",
                    "tasks",
                    participants,
                    previous,
                    revisionId = revisionId,
                ),
            )
        val forged = next(next(asAdmin, stored().envelope.revisionId))
        assertEquals(SharingRole.ADMIN, sharedBackupParticipant(forged, member.publicKey.keyId)?.role)
        transport.writeDataset(stored(), forged)
        return forged
    }

    @Test
    fun refusesAnOlderAccessHistoryOnANewerRevisionEvenWhenForksMerge() = runBlocking {
        val setup = demotedAdmin()
        val pinned = setup.registry.get("tasks")
        val forged = setup.rewindAccess()

        var reads = 0
        expectError(SyncKitErrorCode.CONFLICT) {
            setup.sharing.syncDataset(
                "tasks",
                sharedDatasetMutator({ reads += 1; Payload(listOf("owner", "private edit")) }, { it }),
            )
        }
        expectError(SyncKitErrorCode.CONFLICT) { setup.sharing.loadDataset("tasks") }
        expectError(SyncKitErrorCode.CONFLICT) { setup.sharing.adoptDataset("tasks") }
        // Nothing was written, merged, or remembered.
        assertEquals(0, reads)
        assertEquals(forged.revisionId, setup.stored().envelope.revisionId)
        assertEquals(pinned, setup.registry.get("tasks"))

        // A person can still accept it deliberately, then correct the access.
        setup.sharing.adoptDataset("tasks", acceptRewrittenAccessHistory = true)
        setup.sharing.setDatasetRole(
            "tasks",
            setup.member.publicKey.keyId,
            SharingRole.VIEWER,
            "member@example.com",
        )
        assertEquals("loaded", setup.sharing.loadDataset("tasks").outcome)
    }

    @Test
    fun opensRecordsSavedBeforeThePinExistedThenPinsThem() = runBlocking {
        val setup = demotedAdmin()
        val record = checkNotNull(setup.registry.get("tasks"))
        checkNotNull(record.accessHistoryPin)
        setup.registry.set(record.copy(accessHistoryPin = null))
        val synced = setup.sharing.syncDataset(
            "tasks",
            sharedDatasetMutator({ Payload(listOf("owner", "more")) }, { it }),
        )
        assertEquals("updated", synced.outcome)
        assertEquals(record.accessHistoryPin, setup.registry.get("tasks")?.accessHistoryPin)
    }

    @Test
    fun grantsNothingFromAnInvitationItsIssuerHadNoRightToMake() = runBlocking {
        val setup = demotedAdmin()
        val friend = SharingCrypto.generateIdentity()
        val invitation = SharingCrypto.createSharingInvitationV1(
            setup.member,
            CreateSharingInvitationInput(
                appId = "controller-test",
                appFolderId = "app-folder",
                recipientDrivePermissionId = "permission-friend",
                requestedGrants = listOf(SharingDatasetGrantV1("tasks", SharingRole.ADMIN)),
                trustedOwnerKeyId = setup.owner.publicKey.keyId,
            ),
        )
        val (responseFileId, _) = controller(friend, setup.transport, MemorySharedBackupRegistry())
            .submitKeyResponse(setup.transport.createInvitation(invitation))
        val response = setup.transport.readKeyResponse(responseFileId, "permission-friend").response
        val before = setup.stored().envelope.revisionId

        val attempts = listOf(
            setup.sharing.acceptKeyResponse(invitation, responseFileId, "friend@example.com"),
            setup.sharing.acceptKeyResponseFromPayload(invitation, response, "friend@example.com"),
        )
        for (results in attempts) {
            assertEquals("failed", results.single().status)
            assertEquals(SyncKitErrorCode.AUTHORIZATION, (results.single().error as? SyncKitError)?.code)
        }
        assertEquals(before, setup.stored().envelope.revisionId)
        assertTrue(
            setup.transport.listDatasetPermissions("dataset-tasks").none { it.emailAddress == "friend@example.com" },
        )
    }

    @Test
    fun keepsABoundKeyResponseUntilItsGrantsHaveLanded() = runBlocking {
        val owner = SharingCrypto.generateIdentity()
        val recipient = SharingCrypto.generateIdentity()
        val transport = MemorySharingTransport()
        val sharing = controller(
            owner,
            transport,
            MemorySharedBackupRegistry(),
            verifyAccountBinding = { _, _ -> VerifiedAccount(subject = "google-subject") },
            requireAccountBinding = true,
        )
        sharing.createDataset("tasks", Payload(listOf("owner")))
        val invited = sharing.inviteParticipant(
            InviteParticipantInput(
                emailAddress = "recipient@example.com",
                requestedGrants = listOf(SharingDatasetGrantV1("tasks", SharingRole.WRITER)),
            ),
        )
        val (responseFileId, exchangeId) = controller(
            recipient,
            transport,
            MemorySharedBackupRegistry(),
            createAccountBinding = { fixtureAccountBinding() },
        ).submitKeyResponse(invited.invitationFileId)
        suspend fun accept() =
            sharing.acceptKeyResponse(invited.invitation, responseFileId, "recipient@example.com").single().status

        transport.conflictNextWrite = true
        assertEquals("failed", accept())
        assertEquals(1, transport.listExchanges(exchangeId, "key-response").size)
        assertEquals("accepted", accept())
        assertEquals(0, transport.listExchanges(exchangeId, "key-response").size)
    }

    private fun controller(
        identity: SharingIdentity,
        transport: SharedBackupTransport,
        registry: SharedBackupRegistry,
        createAccountBinding: (suspend (AccountBindingContext) -> SharingAccountBindingV1)? = null,
        verifyAccountBinding: (suspend (SharingAccountBindingV1, VerifiedAccountBindingContext) -> VerifiedAccount)? = null,
        requireAccountBinding: Boolean = false,
        resolveFork: (suspend (ForkContext<Payload>) -> String)? = null,
        codecForDataset: ((String) -> SharedBackupControllerCodec<*>?)? = null,
    ): SharedBackupController<Payload> = SharedBackupController(
        appId = "controller-test",
        codec = payloadCodec,
        codecForDataset = codecForDataset,
        identity = { identity },
        transport = transport,
        registry = registry,
        createAccountBinding = createAccountBinding,
        verifyAccountBinding = verifyAccountBinding,
        requireAccountBinding = requireAccountBinding,
        cryptoOptions = SharingCryptoOptions(
            now = { java.util.Date.from(java.time.Instant.parse("2026-07-01T12:00:00.000Z")) },
            randomUuid = { "generated-${++uuidCounter}" },
        ),
        resolveFork = resolveFork,
    )

    private fun fixtureAccountBinding(): SharingAccountBindingV1 = SharingAccountBindingV1(
        schemaVersion = 1,
        kind = "sync-kit-sharing-account-binding",
        challenge = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        googleIdToken = "fixture.jwt.token",
        passkey = SharingPasskeyAssertionV1(
            credentialId = "Y3JlZGVudGlhbC0x",
            credentialPublicKey = buildJsonObject {
                put("kty", "EC")
                put("crv", "P-256")
                put("x", "x")
                put("y", "y")
            },
            authenticatorData = "AQ",
            clientDataJSON = "AQ",
            signature = "AQ",
        ),
    )

    private fun controlDataset(
        identity: SharingIdentity,
        transport: SharedBackupTransport,
        registry: SharedBackupRegistry,
        prefix: String,
        invalidEvents: SharingControlInvalidEvents = SharingControlInvalidEvents.REJECT,
        allowOwnerSuccession: Boolean = false,
    ): SharingControlDataset = SharingControlDataset(
        controller = controlController(identity, transport, registry, prefix),
        datasetId = "profile-control",
        profileId = "profile-1",
        identity = { identity },
        now = { java.time.Instant.parse("2026-07-09T12:00:00.000Z") },
        randomUuid = { "$prefix-event-${++uuidCounter}" },
        invalidEvents = invalidEvents,
        allowOwnerSuccession = allowOwnerSuccession,
    )

    private fun controlController(
        identity: SharingIdentity,
        transport: SharedBackupTransport,
        registry: SharedBackupRegistry,
        prefix: String,
    ): SharedBackupController<SharingControlStateV1> = SharedBackupController(
        appId = "controller-test",
        codec = createSharingControlCodec(),
        identity = { identity },
        transport = transport,
        registry = registry,
        cryptoOptions = SharingCryptoOptions(
            now = { java.util.Date.from(java.time.Instant.parse("2026-07-09T12:00:00.000Z")) },
            randomUuid = { "$prefix-controller-${++uuidCounter}" },
        ),
    )

    /** Minimal consumer store: reads inside the turn, commits the merge, returns what it stored. */
    private class LocalStore<T>(var value: T) : SharedDatasetMutator<T> {
        var reads = 0
        var applies = 0

        override suspend fun read(): T {
            reads += 1
            return value
        }

        override suspend fun apply(merged: T): T {
            applies += 1
            value = merged
            return value
        }
    }

    private data class Payload(val items: List<String>)

    private data class CodecCallCounts(
        var serialize: Int = 0,
        var parse: Int = 0,
        var merge: Int = 0,
        var fingerprint: Int = 0,
    )

    private class RoutedJsonCodec(
        private val expectedKind: String,
        private val calls: CodecCallCounts,
    ) : SharedBackupControllerCodec<JsonElement> {
        override fun serialize(value: JsonElement): JsonElement {
            calls.serialize += 1
            return requireKind(value)
        }

        override fun parse(value: JsonElement): JsonElement {
            calls.parse += 1
            return requireKind(value)
        }

        override fun merge(local: JsonElement, remote: JsonElement): JsonElement {
            calls.merge += 1
            requireKind(local)
            requireKind(remote)
            return local
        }

        override fun fingerprint(value: JsonElement): String {
            calls.fingerprint += 1
            return requireKind(value).toString()
        }

        private fun requireKind(value: JsonElement): JsonElement {
            val actual = value.jsonObject["kind"]?.jsonPrimitive?.content
            require(actual == expectedKind) {
                "$expectedKind codec received ${actual ?: "missing"} payload."
            }
            return value
        }
    }

    private val payloadCodec = object : SharedBackupControllerCodec<Payload> {
        override fun serialize(value: Payload): JsonElement = buildJsonObject {
            put("items", buildJsonArray { value.items.forEach { add(JsonPrimitive(it)) } })
        }

        override fun parse(value: JsonElement): Payload {
            val items = value.jsonObject["items"]!!.jsonArray.map { it.jsonPrimitive.content }
            return Payload(items)
        }

        override fun merge(local: Payload, remote: Payload): Payload =
            Payload((local.items + remote.items).distinct())

        override fun fingerprint(value: Payload): String =
            value.items.sorted().joinToString(",")
    }

    private fun routedJsonController(
        identity: SharingIdentity,
        transport: SharedBackupTransport,
        registry: SharedBackupRegistry,
        applicationCodec: SharedBackupControllerCodec<JsonElement>,
        controlCodec: SharedBackupControllerCodec<JsonElement>,
        controlDatasetId: String,
    ): SharedBackupController<JsonElement> = SharedBackupController(
        appId = "controller-test",
        codec = applicationCodec,
        codecForDataset = { datasetId ->
            controlCodec.takeIf { datasetId == controlDatasetId }
        },
        identity = { identity },
        transport = transport,
        registry = registry,
        cryptoOptions = SharingCryptoOptions(
            now = { java.util.Date.from(java.time.Instant.parse("2026-07-17T00:00:00.000Z")) },
            randomUuid = { "routed-${++uuidCounter}" },
        ),
    )

    private class MemorySharingTransport : SharedBackupTransport {
        val storage = SharedBackupStorage("app-folder", "exchanges-folder")
        private val datasets = mutableMapOf<String, VersionedSharedDataset>()
        private val invitations = mutableMapOf<String, SharingInvitationV1>()
        private val responses = mutableMapOf<String, SharingPublicKeyResponseV1>()
        private val permissions = mutableMapOf<String, MutableMap<String, SharedDatasetDrivePermission>>()
        var conflictNextWrite = false
        val requestedOwnership = mutableSetOf<String>()
        val acceptedOwnership = mutableSetOf<String>()
        val writerSharingEnabled = mutableSetOf<String>()
        private var counter = 0

        override suspend fun ensureStorage(): SharedBackupStorage = storage

        override suspend fun listDatasets(): List<SharedDatasetFile> =
            datasets.values.map {
                SharedDatasetFile(it.datasetId, it.fileId, it.name, it.canEdit)
            }

        override suspend fun readDataset(fileId: String): VersionedSharedDataset =
            datasets[fileId] ?: error("Missing $fileId")

        override suspend fun createDataset(
            datasetId: String,
            envelope: SharedBackupEnvelopeV1,
        ): VersionedSharedDataset {
            val fileId = "dataset-$datasetId"
            val stored = VersionedSharedDataset(
                datasetId = datasetId,
                fileId = fileId,
                name = "$datasetId.sync-kit.json",
                canEdit = true,
                envelope = envelope,
                version = "\"${++counter}\"",
            )
            datasets[fileId] = stored
            return stored
        }

        override suspend fun writeDataset(
            current: VersionedSharedDataset,
            envelope: SharedBackupEnvelopeV1,
        ): VersionedSharedDataset {
            if (conflictNextWrite) {
                conflictNextWrite = false
                throw SyncKitError(SyncKitErrorCode.CONFLICT, "Conflict")
            }
            val updated = current.copy(
                envelope = envelope,
                version = "\"${++counter}\"",
            )
            datasets[current.fileId] = updated
            return updated
        }

        override suspend fun deleteDataset(fileId: String) {
            datasets.remove(fileId)
        }

        val trashed = mutableSetOf<String>()
        override suspend fun trashDataset(fileId: String) {
            datasets.remove(fileId)
            trashed.add(fileId)
        }

        override suspend fun grantExchangeAccess(
            emailAddress: String,
            sendNotificationEmail: Boolean?,
            emailMessage: String?,
        ): ExchangeAccessResult = ExchangeAccessResult(
            drivePermissionId = "permission-$emailAddress",
            appFolderId = storage.appFolderId,
        )

        override suspend fun createInvitation(invitation: SharingInvitationV1): String {
            val fileId = "invitation-${invitation.exchangeId}"
            invitations[fileId] = invitation
            return fileId
        }

        override suspend fun createKeyResponse(response: SharingPublicKeyResponseV1): String {
            val fileId = "response-${response.exchangeId}"
            responses[fileId] = response
            return fileId
        }

        override suspend fun listExchanges(
            exchangeId: String?,
            kind: String?,
        ): List<SharedExchangeFile> {
            val invitationFiles = invitations.map { (fileId, invitation) ->
                SharedExchangeFile(fileId, invitation.exchangeId, "invitation")
            }
            val responseFiles = responses.map { (fileId, response) ->
                SharedExchangeFile(fileId, response.exchangeId, "key-response", response.keyId)
            }
            return (invitationFiles + responseFiles).filter { file ->
                (exchangeId == null || file.exchangeId == exchangeId) &&
                    (kind == null || file.kind == kind)
            }
        }

        override suspend fun readInvitation(fileId: String): SharingInvitationV1 =
            invitations[fileId] ?: error("Missing $fileId")

        override suspend fun readKeyResponse(
            fileId: String,
            expectedDrivePermissionId: String,
        ): SharedKeyResponseFile {
            val response = responses[fileId] ?: error("Missing $fileId")
            return SharedKeyResponseFile(
                fileId = fileId,
                response = response,
                ownerPermissionId = expectedDrivePermissionId,
            )
        }

        override suspend fun deleteExchange(fileId: String) {
            invitations.remove(fileId)
            responses.remove(fileId)
        }

        override suspend fun setDatasetPermission(
            fileId: String,
            emailAddress: String,
            role: SharingRole,
            existingDirectPermissionId: String?,
            hasInheritedReadAccess: Boolean,
        ): SharedDatasetPermission {
            val driveRole = if (role == SharingRole.VIEWER) "reader" else "writer"
            if (existingDirectPermissionId == null &&
                role == SharingRole.VIEWER &&
                hasInheritedReadAccess
            ) {
                return SharedDatasetPermission(role = driveRole)
            }
            val permissionId = existingDirectPermissionId ?: "permission-$emailAddress"
            val filePermissions = permissions.getOrPut(fileId) { mutableMapOf() }
            filePermissions[permissionId] = SharedDatasetDrivePermission(
                permissionId = permissionId,
                role = driveRole,
                emailAddress = emailAddress,
                inherited = false,
            )
            return SharedDatasetPermission(permissionId = permissionId, role = driveRole)
        }

        override suspend fun removeDatasetPermission(fileId: String, permissionId: String) {
            permissions[fileId]?.remove(permissionId)
        }

        override suspend fun listDatasetPermissions(
            fileId: String,
        ): List<SharedDatasetDrivePermission> =
            permissions[fileId]?.values?.toList() ?: emptyList()

        override suspend fun requestOwnershipTransfer(
            fileId: String,
            permissionId: String,
        ) {
            requestedOwnership += fileId
        }

        override suspend fun acceptOwnershipTransfer(
            fileId: String,
            permissionId: String,
        ) {
            check(fileId in requestedOwnership) { "Ownership was not requested for $fileId" }
            acceptedOwnership += fileId
        }

        override suspend fun ownershipTransferState(
            fileId: String,
            permissionId: String,
        ): ProviderOwnershipTransferState = when (fileId) {
            in acceptedOwnership -> ProviderOwnershipTransferState.OWNER
            in requestedOwnership -> ProviderOwnershipTransferState.PENDING
            else -> ProviderOwnershipTransferState.OTHER
        }

        override suspend fun setWritersCanShare(fileId: String, enabled: Boolean) {
            if (enabled) writerSharingEnabled += fileId else writerSharingEnabled -= fileId
        }

        override suspend fun listDatasetHeads(): List<SharedDatasetHead> =
            datasets.values.map {
                SharedDatasetHead(
                    datasetId = it.datasetId,
                    fileId = it.fileId,
                    version = it.version,
                    etag = it.version,
                )
            }
    }

    companion object {
        private var uuidCounter = 0
    }
}
