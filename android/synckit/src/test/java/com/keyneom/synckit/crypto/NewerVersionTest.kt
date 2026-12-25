package com.keyneom.synckit.crypto

import com.keyneom.synckit.core.SyncCodec
import com.keyneom.synckit.core.SyncKitError
import com.keyneom.synckit.core.SyncKitErrorCode
import com.keyneom.synckit.core.isNewerVersionError
import com.keyneom.synckit.sharing.ProtectedSharingIdentityCrypto
import com.keyneom.synckit.sharing.SharingCrypto
import com.keyneom.synckit.sharing.createSharingControlCodec
import com.keyneom.synckit.sharing.decodeSharingInvitationV1
import com.keyneom.synckit.sharing.parseSharingControlStateV1
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NewerVersionTest {
    private val fixture = checkNotNull(javaClass.classLoader?.getResourceAsStream("newer-versions.json"))
        .bufferedReader().use { Json.parseToJsonElement(it.readText()).jsonObject }
    private val codec = object : SyncCodec<JsonElement> {
        override fun serialize(value: JsonElement) = value.toString().toByteArray()
        override fun parse(bytes: ByteArray) = Json.parseToJsonElement(String(bytes))
        override fun merge(local: JsonElement, remote: JsonElement) = local
        override fun fingerprint(value: JsonElement) = value.toString()
        override fun updatedAt(value: JsonElement) = "2026-12-24T12:00:00.000Z"
    }
    private val snapshots = V1EnvelopeCrypto(
        V1CompatibilityProfile(
            appId = "version-app",
            filename = "version-app.json",
            aad = "version-app-v1",
            hkdfInfo = "version-app content key",
            compression = V1Compression.NONE,
            passkey = PasskeyProfile("Version App", "user", "User"),
        ),
        codec,
    )
    private val parsers: Map<String, (JsonObject) -> Any?> = mapOf(
        "sharedBackup" to { SharingCrypto.parseSharedBackupEnvelopeV1(it.toString()) },
        "invitation" to { SharingCrypto.parseSharingInvitationV1(it.toString()) },
        "keyResponse" to { SharingCrypto.parseSharingPublicKeyResponseV1(it.toString()) },
        "protectedIdentity" to { ProtectedSharingIdentityCrypto.parse(it.toString()) },
        "controlLedger" to { parseSharingControlStateV1(it) },
        "snapshot" to { snapshots.parseEnvelope(it.toString()) },
    )

    private fun errorOf(block: () -> Any?): Throwable =
        checkNotNull(runCatching(block).exceptionOrNull()) { "Expected an error." }

    @Test
    fun tellsNewerDataApartFromDamagedData() {
        val newer = fixture.getValue("newer").jsonObject
        val malformed = fixture.getValue("malformed").jsonObject
        assertEquals(parsers.keys, newer.keys)
        for ((format, parse) in parsers) {
            val error = errorOf { parse(newer.getValue(format).jsonObject) }
            assertTrue("$format: $error", error.isNewerVersionError)
            // Existing handling by code keeps working.
            assertEquals(SyncKitErrorCode.COMPATIBILITY, (error as SyncKitError).code)
            assertTrue(error.message.orEmpty().contains("Update the app"))
            assertFalse(format, errorOf { parse(malformed.getValue(format).jsonObject) }.isNewerVersionError)
        }
    }

    @Test
    fun recognizesNewerDataInsideALinkAndAnUnknownLedgerEvent() {
        val invitation = fixture.getValue("newer").jsonObject.getValue("invitation").toString()
        assertTrue(errorOf { decodeSharingInvitationV1(Base64Url.encode(invitation.toByteArray())) }.isNewerVersionError)
        val ledger = Json.parseToJsonElement(
            """
            {"schemaVersion":1,"kind":"sync-kit-sharing-control","profileId":"profile","events":[{
              "schemaVersion":1,"kind":"sync-kit-sharing-control-event","eventId":"future","profileId":"profile",
              "actorKeyId":"actor","sequence":0,"createdAt":"2026-12-24T12:00:00.000Z","signature":"AA",
              "type":"added-in-a-newer-version"}]}
            """,
        )
        assertTrue(errorOf { createSharingControlCodec().parse(ledger) }.isNewerVersionError)
        assertFalse(errorOf { createSharingControlCodec().parse(JsonNull) }.isNewerVersionError)
    }
}
