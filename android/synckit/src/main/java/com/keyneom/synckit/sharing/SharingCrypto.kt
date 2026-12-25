package com.keyneom.synckit.sharing

import com.keyneom.synckit.crypto.Base64Url
import com.keyneom.synckit.crypto.CanonicalJson
import com.keyneom.synckit.crypto.SyncKitJson
import com.keyneom.synckit.crypto.decodeVersioned
import com.keyneom.synckit.core.SyncKitError
import com.keyneom.synckit.core.SyncKitErrorCode
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

internal object SharingEcKeys {
    private val keyFactory: KeyFactory by lazy { KeyFactory.getInstance("EC") }
    private val p256: ECParameterSpec by lazy {
        AlgorithmParameters.getInstance("EC")
            .apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
    }

    fun generateIdentity(): SharingIdentity {
        val encryption = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val signing = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val encryptionPublicKey = exportUncompressedPublicKey(encryption.public)
        val signingPublicKey = exportUncompressedPublicKey(signing.public)
        val publicKey = createSharingPublicKeyV1(encryptionPublicKey, signingPublicKey)
        return SharingIdentity(
            publicKey = publicKey,
            encryptionPrivateKey = encryption.private as ECPrivateKey,
            signingPrivateKey = signing.private as ECPrivateKey,
        )
    }

    fun identityFromPrivateKeyD(
        encryptionD: ByteArray,
        signingD: ByteArray,
        publicKey: SharingPublicKeyV1,
    ): SharingIdentity {
        val encryptionPrivate = privateKeyFromD(encryptionD)
        val signingPrivate = privateKeyFromD(signingD)
        return SharingIdentity(
            publicKey = publicKey,
            encryptionPrivateKey = encryptionPrivate,
            signingPrivateKey = signingPrivate,
        )
    }

    fun createSharingPublicKeyV1(
        encryptionPublicKey: String,
        signingPublicKey: String,
    ): SharingPublicKeyV1 {
        val digest = MessageDigest.getInstance("SHA-256").digest(
            CanonicalJson.encodeAad(
                buildJsonObject {
                    put("encryptionAlgorithm", SHARING_ENCRYPTION_ALGORITHM)
                    put("encryptionPublicKey", encryptionPublicKey)
                    put("signatureAlgorithm", SHARING_SIGNATURE_ALGORITHM)
                    put("signingPublicKey", signingPublicKey)
                },
            ),
        )
        return SharingPublicKeyV1(
            keyId = Base64Url.encode(digest),
            encryptionAlgorithm = SHARING_ENCRYPTION_ALGORITHM,
            encryptionPublicKey = encryptionPublicKey,
            signatureAlgorithm = SHARING_SIGNATURE_ALGORITHM,
            signingPublicKey = signingPublicKey,
        )
    }

    fun exportUncompressedPublicKey(publicKey: PublicKey): String {
        val ecPublic = publicKey as ECPublicKey
        val x = ecPublic.w.affineX.toByteArray().padTo(32)
        val y = ecPublic.w.affineY.toByteArray().padTo(32)
        return Base64Url.encode(byteArrayOf(4) + x + y)
    }

    fun publicKeyFromUncompressed(raw: ByteArray): PublicKey {
        require(raw.size == 65 && raw[0] == 4.toByte()) {
            "Expected uncompressed P-256 key."
        }
        val x = BigInteger(1, raw.copyOfRange(1, 33))
        val y = BigInteger(1, raw.copyOfRange(33, 65))
        return keyFactory.generatePublic(ECPublicKeySpec(ECPoint(x, y), p256))
    }

    fun privateKeyFromD(d: ByteArray): ECPrivateKey =
        keyFactory.generatePrivate(
            ECPrivateKeySpec(BigInteger(1, d), p256),
        ) as ECPrivateKey

    fun ecdh(privateKey: PrivateKey, publicKey: PublicKey): ByteArray {
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(privateKey)
        agreement.doPhase(publicKey, true)
        return agreement.generateSecret()
    }

    // The sharing protocol exchanges P1363 (raw r||s) signatures because that
    // is WebCrypto's native ECDSA form. Android's providers do not ship the
    // SHA256withECDSAinP1363Format algorithm (it is desktop-JDK only), so sign
    // with the universally available DER variant and convert.
    fun sign(privateKey: ECPrivateKey, message: ByteArray): ByteArray {
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(privateKey)
        signature.update(message)
        return derToP1363(signature.sign())
    }

    fun verify(publicKey: PublicKey, message: ByteArray, proof: ByteArray): Boolean {
        val derProof = try {
            p1363ToDer(proof)
        } catch (_: IllegalArgumentException) {
            return false
        }
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initVerify(publicKey)
        signature.update(message)
        return signature.verify(derProof)
    }

    private const val P256_COMPONENT_SIZE = 32

    private fun derToP1363(der: ByteArray): ByteArray {
        // DER: SEQUENCE { INTEGER r, INTEGER s }. A P-256 signature is at most
        // 72 bytes, so all DER lengths fit in a single byte.
        require(der.size > 2 && der[0] == 0x30.toByte()) { "Malformed DER signature." }
        var index = 2
        fun readInteger(): ByteArray {
            require(index + 2 <= der.size && der[index] == 0x02.toByte()) {
                "Malformed DER signature."
            }
            val length = der[index + 1].toInt() and 0xff
            val start = index + 2
            require(start + length <= der.size) { "Malformed DER signature." }
            index = start + length
            return der.copyOfRange(start, index)
        }
        return p1363Component(readInteger()) + p1363Component(readInteger())
    }

    private fun p1363Component(value: ByteArray): ByteArray {
        val significant = value.dropWhile { it == 0.toByte() }
        require(significant.size <= P256_COMPONENT_SIZE) {
            "Malformed DER signature component."
        }
        return ByteArray(P256_COMPONENT_SIZE - significant.size) +
            significant.toByteArray()
    }

    private fun p1363ToDer(p1363: ByteArray): ByteArray {
        require(p1363.size == P256_COMPONENT_SIZE * 2) {
            "Expected a ${P256_COMPONENT_SIZE * 2}-byte P-256 signature."
        }
        val body = derInteger(p1363.copyOfRange(0, P256_COMPONENT_SIZE)) +
            derInteger(p1363.copyOfRange(P256_COMPONENT_SIZE, P256_COMPONENT_SIZE * 2))
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    private fun derInteger(value: ByteArray): ByteArray {
        val significant = value.dropWhile { it == 0.toByte() }
            .ifEmpty { listOf(0.toByte()) }
        val padded = if (significant.first().toInt() and 0x80 != 0) {
            listOf(0.toByte()) + significant
        } else {
            significant
        }
        return byteArrayOf(0x02, padded.size.toByte()) + padded.toByteArray()
    }

    fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        val output = ByteArray(length)
        var previous = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < length) {
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(previous)
            mac.update(info)
            mac.update(counter++.toByte())
            previous = mac.doFinal()
            val copied = minOf(previous.size, length - offset)
            System.arraycopy(previous, 0, output, offset, copied)
            offset += copied
        }
        prk.fill(0)
        return output
    }

    fun decryptAesGcm(key: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(key, "AES"),
            GCMParameterSpec(128, nonce),
        )
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }

    fun encryptAesGcm(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(key, "AES"),
            GCMParameterSpec(128, nonce),
        )
        cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    fun digestSha256(value: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(value)

    fun signingPublicKey(participant: SharingPublicKeyV1): PublicKey =
        publicKeyFromUncompressed(Base64Url.decode(participant.signingPublicKey))

    fun signingPublicKey(participant: SharedBackupParticipantV1): PublicKey =
        signingPublicKey(
            SharingPublicKeyV1(
                keyId = participant.keyId,
                encryptionAlgorithm = participant.encryptionAlgorithm,
                encryptionPublicKey = participant.encryptionPublicKey,
                signatureAlgorithm = participant.signatureAlgorithm,
                signingPublicKey = participant.signingPublicKey,
            ),
        )

    fun signingPublicKey(response: SharingPublicKeyResponseV1): PublicKey =
        signingPublicKey(
            SharingPublicKeyV1(
                keyId = response.keyId,
                encryptionAlgorithm = response.encryptionAlgorithm,
                encryptionPublicKey = response.encryptionPublicKey,
                signatureAlgorithm = response.signatureAlgorithm,
                signingPublicKey = response.signingPublicKey,
            ),
        )

    fun encryptionPublicKey(participant: SharingPublicKeyV1): PublicKey =
        publicKeyFromUncompressed(Base64Url.decode(participant.encryptionPublicKey))

    fun encryptionPublicKey(participant: SharedBackupParticipantV1): PublicKey =
        encryptionPublicKey(
            SharingPublicKeyV1(
                keyId = participant.keyId,
                encryptionAlgorithm = participant.encryptionAlgorithm,
                encryptionPublicKey = participant.encryptionPublicKey,
                signatureAlgorithm = participant.signatureAlgorithm,
                signingPublicKey = participant.signingPublicKey,
            ),
        )

    private fun ByteArray.padTo(length: Int): ByteArray {
        if (size == length) return this
        if (size > length) return copyOfRange(size - length, size)
        return ByteArray(length - size) + this
    }
}

data class SharingIdentity(
    val publicKey: SharingPublicKeyV1,
    val encryptionPrivateKey: ECPrivateKey,
    val signingPrivateKey: ECPrivateKey,
)

data class SharedBackupParticipantInput(
    val publicKey: SharingPublicKeyV1,
    val role: SharingRole,
    val accepted: SharingAcceptanceProvenanceV1? = null,
)

data class AcceptedSharingGrantV1(
    val datasetId: String,
    val participant: SharedBackupParticipantInput,
)

data class SharingCryptoOptions(
    val now: () -> java.util.Date = { java.util.Date() },
    val randomUuid: () -> String = { java.util.UUID.randomUUID().toString() },
    val randomBytes: (Int) -> ByteArray = { length ->
        ByteArray(length).also { java.security.SecureRandom().nextBytes(it) }
    },
)

object SharingCrypto {
    fun generateIdentity(): SharingIdentity = SharingEcKeys.generateIdentity()

    fun parseSharedBackupEnvelopeV1(json: String): SharedBackupEnvelopeV1 =
        SharingParsing.parseSharedBackupEnvelopeV1(
            decodeVersioned(json, SharedBackupEnvelopeV1.serializer(), 2, "shared backup", SHARED_BACKUP_KIND),
        )

    fun parseSharedBackupEnvelopeV1(envelope: SharedBackupEnvelopeV1): SharedBackupEnvelopeV1 =
        SharingParsing.parseSharedBackupEnvelopeV1(envelope)

    fun parseSharingInvitationV1(json: String): SharingInvitationV1 =
        parseSharingInvitationV1(
            decodeVersioned(json, SharingInvitationV1.serializer(), 1, "sharing invitation", SHARING_INVITATION_KIND),
        )

    fun parseSharingInvitationV1(value: SharingInvitationV1): SharingInvitationV1 =
        SharingParsing.parseSharingInvitationV1(value)

    fun parseSharingPublicKeyResponseV1(json: String): SharingPublicKeyResponseV1 =
        parseSharingPublicKeyResponseV1(
            decodeVersioned(json, SharingPublicKeyResponseV1.serializer(), 1, "public-key response", SHARING_KEY_KIND),
        )

    fun parseSharingPublicKeyResponseV1(value: SharingPublicKeyResponseV1): SharingPublicKeyResponseV1 =
        SharingParsing.parseSharingPublicKeyResponseV1(value)

    fun verifySharedBackupEnvelopeV1(
        envelope: SharedBackupEnvelopeV1,
        options: VerifySharedBackupOptions = VerifySharedBackupOptions(),
    ): SharedBackupEnvelopeV1 {
        val parsed = parseSharedBackupEnvelopeV1(envelope)
        val participants = verifyAccessControl(
            parsed.accessControl,
            options.trustedOwnerKeyId,
            parsed.appId,
            parsed.backupId,
        )
        val author = sharedBackupParticipant(parsed, parsed.authorKeyId)
            ?: throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "The shared-backup author is not an authorized writer.",
            )
        if (!canWriteSharedBackup(author.role)) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "The shared-backup author is not an authorized writer.",
            )
        }
        assertParticipantKeys(participants)
        val unsigned = envelopeJsonWithoutSignature(parsed)
        if (!SharingEcKeys.verify(
                SharingEcKeys.signingPublicKey(author),
                CanonicalJson.encodeAad(unsigned),
                Base64Url.decode(parsed.signature),
            )
        ) {
            throw SyncKitError(
                SyncKitErrorCode.CRYPTO,
                "The shared-backup signature is invalid.",
            )
        }
        return parsed
    }

    fun <T> decryptSharedBackupEnvelopeV1(
        envelope: SharedBackupEnvelopeV1,
        codec: SharedBackupCodec<T>,
        identity: SharingIdentity,
        options: VerifySharedBackupOptions = VerifySharedBackupOptions(),
    ): T {
        assertIdentity(identity)
        val verified = verifySharedBackupEnvelopeV1(envelope, options)
        sharedBackupKeyHolder(verified, identity.publicKey.keyId)
            ?: throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "This identity is not a participant in the shared backup.",
            )
        val grant = verified.keyGrants.find { it.recipientKeyId == identity.publicKey.keyId }
            ?: throw SyncKitError(
                SyncKitErrorCode.KEY,
                "No content-key grant exists for this identity.",
            )
        val header = sharedBackupHeaderJson(verified)
        val rawContentKey = try {
            unwrapContentKey(grant, header, identity.encryptionPrivateKey)
        } catch (error: Exception) {
            throw SyncKitError(
                SyncKitErrorCode.KEY,
                "This identity could not unwrap the shared-backup content key.",
                error,
            )
        }
        try {
            val plaintext = SharingEcKeys.decryptAesGcm(
                rawContentKey,
                Base64Url.decode(verified.payloadNonce),
                CanonicalJson.encodeAad(header),
                Base64Url.decode(verified.ciphertext),
            )
            return try {
                codec.parse(SyncKitJson.instance.parseToJsonElement(plaintext.toString(Charsets.UTF_8)))
            } catch (error: Exception) {
                throw SyncKitError(
                    SyncKitErrorCode.COMPATIBILITY,
                    "The decrypted shared-backup payload is invalid.",
                    error,
                )
            }
        } catch (error: SyncKitError) {
            throw error
        } catch (error: Exception) {
            throw SyncKitError(
                SyncKitErrorCode.CRYPTO,
                "This identity could not decrypt the shared backup.",
                error,
            )
        } finally {
            rawContentKey.fill(0)
        }
    }

    fun verifySharingInvitationV1(
        invitation: SharingInvitationV1,
        options: SharingCryptoOptions = SharingCryptoOptions(),
    ): SharingInvitationV1 {
        val parsed = parseSharingInvitationV1(invitation)
        val expectedOwner = SharingEcKeys.createSharingPublicKeyV1(
            parsed.owner.encryptionPublicKey,
            parsed.owner.signingPublicKey,
        )
        if (expectedOwner.keyId != parsed.owner.keyId) {
            throw SyncKitError(
                SyncKitErrorCode.KEY,
                "The invitation owner fingerprint does not match its keys.",
            )
        }
        val unsigned = invitationJsonWithoutSignature(parsed)
        if (!SharingEcKeys.verify(
                SharingEcKeys.signingPublicKey(parsed.owner),
                CanonicalJson.encodeAad(unsigned),
                Base64Url.decode(parsed.signature),
            )
        ) {
            throw SyncKitError(
                SyncKitErrorCode.CRYPTO,
                "The sharing invitation signature is invalid.",
            )
        }
        parsed.expiresAt?.let { expiresAt ->
            if (java.time.Instant.parse(expiresAt).toEpochMilli() <= options.now().time) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "The sharing invitation has expired.",
                )
            }
        }
        return parsed
    }

    fun verifySharingPublicKeyResponseV1(response: SharingPublicKeyResponseV1): SharingPublicKeyResponseV1 {
        val parsed = parseSharingPublicKeyResponseV1(response)
        val expectedKey = SharingEcKeys.createSharingPublicKeyV1(
            parsed.encryptionPublicKey,
            parsed.signingPublicKey,
        )
        if (expectedKey.keyId != parsed.keyId) {
            throw SyncKitError(
                SyncKitErrorCode.KEY,
                "The public-key response fingerprint does not match its keys.",
            )
        }
        val unsigned = responseJsonWithoutProof(parsed)
        if (!SharingEcKeys.verify(
                SharingEcKeys.signingPublicKey(parsed),
                CanonicalJson.encodeAad(unsigned),
                Base64Url.decode(parsed.proof),
            )
        ) {
            throw SyncKitError(
                SyncKitErrorCode.KEY,
                "The public-key response does not prove possession of its signing key.",
            )
        }
        return parsed
    }

    fun createSharingPublicKeyResponseV1(
        identity: SharingIdentity,
        appId: String,
        exchangeId: String,
        options: SharingCryptoOptions = SharingCryptoOptions(),
        accountBinding: SharingAccountBindingV1? = null,
    ): SharingPublicKeyResponseV1 {
        requireNonEmpty(appId, "appId")
        requireNonEmpty(exchangeId, "exchangeId")
        assertIdentity(identity)
        val unsigned = buildJsonObject {
            put("schemaVersion", 1)
            put("kind", SHARING_KEY_KIND)
            put("appId", appId)
            put("exchangeId", exchangeId)
            put("createdAt", options.now().toInstant().toString())
            put("keyId", identity.publicKey.keyId)
            put("encryptionAlgorithm", identity.publicKey.encryptionAlgorithm)
            put("encryptionPublicKey", identity.publicKey.encryptionPublicKey)
            put("signatureAlgorithm", identity.publicKey.signatureAlgorithm)
            put("signingPublicKey", identity.publicKey.signingPublicKey)
            accountBinding?.let { binding ->
                put("accountBinding", SyncKitJson.instance.encodeToJsonElement(
                    SharingAccountBindingV1.serializer(),
                    binding,
                ))
            }
        }
        val proof = SharingEcKeys.sign(
            identity.signingPrivateKey,
            CanonicalJson.encodeAad(unsigned),
        )
        return parseSharingPublicKeyResponseV1(
            SyncKitJson.instance.decodeFromJsonElement(
                SharingPublicKeyResponseV1.serializer(),
                buildJsonObject {
                    unsigned.forEach { (key, value) -> put(key, value) }
                    put("proof", Base64Url.encode(proof))
                },
            ),
        )
    }

    fun createSharingInvitationV1(
        identity: SharingIdentity,
        input: CreateSharingInvitationInput,
        options: SharingCryptoOptions = SharingCryptoOptions(),
    ): SharingInvitationV1 {
        requireNonEmpty(input.appId, "appId")
        requireNonEmpty(input.appFolderId, "appFolderId")
        requireNonEmpty(input.recipientDrivePermissionId, "recipientDrivePermissionId")
        val requestedGrants = normalizedRequestedGrants(input.requestedGrants)
        assertIdentity(identity)
        val unsigned = buildJsonObject {
            put("schemaVersion", 1)
            put("kind", SHARING_INVITATION_KIND)
            put("appId", input.appId)
            put("appFolderId", input.appFolderId)
            put("exchangeId", input.exchangeId ?: options.randomUuid())
            put("recipientDrivePermissionId", input.recipientDrivePermissionId)
            put(
                "requestedGrants",
                SyncKitJson.instance.encodeToJsonElement(
                    kotlinx.serialization.builtins.ListSerializer(SharingDatasetGrantV1.serializer()),
                    requestedGrants,
                ),
            )
            put("trustedOwnerKeyId", input.trustedOwnerKeyId ?: identity.publicKey.keyId)
            put("createdAt", options.now().toInstant().toString())
            input.expiresAt?.let { put("expiresAt", it) }
            put(
                "owner",
                SyncKitJson.instance.encodeToJsonElement(
                    SharingPublicKeyV1.serializer(),
                    identity.publicKey,
                ),
            )
        }
        val signature = SharingEcKeys.sign(
            identity.signingPrivateKey,
            CanonicalJson.encodeAad(unsigned),
        )
        return parseSharingInvitationV1(
            SyncKitJson.instance.decodeFromJsonElement(
                SharingInvitationV1.serializer(),
                buildJsonObject {
                    unsigned.forEach { (key, value) -> put(key, value) }
                    put("signature", Base64Url.encode(signature))
                },
            ),
        )
    }

    fun acceptSharingPublicKeyResponseV1(
        invitation: SharingInvitationV1,
        response: SharingPublicKeyResponseV1,
        acceptedByKeyId: String,
        drivePermissionId: String,
        options: SharingCryptoOptions = SharingCryptoOptions(),
        googleSubject: String? = null,
    ): List<AcceptedSharingGrantV1> {
        requireNonEmpty(acceptedByKeyId, "acceptedByKeyId")
        requireNonEmpty(drivePermissionId, "drivePermissionId")
        val verifiedInvitation = verifySharingInvitationV1(invitation, options)
        val verifiedResponse = verifySharingPublicKeyResponseV1(response)
        if (
            verifiedResponse.appId != verifiedInvitation.appId ||
            verifiedResponse.exchangeId != verifiedInvitation.exchangeId
        ) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "The public-key response does not match this invitation.",
            )
        }
        if (drivePermissionId != verifiedInvitation.recipientDrivePermissionId) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "The response Drive account does not match the invited account.",
            )
        }
        val accepted = SharingAcceptanceProvenanceV1(
            exchangeId = verifiedInvitation.exchangeId,
            drivePermissionId = drivePermissionId,
            acceptedAt = options.now().toInstant().toString(),
            acceptedByKeyId = acceptedByKeyId,
            googleSubject = googleSubject,
        )
        return verifiedInvitation.requestedGrants.map { grant ->
            AcceptedSharingGrantV1(
                datasetId = grant.datasetId,
                participant = SharedBackupParticipantInput(
                    publicKey = publicKeyFromResponse(verifiedResponse),
                    role = grant.role,
                    accepted = accepted,
                ),
            )
        }
    }

    fun createSharedBackupOwnershipTransferProposalV1(
        inputs: List<SharedBackupEnvelopeV1>,
        identity: SharingIdentity,
        input: SharedBackupOwnershipTransferInput,
        options: SharingCryptoOptions = SharingCryptoOptions(),
    ): SharedBackupOwnershipTransferV1 {
        if (inputs.isEmpty()) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "Ownership transfer requires datasets.",
            )
        }
        requireNonEmpty(input.toKeyId, "toKeyId")
        assertIdentity(identity)
        val envelopes = inputs.map { verifySharedBackupEnvelopeV1(it) }
        val appId = envelopes.first().appId
        val datasets = envelopes.map { envelope ->
            if (envelope.appId != appId) {
                throw SyncKitError(
                    SyncKitErrorCode.COMPATIBILITY,
                    "An ownership transfer cannot span applications.",
                )
            }
            val owner = sharedBackupParticipants(envelope).find {
                it.role == SharingRole.OWNER
            }
            if (owner?.keyId != identity.publicKey.keyId) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "This identity does not own dataset ${envelope.backupId}.",
                )
            }
            val recipient = sharedBackupParticipant(envelope, input.toKeyId)
            if (recipient?.accepted == null) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "The proposed owner is not fully enrolled in dataset ${envelope.backupId}.",
                )
            }
            SharedBackupOwnershipTransferDatasetV1(
                datasetId = envelope.backupId,
                revisionId = envelope.revisionId,
                accessControlHash = accessControlHash(envelope.accessControl.last()),
                providerPermissionId = input.providerPermissionIds[envelope.backupId].orEmpty(),
            )
        }.sortedWith { left, right ->
            CanonicalJson.compareUtf16CodeUnits(left.datasetId, right.datasetId)
        }
        if (datasets.distinctBy { it.datasetId }.size != datasets.size) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "Ownership-transfer datasets must be unique.",
            )
        }
        val unsigned = SharedBackupOwnershipTransferV1(
            schemaVersion = 1,
            kind = SHARING_OWNERSHIP_TRANSFER_KIND,
            transferId = input.transferId ?: options.randomUuid(),
            appId = appId,
            fromKeyId = identity.publicKey.keyId,
            toKeyId = input.toKeyId,
            previousOwnerRole = input.previousOwnerRole,
            datasets = datasets,
            providerObjects = input.providerObjects,
            createdAt = input.createdAt ?: options.now().toInstant().toString(),
            expiresAt = input.expiresAt,
            ownerProof = "",
        )
        val proof = Base64Url.encode(
            SharingEcKeys.sign(
                identity.signingPrivateKey,
                CanonicalJson.encodeAad(ownershipTransferUnsignedJson(unsigned)),
            ),
        )
        return SharingParsing.parseSharedBackupOwnershipTransferV1(
            unsigned.copy(ownerProof = proof),
        )
    }

    fun acceptSharedBackupOwnershipTransferV1(
        input: SharedBackupOwnershipTransferV1,
        envelopes: List<SharedBackupEnvelopeV1>,
        identity: SharingIdentity,
        options: SharingCryptoOptions = SharingCryptoOptions(),
    ): SharedBackupOwnershipTransferV1 {
        val transfer = SharingParsing.parseSharedBackupOwnershipTransferV1(input)
        assertIdentity(identity)
        if (identity.publicKey.keyId != transfer.toKeyId) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "Only the proposed owner can accept this ownership transfer.",
            )
        }
        if (transfer.newOwnerProof != null) {
            throw SyncKitError(
                SyncKitErrorCode.CONFLICT,
                "The ownership transfer is already accepted.",
            )
        }
        transfer.expiresAt?.let {
            if (options.now().toInstant().isAfter(java.time.Instant.parse(it))) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "The ownership transfer has expired.",
                )
            }
        }
        verifyOwnershipTransferManifest(transfer, envelopes, requireAccepted = false)
        val proof = Base64Url.encode(
            SharingEcKeys.sign(
                identity.signingPrivateKey,
                CanonicalJson.encodeAad(ownershipTransferAcceptanceJson(transfer)),
            ),
        )
        return SharingParsing.parseSharedBackupOwnershipTransferV1(
            transfer.copy(newOwnerProof = proof),
            requireAccepted = true,
        )
    }

    fun <T> createSharedBackupEnvelopeV1(
        value: T,
        codec: SharedBackupCodec<T>,
        identity: SharingIdentity,
        input: CreateSharedBackupEnvelopeInput,
        options: SharingCryptoOptions = SharingCryptoOptions(),
    ): SharedBackupEnvelopeV1 {
        requireNonEmpty(input.appId, "appId")
        requireNonEmpty(input.backupId, "backupId")
        assertIdentity(identity)
        input.keyRotationPreviousIdentity?.let { assertIdentity(it) }
        val authorizedRotation = input.participantKeys?.rotation
        if (authorizedRotation != null &&
            (input.keyRotationPreviousIdentity != null || input.ownershipTransfer != null)
        ) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "An authorized key rotation cannot be combined with another rotation or a transfer.",
            )
        }
        val participants = applyAuthorizedRotation(normalizedParticipants(input.participants), authorizedRotation)
        val author = participants.find { it.keyId == identity.publicKey.keyId }
            ?: throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "The author is not allowed to write this shared backup.",
            )
        val isOwnershipTransferAuthor =
            input.ownershipTransfer?.toKeyId == identity.publicKey.keyId
        if (!canWriteSharedBackup(author.role) && !isOwnershipTransferAuthor) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "The author is not allowed to write this shared backup.",
            )
        }
        val previous = input.previous?.let { verifySharedBackupEnvelopeV1(it) }
        if (input.keyRotationPreviousIdentity != null && input.ownershipTransfer != null) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "A revision cannot rotate a key and transfer ownership.",
            )
        }
        assertParticipantKeys(participants)
        input.ownershipTransfer?.let { transfer ->
            if (previous == null) {
                throw SyncKitError(
                    SyncKitErrorCode.CONFIGURATION,
                    "Ownership transfer requires a previous revision.",
                )
            }
            verifyOwnershipTransferForDataset(
                transfer,
                previous,
                participants,
                identity.publicKey.keyId,
            )
        }
        if (authorizedRotation != null) {
            // Its authority comes from the participant's signed operation, not
            // the revision author; the chain check below enforces all of it.
            if (previous == null) {
                throw SyncKitError(
                    SyncKitErrorCode.CONFIGURATION,
                    "An authorized key rotation requires a previous revision.",
                )
            }
        } else {
            assertRevisionAuthority(
                input.appId,
                input.backupId,
                participants,
                identity.publicKey.keyId,
                previous,
                input.keyRotationPreviousIdentity?.publicKey?.keyId,
                input.ownershipTransfer,
            )
        }
        val participantKeys = resolveParticipantKeys(
            previous,
            participants,
            input.participantKeys,
            input.keyRotationPreviousIdentity?.let { it.publicKey.keyId to identity.publicKey.keyId }
                ?: authorizedRotation?.let { it.fromKeyId to it.to.keyId },
        )
        val accessControl = createAccessControl(
            input.appId,
            input.backupId,
            participants,
            identity,
            previous,
            input.keyRotationPreviousIdentity,
            input.ownershipTransfer,
            participantKeys,
        )
        if (accessControl !== previous?.accessControl) {
            // Refuse to write a revision no reader would accept, with the
            // reader's exact reason, rather than producing an unreadable file.
            verifyAccessControl(accessControl, null, input.appId, input.backupId)
        }
        val revisionId = input.revisionId ?: options.randomUuid()
        val createdAt = input.createdAt ?: options.now().toInstant().toString()
        requireNonEmpty(revisionId, "revisionId")
        val header = buildJsonObject {
            put("schemaVersion", if (accessControlUsesParticipantKeys(accessControl)) 2 else 1)
            put("kind", SHARED_BACKUP_KIND)
            put("algorithm", SHARING_CONTENT_ALGORITHM)
            put("appId", input.appId)
            put("backupId", input.backupId)
            put("revisionId", revisionId)
            previous?.let { put("parentRevisionId", it.revisionId) }
            previous?.let {
                val ancestors = (it.revisionAncestors.orEmpty() + it.revisionId)
                    .takeLast(SHARED_BACKUP_MAX_REVISION_ANCESTORS)
                put(
                    "revisionAncestors",
                    SyncKitJson.instance.encodeToJsonElement(
                        kotlinx.serialization.builtins.ListSerializer(kotlinx.serialization.serializer()),
                        ancestors,
                    ),
                )
            }
            put("createdAt", createdAt)
            put("authorKeyId", identity.publicKey.keyId)
        }
        val rawContentKey = options.randomBytes(32)
        try {
            val payloadNonce = options.randomBytes(12)
            val serialized = try {
                codec.serialize(value)
            } catch (error: Exception) {
                throw SyncKitError(
                    SyncKitErrorCode.COMPATIBILITY,
                    "Shared-backup serialization failed.",
                    error,
                )
            }
            val ciphertext = SharingEcKeys.encryptAesGcm(
                rawContentKey,
                payloadNonce,
                CanonicalJson.encodeAad(header),
                SyncKitJson.instance.encodeToString(JsonElement.serializer(), serialized)
                    .toByteArray(Charsets.UTF_8),
            )
            val keyGrants = (participants.map { publicKeyOf(it) } + participantKeys.keys.map { it.publicKey })
                .map { recipient -> createKeyGrant(rawContentKey, header, recipient, options) }
            val unsigned = buildJsonObject {
                header.forEach { (key, value) -> put(key, value) }
                put(
                    "accessControl",
                    SyncKitJson.instance.encodeToJsonElement(
                        kotlinx.serialization.builtins.ListSerializer(SharedBackupAccessV1.serializer()),
                        accessControl,
                    ),
                )
                put(
                    "keyGrants",
                    SyncKitJson.instance.encodeToJsonElement(
                        kotlinx.serialization.builtins.ListSerializer(SharedBackupKeyGrantV1.serializer()),
                        keyGrants,
                    ),
                )
                put("payloadNonce", Base64Url.encode(payloadNonce))
                put("ciphertext", Base64Url.encode(ciphertext))
            }
            val signature = SharingEcKeys.sign(
                identity.signingPrivateKey,
                CanonicalJson.encodeAad(unsigned),
            )
            return parseSharedBackupEnvelopeV1(
                SyncKitJson.instance.decodeFromJsonElement(
                    SharedBackupEnvelopeV1.serializer(),
                    buildJsonObject {
                        unsigned.forEach { (key, value) -> put(key, value) }
                        put("signature", Base64Url.encode(signature))
                    },
                ),
            )
        } finally {
            rawContentKey.fill(0)
        }
    }

    private fun unwrapContentKey(
        grant: SharedBackupKeyGrantV1,
        header: JsonElement,
        privateKey: ECPrivateKey,
    ): ByteArray {
        val grantHeader = buildJsonObject {
            put("appId", (header as JsonObject)["appId"]!!)
            put("backupId", header["backupId"]!!)
            put("revisionId", header["revisionId"]!!)
            put("recipientKeyId", grant.recipientKeyId)
            put("ephemeralPublicKey", grant.ephemeralPublicKey)
            put("kdfSalt", grant.kdfSalt)
            put("nonce", grant.nonce)
        }
        val wrappingKey = deriveWrappingKey(
            privateKey,
            SharingEcKeys.publicKeyFromUncompressed(Base64Url.decode(grant.ephemeralPublicKey)),
            Base64Url.decode(grant.kdfSalt),
            grantHeader,
        )
        return SharingEcKeys.decryptAesGcm(
            wrappingKey,
            Base64Url.decode(grant.nonce),
            CanonicalJson.encodeAad(grantHeader),
            Base64Url.decode(grant.wrappedContentKey),
        )
    }

    private fun deriveWrappingKey(
        privateKey: ECPrivateKey,
        publicKey: PublicKey,
        salt: ByteArray,
        context: JsonElement,
    ): ByteArray {
        val secret = SharingEcKeys.ecdh(privateKey, publicKey)
        try {
            val info = ("sync-kit-sharing-v1:" + CanonicalJson.encode(context))
                .toByteArray(Charsets.UTF_8)
            return SharingEcKeys.hkdf(secret, salt, info, 32)
        } finally {
            secret.fill(0)
        }
    }

    private fun createKeyGrant(
        rawContentKey: ByteArray,
        header: JsonElement,
        participant: SharingPublicKeyV1,
        options: SharingCryptoOptions,
    ): SharedBackupKeyGrantV1 {
        val ephemeral = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val ephemeralPublicKey = SharingEcKeys.exportUncompressedPublicKey(ephemeral.public)
        val kdfSalt = options.randomBytes(32)
        val nonce = options.randomBytes(12)
        val grantHeader = buildJsonObject {
            put("appId", (header as JsonObject)["appId"]!!)
            put("backupId", header["backupId"]!!)
            put("revisionId", header["revisionId"]!!)
            put("recipientKeyId", participant.keyId)
            put("ephemeralPublicKey", ephemeralPublicKey)
            put("kdfSalt", Base64Url.encode(kdfSalt))
            put("nonce", Base64Url.encode(nonce))
        }
        val wrappingKey = deriveWrappingKey(
            ephemeral.private as ECPrivateKey,
            SharingEcKeys.encryptionPublicKey(participant),
            kdfSalt,
            grantHeader,
        )
        val wrappedContentKey = SharingEcKeys.encryptAesGcm(
            wrappingKey,
            nonce,
            CanonicalJson.encodeAad(grantHeader),
            rawContentKey,
        )
        return SharedBackupKeyGrantV1(
            recipientKeyId = participant.keyId,
            ephemeralPublicKey = ephemeralPublicKey,
            kdfSalt = Base64Url.encode(kdfSalt),
            nonce = Base64Url.encode(nonce),
            wrappedContentKey = Base64Url.encode(wrappedContentKey),
        )
    }

    private fun createAccessControl(
        appId: String,
        backupId: String,
        participants: List<SharedBackupParticipantV1>,
        identity: SharingIdentity,
        previous: SharedBackupEnvelopeV1?,
        previousIdentity: SharingIdentity?,
        ownershipTransfer: SharedBackupOwnershipTransferV1?,
        participantKeys: ResolvedParticipantKeys = ResolvedParticipantKeys(),
    ): List<SharedBackupAccessV1> {
        val priorAccess = previous?.accessControl?.lastOrNull()
        if (
            previous != null && priorAccess != null &&
            participantKeys.rotation == null &&
            canonicalParticipants(sharedBackupParticipants(previous)) == canonicalParticipants(participants) &&
            participantKeysPolicy(priorAccess) == participantKeys.policy &&
            canonicalAdditionalKeys(priorAccess.additionalKeys.orEmpty()) ==
            canonicalAdditionalKeys(participantKeys.keys) &&
            participantKeys.removals.isEmpty()
        ) {
            return previous.accessControl
        }
        val sequence = previous?.accessControl?.size ?: 0
        val previousHash = priorAccess?.let { accessControlHash(it) }
        val rotationUnsigned = previousIdentity?.let {
            buildJsonObject {
                put("appId", appId)
                put("backupId", backupId)
                put("sequence", sequence)
                previousHash?.let { hash -> put("previousHash", hash) }
                put("fromKeyId", it.publicKey.keyId)
                put("toKeyId", identity.publicKey.keyId)
                put("participants", participantsJson(participants))
            }
        }
        val keyRotation = previousIdentity?.let {
            SharedBackupKeyRotationV1(
                fromKeyId = it.publicKey.keyId,
                toKeyId = identity.publicKey.keyId,
                newKeyProof = Base64Url.encode(
                    SharingEcKeys.sign(
                        identity.signingPrivateKey,
                        CanonicalJson.encodeAad(rotationUnsigned!!),
                    ),
                ),
            )
        } ?: participantKeys.rotation?.let {
            SharedBackupKeyRotationV1(
                fromKeyId = it.fromKeyId,
                toKeyId = it.to.keyId,
                newKeyProof = it.newKeyProof,
                authorizedByKeyId = it.authorizedByKeyId,
                authorization = it.authorization,
            )
        }
        val accessSigner = previousIdentity ?: participantKeys.accessAuthor ?: identity
        val draft = SharedBackupAccessV1(
            appId = appId,
            backupId = backupId,
            sequence = sequence,
            previousHash = previousHash,
            authorKeyId = accessSigner.publicKey.keyId,
            participants = participants,
            keyRotation = keyRotation,
            ownershipTransfer = ownershipTransfer,
            signature = "",
            participantKeysPolicy = if (participantKeys.policy) PARTICIPANT_KEYS_ENABLED else null,
            additionalKeys = participantKeys.keys.ifEmpty { null },
            removedAdditionalKeys = participantKeys.removals.ifEmpty { null },
        )
        // Signed over exactly what the verifier rebuilds, so the two cannot drift.
        val entry = draft.copy(
            signature = Base64Url.encode(
                SharingEcKeys.sign(
                    accessSigner.signingPrivateKey,
                    CanonicalJson.encodeAad(accessEntryJsonWithoutSignature(draft)),
                ),
            ),
        )
        return (previous?.accessControl.orEmpty()) + entry
    }

    private fun verifyAccessControl(
        accessControl: List<SharedBackupAccessV1>,
        trustedOwnerKeyId: String?,
        appId: String,
        backupId: String,
    ): List<SharedBackupParticipantV1> {
        var previous: SharedBackupAccessV1? = null
        var ownerKeyId: String? = null
        // An addition that was removed can never be re-added from the same signature.
        val revokedAdditions = mutableSetOf<String>()
        for (entry in accessControl) {
            if (
                (entry.appId != null || entry.backupId != null) &&
                (entry.appId != appId || entry.backupId != backupId)
            ) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "An access-control entry belongs to another dataset.",
                )
            }
            assertParticipantKeys(entry.participants)
            assertAdditionalKeys(entry.additionalKeys.orEmpty())
            val owner = entry.participants.find { it.role == SharingRole.OWNER }
                ?: throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "An access-control entry has no owner.",
                )
            if (ownerKeyId == null) {
                ownerKeyId = owner.keyId
                if (trustedOwnerKeyId != null && trustedOwnerKeyId != ownerKeyId) {
                    throw SyncKitError(
                        SyncKitErrorCode.AUTHORIZATION,
                        "The shared backup does not match the trusted owner key.",
                    )
                }
            }
            // The key that signed this entry, and the participant it acts for.
            // They differ only when one of a participant's additional keys signed it.
            val author: SharingPublicKeyV1?
            val prior = previous
            if (prior != null) {
                val expectedHash = accessControlHash(prior)
                if (entry.previousHash != expectedHash) {
                    throw SyncKitError(
                        SyncKitErrorCode.CRYPTO,
                        "The access-control history hash is invalid.",
                    )
                }
                val priorParticipant = prior.participants.find { it.keyId == entry.authorKeyId }
                val priorAdditional = prior.additionalKeys?.find { it.keyId == entry.authorKeyId }
                val authorIsAdditional = priorParticipant == null && priorAdditional != null
                val authorParticipant = priorParticipant
                    ?: priorAdditional?.let { key -> prior.participants.find { it.keyId == key.principalKeyId } }
                author = priorParticipant?.let { publicKeyOf(it) } ?: priorAdditional?.publicKey
                val rotation = entry.keyRotation
                val validRotation = when {
                    rotation == null -> false
                    rotation.authorizedByKeyId != null -> verifyAuthorizedKeyRotation(entry, prior, appId)
                    else -> verifyAccessKeyRotation(entry, prior)
                }
                val validOwnershipTransfer = entry.ownershipTransfer?.let {
                    verifyOwnershipTransferEntry(entry, prior)
                } ?: false
                // A recovery rotation is an auditable claim about who replaced whose
                // key, so it must verify even when an admin — who could change the
                // participants anyway — carries it.
                if (rotation?.authorizedByKeyId != null && !validRotation) {
                    throw SyncKitError(
                        SyncKitErrorCode.AUTHORIZATION,
                        "An authorized key rotation is not valid.",
                    )
                }
                // An additional key never carries its participant's admin authority.
                val authorIsAdmin = !authorIsAdditional && authorParticipant != null &&
                    canAdministerSharedBackup(authorParticipant.role)
                val authorCanWrite = authorParticipant != null && canWriteSharedBackup(authorParticipant.role)
                // An entry that only carries participant-signed key operations may be
                // written by anyone who can write the file; the operations prove themselves.
                val carriesOnlyKeyOperations = rotation == null && entry.ownershipTransfer == null &&
                    canonicalParticipants(prior.participants) == canonicalParticipants(entry.participants) &&
                    participantKeysPolicy(prior) == participantKeysPolicy(entry) &&
                    additionalKeysChanged(prior, entry)
                if (author == null || authorParticipant == null ||
                    !(authorIsAdmin || validRotation || validOwnershipTransfer ||
                        (carriesOnlyKeyOperations && authorCanWrite))
                ) {
                    throw SyncKitError(
                        SyncKitErrorCode.AUTHORIZATION,
                        "An access-control change was not signed by a prior owner or admin.",
                    )
                }
                if (rotation?.authorizedByKeyId != null) {
                    // Written by the authorizing key itself, or carried by a writer.
                    val selfAuthored = authorIsAdditional && entry.authorKeyId == rotation.authorizedByKeyId
                    if (!authorCanWrite || (authorIsAdditional && !selfAuthored)) {
                        throw SyncKitError(
                            SyncKitErrorCode.AUTHORIZATION,
                            "An authorized key rotation must be written by its authorizing key or a writer.",
                        )
                    }
                }
                if (owner.keyId != ownerKeyId) {
                    val transfer = entry.ownershipTransfer
                    val validOwnerChange =
                        (validRotation && rotation?.fromKeyId == ownerKeyId &&
                            rotation.toKeyId == owner.keyId) ||
                            (validOwnershipTransfer && transfer?.fromKeyId == ownerKeyId &&
                                transfer.toKeyId == owner.keyId)
                    if (!validOwnerChange) {
                        throw SyncKitError(
                            SyncKitErrorCode.AUTHORIZATION,
                            "The owner change is not authorized by a valid transfer or key rotation.",
                        )
                    }
                    ownerKeyId = owner.keyId
                }
                verifyAdditionalKeyChanges(
                    entry = entry,
                    previous = prior,
                    appId = appId,
                    authorIsAdmin = authorIsAdmin,
                    additionalAuthorPrincipal = if (authorIsAdditional) authorParticipant.keyId else null,
                    rotation = if (validRotation && rotation != null) rotation.fromKeyId to rotation.toKeyId else null,
                    revokedAdditions = revokedAdditions,
                )
            } else {
                if (entry.keyRotation != null || entry.ownershipTransfer != null) {
                    throw SyncKitError(
                        SyncKitErrorCode.AUTHORIZATION,
                        "A genesis access entry cannot rotate a key or transfer ownership.",
                    )
                }
                if (entry.removedAdditionalKeys != null) {
                    throw SyncKitError(
                        SyncKitErrorCode.AUTHORIZATION,
                        "A genesis access entry cannot remove additional keys.",
                    )
                }
                val genesisAuthor = entry.participants.find { it.keyId == entry.authorKeyId }
                if (genesisAuthor?.role != SharingRole.OWNER) {
                    throw SyncKitError(
                        SyncKitErrorCode.AUTHORIZATION,
                        "The first access-control entry was not signed by its owner.",
                    )
                }
                author = publicKeyOf(genesisAuthor)
                verifyAdditionalKeyChanges(
                    entry = entry,
                    previous = null,
                    appId = appId,
                    authorIsAdmin = true,
                    additionalAuthorPrincipal = null,
                    rotation = null,
                    revokedAdditions = revokedAdditions,
                )
            }
            if (author == null) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "An access-control entry has no authorized author.",
                )
            }
            val unsigned = accessEntryJsonWithoutSignature(entry)
            if (!SharingEcKeys.verify(
                    SharingEcKeys.signingPublicKey(author),
                    CanonicalJson.encodeAad(unsigned),
                    Base64Url.decode(entry.signature),
                )
            ) {
                throw SyncKitError(
                    SyncKitErrorCode.CRYPTO,
                    "An access-control signature is invalid.",
                )
            }
            previous = entry
        }
        return previous?.participants
            ?: throw SyncKitError(
                SyncKitErrorCode.COMPATIBILITY,
                "Access-control history is empty.",
            )
    }

    private fun participantKeysPolicy(entry: SharedBackupAccessV1): Boolean =
        entry.participantKeysPolicy == PARTICIPANT_KEYS_ENABLED

    private fun additionalKeysChanged(previous: SharedBackupAccessV1, entry: SharedBackupAccessV1): Boolean =
        canonicalAdditionalKeys(previous.additionalKeys.orEmpty()) !=
            canonicalAdditionalKeys(entry.additionalKeys.orEmpty()) ||
            entry.removedAdditionalKeys != null

    /** Enforces the participant-key rules for one entry. See docs/participant-keys.md, "Rules". */
    private fun verifyAdditionalKeyChanges(
        entry: SharedBackupAccessV1,
        previous: SharedBackupAccessV1?,
        appId: String,
        authorIsAdmin: Boolean,
        additionalAuthorPrincipal: String?,
        rotation: Pair<String, String>?,
        revokedAdditions: MutableSet<String>,
    ) {
        val priorPolicy = previous?.let { participantKeysPolicy(it) } ?: false
        if (priorPolicy != participantKeysPolicy(entry) && !authorIsAdmin) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "Only an owner or admin can change a dataset's participant-keys policy.",
            )
        }
        val previousKeys = previous?.additionalKeys.orEmpty().associateBy { it.keyId }
        val currentKeys = entry.additionalKeys.orEmpty().associateBy { it.keyId }
        val removals = entry.removedAdditionalKeys.orEmpty().associateBy { it.keyId }
        if (previousKeys.isEmpty() && currentKeys.isEmpty() && removals.isEmpty()) return
        val added = currentKeys.keys.any { it !in previousKeys }
        val removed = previousKeys.keys.any { it !in currentKeys }
        if ((rotation != null || entry.ownershipTransfer != null) && (added || removed || removals.isNotEmpty())) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "A key rotation or ownership transfer cannot also add or remove additional keys.",
            )
        }
        fun assertOwn(principalKeyId: String) {
            if (additionalAuthorPrincipal != null && principalKeyId != additionalAuthorPrincipal) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "An additional key may only change its own participant's keys.",
                )
            }
        }
        fun repoint(principalKeyId: String): String =
            if (rotation != null && principalKeyId == rotation.first) rotation.second else principalKeyId

        for ((keyId, prior) in previousKeys) {
            val current = currentKeys[keyId]
            if (current != null) {
                // Kept keys are unchanged, except that a rotation moves them to the
                // participant's new primary key.
                if (canonicalAdditionalKeys(listOf(prior.copy(principalKeyId = repoint(prior.principalKeyId)))) !=
                    canonicalAdditionalKeys(listOf(current))
                ) {
                    throw SyncKitError(
                        SyncKitErrorCode.AUTHORIZATION,
                        "An additional key changed without authorization.",
                    )
                }
                continue
            }
            assertOwn(prior.principalKeyId)
            val removal = removals[keyId]
            if (removal != null) {
                val remover = if (removal.removedByKeyId == prior.principalKeyId) {
                    previous?.participants?.find { it.keyId == prior.principalKeyId }?.let { publicKeyOf(it) }
                } else {
                    previousKeys.values.find {
                        it.keyId == removal.removedByKeyId && it.principalKeyId == prior.principalKeyId
                    }?.publicKey
                }
                val statement = ParticipantKeys.removalStatement(appId, keyId, prior.addition)
                if (remover == null || !ParticipantKeys.verifyStatement(remover, statement, removal.removal)) {
                    throw SyncKitError(
                        SyncKitErrorCode.AUTHORIZATION,
                        "An additional-key removal is not signed by its participant.",
                    )
                }
            } else if (!authorIsAdmin) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "Only an owner, an admin, or the key's own participant can remove an additional key.",
                )
            }
            revokedAdditions.add(ParticipantKeys.canonicalSignature(prior.addition))
        }
        for (keyId in removals.keys) {
            if (keyId !in previousKeys || keyId in currentKeys) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "An additional-key removal does not match a removed key.",
                )
            }
        }
        for ((keyId, key) in currentKeys) {
            if (keyId in previousKeys) continue
            assertOwn(key.principalKeyId)
            if (ParticipantKeys.canonicalSignature(key.addition) in revokedAdditions) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "A removed additional key cannot be re-added from its old authorization.",
                )
            }
            val principal = entry.participants.find { it.keyId == key.principalKeyId }
            val priorKey = previousKeys[key.addedByKeyId]
            val authorizer: SharingPublicKeyV1? = when {
                key.addedByKeyId == key.principalKeyId -> principal?.let { publicKeyOf(it) }
                priorKey?.principalKeyId == key.principalKeyId -> priorKey.publicKey
                else -> null
            }
            val statement = ParticipantKeys.additionStatementForKey(appId, key)
            if (principal == null || authorizer == null ||
                !ParticipantKeys.verifyStatement(authorizer, statement, key.addition) ||
                !ParticipantKeys.verifyStatement(key.publicKey, statement, key.possession)
            ) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "An additional key is not authorized by its participant or its holder.",
                )
            }
        }
    }

    private fun verifyAuthorizedKeyRotation(
        entry: SharedBackupAccessV1,
        previous: SharedBackupAccessV1,
        appId: String,
    ): Boolean {
        val rotation = entry.keyRotation ?: return false
        val authorizedByKeyId = rotation.authorizedByKeyId ?: return false
        val authorization = rotation.authorization ?: return false
        val authorizer = previous.additionalKeys?.find { it.keyId == authorizedByKeyId } ?: return false
        if (authorizer.principalKeyId != rotation.fromKeyId) return false
        val from = previous.participants.find { it.keyId == rotation.fromKeyId } ?: return false
        val to = entry.participants.find { it.keyId == rotation.toKeyId } ?: return false
        val alreadyPresent = previous.participants.any { it.keyId == rotation.toKeyId } ||
            previous.additionalKeys.orEmpty().any { it.keyId == rotation.toKeyId }
        if (alreadyPresent || from.role != to.role ||
            CanonicalJson.encode(acceptanceJson(from.accepted)) != CanonicalJson.encode(acceptanceJson(to.accepted))
        ) {
            return false
        }
        val expectedParticipants = previous.participants
            .map { if (it.keyId == from.keyId) to else it }
            .sortedWith { left, right -> CanonicalJson.compareUtf16CodeUnits(left.keyId, right.keyId) }
        if (canonicalParticipants(expectedParticipants) != canonicalParticipants(entry.participants)) return false
        val statement = ParticipantKeys.rotationStatement(appId, from.keyId, publicKeyOf(to))
        return ParticipantKeys.verifyStatement(authorizer.publicKey, statement, authorization) &&
            ParticipantKeys.verifyStatement(publicKeyOf(to), statement, rotation.newKeyProof)
    }

    private fun publicKeyOf(participant: SharedBackupParticipantV1): SharingPublicKeyV1 = SharingPublicKeyV1(
        keyId = participant.keyId,
        encryptionAlgorithm = participant.encryptionAlgorithm,
        encryptionPublicKey = participant.encryptionPublicKey,
        signatureAlgorithm = participant.signatureAlgorithm,
        signingPublicKey = participant.signingPublicKey,
    )

    private fun participantsJson(participants: List<SharedBackupParticipantV1>): JsonElement =
        SyncKitJson.instance.encodeToJsonElement(
            kotlinx.serialization.builtins.ListSerializer(SharedBackupParticipantV1.serializer()),
            participants,
        )

    private fun canonicalParticipants(participants: List<SharedBackupParticipantV1>): String =
        CanonicalJson.encode(participantsJson(participants))

    private fun canonicalAdditionalKeys(keys: List<SharedBackupAdditionalKeyV1>): String =
        CanonicalJson.encode(
            SyncKitJson.instance.encodeToJsonElement(
                kotlinx.serialization.builtins.ListSerializer(SharedBackupAdditionalKeyV1.serializer()),
                keys,
            ),
        )

    private fun verifyAccessKeyRotation(
        entry: SharedBackupAccessV1,
        previous: SharedBackupAccessV1,
    ): Boolean {
        val rotation = entry.keyRotation ?: return false
        if (entry.appId.isNullOrBlank() || entry.backupId.isNullOrBlank() ||
            entry.authorKeyId != rotation.fromKeyId
        ) {
            return false
        }
        val from = previous.participants.find { it.keyId == rotation.fromKeyId } ?: return false
        val to = entry.participants.find { it.keyId == rotation.toKeyId } ?: return false
        if (
            !canWriteSharedBackup(from.role) ||
            from.role != to.role ||
            CanonicalJson.encode(acceptanceJson(from.accepted)) !=
            CanonicalJson.encode(acceptanceJson(to.accepted))
        ) {
            return false
        }
        val expectedParticipants = previous.participants
            .map { if (it.keyId == from.keyId) to else it }
            .sortedWith { left, right ->
                CanonicalJson.compareUtf16CodeUnits(left.keyId, right.keyId)
            }
        if (
            CanonicalJson.encode(
                SyncKitJson.instance.encodeToJsonElement(
                    kotlinx.serialization.builtins.ListSerializer(SharedBackupParticipantV1.serializer()),
                    expectedParticipants,
                ),
            ) != CanonicalJson.encode(
                SyncKitJson.instance.encodeToJsonElement(
                    kotlinx.serialization.builtins.ListSerializer(SharedBackupParticipantV1.serializer()),
                    entry.participants,
                ),
            )
        ) {
            return false
        }
        val proof = buildJsonObject {
            put("appId", entry.appId!!)
            put("backupId", entry.backupId!!)
            put("sequence", entry.sequence)
            entry.previousHash?.let { put("previousHash", it) }
            put("fromKeyId", rotation.fromKeyId)
            put("toKeyId", rotation.toKeyId)
            put(
                "participants",
                SyncKitJson.instance.encodeToJsonElement(
                    kotlinx.serialization.builtins.ListSerializer(SharedBackupParticipantV1.serializer()),
                    entry.participants,
                ),
            )
        }
        return SharingEcKeys.verify(
            SharingEcKeys.signingPublicKey(to),
            CanonicalJson.encodeAad(proof),
            Base64Url.decode(rotation.newKeyProof),
        )
    }

    private fun verifyOwnershipTransferManifest(
        transferInput: SharedBackupOwnershipTransferV1,
        inputs: List<SharedBackupEnvelopeV1>,
        requireAccepted: Boolean,
    ) {
        val transfer = SharingParsing.parseSharedBackupOwnershipTransferV1(
            transferInput,
            requireAccepted,
        )
        if (inputs.size != transfer.datasets.size) {
            throw SyncKitError(
                SyncKitErrorCode.CONFLICT,
                "The ownership-transfer dataset manifest is incomplete.",
            )
        }
        var owner: SharedBackupParticipantV1? = null
        var recipient: SharedBackupParticipantV1? = null
        inputs.forEach { input ->
            val envelope = verifySharedBackupEnvelopeV1(input)
            val expected = transfer.datasets.find { it.datasetId == envelope.backupId }
            if (
                envelope.appId != transfer.appId || expected == null ||
                expected.revisionId != envelope.revisionId ||
                expected.accessControlHash != accessControlHash(envelope.accessControl.last())
            ) {
                throw SyncKitError(
                    SyncKitErrorCode.CONFLICT,
                    "Dataset ${envelope.backupId} no longer matches the ownership-transfer proposal.",
                )
            }
            val candidateOwner = sharedBackupParticipant(envelope, transfer.fromKeyId)
            val candidateRecipient = sharedBackupParticipant(envelope, transfer.toKeyId)
            if (candidateOwner?.role != SharingRole.OWNER || candidateRecipient?.accepted == null) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "Dataset ${envelope.backupId} does not authorize this ownership transfer.",
                )
            }
            owner = owner ?: candidateOwner
            recipient = recipient ?: candidateRecipient
            if (owner!!.signingPublicKey != candidateOwner.signingPublicKey ||
                recipient!!.signingPublicKey != candidateRecipient.signingPublicKey
            ) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "Ownership-transfer identities differ across datasets.",
                )
            }
        }
        val validOwner = SharingEcKeys.verify(
            SharingEcKeys.signingPublicKey(owner!!),
            CanonicalJson.encodeAad(ownershipTransferUnsignedJson(transfer)),
            Base64Url.decode(transfer.ownerProof),
        )
        if (!validOwner) {
            throw SyncKitError(
                SyncKitErrorCode.CRYPTO,
                "The current owner's transfer proof is invalid.",
            )
        }
        if (requireAccepted) {
            val validRecipient = SharingEcKeys.verify(
                SharingEcKeys.signingPublicKey(recipient!!),
                CanonicalJson.encodeAad(ownershipTransferAcceptanceJson(transfer)),
                Base64Url.decode(transfer.newOwnerProof!!),
            )
            if (!validRecipient) {
                throw SyncKitError(
                    SyncKitErrorCode.CRYPTO,
                    "The proposed owner's transfer proof is invalid.",
                )
            }
        }
    }

    private fun verifyOwnershipTransferForDataset(
        transfer: SharedBackupOwnershipTransferV1,
        previous: SharedBackupEnvelopeV1,
        participants: List<SharedBackupParticipantV1>,
        authorKeyId: String,
    ) {
        SharingParsing.parseSharedBackupOwnershipTransferV1(transfer, requireAccepted = true)
        verifyOwnershipTransferProofsForEntry(
            transfer,
            previous.accessControl.last(),
            null,
            previous.appId,
            previous.backupId,
            previous.revisionId,
        )
        if (authorKeyId != transfer.toKeyId) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "Only the accepted new owner can publish the ownership transfer.",
            )
        }
        assertOwnershipRoleTransition(
            sharedBackupParticipants(previous),
            participants,
            transfer,
        )
    }

    private fun verifyOwnershipTransferEntry(
        entry: SharedBackupAccessV1,
        previous: SharedBackupAccessV1,
    ): Boolean {
        val transfer = entry.ownershipTransfer ?: return false
        val appId = entry.appId ?: return false
        val backupId = entry.backupId ?: return false
        return try {
            if (entry.authorKeyId != transfer.toKeyId) return false
            assertOwnershipRoleTransition(previous.participants, entry.participants, transfer)
            verifyOwnershipTransferProofsForEntry(
                transfer,
                previous,
                entry,
                appId,
                backupId,
            )
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun verifyOwnershipTransferProofsForEntry(
        transferInput: SharedBackupOwnershipTransferV1,
        previous: SharedBackupAccessV1,
        entry: SharedBackupAccessV1?,
        appId: String,
        backupId: String,
        revisionId: String? = null,
    ) {
        val transfer = SharingParsing.parseSharedBackupOwnershipTransferV1(
            transferInput,
            requireAccepted = true,
        )
        val manifest = transfer.datasets.find { it.datasetId == backupId }
        val previousHash = accessControlHash(previous)
        if (
            transfer.appId != appId || manifest == null ||
            manifest.accessControlHash != previousHash ||
            (revisionId != null && manifest.revisionId != revisionId) ||
            (entry != null && entry.previousHash != previousHash)
        ) {
            throw SyncKitError(
                SyncKitErrorCode.CONFLICT,
                "The ownership transfer does not match this dataset head.",
            )
        }
        val owner = previous.participants.find { it.keyId == transfer.fromKeyId }
        val recipient = previous.participants.find { it.keyId == transfer.toKeyId }
        if (owner?.role != SharingRole.OWNER || recipient?.accepted == null) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "The transfer identities are not eligible.",
            )
        }
        val validOwner = SharingEcKeys.verify(
            SharingEcKeys.signingPublicKey(owner),
            CanonicalJson.encodeAad(ownershipTransferUnsignedJson(transfer)),
            Base64Url.decode(transfer.ownerProof),
        )
        val validRecipient = SharingEcKeys.verify(
            SharingEcKeys.signingPublicKey(recipient),
            CanonicalJson.encodeAad(ownershipTransferAcceptanceJson(transfer)),
            Base64Url.decode(transfer.newOwnerProof!!),
        )
        if (!validOwner || !validRecipient) {
            throw SyncKitError(
                SyncKitErrorCode.CRYPTO,
                "The ownership-transfer proofs are invalid.",
            )
        }
    }

    private fun assertOwnershipRoleTransition(
        previous: List<SharedBackupParticipantV1>,
        next: List<SharedBackupParticipantV1>,
        transfer: SharedBackupOwnershipTransferV1,
    ) {
        val expected = previous.map { participant ->
            participant.copy(
                role = when (participant.keyId) {
                    transfer.fromKeyId -> transfer.previousOwnerRole
                    transfer.toKeyId -> SharingRole.OWNER
                    else -> participant.role
                },
            )
        }.sortedWith { left, right ->
            CanonicalJson.compareUtf16CodeUnits(left.keyId, right.keyId)
        }
        val serializer = kotlinx.serialization.builtins.ListSerializer(
            SharedBackupParticipantV1.serializer(),
        )
        if (
            CanonicalJson.encode(SyncKitJson.instance.encodeToJsonElement(serializer, expected)) !=
            CanonicalJson.encode(SyncKitJson.instance.encodeToJsonElement(serializer, next))
        ) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "An ownership transfer may only swap the owner and prior-owner roles.",
            )
        }
    }

    /** The newest entry of a verified history. Each entry's hash covers all before it. */
    internal fun accessHistoryPin(envelope: SharedBackupEnvelopeV1): SharedAccessHistoryPin {
        val latest = envelope.accessControl.lastOrNull()
            ?: throw SyncKitError(SyncKitErrorCode.COMPATIBILITY, "The dataset has no access history.")
        return SharedAccessHistoryPin(latest.sequence, accessControlHash(latest))
    }

    /**
     * Whether a verified envelope's history still contains the pinned entry. A
     * history that validates on its own can still be an older one with removed
     * or demoted participants back in place; only a remembered entry reveals it.
     */
    internal fun extendsAccessHistoryPin(
        envelope: SharedBackupEnvelopeV1,
        pin: SharedAccessHistoryPin,
    ): Boolean =
        envelope.accessControl.getOrNull(pin.sequence)?.let { accessControlHash(it) == pin.hash } == true

    /**
     * Every key that has owned a verified envelope's dataset, oldest first. A
     * key rotation or an ownership transfer adds one; a key can appear twice
     * when ownership came back to it.
     */
    internal fun ownerSuccession(envelope: SharedBackupEnvelopeV1): List<SharingPublicKeyV1> {
        val owners = mutableListOf<SharingPublicKeyV1>()
        for (entry in envelope.accessControl) {
            val owner = entry.participants.find { it.role == SharingRole.OWNER }
                ?: throw SyncKitError(SyncKitErrorCode.COMPATIBILITY, "An access-control entry has no owner.")
            if (owners.lastOrNull()?.keyId == owner.keyId) continue
            owners += SharingPublicKeyV1(
                keyId = owner.keyId,
                encryptionAlgorithm = owner.encryptionAlgorithm,
                encryptionPublicKey = owner.encryptionPublicKey,
                signatureAlgorithm = owner.signatureAlgorithm,
                signingPublicKey = owner.signingPublicKey,
            )
        }
        return owners
    }

    private fun accessControlHash(entry: SharedBackupAccessV1): String =
        Base64Url.encode(
            SharingEcKeys.digestSha256(
                CanonicalJson.encodeAad(
                    SyncKitJson.instance.encodeToJsonElement(
                        SharedBackupAccessV1.serializer(),
                        entry,
                    ),
                ),
            ),
        )

    private fun assertIdentity(identity: SharingIdentity) {
        val expected = SharingEcKeys.createSharingPublicKeyV1(
            identity.publicKey.encryptionPublicKey,
            identity.publicKey.signingPublicKey,
        )
        if (expected.keyId != identity.publicKey.keyId) {
            throw SyncKitError(
                SyncKitErrorCode.KEY,
                "The sharing identity fingerprint is invalid.",
            )
        }
    }

    private fun assertParticipantKeys(participants: List<SharedBackupParticipantV1>) {
        for (participant in participants) {
            val expected = SharingEcKeys.createSharingPublicKeyV1(
                participant.encryptionPublicKey,
                participant.signingPublicKey,
            )
            if (expected.keyId != participant.keyId) {
                throw SyncKitError(
                    SyncKitErrorCode.KEY,
                    "Participant fingerprint ${participant.keyId} is invalid.",
                )
            }
        }
    }

    private fun assertAdditionalKeys(keys: List<SharedBackupAdditionalKeyV1>) {
        for (key in keys) {
            val expected = SharingEcKeys.createSharingPublicKeyV1(key.encryptionPublicKey, key.signingPublicKey)
            if (expected.keyId != key.keyId) {
                throw SyncKitError(SyncKitErrorCode.KEY, "Participant fingerprint ${key.keyId} is invalid.")
            }
        }
    }

    private fun applyAuthorizedRotation(
        participants: List<SharedBackupParticipantV1>,
        rotation: SharedBackupAuthorizedKeyRotationV1?,
    ): List<SharedBackupParticipantV1> {
        if (rotation == null) return participants
        val from = participants.find { it.keyId == rotation.fromKeyId }
            ?: throw SyncKitError(SyncKitErrorCode.CONFIGURATION, "The key being replaced is not a participant.")
        return participants
            .map {
                if (it.keyId != from.keyId) {
                    it
                } else {
                    SharedBackupParticipantV1(
                        keyId = rotation.to.keyId,
                        encryptionAlgorithm = rotation.to.encryptionAlgorithm,
                        encryptionPublicKey = rotation.to.encryptionPublicKey,
                        signatureAlgorithm = rotation.to.signatureAlgorithm,
                        signingPublicKey = rotation.to.signingPublicKey,
                        role = from.role,
                        accepted = from.accepted,
                    )
                }
            }
            .sortedWith { left, right -> CanonicalJson.compareUtf16CodeUnits(left.keyId, right.keyId) }
    }

    /**
     * The additional keys a revision will carry: the previous revision's, moved
     * to a rotated participant's new key, without keys whose participant was
     * removed, then with the requested changes applied.
     */
    private fun resolveParticipantKeys(
        previous: SharedBackupEnvelopeV1?,
        participants: List<SharedBackupParticipantV1>,
        changes: SharedBackupParticipantKeyChanges?,
        rotation: Pair<String, String>?,
    ): ResolvedParticipantKeys {
        val prior = previous?.accessControl?.lastOrNull()
        val policy = changes?.policy ?: (prior?.let { participantKeysPolicy(it) } ?: false)
        val participantIds = participants.map { it.keyId }.toSet()
        var keys = prior?.additionalKeys.orEmpty()
            .map { if (rotation != null && it.principalKeyId == rotation.first) it.copy(principalKeyId = rotation.second) else it }
            .filter { it.principalKeyId in participantIds }
        val removals = mutableListOf<SharedBackupKeyRemovalV1>()
        for (removal in changes?.remove.orEmpty()) {
            if (keys.none { it.keyId == removal.keyId }) {
                throw SyncKitError(SyncKitErrorCode.CONFIGURATION, "Additional key ${removal.keyId} is not present.")
            }
            keys = keys.filter { it.keyId != removal.keyId }
            if (removal is ParticipantKeyRemoval.Signed) removals += removal.removal
        }
        for (addition in changes?.add.orEmpty()) {
            if (!policy) {
                throw SyncKitError(SyncKitErrorCode.STATE, "This dataset does not allow additional participant keys.")
            }
            if (addition.keyId in participantIds || keys.any { it.keyId == addition.keyId }) {
                throw SyncKitError(
                    SyncKitErrorCode.CONFIGURATION,
                    "Participant key ${addition.keyId} is already present.",
                )
            }
            keys = keys + addition
        }
        if (!policy) keys = emptyList()
        return ResolvedParticipantKeys(
            policy = policy,
            keys = keys.sortedWith { left, right -> CanonicalJson.compareUtf16CodeUnits(left.keyId, right.keyId) },
            removals = removals,
            rotation = changes?.rotation,
            accessAuthor = changes?.accessAuthor,
        )
    }

    private fun assertRevisionAuthority(
        appId: String,
        backupId: String,
        participants: List<SharedBackupParticipantV1>,
        authorKeyId: String,
        previous: SharedBackupEnvelopeV1?,
        rotationFromKeyId: String?,
        ownershipTransfer: SharedBackupOwnershipTransferV1?,
    ) {
        if (previous == null) {
            val owner = participants.find { it.role == SharingRole.OWNER }
            if (owner?.keyId != authorKeyId) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "Only the owner can create the first shared-backup revision.",
                )
            }
            return
        }
        if (previous.appId != appId || previous.backupId != backupId) {
            throw SyncKitError(
                SyncKitErrorCode.COMPATIBILITY,
                "The previous revision belongs to a different shared backup.",
            )
        }
        val priorAuthor = sharedBackupParticipant(
            previous,
            rotationFromKeyId ?: ownershipTransfer?.fromKeyId ?: authorKeyId,
        )
        if (priorAuthor == null || !canWriteSharedBackup(priorAuthor.role)) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "The previous revision does not authorize this writer.",
            )
        }
        val participantsChanged =
            CanonicalJson.encode(
                SyncKitJson.instance.encodeToJsonElement(
                    kotlinx.serialization.builtins.ListSerializer(SharedBackupParticipantV1.serializer()),
                    sharedBackupParticipants(previous),
                ),
            ) != CanonicalJson.encode(
                SyncKitJson.instance.encodeToJsonElement(
                    kotlinx.serialization.builtins.ListSerializer(SharedBackupParticipantV1.serializer()),
                    participants,
                ),
            )
        if (participantsChanged && rotationFromKeyId == null && ownershipTransfer == null &&
            !canAdministerSharedBackup(priorAuthor.role)
        ) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "Only an owner or admin can change shared-backup participants.",
            )
        }
        val priorOwner = sharedBackupParticipants(previous).find { it.role == SharingRole.OWNER }
        val nextOwner = participants.find { it.role == SharingRole.OWNER }
        val validOwnerRotation =
            rotationFromKeyId == priorOwner?.keyId && authorKeyId == nextOwner?.keyId
        val validOwnershipTransfer = ownershipTransfer != null &&
            ownershipTransfer.fromKeyId == priorOwner?.keyId &&
            ownershipTransfer.toKeyId == nextOwner?.keyId &&
            authorKeyId == nextOwner?.keyId
        if (priorOwner?.keyId != nextOwner?.keyId &&
            !validOwnerRotation && !validOwnershipTransfer
        ) {
            throw SyncKitError(
                SyncKitErrorCode.AUTHORIZATION,
                "The owner change is not authorized by a transfer or key rotation.",
            )
        }
        if (rotationFromKeyId != null) {
            val replacement = participants.find { it.keyId == authorKeyId }
            val expected = sharedBackupParticipants(previous)
                .map { if (it.keyId == rotationFromKeyId) replacement else it }
                .filterNotNull()
                .sortedWith { left, right ->
                    CanonicalJson.compareUtf16CodeUnits(left.keyId, right.keyId)
                }
            if (
                replacement?.role != priorAuthor.role ||
                CanonicalJson.encode(acceptanceJson(replacement.accepted)) !=
                CanonicalJson.encode(acceptanceJson(priorAuthor.accepted)) ||
                CanonicalJson.encode(
                    SyncKitJson.instance.encodeToJsonElement(
                        kotlinx.serialization.builtins.ListSerializer(SharedBackupParticipantV1.serializer()),
                        expected,
                    ),
                ) != CanonicalJson.encode(
                    SyncKitJson.instance.encodeToJsonElement(
                        kotlinx.serialization.builtins.ListSerializer(SharedBackupParticipantV1.serializer()),
                        participants,
                    ),
                )
            ) {
                throw SyncKitError(
                    SyncKitErrorCode.AUTHORIZATION,
                    "A key rotation may only replace the current writer's key.",
                )
            }
        }
    }

    private fun normalizedParticipants(
        input: List<SharedBackupParticipantInput>,
    ): List<SharedBackupParticipantV1> {
        if (input.isEmpty()) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "participants must not be empty.",
            )
        }
        val participants = input
            .map { (publicKey, role, accepted) ->
                SharedBackupParticipantV1(
                    keyId = publicKey.keyId,
                    encryptionAlgorithm = publicKey.encryptionAlgorithm,
                    encryptionPublicKey = publicKey.encryptionPublicKey,
                    signatureAlgorithm = publicKey.signatureAlgorithm,
                    signingPublicKey = publicKey.signingPublicKey,
                    role = role,
                    accepted = accepted,
                )
            }
            .sortedWith { left, right ->
                CanonicalJson.compareUtf16CodeUnits(left.keyId, right.keyId)
            }
        if (participants.distinctBy { it.keyId }.size != participants.size) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "Duplicate participant key IDs.",
            )
        }
        if (participants.count { it.role == SharingRole.OWNER } != 1) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "A shared backup must have exactly one owner.",
            )
        }
        return participants
    }

    private fun normalizedRequestedGrants(
        input: List<SharingDatasetGrantV1>,
    ): List<SharingDatasetGrantV1> {
        if (input.isEmpty()) {
            throw SyncKitError(
                SyncKitErrorCode.CONFIGURATION,
                "requestedGrants must not be empty.",
            )
        }
        val grants = input.sortedWith { left, right ->
            CanonicalJson.compareUtf16CodeUnits(left.datasetId, right.datasetId)
        }
        grants.forEachIndexed { index, grant ->
            requireNonEmpty(grant.datasetId, "datasetId")
            if (index > 0 && grants[index - 1].datasetId == grant.datasetId) {
                throw SyncKitError(
                    SyncKitErrorCode.CONFIGURATION,
                    "Duplicate requested dataset ${grant.datasetId}.",
                )
            }
        }
        return grants
    }

    private fun publicKeyFromResponse(response: SharingPublicKeyResponseV1): SharingPublicKeyV1 =
        SharingPublicKeyV1(
            keyId = response.keyId,
            encryptionAlgorithm = response.encryptionAlgorithm,
            encryptionPublicKey = response.encryptionPublicKey,
            signatureAlgorithm = response.signatureAlgorithm,
            signingPublicKey = response.signingPublicKey,
        )

    private fun sharedBackupHeaderJson(envelope: SharedBackupEnvelopeV1): JsonElement =
        buildJsonObject {
            put("schemaVersion", envelope.schemaVersion)
            put("kind", envelope.kind)
            put("algorithm", envelope.algorithm)
            put("appId", envelope.appId)
            put("backupId", envelope.backupId)
            put("revisionId", envelope.revisionId)
            envelope.parentRevisionId?.let { put("parentRevisionId", it) }
            envelope.revisionAncestors?.let { ancestors ->
                put(
                    "revisionAncestors",
                    SyncKitJson.instance.encodeToJsonElement(
                        kotlinx.serialization.builtins.ListSerializer(kotlinx.serialization.serializer()),
                        ancestors,
                    ),
                )
            }
            put("createdAt", envelope.createdAt)
            put("authorKeyId", envelope.authorKeyId)
        }

    private fun envelopeJsonWithoutSignature(envelope: SharedBackupEnvelopeV1): JsonElement =
        buildJsonObject {
            put("schemaVersion", envelope.schemaVersion)
            put("kind", envelope.kind)
            put("algorithm", envelope.algorithm)
            put("appId", envelope.appId)
            put("backupId", envelope.backupId)
            put("revisionId", envelope.revisionId)
            envelope.parentRevisionId?.let { put("parentRevisionId", it) }
            envelope.revisionAncestors?.let { ancestors ->
                put(
                    "revisionAncestors",
                    SyncKitJson.instance.encodeToJsonElement(
                        kotlinx.serialization.builtins.ListSerializer(kotlinx.serialization.serializer()),
                        ancestors,
                    ),
                )
            }
            put("createdAt", envelope.createdAt)
            put("authorKeyId", envelope.authorKeyId)
            put(
                "accessControl",
                SyncKitJson.instance.encodeToJsonElement(
                    kotlinx.serialization.builtins.ListSerializer(SharedBackupAccessV1.serializer()),
                    envelope.accessControl,
                ),
            )
            put(
                "keyGrants",
                SyncKitJson.instance.encodeToJsonElement(
                    kotlinx.serialization.builtins.ListSerializer(SharedBackupKeyGrantV1.serializer()),
                    envelope.keyGrants,
                ),
            )
            put("payloadNonce", envelope.payloadNonce)
            put("ciphertext", envelope.ciphertext)
        }

    private fun invitationJsonWithoutSignature(invitation: SharingInvitationV1): JsonElement =
        buildJsonObject {
            put("schemaVersion", invitation.schemaVersion)
            put("kind", invitation.kind)
            put("appId", invitation.appId)
            put("appFolderId", invitation.appFolderId)
            put("exchangeId", invitation.exchangeId)
            put("recipientDrivePermissionId", invitation.recipientDrivePermissionId)
            put(
                "requestedGrants",
                SyncKitJson.instance.encodeToJsonElement(
                    kotlinx.serialization.builtins.ListSerializer(SharingDatasetGrantV1.serializer()),
                    invitation.requestedGrants,
                ),
            )
            put("trustedOwnerKeyId", invitation.trustedOwnerKeyId)
            put("createdAt", invitation.createdAt)
            invitation.expiresAt?.let { put("expiresAt", it) }
            put(
                "owner",
                SyncKitJson.instance.encodeToJsonElement(
                    SharingPublicKeyV1.serializer(),
                    invitation.owner,
                ),
            )
        }

    private fun responseJsonWithoutProof(response: SharingPublicKeyResponseV1): JsonElement =
        buildJsonObject {
            put("schemaVersion", response.schemaVersion)
            put("kind", response.kind)
            put("appId", response.appId)
            put("exchangeId", response.exchangeId)
            put("createdAt", response.createdAt)
            put("keyId", response.keyId)
            put("encryptionAlgorithm", response.encryptionAlgorithm)
            put("encryptionPublicKey", response.encryptionPublicKey)
            put("signatureAlgorithm", response.signatureAlgorithm)
            put("signingPublicKey", response.signingPublicKey)
            response.accountBinding?.let { binding ->
                put(
                    "accountBinding",
                    SyncKitJson.instance.encodeToJsonElement(
                        SharingAccountBindingV1.serializer(),
                        binding,
                    ),
                )
            }
        }

    private fun accessEntryJsonWithoutSignature(entry: SharedBackupAccessV1): JsonElement =
        buildJsonObject {
            entry.appId?.let { put("appId", it) }
            entry.backupId?.let { put("backupId", it) }
            put("sequence", entry.sequence)
            entry.previousHash?.let { put("previousHash", it) }
            put("authorKeyId", entry.authorKeyId)
            put(
                "participants",
                SyncKitJson.instance.encodeToJsonElement(
                    kotlinx.serialization.builtins.ListSerializer(SharedBackupParticipantV1.serializer()),
                    entry.participants,
                ),
            )
            entry.keyRotation?.let { rotation ->
                put(
                    "keyRotation",
                    SyncKitJson.instance.encodeToJsonElement(
                        SharedBackupKeyRotationV1.serializer(),
                        rotation,
                    ),
                )
            }
            entry.ownershipTransfer?.let { transfer ->
                put(
                    "ownershipTransfer",
                    SyncKitJson.instance.encodeToJsonElement(
                        SharedBackupOwnershipTransferV1.serializer(),
                        transfer,
                    ),
                )
            }
            entry.participantKeysPolicy?.let { put("participantKeysPolicy", it) }
            entry.additionalKeys?.let { keys ->
                put(
                    "additionalKeys",
                    SyncKitJson.instance.encodeToJsonElement(
                        kotlinx.serialization.builtins.ListSerializer(SharedBackupAdditionalKeyV1.serializer()),
                        keys,
                    ),
                )
            }
            entry.removedAdditionalKeys?.let { removals ->
                put(
                    "removedAdditionalKeys",
                    SyncKitJson.instance.encodeToJsonElement(
                        kotlinx.serialization.builtins.ListSerializer(SharedBackupKeyRemovalV1.serializer()),
                        removals,
                    ),
                )
            }
        }

    private fun ownershipTransferUnsignedJson(
        transfer: SharedBackupOwnershipTransferV1,
    ): JsonElement = buildJsonObject {
        put("schemaVersion", transfer.schemaVersion)
        put("kind", transfer.kind)
        put("transferId", transfer.transferId)
        put("appId", transfer.appId)
        put("fromKeyId", transfer.fromKeyId)
        put("toKeyId", transfer.toKeyId)
        put(
            "previousOwnerRole",
            SyncKitJson.instance.encodeToJsonElement(
                SharingRole.serializer(),
                transfer.previousOwnerRole,
            ),
        )
        put(
            "datasets",
            SyncKitJson.instance.encodeToJsonElement(
                kotlinx.serialization.builtins.ListSerializer(
                    SharedBackupOwnershipTransferDatasetV1.serializer(),
                ),
                transfer.datasets,
            ),
        )
        put(
            "providerObjects",
            SyncKitJson.instance.encodeToJsonElement(
                kotlinx.serialization.builtins.ListSerializer(
                    SharedBackupOwnershipTransferProviderObjectV1.serializer(),
                ),
                transfer.providerObjects,
            ),
        )
        put("createdAt", transfer.createdAt)
        transfer.expiresAt?.let { put("expiresAt", it) }
    }

    private fun ownershipTransferAcceptanceJson(
        transfer: SharedBackupOwnershipTransferV1,
    ): JsonElement = buildJsonObject {
        val unsigned = ownershipTransferUnsignedJson(transfer) as JsonObject
        unsigned.forEach { (key, value) -> put(key, value) }
        put("ownerProof", transfer.ownerProof)
    }

    private fun acceptanceJson(accepted: SharingAcceptanceProvenanceV1?): JsonElement =
        accepted?.let {
            SyncKitJson.instance.encodeToJsonElement(
                SharingAcceptanceProvenanceV1.serializer(),
                it,
            )
        } ?: kotlinx.serialization.json.JsonNull

    private fun requireNonEmpty(value: String, name: String) {
        if (value.isBlank()) throw IllegalArgumentException("$name must not be empty.")
    }
}

data class VerifySharedBackupOptions(
    val trustedOwnerKeyId: String? = null,
)

data class CreateSharingInvitationInput(
    val appId: String,
    val appFolderId: String,
    val recipientDrivePermissionId: String,
    val requestedGrants: List<SharingDatasetGrantV1>,
    val trustedOwnerKeyId: String? = null,
    val exchangeId: String? = null,
    val expiresAt: String? = null,
)

data class CreateSharedBackupEnvelopeInput(
    val appId: String,
    val backupId: String,
    val participants: List<SharedBackupParticipantInput>,
    val previous: SharedBackupEnvelopeV1? = null,
    val keyRotationPreviousIdentity: SharingIdentity? = null,
    val ownershipTransfer: SharedBackupOwnershipTransferV1? = null,
    val revisionId: String? = null,
    val createdAt: String? = null,
    /**
     * Participant-key changes for this revision. Null carries every existing
     * additional key forward, granted access, unchanged. See docs/participant-keys.md.
     */
    val participantKeys: SharedBackupParticipantKeyChanges? = null,
)

/** Participant-key changes a writer applies to one revision. */
data class SharedBackupParticipantKeyChanges(
    /** Owner or admin only. `false` also removes every additional key. */
    val policy: Boolean? = null,
    /** Participant-signed additions, from [ParticipantKeys.createAddition]. */
    val add: List<SharedBackupAdditionalKeyV1> = emptyList(),
    val remove: List<ParticipantKeyRemoval> = emptyList(),
    /** Replaces a participant's primary key, authorized by one of its additional keys. */
    val rotation: SharedBackupAuthorizedKeyRotationV1? = null,
    /**
     * Signs the access-control entry instead of the revision author — for
     * example the recovery key authorizing its own participant's rotation.
     */
    val accessAuthor: SharingIdentity? = null,
)

/** A removal: participant-signed, or by an owner or admin, who needs no proof. */
sealed interface ParticipantKeyRemoval {
    val keyId: String

    data class Signed(val removal: SharedBackupKeyRemovalV1) : ParticipantKeyRemoval {
        override val keyId: String get() = removal.keyId
    }

    data class ByAdministrator(override val keyId: String) : ParticipantKeyRemoval
}

internal data class ResolvedParticipantKeys(
    val policy: Boolean = false,
    val keys: List<SharedBackupAdditionalKeyV1> = emptyList(),
    val removals: List<SharedBackupKeyRemovalV1> = emptyList(),
    val rotation: SharedBackupAuthorizedKeyRotationV1? = null,
    val accessAuthor: SharingIdentity? = null,
)

data class SharedBackupOwnershipTransferInput(
    val toKeyId: String,
    val previousOwnerRole: SharingRole = SharingRole.ADMIN,
    val providerPermissionIds: Map<String, String>,
    val providerObjects: List<SharedBackupOwnershipTransferProviderObjectV1>,
    val transferId: String? = null,
    val createdAt: String? = null,
    val expiresAt: String? = null,
)
