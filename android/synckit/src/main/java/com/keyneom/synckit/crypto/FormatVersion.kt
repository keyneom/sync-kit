package com.keyneom.synckit.crypto

import com.keyneom.synckit.core.SyncKitError
import com.keyneom.synckit.core.SyncKitErrorCode
import com.keyneom.synckit.core.SyncKitErrorReason
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull

/**
 * Throws the [SyncKitErrorReason.NEWER_VERSION] error when a format declares a
 * version above the newest one this release reads. Anything else about it is
 * left to the caller.
 */
internal fun rejectNewerVersion(version: Long, newest: Int, what: String) {
    if (version <= newest) return
    throw SyncKitError(
        SyncKitErrorCode.COMPATIBILITY,
        "The $what uses format version $version, but this app reads up to version $newest. Update the app to open it.",
        reason = SyncKitErrorReason.NEWER_VERSION,
    )
}

/**
 * Decodes JSON after checking its version. A newer version may have changed or
 * dropped the fields this release's models require, and decoding it first would
 * report a missing field instead of the real problem.
 */
internal fun <T> decodeVersioned(
    json: String,
    deserializer: DeserializationStrategy<T>,
    newest: Int,
    what: String,
    kind: String? = null,
): T {
    val element = SyncKitJson.instance.parseToJsonElement(json)
    if (element is JsonObject && (kind == null || (element["kind"] as? JsonPrimitive)?.contentOrNull == kind)) {
        (element["schemaVersion"] as? JsonPrimitive)?.takeUnless { it.isString }?.longOrNull
            ?.let { rejectNewerVersion(it, newest, what) }
    }
    return SyncKitJson.instance.decodeFromJsonElement(deserializer, element)
}
