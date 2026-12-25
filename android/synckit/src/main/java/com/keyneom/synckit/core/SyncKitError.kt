package com.keyneom.synckit.core

enum class SyncKitErrorCode {
    AUTHORIZATION,
    COMPATIBILITY,
    CONFIGURATION,
    CONFLICT,
    CRYPTO,
    DECOMPRESSION,
    KEY,
    NOT_FOUND,
    STATE,
    NETWORK,
}

/** A more specific cause that an app can act on. */
enum class SyncKitErrorReason {
    /**
     * A newer release wrote the data: the data is fine, and updating the app
     * opens it. The code stays [SyncKitErrorCode.COMPATIBILITY].
     */
    NEWER_VERSION,
}

class SyncKitError(
    val code: SyncKitErrorCode,
    message: String,
    cause: Throwable? = null,
    val httpStatus: Int? = null,
    val reason: SyncKitErrorReason? = null,
) : Exception(message, cause)

/** Whether the only problem is that this app is older than the data it was given. */
val Throwable.isNewerVersionError: Boolean
    get() = this is SyncKitError && reason == SyncKitErrorReason.NEWER_VERSION
