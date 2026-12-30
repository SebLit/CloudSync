package com.seblit.cloudsync.core

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Wire format version for registry entries and encrypted envelopes. */
const val CLOUD_SYNC_FORMAT_VERSION: Int = 1

internal val CloudSyncJson: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
}

/**
 * Synchronization state stored in a device's registry file.
 */
@Serializable
enum class DeviceState {
    /** Waiting for an existing synced device to supply a full-state snapshot. */
    INITIALIZATION,

    /** Caught up with an established version and allowed to push updates. */
    SYNCED,
}

/**
 * JSON structure stored in `devices/<deviceId>.json`.
 *
 * Server `createdAt` resolves simultaneous first-device races, and server `modifiedAt`
 * serves as both the device's last-active timestamp and the reference server clock.
 */
@Serializable
data class DeviceRegistryEntry(
    /** Format version of this registry entry. */
    val formatVersion: Int = CLOUD_SYNC_FORMAT_VERSION,
    /** Base64-encoded public encryption key. */
    val encryptionPublicKey: String,
    /** Base64-encoded public signing key. */
    val signingPublicKey: String,
    /** Current synchronization state of this device. */
    val state: DeviceState,
    /** Latest committed version processed by this device. */
    val version: Long,
)

/**
 * Outcome returned by [SyncService.sync] and [SyncService.reset].
 */
sealed class SyncResult {
    /** The device is synced and at the newest known settled version. */
    data object UpToDate : SyncResult()

    /** One or more incremental updates were applied and committed. */
    data object Updated : SyncResult()

    /** The device is registered in [DeviceState.INITIALIZATION] and waiting for a snapshot. */
    data object WaitingForInitialization : SyncResult()

    /** Processing or cloud finalization failed without resetting the device to initialization. */
    data class UpdateFailed(
        /** Underlying failure reported by the processor or cloud provider. */
        val cause: Throwable,
    ) : SyncResult()
}

/**
 * Outcome returned by [SyncService.push] when the call finishes without throwing.
 */
enum class PushResult {
    /** Pushed cleanly with no incoming updates or conflicts encountered. */
    PUSHED,

    /** One or more incoming updates were pulled and resolved before the push succeeded. */
    PUSHED_AFTER_CONFLICTS,

    /** Incoming updates made the outgoing push obsolete, so no update was uploaded. */
    OBSOLETE,
}

/** Base exception for CloudSync failures. */
open class SyncException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** Thrown when an operation requires a [DeviceState.SYNCED] device that is not yet initialized. */
class NotInitializedException(
    message: String = "Device is waiting for initialization",
) : SyncException(message)

/** Thrown by [SyncService.push] when processing an incoming update or conflict resolution fails. */
class SyncProcessingException(
    message: String,
    cause: Throwable,
) : SyncException(message, cause)

/**
 * Thrown when encryption, decryption, framing, key wrapping, or signature verification fails.
 *
 * Implementations of [CryptoProvider] must throw this exception for cryptographic/integrity errors
 * so [SyncService] can reliably distinguish them from [SyncProcessor] failures.
 */
class CryptoIntegrityException(
    message: String,
    cause: Throwable? = null,
) : SyncException(message, cause)

/** Thrown when an update or snapshot envelope does not contain a wrapped key for this device. */
class MissingRecipientKeyException(
    deviceId: String,
) : SyncException("No wrapped key found for device $deviceId")

/** Components parsed from an update filename (`<version>_<creatorDeviceId>.update`). */
data class ParsedUpdateName(
    /** Update version number (strictly positive). */
    val version: Long,
    /** Identifier of the device that created the update. */
    val creatorDeviceId: String,
)

/** Components parsed from a snapshot filename (`<version>_<targetDeviceId>_<creatorDeviceId>.snapshot`). */
data class ParsedSnapshotName(
    /** Snapshot version number (zero or positive). */
    val version: Long,
    /** Identifier of the device for which the snapshot was encrypted. */
    val targetDeviceId: String,
    /** Identifier of the device that created the snapshot. */
    val creatorDeviceId: String,
)

/** Filename formatting and parsing helpers for CloudSync storage folders. */
object CloudFileNames {
    /** Suffix for device registry files. */
    const val DEVICE_SUFFIX = ".json"

    /** Suffix for incremental update files. */
    const val UPDATE_SUFFIX = ".update"

    /** Suffix for initialization snapshot files. */
    const val SNAPSHOT_SUFFIX = ".snapshot"

    /** Returns the registry filename for [deviceId]. */
    fun deviceFile(deviceId: String): String = "$deviceId$DEVICE_SUFFIX"

    /** Parses the device ID from a registry filename, or returns `null` if invalid. */
    fun parseDeviceId(fileName: String): String? {
        if (!fileName.endsWith(DEVICE_SUFFIX)) return null
        val id = fileName.removeSuffix(DEVICE_SUFFIX)
        return id.takeIf { it.isNotBlank() && !it.contains('/') && !it.contains('_') }
    }

    /** Returns the update filename for [version] created by [creatorDeviceId]. */
    fun updateFile(version: Long, creatorDeviceId: String): String =
        "${version}_${creatorDeviceId}$UPDATE_SUFFIX"

    /** Parses an update filename, or returns `null` if malformed. */
    fun parseUpdate(fileName: String): ParsedUpdateName? {
        if (!fileName.endsWith(UPDATE_SUFFIX)) return null
        val base = fileName.removeSuffix(UPDATE_SUFFIX)
        val sep = base.indexOf('_')
        if (sep <= 0 || sep >= base.length - 1) return null
        val version = base.substring(0, sep).toLongOrNull() ?: return null
        if (version <= 0L) return null
        val creatorId = base.substring(sep + 1)
        if (creatorId.isBlank() || creatorId.contains('_')) return null
        return ParsedUpdateName(version, creatorId)
    }

    /** Returns the snapshot filename for [version] targeting [targetDeviceId] from [creatorDeviceId]. */
    fun snapshotFile(version: Long, targetDeviceId: String, creatorDeviceId: String): String =
        "${version}_${targetDeviceId}_${creatorDeviceId}$SNAPSHOT_SUFFIX"

    /** Parses a snapshot filename, or returns `null` if malformed. */
    fun parseSnapshot(fileName: String): ParsedSnapshotName? {
        if (!fileName.endsWith(SNAPSHOT_SUFFIX)) return null
        val base = fileName.removeSuffix(SNAPSHOT_SUFFIX)
        val firstSep = base.indexOf('_')
        if (firstSep <= 0) return null
        val secondSep = base.indexOf('_', firstSep + 1)
        if (secondSep <= firstSep + 1 || secondSep >= base.length - 1) return null
        val version = base.substring(0, firstSep).toLongOrNull() ?: return null
        if (version < 0L) return null
        val targetId = base.substring(firstSep + 1, secondSep)
        val creatorId = base.substring(secondSep + 1)
        if (targetId.isBlank() || creatorId.isBlank() || creatorId.contains('_')) return null
        return ParsedSnapshotName(version, targetId, creatorId)
    }

    /** Returns the canonical identity AAD string bound into an update envelope and signature. */
    fun updateIdentityAad(version: Long, creatorDeviceId: String): String =
        "UPDATE|$version|$creatorDeviceId"

    /** Returns the canonical identity AAD string bound into a snapshot envelope and signature. */
    fun snapshotIdentityAad(version: Long, targetDeviceId: String, creatorDeviceId: String): String =
        "SNAPSHOT|$version|$targetDeviceId|$creatorDeviceId"
}
