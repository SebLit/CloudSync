package com.seblit.cloudsync.core

import kotlinx.io.Sink
import kotlinx.io.Source

/**
 * Logical folders managed by CloudSync inside a [CloudService] implementation's base directory.
 */
enum class CloudFolder(
    /** Folder name used under the provider's base directory. */
    val folderName: String,
) {
    /** Per-device registry files (`<deviceId>.json`). */
    DEVICES("devices"),

    /** Immutable encrypted incremental updates (`<version>_<creatorDeviceId>.update`). */
    UPDATES("updates"),

    /** Immutable encrypted full-state snapshots (`<version>_<targetDeviceId>_<creatorDeviceId>.snapshot`). */
    INIT("init"),
}

/**
 * Provider-agnostic reference to a file stored in the cloud.
 *
 * Implementations encapsulate provider-native identifiers (for example, Google Drive's `fileId`)
 * and **must** implement [equals] and [hashCode] based on stable provider file identity so
 * [SyncService] can distinguish two files that share the same [name].
 */
interface CloudFile {
    /** File name (without parent folder path). */
    val name: String
}

/**
 * Server-assigned file timestamps returned by [CloudService.getMetaData].
 *
 * CloudSync relies exclusively on these server timestamps rather than local device clocks.
 */
data class CloudFileMetadata(
    /** Server-assigned creation timestamp in epoch milliseconds. */
    val createdAtMillis: Long,
    /** Server-assigned last-modification timestamp in epoch milliseconds. */
    val modifiedAtMillis: Long,
)

/**
 * Filter criteria passed to [CloudService.search].
 *
 * All non-null predicates must match.
 */
data class CloudFileQuery(
    /** Matches files whose name equals this value. */
    val exactName: String? = null,
    /** Matches files whose name starts with this value. */
    val prefix: String? = null,
    /** Matches files whose name ends with this value. */
    val suffix: String? = null,
    /** Matches files whose name contains this value. */
    val contains: String? = null,
) {
    /** Returns `true` if [fileName] satisfies all configured filter predicates. */
    fun matches(fileName: String): Boolean {
        if (exactName != null && fileName != exactName) return false
        if (prefix != null && !fileName.startsWith(prefix)) return false
        if (suffix != null && !fileName.endsWith(suffix)) return false
        if (contains != null && !fileName.contains(contains)) return false
        return true
    }
}

/**
 * Provider-agnostic abstraction over a cloud storage service.
 *
 * Each implementation decides its own base directory (for example, Google Drive uses
 * `appDataFolder/<baseDirectoryName>/`) and manages [CloudFolder] subdirectories underneath it.
 *
 * Implementations do not need to be thread-safe; [SyncService] performs all calls sequentially.
 */
interface CloudService<F : CloudFile> {
    /** Searches [folder] for files matching [query]. */
    suspend fun search(folder: CloudFolder, query: CloudFileQuery = CloudFileQuery()): List<F>

    /** Returns server-assigned metadata for [file]. */
    suspend fun getMetaData(file: F): CloudFileMetadata

    /** Opens a streaming [Source] for reading the contents of [file]. Callers close the returned [Source]. */
    suspend fun read(file: F): Source

    /**
     * Always creates a new file in [folder] named [name], streaming its contents via [writer].
     *
     * @return a handle uniquely identifying the newly created file.
     */
    suspend fun create(folder: CloudFolder, name: String, writer: (Sink) -> Unit): F

    /**
     * Replaces the contents of an existing [file] in place, preserving its server creation timestamp
     * and advancing its server modification timestamp.
     *
     * @return an updated handle for the modified file.
     */
    suspend fun update(file: F, writer: (Sink) -> Unit): F

    /** Deletes [file]. Deleting an already-absent file should succeed idempotently. */
    suspend fun delete(file: F)
}
