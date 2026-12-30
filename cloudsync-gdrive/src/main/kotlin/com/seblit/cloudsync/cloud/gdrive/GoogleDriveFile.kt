package com.seblit.cloudsync.cloud.gdrive

import com.seblit.cloudsync.core.CloudFile
import com.seblit.cloudsync.core.CloudFileMetadata

/**
 * Google Drive implementation of [CloudFile].
 *
 * Equality and hash code are strictly based on Google Drive's server-assigned [fileId],
 * allowing [com.seblit.cloudsync.core.SyncService] to distinguish duplicate filenames.
 */
class GoogleDriveFile(
    /** Server-assigned unique Google Drive file ID. */
    val fileId: String,
    /** File name inside its parent folder (not guaranteed unique on Google Drive). */
    override val name: String,
    internal val cachedMetadata: CloudFileMetadata? = null,
) : CloudFile {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is GoogleDriveFile) return false
        return fileId == other.fileId
    }

    override fun hashCode(): Int = fileId.hashCode()

    override fun toString(): String = "GoogleDriveFile(fileId='$fileId', name='$name')"
}
