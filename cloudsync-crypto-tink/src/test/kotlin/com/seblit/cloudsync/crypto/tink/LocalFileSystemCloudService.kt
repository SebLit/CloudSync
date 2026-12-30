package com.seblit.cloudsync.crypto.tink

import com.seblit.cloudsync.core.CloudFile
import com.seblit.cloudsync.core.CloudFileMetadata
import com.seblit.cloudsync.core.CloudFileQuery
import com.seblit.cloudsync.core.CloudFolder
import com.seblit.cloudsync.core.CloudService
import kotlinx.io.Buffer
import kotlinx.io.Sink
import kotlinx.io.Source
import kotlinx.io.asSource
import kotlinx.io.buffered
import kotlinx.io.readByteArray
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime

data class LocalCloudFile(
    val path: Path,
    override val name: String,
) : CloudFile

/**
 * Disk-backed [CloudService] for full local integration tests against temporary directories.
 *
 * Stores files directly under `<rootDir>/<folder>/<name>` and uses filesystem attributes
 * (or optional injected test timestamps) for server-assigned `createdAt` / `modifiedAt`.
 */
class LocalFileSystemCloudService(
    private val rootDir: Path,
) : CloudService<LocalCloudFile> {

    private val createdTimes = mutableMapOf<Path, Long>()
    private val modifiedTimes = mutableMapOf<Path, Long>()

    override suspend fun search(folder: CloudFolder, query: CloudFileQuery): List<LocalCloudFile> {
        val dir = folderPath(folder)
        if (!Files.exists(dir)) return emptyList()
        return Files.list(dir).use { stream ->
            stream
                .filter { Files.isRegularFile(it) }
                .map { LocalCloudFile(it, it.fileName.toString()) }
                .filter { query.matches(it.name) }
                .toList()
        }
    }

    override suspend fun getMetaData(file: LocalCloudFile): CloudFileMetadata {
        val attrs = Files.readAttributes(file.path, BasicFileAttributes::class.java)
        val created = createdTimes[file.path] ?: attrs.creationTime().toMillis()
        val modified = modifiedTimes[file.path] ?: attrs.lastModifiedTime().toMillis()
        return CloudFileMetadata(createdAtMillis = created, modifiedAtMillis = modified)
    }

    override suspend fun read(file: LocalCloudFile): Source =
        Files.newInputStream(file.path).asSource().buffered()

    override suspend fun create(folder: CloudFolder, name: String, writer: (Sink) -> Unit): LocalCloudFile {
        val dir = folderPath(folder)
        Files.createDirectories(dir)
        val path = dir.resolve(name)
        val buf = Buffer()
        writer(buf)
        buf.flush()
        Files.write(path, buf.readByteArray())
        val now = System.currentTimeMillis()
        createdTimes[path] = now
        modifiedTimes[path] = now
        Files.setLastModifiedTime(path, FileTime.fromMillis(now))
        return LocalCloudFile(path, name)
    }

    override suspend fun update(file: LocalCloudFile, writer: (Sink) -> Unit): LocalCloudFile {
        val buf = Buffer()
        writer(buf)
        buf.flush()
        Files.write(file.path, buf.readByteArray())
        val now = maxOf(System.currentTimeMillis(), (modifiedTimes[file.path] ?: 0L))
        modifiedTimes[file.path] = now
        Files.setLastModifiedTime(file.path, FileTime.fromMillis(now))
        return file
    }

    override suspend fun delete(file: LocalCloudFile) {
        Files.deleteIfExists(file.path)
        createdTimes.remove(file.path)
        modifiedTimes.remove(file.path)
    }

    private fun folderPath(folder: CloudFolder): Path = rootDir.resolve(folder.folderName)
}
