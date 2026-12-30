package com.seblit.cloudsync.core

import kotlinx.io.Buffer
import kotlinx.io.Sink
import kotlinx.io.Source
import kotlinx.io.readByteArray
import java.util.concurrent.atomic.AtomicInteger

data class InMemoryCloudFile(
    val id: String,
    override val name: String,
) : CloudFile

/**
 * In-memory [CloudService] simulating Google Drive semantics:
 * - Allows duplicate filenames in the same folder (distinguished strictly by [id]).
 * - Server timestamps come from an injectable [clockMillis].
 * - Optional hooks to inject concurrent races right during `create()`.
 */
class InMemoryCloudService(
    private val clockMillis: () -> Long,
) : CloudService<InMemoryCloudFile> {

    private data class StoredFile(
        val file: InMemoryCloudFile,
        val folder: CloudFolder,
        var bytes: ByteArray,
        val createdAtMillis: Long,
        var modifiedAtMillis: Long,
        var visibleAtMillis: Long = createdAtMillis,
    )

    private val idGen = AtomicInteger(0)
    private val files = linkedMapOf<String, StoredFile>()

    var visibilityDelayMillis: Long = 0L
    var onBeforeCreate: (suspend (CloudFolder, String) -> Unit)? = null
    var onAfterCreate: (suspend (CloudFolder, InMemoryCloudFile) -> Unit)? = null
    var onRead: (suspend (CloudFolder, InMemoryCloudFile) -> Unit)? = null
    var onUpdate: (suspend (CloudFolder, InMemoryCloudFile) -> Unit)? = null
    var onDelete: (suspend (CloudFolder, InMemoryCloudFile) -> Unit)? = null
    var onSearch: (suspend (CloudFolder, CloudFileQuery) -> Unit)? = null

    fun rawFiles(folder: CloudFolder): List<InMemoryCloudFile> =
        files.values.filter { it.folder == folder }.map { it.file }

    fun mutateBytes(file: InMemoryCloudFile, mutator: (ByteArray) -> ByteArray) {
        val stored = files[file.id] ?: error("Missing file ${file.id}")
        stored.bytes = mutator(stored.bytes)
    }

    fun readRawBytes(file: InMemoryCloudFile): ByteArray =
        files[file.id]?.bytes?.copyOf() ?: error("Missing file ${file.id}")

    fun setTimestamps(file: InMemoryCloudFile, createdAt: Long? = null, modifiedAt: Long? = null) {
        val stored = files[file.id] ?: error("Missing file ${file.id}")
        val newCreated = createdAt ?: stored.createdAtMillis
        val newModified = modifiedAt ?: stored.modifiedAtMillis
        files[file.id] = stored.copy(
            createdAtMillis = newCreated,
            modifiedAtMillis = newModified,
            visibleAtMillis = newCreated + visibilityDelayMillis,
        )
    }

    override suspend fun search(folder: CloudFolder, query: CloudFileQuery): List<InMemoryCloudFile> {
        onSearch?.invoke(folder, query)
        val now = clockMillis()
        return files.values
            .filter { it.folder == folder && it.visibleAtMillis <= now && query.matches(it.file.name) }
            .map { it.file }
    }

    override suspend fun getMetaData(file: InMemoryCloudFile): CloudFileMetadata {
        val stored = files[file.id] ?: throw NoSuchElementException("File not found: ${file.id}")
        return CloudFileMetadata(
            createdAtMillis = stored.createdAtMillis,
            modifiedAtMillis = stored.modifiedAtMillis,
        )
    }

    override suspend fun read(file: InMemoryCloudFile): Source {
        val stored = files[file.id] ?: throw NoSuchElementException("File not found: ${file.id}")
        onRead?.invoke(stored.folder, file)
        return Buffer().apply { write(stored.bytes) }
    }

    override suspend fun create(folder: CloudFolder, name: String, writer: (Sink) -> Unit): InMemoryCloudFile {
        onBeforeCreate?.invoke(folder, name)
        val buffer = Buffer()
        writer(buffer)
        buffer.flush()
        val now = clockMillis()
        val file = InMemoryCloudFile(id = "f-${idGen.incrementAndGet()}", name = name)
        files[file.id] = StoredFile(
            file = file,
            folder = folder,
            bytes = buffer.readByteArray(),
            createdAtMillis = now,
            modifiedAtMillis = now,
            visibleAtMillis = now + visibilityDelayMillis,
        )
        onAfterCreate?.invoke(folder, file)
        return file
    }

    override suspend fun update(file: InMemoryCloudFile, writer: (Sink) -> Unit): InMemoryCloudFile {
        val stored = files[file.id] ?: throw NoSuchElementException("File not found: ${file.id}")
        onUpdate?.invoke(stored.folder, file)
        val buffer = Buffer()
        writer(buffer)
        buffer.flush()
        stored.bytes = buffer.readByteArray()
        stored.modifiedAtMillis = clockMillis()
        return stored.file
    }

    override suspend fun delete(file: InMemoryCloudFile) {
        val stored = files[file.id]
        if (stored != null) {
            onDelete?.invoke(stored.folder, file)
        }
        files.remove(file.id)
    }
}
