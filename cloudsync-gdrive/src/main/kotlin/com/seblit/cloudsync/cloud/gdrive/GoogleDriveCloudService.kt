package com.seblit.cloudsync.cloud.gdrive

import com.seblit.cloudsync.core.CloudFileMetadata
import com.seblit.cloudsync.core.CloudFileQuery
import com.seblit.cloudsync.core.CloudFolder
import com.seblit.cloudsync.core.CloudService
import io.ktor.client.HttpClient
import io.ktor.client.call.body
import io.ktor.client.engine.cio.CIO
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.client.request.delete
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.parameter
import io.ktor.client.request.patch
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsChannel
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.http.contentType
import io.ktor.http.isSuccess
import io.ktor.serialization.kotlinx.json.json
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.runBlocking
import kotlinx.io.Buffer
import kotlinx.io.RawSink
import kotlinx.io.RawSource
import kotlinx.io.Sink
import kotlinx.io.Source
import kotlinx.io.buffered
import kotlinx.serialization.json.Json
import java.io.IOException
import java.time.Instant
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Google Drive REST API v3 [CloudService] using `appDataFolder`.
 *
 * All CloudSync files are isolated under `appDataFolder/<baseDirectoryName>/` so multiple
 * applications using the same Drive account never mix files.
 *
 * **Threading note:** Because Ktor's streaming channel adapters bridge synchronous `kotlinx.io`
 * [Sink]/[Source] calls via `runBlocking`, callers should invoke methods on a background/IO
 * dispatcher rather than a UI main thread.
 *
 * @param baseDirectoryName Folder name under `appDataFolder` isolating this app's sync files
 *   (for example, the application's package name).
 * @param accessTokenProvider Supplies a valid OAuth 2.0 Bearer access token with `drive.appdata` scope.
 * @param httpClient Ktor [HttpClient] configured with JSON content negotiation.
 */
class GoogleDriveCloudService(
    private val baseDirectoryName: String,
    private val accessTokenProvider: suspend () -> String,
    private val httpClient: HttpClient = defaultHttpClient(),
) : CloudService<GoogleDriveFile> {

    init {
        require(baseDirectoryName.isNotBlank()) { "baseDirectoryName must not be blank" }
    }

    private val folderIdCache = ConcurrentHashMap<String, String>()

    override suspend fun search(folder: CloudFolder, query: CloudFileQuery): List<GoogleDriveFile> {
        return withFolderCacheRetry(folder) { folderId ->
            val conditions = mutableListOf(
                "'${escapeQueryLiteral(folderId)}' in parents",
                "trashed = false",
            )
            if (query.exactName != null) {
                conditions.add("name = '${escapeQueryLiteral(query.exactName!!)}'")
            } else if (query.contains != null) {
                conditions.add("name contains '${escapeQueryLiteral(query.contains!!)}'")
            }

            val results = mutableListOf<GoogleDriveFile>()
            var pageToken: String? = null
            do {
                val token = accessTokenProvider()
                val response = httpClient.get(DRIVE_FILES_URL) {
                    header(HttpHeaders.Authorization, "Bearer $token")
                    parameter("spaces", APP_DATA_SPACE)
                    parameter("q", conditions.joinToString(" and "))
                    parameter("fields", LIST_FIELDS)
                    parameter("pageSize", PAGE_SIZE)
                    if (pageToken != null) parameter("pageToken", pageToken)
                }
                ensureSuccess(response, "Failed to list files in ${folder.folderName}")
                val page = response.body<GoogleDriveFileListDto>()
                for (dto in page.files) {
                    if (query.matches(dto.name)) {
                        results.add(dto.toCloudFile())
                    }
                }
                pageToken = page.nextPageToken
            } while (pageToken != null)

            results
        }
    }

    override suspend fun getMetaData(file: GoogleDriveFile): CloudFileMetadata {
        file.cachedMetadata?.let { return it }
        val token = accessTokenProvider()
        val response = httpClient.get("$DRIVE_FILES_URL/${file.fileId}") {
            header(HttpHeaders.Authorization, "Bearer $token")
            parameter("fields", FILE_FIELDS)
        }
        ensureSuccess(response, "Failed to fetch metadata for ${file.name} (${file.fileId})")
        return response.body<GoogleDriveFileDto>().toMetadata()
            ?: throw IOException("Missing timestamp metadata for Drive file ${file.fileId}")
    }

    override suspend fun read(file: GoogleDriveFile): Source {
        val token = accessTokenProvider()
        val response = httpClient.get("$DRIVE_FILES_URL/${file.fileId}") {
            header(HttpHeaders.Authorization, "Bearer $token")
            parameter("alt", "media")
        }
        ensureSuccess(response, "Failed to read file ${file.name} (${file.fileId})")
        val channel = response.bodyAsChannel()
        return ByteReadChannelRawSource(channel).buffered()
    }

    override suspend fun create(folder: CloudFolder, name: String, writer: (Sink) -> Unit): GoogleDriveFile {
        return withFolderCacheRetry(folder) { folderId ->
            val metadataJson = json.encodeToString(
                GoogleDriveCreateFileRequest.serializer(),
                GoogleDriveCreateFileRequest(name = name, parents = listOf(folderId)),
            )
            val boundary = "cloudsync_${UUID.randomUUID().toString().replace("-", "")}"
            val token = accessTokenProvider()

            val response = httpClient.post(DRIVE_UPLOAD_URL) {
                header(HttpHeaders.Authorization, "Bearer $token")
                parameter("uploadType", "multipart")
                parameter("fields", FILE_FIELDS)
                setBody(MultipartStreamingContent(boundary, metadataJson, writer))
            }
            ensureSuccess(response, "Failed to create file $name in ${folder.folderName}")
            response.body<GoogleDriveFileDto>().toCloudFile()
        }
    }

    override suspend fun update(file: GoogleDriveFile, writer: (Sink) -> Unit): GoogleDriveFile {
        val token = accessTokenProvider()
        val response = httpClient.patch("$DRIVE_UPLOAD_URL/${file.fileId}") {
            header(HttpHeaders.Authorization, "Bearer $token")
            parameter("uploadType", "media")
            parameter("fields", FILE_FIELDS)
            setBody(MediaStreamingContent(writer))
        }
        ensureSuccess(response, "Failed to update file ${file.name} (${file.fileId})")
        return response.body<GoogleDriveFileDto>().toCloudFile()
    }

    override suspend fun delete(file: GoogleDriveFile) {
        val token = accessTokenProvider()
        val response = httpClient.delete("$DRIVE_FILES_URL/${file.fileId}") {
            header(HttpHeaders.Authorization, "Bearer $token")
        }
        if (response.status == HttpStatusCode.NotFound) return
        ensureSuccess(response, "Failed to delete file ${file.name} (${file.fileId})")
    }

    private suspend fun <R> withFolderCacheRetry(folder: CloudFolder, block: suspend (String) -> R): R {
        val folderId = resolveFolderId(folder)
        return try {
            block(folderId)
        } catch (e: DriveHttpException) {
            if (e.status != HttpStatusCode.NotFound) throw e
            // Folder or base directory may have been removed externally; clear cache and retry once.
            folderIdCache.remove(folder.folderName)
            folderIdCache.remove(BASE_CACHE_KEY)
            val refreshedId = resolveFolderId(folder)
            block(refreshedId)
        }
    }

    private suspend fun resolveFolderId(folder: CloudFolder): String {
        folderIdCache[folder.folderName]?.let { return it }
        val baseId = resolveOrCreateFolder(APP_DATA_SPACE, baseDirectoryName, cacheKey = BASE_CACHE_KEY)
        return try {
            resolveOrCreateFolder(baseId, folder.folderName, cacheKey = folder.folderName)
        } catch (e: DriveHttpException) {
            if (e.status != HttpStatusCode.NotFound) throw e
            folderIdCache.remove(BASE_CACHE_KEY)
            val refreshedBaseId = resolveOrCreateFolder(APP_DATA_SPACE, baseDirectoryName, cacheKey = BASE_CACHE_KEY)
            resolveOrCreateFolder(refreshedBaseId, folder.folderName, cacheKey = folder.folderName)
        }
    }

    private suspend fun resolveOrCreateFolder(parentId: String, name: String, cacheKey: String): String {
        folderIdCache[cacheKey]?.let { return it }

        val query = "'${escapeQueryLiteral(parentId)}' in parents and " +
            "name = '${escapeQueryLiteral(name)}' and " +
            "mimeType = '$FOLDER_MIME_TYPE' and trashed = false"

        val token = accessTokenProvider()
        val listResponse = httpClient.get(DRIVE_FILES_URL) {
            header(HttpHeaders.Authorization, "Bearer $token")
            parameter("spaces", APP_DATA_SPACE)
            parameter("q", query)
            parameter("fields", "files(id,name,createdTime)")
            parameter("pageSize", 10)
        }
        ensureSuccess(listResponse, "Failed to look up folder '$name'")
        val existing = listResponse.body<GoogleDriveFileListDto>().files
            .minByOrNull { it.createdTime?.let(::parseTimestamp) ?: Long.MAX_VALUE }
        if (existing != null) {
            folderIdCache[cacheKey] = existing.id
            return existing.id
        }

        val createResponse = httpClient.post(DRIVE_FILES_URL) {
            header(HttpHeaders.Authorization, "Bearer $token")
            parameter("fields", "id,name")
            contentType(ContentType.Application.Json)
            setBody(
                GoogleDriveCreateFileRequest(
                    name = name,
                    mimeType = FOLDER_MIME_TYPE,
                    parents = listOf(parentId),
                ),
            )
        }
        ensureSuccess(createResponse, "Failed to create folder '$name'")
        val created = createResponse.body<GoogleDriveFileDto>()
        folderIdCache[cacheKey] = created.id
        return created.id
    }

    private fun GoogleDriveFileDto.toCloudFile(): GoogleDriveFile = GoogleDriveFile(
        fileId = id,
        name = name,
        cachedMetadata = toMetadata(),
    )

    private fun GoogleDriveFileDto.toMetadata(): CloudFileMetadata? {
        val created = createdTime?.let(::parseTimestamp) ?: return null
        val modified = modifiedTime?.let(::parseTimestamp) ?: created
        return CloudFileMetadata(
            createdAtMillis = created,
            modifiedAtMillis = modified,
        )
    }

    private fun parseTimestamp(rfc3339: String): Long = Instant.parse(rfc3339).toEpochMilli()

    private suspend fun ensureSuccess(response: HttpResponse, context: String) {
        if (!response.status.isSuccess()) {
            val detail = runCatching { response.bodyAsText() }.getOrDefault("")
            throw DriveHttpException(
                status = response.status,
                message = "$context: HTTP ${response.status.value} ${response.status.description} $detail",
            )
        }
    }

    private fun escapeQueryLiteral(raw: String): String =
        raw.replace("\\", "\\\\").replace("'", "\\'")

    companion object {
        /** Google Drive v3 metadata/listing endpoint. */
        const val DRIVE_FILES_URL = "https://www.googleapis.com/drive/v3/files"

        /** Google Drive v3 upload endpoint. */
        const val DRIVE_UPLOAD_URL = "https://www.googleapis.com/upload/drive/v3/files"

        /** Hidden Google Drive space scoped to the calling application. */
        const val APP_DATA_SPACE = "appDataFolder"

        /** MIME type representing a folder in Google Drive. */
        const val FOLDER_MIME_TYPE = "application/vnd.google-apps.folder"

        /** Field selector requested for individual file metadata responses. */
        const val FILE_FIELDS = "id,name,createdTime,modifiedTime"

        /** Field selector requested for paginated listing responses. */
        const val LIST_FIELDS = "nextPageToken,files($FILE_FIELDS)"

        /** Page size used when listing files. */
        const val PAGE_SIZE = 100

        private const val BASE_CACHE_KEY = "__base__"

        private val json = Json {
            ignoreUnknownKeys = true
            encodeDefaults = false
        }

        /** Creates a default CIO-backed Ktor [HttpClient] configured for Google Drive JSON APIs. */
        fun defaultHttpClient(): HttpClient = HttpClient(CIO) {
            install(ContentNegotiation) {
                json(json)
            }
        }
    }
}

private class DriveHttpException(
    val status: HttpStatusCode,
    message: String,
) : IOException(message)

private class MultipartStreamingContent(
    private val boundary: String,
    private val metadataJson: String,
    private val writer: (Sink) -> Unit,
) : OutgoingContent.WriteChannelContent() {
    override val contentType: ContentType =
        ContentType.parse("multipart/related; boundary=$boundary")

    override suspend fun writeTo(channel: ByteWriteChannel) {
        val preamble = buildString {
            append("--$boundary\r\n")
            append("Content-Type: application/json; charset=UTF-8\r\n\r\n")
            append(metadataJson)
            append("\r\n--$boundary\r\n")
            append("Content-Type: application/octet-stream\r\n\r\n")
        }.encodeToByteArray()

        channel.writeFully(preamble)
        val sink = ByteWriteChannelRawSink(channel).buffered()
        writer(sink)
        sink.flush()
        channel.writeFully("\r\n--$boundary--\r\n".encodeToByteArray())
        channel.flush()
    }
}

private class MediaStreamingContent(
    private val writer: (Sink) -> Unit,
) : OutgoingContent.WriteChannelContent() {
    override val contentType: ContentType = ContentType.Application.OctetStream

    override suspend fun writeTo(channel: ByteWriteChannel) {
        val sink = ByteWriteChannelRawSink(channel).buffered()
        writer(sink)
        sink.flush()
        channel.flush()
    }
}

private class ByteWriteChannelRawSink(
    private val channel: ByteWriteChannel,
) : RawSink {
    override fun write(source: Buffer, byteCount: Long) {
        var remaining = byteCount
        val scratch = ByteArray(minOf(remaining, 16 * 1024L).toInt())
        while (remaining > 0L) {
            val toRead = minOf(remaining, scratch.size.toLong()).toInt()
            val n = source.readAtMostTo(scratch, 0, toRead)
            if (n <= 0) break
            runBlocking { channel.writeFully(scratch, 0, n) }
            remaining -= n
        }
    }

    override fun flush() {
        runBlocking { channel.flush() }
    }

    override fun close() {
        flush()
    }
}

internal class ByteReadChannelRawSource(
    private val channel: ByteReadChannel,
) : RawSource {
    override fun readAtMostTo(sink: Buffer, byteCount: Long): Long {
        if (byteCount <= 0L) return 0L
        val scratch = ByteArray(minOf(byteCount, 16 * 1024L).toInt())
        while (true) {
            val n = runBlocking { channel.readAvailable(scratch, 0, scratch.size) }
            if (n == -1) return -1L
            if (n > 0) {
                sink.write(scratch, 0, n)
                return n.toLong()
            }
            if (channel.isClosedForRead) return -1L
            // Ktor may return 0 when no bytes are immediately available; retry until data or EOF (-1).
        }
    }

    override fun close() {
        channel.cancel()
    }
}
