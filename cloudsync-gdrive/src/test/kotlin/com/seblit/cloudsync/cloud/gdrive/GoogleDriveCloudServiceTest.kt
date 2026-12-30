package com.seblit.cloudsync.cloud.gdrive

import com.seblit.cloudsync.core.CloudFileQuery
import com.seblit.cloudsync.core.CloudFolder
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import io.ktor.serialization.kotlinx.json.json
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import kotlinx.coroutines.test.runTest
import kotlinx.io.readString
import kotlinx.io.writeString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class GoogleDriveCloudServiceTest {

    private fun testClient(engine: MockEngine) = HttpClient(engine) {
        install(ContentNegotiation) {
            json(Json { ignoreUnknownKeys = true })
        }
    }

    @Test
    fun searchCachesMetadataAndSupportsDuplicateNamesByFileId() = runTest {
        var metadataGetCalls = 0
        val engine = MockEngine { req ->
            val path = req.url.encodedPath
            when {
                req.method == HttpMethod.Get && path == "/drive/v3/files" -> {
                    val q = req.url.parameters["q"].orEmpty()
                    val body = when {
                        q.contains("name = 'com.example.app'") ->
                            """{"files":[{"id":"base-1","name":"com.example.app"}]}"""
                        q.contains("name = 'updates'") ->
                            """{"files":[{"id":"upd-folder","name":"updates"}]}"""
                        else ->
                            """{"files":[
                                {"id":"f1","name":"1_a.update","createdTime":"2026-12-29T10:00:00.000Z","modifiedTime":"2026-12-29T10:00:00.000Z"},
                                {"id":"f2","name":"1_a.update","createdTime":"2026-12-29T10:00:01.000Z","modifiedTime":"2026-12-29T10:00:01.000Z"}
                            ]}"""
                    }
                    respond(body, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()))
                }
                req.method == HttpMethod.Get && path.startsWith("/drive/v3/files/") -> {
                    metadataGetCalls++
                    respond("{}", HttpStatusCode.NotFound)
                }
                else -> error("Unexpected request: ${req.method} ${req.url}")
            }
        }

        val drive = GoogleDriveCloudService(
            baseDirectoryName = "com.example.app",
            accessTokenProvider = { "tok" },
            httpClient = testClient(engine),
        )

        val files = drive.search(CloudFolder.UPDATES, CloudFileQuery(suffix = ".update"))
        assertEquals(2, files.size)
        assertNotEquals(files[0], files[1])

        val meta0 = drive.getMetaData(files[0])
        val meta1 = drive.getMetaData(files[1])
        assertTrue(meta1.createdAtMillis > meta0.createdAtMillis)
        assertEquals(0, metadataGetCalls)
    }

    @Test
    fun createReadUpdateDeleteStreamProperly() = runTest {
        val engine = MockEngine { req ->
            when {
                req.method == HttpMethod.Get && req.url.encodedPath == "/drive/v3/files" && req.url.parameters["alt"] == null -> {
                    val q = req.url.parameters["q"].orEmpty()
                    val body = when {
                        q.contains("name = 'com.example.app'") -> """{"files":[{"id":"base-1","name":"com.example.app"}]}"""
                        else -> """{"files":[{"id":"dev-folder","name":"devices"}]}"""
                    }
                    respond(body, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()))
                }
                req.method == HttpMethod.Post && req.url.encodedPath == "/upload/drive/v3/files" ->
                    respond(
                        """{"id":"new-1","name":"dev.json","createdTime":"2026-12-29T10:00:00Z","modifiedTime":"2026-12-29T10:00:00Z"}""",
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                    )
                req.method == HttpMethod.Get && req.url.parameters["alt"] == "media" ->
                    respond("hello-drive", HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, ContentType.Application.OctetStream.toString()))
                req.method == HttpMethod.Patch && req.url.encodedPath == "/upload/drive/v3/files/new-1" ->
                    respond(
                        """{"id":"new-1","name":"dev.json","createdTime":"2026-12-29T10:00:00Z","modifiedTime":"2026-12-29T10:05:00Z"}""",
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                    )
                req.method == HttpMethod.Delete && req.url.encodedPath == "/drive/v3/files/new-1" ->
                    respond("", HttpStatusCode.NotFound)
                else -> error("Unexpected request: ${req.method} ${req.url}")
            }
        }

        val drive = GoogleDriveCloudService(
            baseDirectoryName = "com.example.app",
            accessTokenProvider = { "tok" },
            httpClient = testClient(engine),
        )

        val created = drive.create(CloudFolder.DEVICES, "dev.json") { it.writeString("hello-drive"); it.flush() }
        assertEquals("new-1", created.fileId)
        assertEquals("hello-drive", drive.read(created).readString())

        val updated = drive.update(created) { it.writeString("updated"); it.flush() }
        assertTrue(drive.getMetaData(updated).modifiedAtMillis > drive.getMetaData(created).modifiedAtMillis)

        drive.delete(updated)
    }

    @Test
    fun folderCacheInvalidatesAndRetriesOnHttp404() = runTest {
        var listCallsForStale = 0
        val engine = MockEngine { req ->
            val q = req.url.parameters["q"].orEmpty()
            when {
                req.method == HttpMethod.Get && req.url.encodedPath == "/drive/v3/files" -> {
                    when {
                        q.contains("name = 'com.example.app'") ->
                            respond("""{"files":[{"id":"base-1","name":"com.example.app"}]}""", HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()))
                        q.contains("name = 'updates'") ->
                            respond("""{"files":[{"id":"${if (listCallsForStale == 0) "stale-upd" else "fresh-upd"}","name":"updates"}]}""", HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()))
                        q.contains("'stale-upd' in parents") -> {
                            listCallsForStale++
                            respond("""{"error":"not found"}""", HttpStatusCode.NotFound, headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()))
                        }
                        q.contains("'fresh-upd' in parents") ->
                            respond("""{"files":[{"id":"f9","name":"1_a.update","createdTime":"2026-12-29T10:00:00Z","modifiedTime":"2026-12-29T10:00:00Z"}]}""", HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()))
                        else -> error("Unexpected query: $q")
                    }
                }
                else -> error("Unexpected request: ${req.method} ${req.url}")
            }
        }

        val drive = GoogleDriveCloudService(
            baseDirectoryName = "com.example.app",
            accessTokenProvider = { "tok" },
            httpClient = testClient(engine),
        )

        val files = drive.search(CloudFolder.UPDATES)
        assertEquals(1, files.size)
        assertEquals("f9", files.single().fileId)
        assertEquals(1, listCallsForStale)
    }

    @OptIn(InternalAPI::class)
    @Test
    fun readSourceRetriesOnZeroAndCancelsOnClose() {
        var cancelled = false
        var calls = 0
        val chunks = ArrayDeque(listOf("", "hello-", "world"))
        val fakeChannel = object : ByteReadChannel {
            override val closedCause: Throwable? = null
            override val isClosedForRead: Boolean
                get() = cancelled || (chunks.isEmpty() && buffer.exhausted())
            private val buffer = kotlinx.io.Buffer()
            override val readBuffer: kotlinx.io.Source
                get() = buffer

            override suspend fun awaitContent(min: Int): Boolean {
                if (cancelled) return false
                calls++
                if (buffer.exhausted() && chunks.isNotEmpty()) {
                    val next = chunks.removeFirst()
                    if (next.isNotEmpty()) buffer.writeString(next)
                    // First call leaves buffer empty so readAvailable returns 0 once.
                    return true
                }
                return !buffer.exhausted()
            }

            override fun cancel(cause: Throwable?) {
                cancelled = true
            }
        }

        val source = ByteReadChannelRawSource(fakeChannel)
        val out = kotlinx.io.Buffer()
        assertEquals(6L, source.readAtMostTo(out, 64))
        assertEquals(5L, source.readAtMostTo(out, 64))
        assertEquals(-1L, source.readAtMostTo(out, 64))
        assertEquals("hello-world", out.readString())
        assertTrue(calls >= 3)

        source.close()
        assertTrue(cancelled)
    }
}
