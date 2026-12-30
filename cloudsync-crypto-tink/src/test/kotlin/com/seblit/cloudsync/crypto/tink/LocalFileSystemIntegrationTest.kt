package com.seblit.cloudsync.crypto.tink

import com.seblit.cloudsync.core.CloudFolder
import com.seblit.cloudsync.core.KeyPairBytes
import com.seblit.cloudsync.core.PushResult
import com.seblit.cloudsync.core.SecureStorage
import com.seblit.cloudsync.core.SyncConfig
import com.seblit.cloudsync.core.SyncDataSerializer
import com.seblit.cloudsync.core.SyncProcessor
import com.seblit.cloudsync.core.SyncResult
import com.seblit.cloudsync.core.SyncService
import kotlinx.io.Sink
import kotlinx.io.Source
import kotlinx.io.readByteArray
import java.nio.file.Files
import kotlin.coroutines.Continuation
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.startCoroutine
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.ZERO

class LocalFileSystemIntegrationTest {

    private class MemorySecureStorage : SecureStorage {
        private var deviceId: String? = null
        private var encKeys: KeyPairBytes? = null
        private var sigKeys: KeyPairBytes? = null

        override fun readDeviceId(): String? = deviceId
        override fun writeDeviceId(deviceId: String) {
            this.deviceId = deviceId
        }

        override fun readEncryptionKeyPair(): KeyPairBytes? = encKeys
        override fun writeEncryptionKeyPair(keyPair: KeyPairBytes) {
            this.encKeys = keyPair
        }

        override fun readSigningKeyPair(): KeyPairBytes? = sigKeys
        override fun writeSigningKeyPair(keyPair: KeyPairBytes) {
            this.sigKeys = keyPair
        }
    }

    private class BinarySyncProcessor(
        var snapshotData: ByteArray = ByteArray(0),
    ) : SyncProcessor<ByteArray> {
        val committedUpdates = mutableListOf<ByteArray>()
        private var stagedSnapshot: ByteArray? = null
        private var stagedUpdate: ByteArray? = null

        override fun processUpdate(data: Source) {
            stagedUpdate = data.readByteArray()
        }

        override fun processSnapshot(data: Source): ByteArray? {
            stagedSnapshot = data.readByteArray()
            return null
        }

        override fun exportSnapshot(sink: Sink) {
            sink.write(snapshotData)
            sink.flush()
        }

        override fun resolveConflicts(incoming: Source, pending: ByteArray): ByteArray {
            val inc = incoming.readByteArray()
            stagedUpdate = inc
            return pending + inc
        }

        override fun commitChanges(success: Boolean) {
            if (success) {
                stagedSnapshot?.let { snapshotData = it }
                stagedUpdate?.let { committedUpdates.add(it) }
            }
            stagedSnapshot = null
            stagedUpdate = null
        }
    }

    @Test
    fun twoDevicesSyncLargeMultiChunkEncryptedPayloadsOverDisk() = runSuspend {
        val tempDir = Files.createTempDirectory("cloudsync-integration-")
        try {
            val cloud = LocalFileSystemCloudService(tempDir)
            val crypto = TinkCryptoProvider(segmentSizeBytes = 1024)
            val config = SyncConfig(settleWindow = ZERO)

            val initialSnapshot = Random(1).nextBytes(120 * 1024) // > 115 encrypted segments
            val update1 = Random(2).nextBytes(140 * 1024)
            val update2 = Random(3).nextBytes(64 * 1024)

            val procA = BinarySyncProcessor(snapshotData = initialSnapshot)
            val procB = BinarySyncProcessor()

            val deviceA = SyncService(
                cloud = cloud,
                crypto = crypto,
                storage = MemorySecureStorage(),
                processor = procA,
                serializer = SyncDataSerializer { data, sink ->
                    sink.write(data)
                    sink.flush()
                },
                config = config,
            )
            val deviceB = SyncService(
                cloud = cloud,
                crypto = crypto,
                storage = MemorySecureStorage(),
                processor = procB,
                serializer = SyncDataSerializer { data, sink ->
                    sink.write(data)
                    sink.flush()
                },
                config = config,
            )

            // 1. A registers as first synced device; B registers waiting for init.
            assertEquals(SyncResult.UpToDate, deviceA.sync())
            assertEquals(SyncResult.WaitingForInitialization, deviceB.sync())

            // 2. A creates encrypted multi-chunk snapshot for B.
            assertEquals(SyncResult.UpToDate, deviceA.sync())
            assertEquals(1, cloud.search(CloudFolder.INIT).size)

            // 3. B decrypts, verifies trailing signature, commits snapshot, deletes snapshot file.
            assertEquals(SyncResult.UpToDate, deviceB.sync())
            assertContentEquals(initialSnapshot, procB.snapshotData)
            assertTrue(cloud.search(CloudFolder.INIT).isEmpty())

            // 4. A pushes large multi-chunk update1; B pulls and verifies it.
            assertEquals(PushResult.PUSHED, deviceA.push(update1))
            assertEquals(SyncResult.Updated, deviceB.sync())
            assertEquals(1, procB.committedUpdates.size)
            assertContentEquals(update1, procB.committedUpdates[0])
            assertTrue(cloud.search(CloudFolder.UPDATES).isEmpty()) // GC'd once both at v1

            // 5. B pushes update2; A pulls and verifies it.
            assertEquals(PushResult.PUSHED, deviceB.push(update2))
            assertEquals(SyncResult.Updated, deviceA.sync())
            assertEquals(1, procA.committedUpdates.size)
            assertContentEquals(update2, procA.committedUpdates[0])
            assertTrue(cloud.search(CloudFolder.UPDATES).isEmpty())

            // 6. Reset B -> re-registers in INITIALIZATION while A remains synced.
            assertEquals(SyncResult.WaitingForInitialization, deviceB.reset())
            assertEquals(SyncResult.UpToDate, deviceA.sync())
            assertEquals(SyncResult.UpToDate, deviceB.sync())
            assertContentEquals(initialSnapshot, procB.snapshotData)

            // 7. Reset B, then verify A resets back to WaitingForInitialization while B remains registered.
            assertEquals(SyncResult.WaitingForInitialization, deviceB.reset())
            assertEquals(SyncResult.WaitingForInitialization, deviceA.reset())
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    private fun runSuspend(block: suspend () -> Unit) {
        var done = false
        var error: Throwable? = null
        block.startCoroutine(object : Continuation<Unit> {
            override val context = EmptyCoroutineContext
            override fun resumeWith(result: Result<Unit>) {
                done = true
                error = result.exceptionOrNull()
            }
        })
        check(done) { "Integration coroutine suspended unexpectedly" }
        error?.let { throw it }
    }
}
