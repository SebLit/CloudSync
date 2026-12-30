package com.seblit.cloudsync.core

import kotlinx.io.Sink
import kotlinx.io.Source
import kotlinx.io.readString
import kotlinx.io.writeString
import kotlin.coroutines.Continuation
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.startCoroutine
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds

class SyncServiceTest {

    private class MemorySecureStorage(
        var deviceId: String? = null,
        var encKeys: KeyPairBytes? = null,
        var sigKeys: KeyPairBytes? = null,
    ) : SecureStorage {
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

    private class TestProcessor(
        var state: MutableList<String> = mutableListOf(),
        var offlineAfterInit: String? = null,
        var conflictResolver: (incoming: String, pending: String) -> String? = { inc, pend -> "$pend+$inc" },
        var onProcessUpdate: ((String) -> Unit)? = null,
        var onProcessSnapshot: ((String) -> Unit)? = null,
    ) : SyncProcessor<String> {
        private var staged: MutableList<String>? = null
        val commitHistory = mutableListOf<Boolean>()
        val appliedUpdates = mutableListOf<String>()
        val conflictUpdates = mutableListOf<String>()

        override fun processUpdate(data: Source) {
            val text = data.readString()
            onProcessUpdate?.invoke(text)
            val draft = (staged ?: state.toMutableList()).also { it.add(text) }
            staged = draft
            appliedUpdates.add(text)
        }

        override fun processSnapshot(data: Source): String? {
            val text = data.readString()
            onProcessSnapshot?.invoke(text)
            staged = if (text.isEmpty()) mutableListOf() else text.split(",").toMutableList()
            return offlineAfterInit
        }

        override fun exportSnapshot(sink: Sink) {
            sink.writeString(state.joinToString(","))
            sink.flush()
        }

        override fun resolveConflicts(incoming: Source, pending: String): String? {
            val text = incoming.readString()
            conflictUpdates.add(text)
            val draft = (staged ?: state.toMutableList()).also { it.add(text) }
            staged = draft
            return conflictResolver(text, pending)
        }

        override fun commitChanges(success: Boolean) {
            commitHistory.add(success)
            if (success && staged != null) {
                state = staged!!
            }
            staged = null
        }
    }

    private class Harness {
        var nowMillis: Long = 1_000_000L
        val cloud = InMemoryCloudService { nowMillis }
        val crypto = FakeCryptoProvider()
        val config = SyncConfig(
            settleWindow = 5.seconds,
            inactiveThreshold = 30.days,
        )

        fun advance(millis: Long) {
            nowMillis += millis
        }

        fun createDevice(
            id: String,
            processor: TestProcessor = TestProcessor(),
            storage: MemorySecureStorage = MemorySecureStorage(),
            uuidSequence: MutableList<String> = mutableListOf(id),
        ): Pair<SyncService<InMemoryCloudFile, String>, MemorySecureStorage> {
            val service = SyncService(
                cloud = cloud,
                crypto = crypto,
                storage = storage,
                processor = processor,
                serializer = SyncDataSerializer { data, sink ->
                    sink.writeString(data)
                    sink.flush()
                },
                config = config,
                uuidGenerator = { uuidSequence.removeAt(0) },
            )
            return service to storage
        }
    }

    @Test
    fun firstDeviceRegistersSyncedAndSecondJoinsViaSnapshot() = runBlockingTest {
        val h = Harness()
        val procA = TestProcessor(state = mutableListOf("seed"))
        val procB = TestProcessor()
        val (devA, _) = h.createDevice("dev-a", procA)
        val (devB, _) = h.createDevice("dev-b", procB)

        assertEquals(SyncResult.UpToDate, devA.sync())
        assertTrue(devA.isUp2Date())

        // Device B registers -> must wait for initialization.
        assertEquals(SyncResult.WaitingForInitialization, devB.sync())
        assertFalse(devB.isUp2Date())
        assertFailsWith<NotInitializedException> {
            devB.push("should-fail")
        }

        // Device A pushes update v1, then syncs -> catches up & creates snapshot for B.
        devA.push("item-1")
        procA.state.add("item-1")
        h.advance(6_000)
        assertEquals(SyncResult.UpToDate, devA.sync())
        assertEquals(1, h.cloud.rawFiles(CloudFolder.INIT).size)

        // Before settleWindow, B still waits.
        assertEquals(SyncResult.WaitingForInitialization, devB.sync())

        // After settleWindow, B processes snapshot, deletes it, becomes SYNCED.
        h.advance(6_000)
        assertEquals(SyncResult.UpToDate, devB.sync())
        assertEquals(listOf("seed", "item-1"), procB.state)
        assertTrue(h.cloud.rawFiles(CloudFolder.INIT).isEmpty())
        assertTrue(devB.isUp2Date())
    }

    @Test
    fun simultaneousFirstDeviceRaceDemotesYounger() = runBlockingTest {
        val h = Harness()
        val (devA, _) = h.createDevice("dev-a")
        val (devB, _) = h.createDevice("dev-b")

        // When B creates its device file thinking it's first, A slips in earlier.
        var injected = false
        h.cloud.onBeforeCreate = { folder, name ->
            if (!injected && folder == CloudFolder.DEVICES && name == "dev-b.json") {
                injected = true
                h.cloud.onBeforeCreate = null
                devA.sync()
                h.advance(100)
            }
        }

        assertEquals(SyncResult.WaitingForInitialization, devB.sync())
        assertEquals(SyncResult.UpToDate, devA.sync())
    }

    @Test
    fun uuidCollisionTriggersNewUuid() = runBlockingTest {
        val h = Harness()
        val (devA, _) = h.createDevice("dup-id")
        val procB = TestProcessor()
        val (devB, storeB) = h.createDevice(
            id = "dup-id",
            processor = procB,
            uuidSequence = mutableListOf("dup-id", "fresh-id"),
        )

        assertEquals(SyncResult.UpToDate, devA.sync())
        assertEquals(SyncResult.WaitingForInitialization, devB.sync())
        assertEquals("fresh-id", storeB.deviceId)
        assertEquals(2, h.cloud.rawFiles(CloudFolder.DEVICES).size)
    }

    @Test
    fun pushConflictLoserDeletesResolvesAndRetries() = runBlockingTest {
        val h = Harness()
        val procA = TestProcessor()
        val procB = TestProcessor()
        val (devA, _) = h.createDevice("dev-a", procA)
        val (devB, _) = h.createDevice("dev-b", procB)

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()

        // Inject A's 1_dev-a.update right before B writes 1_dev-b.update (after B's pre-write check passed),
        // simulating two devices racing to create version 1 simultaneously.
        var injected = false
        h.cloud.onBeforeCreate = { folder, name ->
            if (!injected && folder == CloudFolder.UPDATES && name == "1_dev-b.update") {
                injected = true
                h.cloud.onBeforeCreate = null
                val beforeIds = h.cloud.rawFiles(CloudFolder.UPDATES).map { it.id }.toSet()
                devA.push("from-a")
                val aFile = h.cloud.rawFiles(CloudFolder.UPDATES).first { it.id !in beforeIds }
                h.cloud.setTimestamps(aFile, createdAt = h.nowMillis - 500)
            }
        }

        devB.push("from-b")
        // B resolved conflict -> pushed "from-b+from-a" as v2; loser 1_dev-b.update was deleted.
        assertEquals(listOf("from-a"), procB.conflictUpdates)
        assertTrue(h.cloud.rawFiles(CloudFolder.UPDATES).none { it.name == "1_dev-b.update" })
        assertTrue(h.cloud.rawFiles(CloudFolder.UPDATES).any { it.name == "2_dev-b.update" })
    }

    @Test
    fun resolveConflictsReturningNullCancelsPushAndFinishesTailWithProcessUpdate() = runBlockingTest {
        val h = Harness()
        val procA = TestProcessor()
        val procB = TestProcessor(
            conflictResolver = { incoming, _ ->
                if (incoming == "v1") null else "keep"
            },
        )
        val (devA, _) = h.createDevice("dev-a", procA)
        val (devB, _) = h.createDevice("dev-b", procB)

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()

        devA.push("v1")
        devA.push("v2")
        h.advance(6_000)

        // push() returns OBSOLETE when resolveConflicts cancels the push.
        assertEquals(PushResult.OBSOLETE, devB.push("local-b"))
        assertEquals(listOf("v1"), procB.conflictUpdates)
        assertEquals(listOf("v2"), procB.appliedUpdates)
        assertEquals(listOf("v1", "v2"), procB.state)
        assertTrue(devB.isUp2Date())
    }

    @Test
    fun offlineDataReturnedFromProcessSnapshotIsMergedAndPushed() = runBlockingTest {
        val h = Harness()
        val procA = TestProcessor(state = mutableListOf("base"))
        val procB = TestProcessor(offlineAfterInit = "offline-b")
        val (devA, _) = h.createDevice("dev-a", procA)
        val (devB, _) = h.createDevice("dev-b", procB)

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync() // Creates snapshot at v0 for B.
        h.advance(6_000)
        // A pushes v1 after snapshot was taken.
        devA.push("a-v1")
        h.advance(6_000)

        // B initializes from snapshot v0, receives offline-b, resolves conflict with a-v1, pushes v2.
        assertEquals(SyncResult.UpToDate, devB.sync())
        assertEquals(listOf("a-v1"), procB.conflictUpdates)
        assertTrue(h.cloud.rawFiles(CloudFolder.UPDATES).any { it.name == "2_dev-b.update" })
    }

    @Test
    fun gapPreCheckSwitchesToInitWithoutPartialUpdates() = runBlockingTest {
        val h = Harness()
        val procA = TestProcessor()
        val procB = TestProcessor()
        val (devA, _) = h.createDevice("dev-a", procA)
        val (devB, _) = h.createDevice("dev-b", procB)

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()

        devA.push("u1")
        devA.push("u2")
        devA.push("u3")
        // Simulate missing v2 file.
        val v2 = h.cloud.rawFiles(CloudFolder.UPDATES).first { it.name.startsWith("2_") }
        h.cloud.delete(v2)
        h.advance(6_000)

        assertEquals(SyncResult.WaitingForInitialization, devB.sync())
        assertTrue(procB.appliedUpdates.isEmpty())
        assertEquals(listOf(true), procB.commitHistory) // only initial snapshot commit, zero partial updates
    }

    @Test
    fun processorExceptionRollsBackWithoutResettingToInit() = runBlockingTest {
        val h = Harness()
        val procA = TestProcessor()
        val procB = TestProcessor(
            onProcessUpdate = { throw IllegalStateException("unsupported format") },
            conflictResolver = { _, _ -> throw IllegalStateException("unsupported format") },
        )
        val (devA, _) = h.createDevice("dev-a", procA)
        val (devB, _) = h.createDevice("dev-b", procB)

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()

        devA.push("newer-format")
        h.advance(6_000)

        val res = devB.sync()
        assertIs<SyncResult.UpdateFailed>(res)
        assertEquals(listOf(true, false), procB.commitHistory) // true from init, false from failed update
        assertFalse(devB.isUp2Date())

        // Still SYNCED (not switched to INITIALIZATION), push throws SyncProcessingException.
        assertFailsWith<SyncProcessingException> {
            devB.push("local")
        }
    }

    @Test
    fun corruptTrailingSignatureRollsBackAndSwitchesToInit() = runBlockingTest {
        val h = Harness()
        val procA = TestProcessor()
        val procB = TestProcessor()
        val (devA, _) = h.createDevice("dev-a", procA)
        val (devB, _) = h.createDevice("dev-b", procB)

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()

        devA.push("payload")
        val upd = h.cloud.rawFiles(CloudFolder.UPDATES).single { it.name.startsWith("1_") }
        h.cloud.mutateBytes(upd) { bytes ->
            bytes.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 0xFF).toByte() }
        }
        h.advance(6_000)

        assertEquals(SyncResult.WaitingForInitialization, devB.sync())
        assertEquals(listOf(true, false), procB.commitHistory)
    }

    @Test
    fun garbageCollectionIgnoresInactiveAndInitializationDevices() = runBlockingTest {
        val h = Harness()
        val (devA, _) = h.createDevice("dev-a")
        val (devB, _) = h.createDevice("dev-b")
        val (devC, _) = h.createDevice("dev-c")

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()
        // devC stays in INITIALIZATION at v0 — must NOT block GC.
        devC.sync()

        // Make B inactive (> 30 days).
        val bFile = h.cloud.rawFiles(CloudFolder.DEVICES).first { it.name == "dev-b.json" }
        h.cloud.setTimestamps(bFile, modifiedAt = h.nowMillis - 31.days.inWholeMilliseconds)

        devA.push("u1")
        devA.push("u2")
        // Both u1 and u2 should be GC'd since A is only active SYNCED device at v2.
        assertTrue(h.cloud.rawFiles(CloudFolder.UPDATES).isEmpty())

        // Inactive B wakes up -> sees no updates or gap -> stays fine/recovers.
        devA.push("u3") // Wait, u3 gets GC'd too by A. Check with active B instead:
        h.advance(6_000)
        assertEquals(SyncResult.UpToDate, devB.sync())
    }

    @Test
    fun resetWithOtherDevicesTriggersGcAndRegistersInitialization() = runBlockingTest {
        val h = Harness()
        val (devA, _) = h.createDevice("dev-a")
        val (devB, storeB) = h.createDevice(
            id = "dev-b",
            uuidSequence = mutableListOf("dev-b", "dev-b-new"),
        )

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()

        devA.push("u1")
        devA.push("u2")
        // B is still at v0 so u1 and u2 are retained.
        assertEquals(2, h.cloud.rawFiles(CloudFolder.UPDATES).size)

        val result = devB.reset()
        assertEquals(SyncResult.WaitingForInitialization, result)
        assertEquals("dev-b-new", storeB.deviceId)
        assertTrue(h.cloud.rawFiles(CloudFolder.DEVICES).none { it.name == "dev-b.json" })
        // Reset ran GC after removing dev-b -> A (at v2) is only active SYNCED device, so u1/u2 are deleted.
        assertTrue(h.cloud.rawFiles(CloudFolder.UPDATES).isEmpty())
    }

    @Test
    fun resetAsOnlyDeviceClearsStaleUpdatesAndRegistersSyncedV0() = runBlockingTest {
        val h = Harness()
        val (devA, storeA) = h.createDevice(
            id = "dev-a",
            uuidSequence = mutableListOf("dev-a", "dev-a-new"),
        )
        devA.sync()
        devA.push("u1")
        devA.push("u2")

        val result = devA.reset()
        assertEquals(SyncResult.UpToDate, result)
        assertEquals("dev-a-new", storeA.deviceId)
        assertTrue(h.cloud.rawFiles(CloudFolder.UPDATES).isEmpty())
        assertTrue(h.cloud.rawFiles(CloudFolder.INIT).isEmpty())
        assertTrue(devA.isUp2Date())
    }

    @Test
    fun corruptedKeysWithAndWithoutPendingUpdates() = runBlockingTest {
        val h = Harness()
        val storeA = MemorySecureStorage()
        val storeB = MemorySecureStorage()
        val (devA, _) = h.createDevice("dev-a", storage = storeA)
        val (devB, _) = h.createDevice("dev-b", storage = storeB)

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()

        // Corrupt B's keys when NO pending updates -> stays SYNCED.
        storeB.encKeys = null
        assertEquals(SyncResult.UpToDate, devB.sync())
        assertTrue(devB.isUp2Date())

        // Now A pushes u1, then corrupt B's signing key -> switches to INITIALIZATION.
        devA.push("u1")
        h.advance(6_000)
        storeB.sigKeys = KeyPairBytes(byteArrayOf(), byteArrayOf())
        assertEquals(SyncResult.WaitingForInitialization, devB.sync())
        assertFalse(devB.isUp2Date())
    }

    @Test
    fun syncTouchesRegistryModifiedAtEvenWhenUpToDate() = runBlockingTest {
        val h = Harness()
        val (devA, _) = h.createDevice("dev-a")
        devA.sync()
        val file = h.cloud.rawFiles(CloudFolder.DEVICES).single()
        val initialMod = h.cloud.getMetaData(file).modifiedAtMillis

        h.advance(60_000)
        assertEquals(SyncResult.UpToDate, devA.sync())
        val afterMod = h.cloud.getMetaData(file).modifiedAtMillis
        assertTrue(afterMod > initialMod)
    }

    @Test
    fun pushOnUnregisteredDeviceRegistersFirst() = runBlockingTest {
        val h = Harness()
        val storageA = MemorySecureStorage()
        val (devA, _) = h.createDevice("dev-a", storage = storageA)

        // Empty devices/ -> auto-registers as SYNCED v0 and pushes v1 cleanly.
        assertEquals(PushResult.PUSHED, devA.push("first-item"))
        assertEquals("dev-a", storageA.deviceId)
        assertTrue(devA.isUp2Date())

        // Non-empty devices/ -> auto-registers as INITIALIZATION v0 and throws NotInitializedException.
        val storageB = MemorySecureStorage()
        val (devB, _) = h.createDevice("dev-b", storage = storageB)
        assertFailsWith<NotInitializedException> {
            devB.push("should-init-first")
        }
        assertEquals("dev-b", storageB.deviceId)
        assertTrue(h.cloud.rawFiles(CloudFolder.DEVICES).any { it.name == "dev-b.json" })
        assertFalse(devB.isUp2Date())
    }

    @Test
    fun transientIoErrorReadingDeviceRegistryPropagatesWithoutReregistering() = runBlockingTest {
        val h = Harness()
        val (devA, _) = h.createDevice("dev-a")
        assertEquals(SyncResult.UpToDate, devA.sync())

        h.cloud.onRead = { folder, _ ->
            if (folder == CloudFolder.DEVICES) {
                throw java.io.IOException("transient network error")
            }
        }
        assertFailsWith<java.io.IOException> {
            devA.sync()
        }
        assertEquals(1, h.cloud.rawFiles(CloudFolder.DEVICES).size)
    }

    @Test
    fun tamperedCiphertextChunkTriggersRollbackAndWaitingForInit() = runBlockingTest {
        val h = Harness()
        val procA = TestProcessor()
        val procB = TestProcessor()
        val (devA, _) = h.createDevice("dev-a", procA)
        val (devB, _) = h.createDevice("dev-b", procB)

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()

        devA.push("secret-payload")
        h.advance(6_000)
        h.crypto.corruptOnRead = true

        assertEquals(SyncResult.WaitingForInitialization, devB.sync())
        assertEquals(listOf(true, false), procB.commitHistory)
    }

    @Test
    fun pushRetriesBeyondFiveConsecutiveVersionConflicts() = runBlockingTest {
        val h = Harness()
        val procA = TestProcessor()
        val procB = TestProcessor()
        val (devA, _) = h.createDevice("dev-a", procA)
        val (devB, _) = h.createDevice("dev-b", procB)

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()

        var conflictsInjected = 0
        h.cloud.onBeforeCreate = { folder, name ->
            if (folder == CloudFolder.UPDATES && name.endsWith("_dev-b.update") && conflictsInjected < 7) {
                conflictsInjected++
                val v = name.substringBefore('_')
                val savedHook = h.cloud.onBeforeCreate
                h.cloud.onBeforeCreate = null
                val beforeIds = h.cloud.rawFiles(CloudFolder.UPDATES).map { it.id }.toSet()
                devA.push("a-$conflictsInjected")
                val aFile = h.cloud.rawFiles(CloudFolder.UPDATES).first { it.id !in beforeIds && it.name.startsWith("${v}_") }
                h.cloud.setTimestamps(aFile, createdAt = h.nowMillis - 500)
                h.cloud.onBeforeCreate = savedHook
            }
        }

        assertEquals(PushResult.PUSHED_AFTER_CONFLICTS, devB.push("b-init"))
        assertEquals(7, conflictsInjected)
        assertEquals(7, procB.conflictUpdates.size)
        assertTrue(h.cloud.rawFiles(CloudFolder.UPDATES).any { it.name == "8_dev-b.update" })
    }

    @Test
    fun uuidCollisionWithEqualServerTimestampStillRegenerates() = runBlockingTest {
        val h = Harness()
        val (devA, _) = h.createDevice("same-id")
        val (devB, storeB) = h.createDevice(
            id = "same-id",
            uuidSequence = mutableListOf("same-id", "resolved-id"),
        )
        assertEquals(SyncResult.UpToDate, devA.sync())
        val aFile = h.cloud.rawFiles(CloudFolder.DEVICES).single()

        // Test post-write collision with an identical-name file created at the exact same millisecond.
        val devCStore = MemorySecureStorage()
        val (devC, _) = h.createDevice(
            id = "race-id",
            storage = devCStore,
            uuidSequence = mutableListOf("race-id", "winner-id"),
        )
        var raceInjected = false
        h.cloud.onAfterCreate = { folder, created ->
            if (!raceInjected && folder == CloudFolder.DEVICES && created.name == "race-id.json") {
                raceInjected = true
                h.cloud.onAfterCreate = null
                val dup = h.cloud.create(CloudFolder.DEVICES, "race-id.json") {
                    it.writeString("""{"formatVersion":1,"encryptionPublicKey":"ZW5j","signingPublicKey":"c2ln","state":"INITIALIZATION","version":0}""")
                }
                h.cloud.setTimestamps(dup, createdAt = h.cloud.getMetaData(created).createdAtMillis)
            }
        }
        assertEquals(SyncResult.WaitingForInitialization, devC.sync())
        assertEquals("winner-id", devCStore.deviceId)
        assertEquals(SyncResult.WaitingForInitialization, devB.sync())
        assertEquals("resolved-id", storeB.deviceId)
        assertTrue(h.cloud.rawFiles(CloudFolder.DEVICES).any { it.id == aFile.id })
    }

    @Test
    fun snapshotRaceLoserDeletesItsSnapshotAndTargetDeletesAllForSelf() = runBlockingTest {
        val h = Harness()
        val procA = TestProcessor(state = mutableListOf("from-a"))
        val procB = TestProcessor(state = mutableListOf("from-a"))
        val procC = TestProcessor()
        val (devA, _) = h.createDevice("dev-a", procA)
        val (devB, _) = h.createDevice("dev-b", procB)
        val (devC, _) = h.createDevice("dev-c", procC)

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()
        devC.sync() // devC in INITIALIZATION

        // When B creates a snapshot for C, A slips in an older snapshot for C right before.
        var injected = false
        h.cloud.onBeforeCreate = { folder, name ->
            if (!injected && folder == CloudFolder.INIT && name.endsWith("_dev-c_dev-b.snapshot")) {
                injected = true
                h.cloud.onBeforeCreate = null
                devA.sync()
                h.advance(100)
            }
        }

        devB.sync()
        // B must have deleted its losing snapshot; only A's snapshot remains.
        val snapsAfterRace = h.cloud.rawFiles(CloudFolder.INIT).filter { it.name.contains("_dev-c_") }
        assertEquals(1, snapsAfterRace.size)
        assertTrue(snapsAfterRace.single().name.endsWith("_dev-c_dev-a.snapshot"))

        // Add an extra stale snapshot targeting C to verify C deletes ALL snapshots for itself.
        h.cloud.create(CloudFolder.INIT, "0_dev-c_stale.snapshot") { it.writeString("stale") }
        h.advance(6_000)
        assertEquals(SyncResult.UpToDate, devC.sync())
        assertTrue(h.cloud.rawFiles(CloudFolder.INIT).none { it.name.contains("_dev-c_") })
    }

    @Test
    fun firstDeviceRaceEqualTimestampUsesLexicographicDeviceId() = runBlockingTest {
        val h = Harness()
        val (devA, _) = h.createDevice("dev-a")
        val (devB, _) = h.createDevice("dev-b")

        // When B creates its device file, A creates its own at the exact same server millisecond.
        var injected = false
        h.cloud.onBeforeCreate = { folder, name ->
            if (!injected && folder == CloudFolder.DEVICES && name == "dev-b.json") {
                injected = true
                h.cloud.onBeforeCreate = null
                devA.sync() // same h.nowMillis as B!
            }
        }

        // "dev-a" < "dev-b" -> devA wins first-device slot, devB demotes to INITIALIZATION.
        assertEquals(SyncResult.WaitingForInitialization, devB.sync())
        assertTrue(devA.isUp2Date())
        assertFalse(devB.isUp2Date())
    }

    @Test
    fun multipleSnapshotsPicksHighestVersionThenOldestThenSmallestCreator() = runBlockingTest {
        val h = Harness()
        val procA = TestProcessor(state = mutableListOf("v0-a"))
        val procB = TestProcessor(state = mutableListOf("v0-b"))
        val procC = TestProcessor()
        val (devA, _) = h.createDevice("dev-a", procA)
        val (devB, _) = h.createDevice("dev-b", procB)
        val (devC, _) = h.createDevice("dev-c", procC)

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()
        devC.sync() // devC in INITIALIZATION

        // A creates v0 snapshot for C.
        devA.sync()
        val snapV0 = h.cloud.rawFiles(CloudFolder.INIT).single { it.name == "0_dev-c_dev-a.snapshot" }
        val snapV0Bytes = h.cloud.readRawBytes(snapV0)
        // B pushes v1, updates state, then creates a v1 snapshot for C.
        procB.state = mutableListOf("v1-b")
        assertEquals(PushResult.PUSHED, devB.push("v1-b"))
        h.cloud.delete(snapV0)
        devB.sync()
        // Restore A's valid v0 snapshot so both v0 and v1 snapshots exist for C.
        h.cloud.create(CloudFolder.INIT, "0_dev-c_dev-a.snapshot") { it.write(snapV0Bytes) }
        h.advance(6_000)

        // C must pick the v1 snapshot ("v1-b"), not the v0 snapshot ("v0-a"), and delete all.
        assertEquals(SyncResult.UpToDate, devC.sync())
        assertEquals(listOf("v1-b"), procC.state)
        assertTrue(h.cloud.rawFiles(CloudFolder.INIT).none { it.name.contains("_dev-c_") })
    }

    @Test
    fun processSnapshotThrowingKeepsSnapshotsAndReturnsUpdateFailed() = runBlockingTest {
        val h = Harness()
        val procA = TestProcessor(state = mutableListOf("seed"))
        val procB = TestProcessor(onProcessSnapshot = { throw IllegalStateException("incompatible snapshot") })
        val (devA, _) = h.createDevice("dev-a", procA)
        val (devB, _) = h.createDevice("dev-b", procB)

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)

        val result = devB.sync()
        assertIs<SyncResult.UpdateFailed>(result)
        assertEquals(listOf(false), procB.commitHistory)
        assertEquals(1, h.cloud.rawFiles(CloudFolder.INIT).size)
        assertFalse(devB.isUp2Date())
    }

    @Test
    fun resetRaceWhenPeerJoinsDuringRecheckPreservesUpdates() = runBlockingTest {
        val h = Harness()
        val (devA, _) = h.createDevice("dev-a", uuidSequence = mutableListOf("dev-a", "dev-a-new"))
        val (devB, _) = h.createDevice("dev-b")

        devA.sync()
        // Place an update file in updates/ (note: a sole synced device's push() GCs its own update).
        h.cloud.create(CloudFolder.UPDATES, "1_dev-a.update") { it.writeString("keep-me") }

        // When reset() performs its second listAllDevices() check, devB joins right then.
        var devSearchCount = 0
        h.cloud.onSearch = { folder, query ->
            if (folder == CloudFolder.DEVICES && query.suffix == CloudFileNames.DEVICE_SUFFIX) {
                devSearchCount++
                if (devSearchCount == 2) {
                    h.cloud.onSearch = null
                    devB.sync()
                }
            }
        }

        val result = devA.reset()
        assertEquals(SyncResult.WaitingForInitialization, result)
        assertTrue(h.cloud.rawFiles(CloudFolder.UPDATES).any { it.name == "1_dev-a.update" })
    }

    @Test
    fun malformedPeerRegistryJsonIsSkippedSafely() = runBlockingTest {
        val h = Harness()
        val (devA, _) = h.createDevice("dev-a")
        devA.sync()
        h.cloud.create(CloudFolder.DEVICES, "corrupt-peer.json") { it.writeString("{not-valid-json") }

        assertEquals(SyncResult.UpToDate, devA.sync())
        assertEquals(PushResult.PUSHED, devA.push("still-works"))
    }

    @Test
    fun cloudUpdateFailureAfterProcessUpdateRollsBackAndReportsUpdateFailed() = runBlockingTest {
        val h = Harness()
        val procA = TestProcessor()
        val procB = TestProcessor()
        val (devA, _) = h.createDevice("dev-a", procA)
        val (devB, _) = h.createDevice("dev-b", procB)

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()

        assertEquals(PushResult.PUSHED, devA.push("u1"))
        h.advance(6_000)

        var updateCalls = 0
        h.cloud.onUpdate = { folder, file ->
            if (folder == CloudFolder.DEVICES && file.name == "dev-b.json") {
                updateCalls++
                // 1st update is start-of-sync touch; 2nd is the version bump after processUpdate.
                if (updateCalls == 2) {
                    h.cloud.onUpdate = null
                    throw java.io.IOException("cloud write failed")
                }
            }
        }

        val result = devB.sync()
        assertIs<SyncResult.UpdateFailed>(result)
        assertEquals(listOf(true, false), procB.commitHistory)
        assertTrue(procB.state.isEmpty()) // rolled back!
        assertFalse(devB.isUp2Date())
    }

    @Test
    fun isUp2DateReturnsFalseForUnsettledUpdateWithoutWriting() = runBlockingTest {
        val h = Harness()
        val (devA, _) = h.createDevice("dev-a")
        val (devB, _) = h.createDevice("dev-b")

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()
        assertTrue(devB.isUp2Date())

        // Unsettled update (age 0 < settleWindow 5s).
        assertEquals(PushResult.PUSHED, devA.push("fresh"))

        var updateCalled = false
        h.cloud.onUpdate = { _, _ -> updateCalled = true }
        assertFalse(devB.isUp2Date())
        assertFalse(updateCalled)
    }

    @Test
    fun pushPreWriteConflictResolvesAndReturnsPushedAfterConflicts() = runBlockingTest {
        val h = Harness()
        val procA = TestProcessor()
        val procB = TestProcessor()
        val (devA, _) = h.createDevice("dev-a", procA)
        val (devB, _) = h.createDevice("dev-b", procB)

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()

        // Unsettled update v1 exists right before B pushes (caught by pre-write uncached check).
        assertEquals(PushResult.PUSHED, devA.push("unsettled-a"))
        val result = devB.push("local-b")
        assertEquals(PushResult.PUSHED_AFTER_CONFLICTS, result)
        assertEquals(listOf("unsettled-a"), procB.conflictUpdates)
        assertTrue(h.cloud.rawFiles(CloudFolder.UPDATES).any { it.name == "2_dev-b.update" })
    }

    @Test
    fun garbageCollectionRespectsOffByOneAndProtectsPendingSnapshots() = runBlockingTest {
        val h = Harness()
        val (devA, _) = h.createDevice("dev-a")
        val (devB, _) = h.createDevice("dev-b")
        val (devC, _) = h.createDevice("dev-c")

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync() // snapshot at v0 for B
        h.advance(6_000)
        devB.sync() // B synced at v0

        // Push v1..v4 with B active at v0 -> all kept.
        assertEquals(PushResult.PUSHED, devA.push("u1"))
        assertEquals(PushResult.PUSHED, devA.push("u2"))
        assertEquals(PushResult.PUSHED, devA.push("u3"))
        assertEquals(PushResult.PUSHED, devA.push("u4"))
        h.advance(6_000)

        // B catches up to v4 -> v1..v4 deleted (<= minActive 4).
        assertEquals(SyncResult.Updated, devB.sync())
        assertTrue(h.cloud.rawFiles(CloudFolder.UPDATES).isEmpty())

        // A pushes v5 while B stays at v4 -> v5 MUST be kept (off-by-one rule).
        assertEquals(PushResult.PUSHED, devA.push("u5"))
        assertEquals(listOf("5_dev-a.update"), h.cloud.rawFiles(CloudFolder.UPDATES).map { it.name })

        // C registers and A creates snapshot at v5 for C.
        devC.sync()
        h.advance(6_000)
        devA.sync()
        // B catches up to v5, and A pushes v6 -> v6 MUST be kept for C (pending snapshot at v5).
        h.advance(6_000)
        devB.sync()
        assertEquals(PushResult.PUSHED, devA.push("u6"))
        assertEquals(listOf("6_dev-a.update"), h.cloud.rawFiles(CloudFolder.UPDATES).map { it.name })
    }

    @Test
    fun transientDeleteErrorDuringGcDoesNotFailSync() = runBlockingTest {
        val h = Harness()
        val (devA, _) = h.createDevice("dev-a")
        val (devB, _) = h.createDevice("dev-b")

        devA.sync()
        devB.sync()
        h.advance(6_000)
        devA.sync()
        h.advance(6_000)
        devB.sync()

        assertEquals(PushResult.PUSHED, devA.push("u1"))
        h.advance(6_000)

        h.cloud.onDelete = { folder, _ ->
            if (folder == CloudFolder.UPDATES) throw java.io.IOException("delete failed")
        }
        assertEquals(SyncResult.Updated, devB.sync())
        assertTrue(devB.isUp2Date())
    }

    private fun runBlockingTest(block: suspend () -> Unit) {
        var finished = false
        var failure: Throwable? = null
        block.startCoroutine(object : Continuation<Unit> {
            override val context = EmptyCoroutineContext
            override fun resumeWith(result: Result<Unit>) {
                finished = true
                failure = result.exceptionOrNull()
            }
        })
        check(finished) { "Test coroutine suspended unexpectedly" }
        failure?.let { throw it }
    }
}
