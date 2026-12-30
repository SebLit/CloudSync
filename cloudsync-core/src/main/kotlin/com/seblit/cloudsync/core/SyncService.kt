package com.seblit.cloudsync.core

import kotlinx.io.readString
import kotlinx.io.writeString
import kotlinx.serialization.SerializationException
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/**
 * Entry point for serverless, end-to-end encrypted multi-device synchronization.
 *
 * **Threading contract:** [SyncService] is strictly single-threaded and performs all operations
 * sequentially without spawning background threads. Calls are `suspend` solely to support
 * non-blocking [CloudService] implementations (such as Ktor HTTP clients). The host application
 * chooses which thread/dispatcher executes calls and must not invoke methods concurrently on the
 * same instance.
 *
 * **Clock contract:** No local device clock is ever consulted. Every [sync] and [push] refreshes
 * the device's registry file via [CloudService.update] (or uses the newly created file's server
 * metadata on registration) and treats that server-assigned timestamp as the reference time for
 * [SyncConfig.settleWindow] and [SyncConfig.inactiveThreshold].
 */
@OptIn(ExperimentalEncodingApi::class, ExperimentalUuidApi::class)
class SyncService<F : CloudFile, T>(
    private val cloud: CloudService<F>,
    private val crypto: CryptoProvider,
    private val storage: SecureStorage,
    private val processor: SyncProcessor<T>,
    private val serializer: SyncDataSerializer<T>,
    private val config: SyncConfig = SyncConfig(),
    private val uuidGenerator: () -> String = { Uuid.random().toString() },
) {
    private data class DeviceRecord<F : CloudFile>(
        val deviceId: String,
        val file: F,
        val entry: DeviceRegistryEntry,
        val metadata: CloudFileMetadata,
    )

    private data class UpdateRecord<F : CloudFile>(
        val parsed: ParsedUpdateName,
        val file: F,
        val metadata: CloudFileMetadata,
    )

    private data class SnapshotRecord<F : CloudFile>(
        val parsed: ParsedSnapshotName,
        val file: F,
        val metadata: CloudFileMetadata,
    )

    private data class LoadedIdentity(
        val deviceId: String,
        val encryptionKeys: KeyPairBytes,
        val signingKeys: KeyPairBytes,
        val keysWereRegenerated: Boolean,
        val isNewDeviceId: Boolean = false,
    )

    private data class RegistrationOutcome<F : CloudFile>(
        val identity: LoadedIdentity,
        val record: DeviceRecord<F>,
    )

    private data class CatchUpOutcome<F : CloudFile, T>(
        val selfRecord: DeviceRecord<F>,
        val appliedCount: Int,
        val remainingPending: T?,
        val switchedToInit: Boolean,
        val failure: Throwable? = null,
    )

    private sealed class ApplyStepResult<F : CloudFile, T> {
        data class Applied<F : CloudFile, T>(
            val updatedRecord: DeviceRecord<F>,
            val nextPending: T?,
        ) : ApplyStepResult<F, T>()

        data object NeedInit : ApplyStepResult<Nothing, Nothing>()

        data class ProcessorFailed<F : CloudFile, T>(
            val cause: Throwable,
        ) : ApplyStepResult<F, T>()
    }

    /**
     * Ephemeral per-call metadata cache shared across catch-up, GC, and snapshot provisioning
     * within a single [sync], [push], or [reset] invocation.
     *
     * Post-write conflict checks always bypass this cache and issue fresh [CloudService.search] calls.
     */
    private inner class SyncCallContext(initialServerNowMillis: Long) {
        var serverNowMillis: Long = initialServerNowMillis
            private set

        private var devicesCache: MutableMap<String, DeviceRecord<F>>? = null
        private var updatesCache: MutableList<UpdateRecord<F>>? = null
        private var snapshotsCache: MutableList<SnapshotRecord<F>>? = null

        fun advanceServerNow(metadata: CloudFileMetadata) {
            if (metadata.modifiedAtMillis > serverNowMillis) {
                serverNowMillis = metadata.modifiedAtMillis
            }
        }

        fun putDevice(record: DeviceRecord<F>) {
            devicesCache?.put(record.deviceId, record)
        }

        suspend fun getDevices(forceRefresh: Boolean = false): Map<String, DeviceRecord<F>> {
            val current = devicesCache
            if (current != null && !forceRefresh) return current
            val loaded = listAllDevices().associateByTo(linkedMapOf()) { it.deviceId }
            devicesCache = loaded
            return loaded
        }

        suspend fun getDevice(deviceId: String): DeviceRecord<F>? {
            val cached = devicesCache
            if (cached != null) {
                cached[deviceId]?.let { return it }
            }
            val fetched = findOwnDeviceRecord(deviceId)
            if (fetched != null) {
                cached?.put(deviceId, fetched)
            }
            return fetched
        }

        suspend fun getUpdates(forceRefresh: Boolean = false): List<UpdateRecord<F>> {
            val current = updatesCache
            if (current != null && !forceRefresh) return current
            val loaded = listAllUpdates().toMutableList()
            updatesCache = loaded
            return loaded
        }

        fun setUpdates(updates: List<UpdateRecord<F>>) {
            updatesCache = updates.toMutableList()
        }

        fun removeUpdates(deletedFiles: Set<F>) {
            if (deletedFiles.isEmpty()) return
            updatesCache?.removeAll { it.file in deletedFiles }
        }

        suspend fun getSettledUpdates(forceRefresh: Boolean = false): List<UpdateRecord<F>> =
            getUpdates(forceRefresh).filter { isSettled(it.metadata, serverNowMillis) }

        suspend fun getSnapshots(forceRefresh: Boolean = false): List<SnapshotRecord<F>> {
            val current = snapshotsCache
            if (current != null && !forceRefresh) return current
            val loaded = listAllSnapshots().toMutableList()
            snapshotsCache = loaded
            return loaded
        }

        fun setSnapshots(snapshots: List<SnapshotRecord<F>>) {
            snapshotsCache = snapshots.toMutableList()
        }

        fun removeSnapshots(deletedFiles: Set<F>) {
            if (deletedFiles.isEmpty()) return
            snapshotsCache?.removeAll { it.file in deletedFiles }
        }
    }

    /**
     * Synchronizes this device with the cloud.
     *
     * Handles first-time registration, key-storage recovery, initialization snapshot consumption,
     * sequential incremental catch-up with per-version commits and GC, registry timestamp refresh,
     * and snapshot provisioning for other joining devices.
     */
    suspend fun sync(): SyncResult {
        var identity = ensureIdentityAndKeys()
        var selfRecord = if (identity.isNewDeviceId) null else findOwnDeviceRecord(identity.deviceId)
        val ctx: SyncCallContext

        if (selfRecord == null) {
            val reg = registerNewDevice(identity)
            identity = reg.identity
            selfRecord = reg.record
            ctx = SyncCallContext(selfRecord.metadata.modifiedAtMillis)
            ctx.putDevice(selfRecord)
            if (selfRecord.entry.state == DeviceState.INITIALIZATION) {
                return SyncResult.WaitingForInitialization
            }
        } else {
            selfRecord = touchDeviceFile(selfRecord)
            ctx = SyncCallContext(selfRecord.metadata.modifiedAtMillis)
            if (identity.keysWereRegenerated) {
                selfRecord = handleKeyRecovery(identity, selfRecord, ctx)
                if (selfRecord.entry.state == DeviceState.INITIALIZATION) {
                    return SyncResult.WaitingForInitialization
                }
            }
        }

        if (selfRecord.entry.state == DeviceState.INITIALIZATION) {
            return tryProcessInitialization(identity, selfRecord, ctx)
        }

        val catchUp = catchUpUpdates(identity, selfRecord, initialPending = null, ctx = ctx)
        if (catchUp.failure != null) {
            return SyncResult.UpdateFailed(catchUp.failure)
        }
        if (catchUp.switchedToInit) {
            return SyncResult.WaitingForInitialization
        }

        provideSnapshotsForPendingDevices(identity, catchUp.selfRecord, ctx)

        return if (catchUp.appliedCount > 0) {
            SyncResult.Updated
        } else {
            SyncResult.UpToDate
        }
    }

    /**
     * Publishes [data] as the next incremental version.
     *
     * If this device is not yet registered, runs registration first: if no other devices exist
     * it registers as [DeviceState.SYNCED] at version `0` and proceeds to push; otherwise it
     * registers as [DeviceState.INITIALIZATION] and throws [NotInitializedException].
     *
     * Catches up on any pending updates via [SyncProcessor.resolveConflicts] before uploading,
     * and retries indefinitely if another device wins a simultaneous push for the same version.
     *
     * @return whether the push succeeded cleanly, required conflict resolution, or became obsolete.
     * @throws NotInitializedException if this device is registered in [DeviceState.INITIALIZATION]
     *   or falls back to initialization during catch-up.
     * @throws SyncProcessingException if processing an incoming update or conflict resolution fails.
     */
    suspend fun push(data: T): PushResult {
        var identity = ensureIdentityAndKeys()
        var selfRecord = if (identity.isNewDeviceId) null else findOwnDeviceRecord(identity.deviceId)
        val ctx: SyncCallContext

        if (selfRecord == null) {
            val reg = registerNewDevice(identity)
            identity = reg.identity
            selfRecord = reg.record
            ctx = SyncCallContext(selfRecord.metadata.modifiedAtMillis)
            ctx.putDevice(selfRecord)
            if (selfRecord.entry.state != DeviceState.SYNCED) {
                throw NotInitializedException()
            }
        } else {
            selfRecord = touchDeviceFile(selfRecord)
            ctx = SyncCallContext(selfRecord.metadata.modifiedAtMillis)
            if (identity.keysWereRegenerated) {
                selfRecord = handleKeyRecovery(identity, selfRecord, ctx)
            }
            if (selfRecord.entry.state != DeviceState.SYNCED) {
                throw NotInitializedException()
            }
        }

        return runPushLoop(identity, selfRecord, data, ctx)
    }

    /**
     * Performs a read-only check for whether this device is registered in [DeviceState.SYNCED]
     * and no update file exists with a version newer than the device's registered version.
     *
     * Because this check does not write to the cloud or consult the local clock, it intentionally
     * ignores [SyncConfig.settleWindow] so newly uploaded updates are immediately detected.
     */
    suspend fun isUp2Date(): Boolean {
        val deviceId = storage.readDeviceId() ?: return false
        val selfRecord = findOwnDeviceRecord(deviceId) ?: return false
        if (selfRecord.entry.state != DeviceState.SYNCED) return false
        val allUpdates = listAllUpdates()
        return allUpdates.none { it.parsed.version > selfRecord.entry.version }
    }

    /**
     * Resets this device's sync identity for host apps offering a local data-reset feature.
     *
     * Best-effort removes the old registry file and snapshots targeting the old device ID,
     * generates and persists a fresh UUID and key pairs, and re-registers:
     * - If other devices remain, registers as [DeviceState.INITIALIZATION] and runs garbage
     *   collection in case the old device ID was holding back older updates.
     * - If this was the last device, clears stale files in `updates/` and `init/` and registers
     *   as [DeviceState.SYNCED] at version `0`.
     *
     * [SyncProcessor.commitChanges] is not called during [reset].
     */
    suspend fun reset(): SyncResult {
        val oldDeviceId = storage.readDeviceId()
        if (oldDeviceId != null) {
            val oldDeviceFiles = cloud.search(
                CloudFolder.DEVICES,
                CloudFileQuery(exactName = CloudFileNames.deviceFile(oldDeviceId)),
            )
            for (file in oldDeviceFiles) {
                runCatching { cloud.delete(file) }
            }
            val oldSnapshots = listAllSnapshots().filter { it.parsed.targetDeviceId == oldDeviceId }
            for (snap in oldSnapshots) {
                runCatching { cloud.delete(snap.file) }
            }
        }

        val newIdentity = generateAndPersistFreshIdentity()
        val existingDevices = listAllDevices()

        if (existingDevices.isEmpty()) {
            val recheckDevices = listAllDevices()
            if (recheckDevices.isEmpty()) {
                for (upd in cloud.search(CloudFolder.UPDATES)) {
                    runCatching { cloud.delete(upd) }
                }
                for (snap in cloud.search(CloudFolder.INIT)) {
                    runCatching { cloud.delete(snap) }
                }
                val reg = registerNewDevice(newIdentity)
                return if (reg.record.entry.state == DeviceState.SYNCED) {
                    SyncResult.UpToDate
                } else {
                    SyncResult.WaitingForInitialization
                }
            }
        }

        val reg = registerAsInitializationWithUuidCheck(newIdentity)
        val ctx = SyncCallContext(reg.metadata.modifiedAtMillis)
        ctx.putDevice(reg)
        runGarbageCollection(ctx)
        return SyncResult.WaitingForInitialization
    }

    private fun ensureIdentityAndKeys(): LoadedIdentity {
        val existingDeviceId = storage.readDeviceId() ?: return generateAndPersistFreshIdentity()
        return loadOrRegenerateKeys(existingDeviceId)
    }

    private fun loadOrRegenerateKeys(deviceId: String): LoadedIdentity {
        val encKeys = storage.readEncryptionKeyPair()?.takeIf { crypto.isValidKeyPair(it, forSigning = false) }
        val sigKeys = storage.readSigningKeyPair()?.takeIf { crypto.isValidKeyPair(it, forSigning = true) }

        return if (encKeys != null && sigKeys != null) {
            LoadedIdentity(deviceId, encKeys, sigKeys, keysWereRegenerated = false)
        } else {
            val newEnc = crypto.generateEncryptionKeyPair()
            val newSig = crypto.generateSigningKeyPair()
            storage.writeEncryptionKeyPair(newEnc)
            storage.writeSigningKeyPair(newSig)
            LoadedIdentity(deviceId, newEnc, newSig, keysWereRegenerated = true)
        }
    }

    private fun generateAndPersistFreshIdentity(): LoadedIdentity {
        val newId = uuidGenerator()
        val newEnc = crypto.generateEncryptionKeyPair()
        val newSig = crypto.generateSigningKeyPair()
        storage.writeDeviceId(newId)
        storage.writeEncryptionKeyPair(newEnc)
        storage.writeSigningKeyPair(newSig)
        return LoadedIdentity(newId, newEnc, newSig, keysWereRegenerated = false, isNewDeviceId = true)
    }

    private suspend fun handleKeyRecovery(
        identity: LoadedIdentity,
        selfRecord: DeviceRecord<F>,
        ctx: SyncCallContext,
    ): DeviceRecord<F> {
        val hasPending = ctx.getSettledUpdates().any { it.parsed.version > selfRecord.entry.version }
        val nextState = if (hasPending) DeviceState.INITIALIZATION else selfRecord.entry.state
        val updatedEntry = selfRecord.entry.copy(
            formatVersion = CLOUD_SYNC_FORMAT_VERSION,
            encryptionPublicKey = Base64.encode(identity.encryptionKeys.publicKey),
            signingPublicKey = Base64.encode(identity.signingKeys.publicKey),
            state = nextState,
        )
        return persistSelfEntry(selfRecord.file, identity.deviceId, updatedEntry, ctx)
    }

    private suspend fun registerNewDevice(initialIdentity: LoadedIdentity): RegistrationOutcome<F> {
        var identity = initialIdentity
        while (true) {
            val fileName = CloudFileNames.deviceFile(identity.deviceId)
            val existingAll = listAllDevices()
            if (existingAll.any { it.file.name == fileName }) {
                identity = regenerateDeviceIdOnly(identity)
                continue
            }

            val intendedState = if (existingAll.isEmpty()) DeviceState.SYNCED else DeviceState.INITIALIZATION
            val entry = DeviceRegistryEntry(
                formatVersion = CLOUD_SYNC_FORMAT_VERSION,
                encryptionPublicKey = Base64.encode(identity.encryptionKeys.publicKey),
                signingPublicKey = Base64.encode(identity.signingKeys.publicKey),
                state = intendedState,
                version = 0L,
            )

            val createdFile = createDeviceFile(fileName, entry)
            val createdMeta = cloud.getMetaData(createdFile)

            // Post-write UUID collision check: regenerate if any other file with the same name
            // has an earlier or equal server creation timestamp.
            val afterAll = listAllDevices()
            val collided = afterAll.any { other ->
                other.file.name == fileName &&
                    other.file != createdFile &&
                    other.metadata.createdAtMillis <= createdMeta.createdAtMillis
            }
            if (collided) {
                runCatching { cloud.delete(createdFile) }
                identity = regenerateDeviceIdOnly(identity)
                continue
            }

            // Post-write first-device race check.
            var finalFile = createdFile
            var finalEntry = entry
            var finalMeta = createdMeta
            if (intendedState == DeviceState.SYNCED) {
                val wonFirstDevice = afterAll
                    .filter { it.deviceId != identity.deviceId && it.entry.state == DeviceState.SYNCED }
                    .none { other ->
                        compareByCreatedThenId(
                            other.metadata.createdAtMillis,
                            other.deviceId,
                            createdMeta.createdAtMillis,
                            identity.deviceId,
                        ) < 0
                    }
                if (!wonFirstDevice) {
                    finalEntry = entry.copy(state = DeviceState.INITIALIZATION)
                    finalFile = updateDeviceFile(createdFile, finalEntry)
                    finalMeta = cloud.getMetaData(finalFile)
                }
            }

            return RegistrationOutcome(
                identity = identity,
                record = DeviceRecord(identity.deviceId, finalFile, finalEntry, finalMeta),
            )
        }
    }

    private suspend fun registerAsInitializationWithUuidCheck(initialIdentity: LoadedIdentity): DeviceRecord<F> {
        var identity = initialIdentity
        while (true) {
            val fileName = CloudFileNames.deviceFile(identity.deviceId)
            val existing = cloud.search(CloudFolder.DEVICES, CloudFileQuery(exactName = fileName))
            if (existing.isNotEmpty()) {
                identity = regenerateDeviceIdOnly(identity)
                continue
            }

            val entry = DeviceRegistryEntry(
                formatVersion = CLOUD_SYNC_FORMAT_VERSION,
                encryptionPublicKey = Base64.encode(identity.encryptionKeys.publicKey),
                signingPublicKey = Base64.encode(identity.signingKeys.publicKey),
                state = DeviceState.INITIALIZATION,
                version = 0L,
            )
            val createdFile = createDeviceFile(fileName, entry)
            val createdMeta = cloud.getMetaData(createdFile)
            val collided = cloud.search(CloudFolder.DEVICES, CloudFileQuery(exactName = fileName))
                .any { other ->
                    other != createdFile &&
                        cloud.getMetaData(other).createdAtMillis <= createdMeta.createdAtMillis
                }
            if (collided) {
                runCatching { cloud.delete(createdFile) }
                identity = regenerateDeviceIdOnly(identity)
                continue
            }
            return DeviceRecord(identity.deviceId, createdFile, entry, createdMeta)
        }
    }

    private fun regenerateDeviceIdOnly(current: LoadedIdentity): LoadedIdentity {
        val newId = uuidGenerator()
        storage.writeDeviceId(newId)
        return current.copy(deviceId = newId)
    }

    private suspend fun tryProcessInitialization(
        identity: LoadedIdentity,
        selfRecord: DeviceRecord<F>,
        ctx: SyncCallContext,
    ): SyncResult {
        val allSnapshotsForSelf = ctx.getSnapshots().filter { it.parsed.targetDeviceId == identity.deviceId }
        val settledForSelf = allSnapshotsForSelf.filter { isSettled(it.metadata, ctx.serverNowMillis) }
        if (settledForSelf.isEmpty()) {
            return SyncResult.WaitingForInitialization
        }

        val winner = settledForSelf.maxWith { a, b ->
            val vCmp = a.parsed.version.compareTo(b.parsed.version)
            if (vCmp != 0) vCmp
            else {
                // Tie-break: oldest server createdAt wins, then smallest creatorDeviceId.
                -compareByCreatedThenId(
                    a.metadata.createdAtMillis,
                    a.parsed.creatorDeviceId,
                    b.metadata.createdAtMillis,
                    b.parsed.creatorDeviceId,
                )
            }
        }

        val senderEntry = ctx.getDevice(winner.parsed.creatorDeviceId)?.entry
            ?: return SyncResult.WaitingForInitialization
        val senderSigningKey = decodeKey(senderEntry.signingPublicKey)
            ?: return SyncResult.WaitingForInitialization

        val identityAad = CloudFileNames.snapshotIdentityAad(
            winner.parsed.version,
            winner.parsed.targetDeviceId,
            winner.parsed.creatorDeviceId,
        )

        var processorCalled = false
        val pendingOffline: T?
        try {
            pendingOffline = cloud.read(winner.file).use { rawSource ->
                EnvelopeFormat.readEnvelope(
                    rawSource = rawSource,
                    identityAad = identityAad,
                    selfDeviceId = identity.deviceId,
                    selfEncryptionKeyPair = identity.encryptionKeys,
                    senderSigningPublicKey = senderSigningKey,
                    crypto = crypto,
                ) { decSource ->
                    processorCalled = true
                    processor.processSnapshot(decSource)
                }
            }
        } catch (_: CryptoIntegrityException) {
            if (processorCalled) processor.commitChanges(false)
            return SyncResult.WaitingForInitialization
        } catch (_: MissingRecipientKeyException) {
            if (processorCalled) processor.commitChanges(false)
            return SyncResult.WaitingForInitialization
        } catch (e: Exception) {
            if (processorCalled) processor.commitChanges(false)
            return SyncResult.UpdateFailed(e)
        }

        // Delete ALL snapshot files targeting this device (best-effort for stale extras).
        val deletedSnapshots = mutableSetOf<F>()
        for (snap in allSnapshotsForSelf) {
            if (runCatching { cloud.delete(snap.file) }.isSuccess) {
                deletedSnapshots.add(snap.file)
            }
        }
        ctx.removeSnapshots(deletedSnapshots)

        val syncedEntry = selfRecord.entry.copy(
            state = DeviceState.SYNCED,
            version = winner.parsed.version,
        )
        val updatedRecord = try {
            persistSelfEntry(selfRecord.file, identity.deviceId, syncedEntry, ctx)
        } catch (e: Exception) {
            processor.commitChanges(false)
            return SyncResult.UpdateFailed(e)
        }
        processor.commitChanges(true)

        if (pendingOffline != null) {
            return try {
                runPushLoop(identity, updatedRecord, pendingOffline, ctx)
                SyncResult.UpToDate
            } catch (_: NotInitializedException) {
                SyncResult.WaitingForInitialization
            } catch (e: Exception) {
                SyncResult.UpdateFailed(e)
            }
        }
        return SyncResult.UpToDate
    }

    private suspend fun catchUpUpdates(
        identity: LoadedIdentity,
        initialRecord: DeviceRecord<F>,
        initialPending: T?,
        ctx: SyncCallContext,
    ): CatchUpOutcome<F, T> {
        var currentRecord = initialRecord
        var pending = initialPending
        var applied = 0

        val settled = ctx.getSettledUpdates()
        val maxSettledVersion = settled.maxOfOrNull { it.parsed.version } ?: currentRecord.entry.version
        if (maxSettledVersion <= currentRecord.entry.version) {
            return CatchUpOutcome(currentRecord, appliedCount = 0, remainingPending = pending, switchedToInit = false)
        }

        // Gap pre-check across the full required version range before applying anything.
        val groupedByVersion = settled.groupBy { it.parsed.version }
        for (v in (currentRecord.entry.version + 1)..maxSettledVersion) {
            if (groupedByVersion[v].isNullOrEmpty()) {
                val resetRecord = switchSelfToInitialization(currentRecord, ctx)
                return CatchUpOutcome(resetRecord, applied, pending, switchedToInit = true)
            }
        }

        for (v in (currentRecord.entry.version + 1)..maxSettledVersion) {
            val winner = selectOldestUpdate(groupedByVersion[v].orEmpty())!!
            val stepOutcome = applySingleUpdate(identity, currentRecord, winner, pending, ctx)
            when (stepOutcome) {
                is ApplyStepResult.Applied -> {
                    currentRecord = stepOutcome.updatedRecord
                    pending = stepOutcome.nextPending
                    applied++
                }
                is ApplyStepResult.NeedInit -> {
                    val resetRecord = switchSelfToInitialization(currentRecord, ctx)
                    return CatchUpOutcome(resetRecord, applied, pending, switchedToInit = true)
                }
                is ApplyStepResult.ProcessorFailed -> {
                    return CatchUpOutcome(currentRecord, applied, pending, switchedToInit = false, failure = stepOutcome.cause)
                }
            }
        }

        return CatchUpOutcome(currentRecord, applied, pending, switchedToInit = false)
    }

    private suspend fun applySingleUpdate(
        identity: LoadedIdentity,
        selfRecord: DeviceRecord<F>,
        update: UpdateRecord<F>,
        pending: T?,
        ctx: SyncCallContext,
    ): ApplyStepResult<F, T> {
        val senderRecord = ctx.getDevice(update.parsed.creatorDeviceId)
            ?: return needInit()
        val senderSigningKey = decodeKey(senderRecord.entry.signingPublicKey)
            ?: return needInit()

        val identityAad = CloudFileNames.updateIdentityAad(update.parsed.version, update.parsed.creatorDeviceId)

        var processorCalled = false
        val nextPending: T?
        try {
            nextPending = cloud.read(update.file).use { rawSource ->
                EnvelopeFormat.readEnvelope(
                    rawSource = rawSource,
                    identityAad = identityAad,
                    selfDeviceId = identity.deviceId,
                    selfEncryptionKeyPair = identity.encryptionKeys,
                    senderSigningPublicKey = senderSigningKey,
                    crypto = crypto,
                ) { decSource ->
                    processorCalled = true
                    if (pending != null) {
                        processor.resolveConflicts(decSource, pending)
                    } else {
                        processor.processUpdate(decSource)
                        null
                    }
                }
            }
        } catch (_: MissingRecipientKeyException) {
            if (processorCalled) processor.commitChanges(false)
            return needInit()
        } catch (_: CryptoIntegrityException) {
            if (processorCalled) processor.commitChanges(false)
            return needInit()
        } catch (e: Exception) {
            if (processorCalled) {
                processor.commitChanges(false)
                return ApplyStepResult.ProcessorFailed(e)
            }
            // Disappeared/unreadable file before processing started -> recover via initialization.
            return needInit()
        }

        val updatedEntry = selfRecord.entry.copy(version = update.parsed.version)
        val updatedRecord = try {
            persistSelfEntry(selfRecord.file, identity.deviceId, updatedEntry, ctx)
        } catch (e: Exception) {
            processor.commitChanges(false)
            return ApplyStepResult.ProcessorFailed(e)
        }

        runGarbageCollection(ctx)
        processor.commitChanges(true)
        return ApplyStepResult.Applied(updatedRecord, nextPending)
    }

    @Suppress("UNCHECKED_CAST")
    private fun needInit(): ApplyStepResult<F, T> = ApplyStepResult.NeedInit as ApplyStepResult<F, T>

    private suspend fun runPushLoop(
        identity: LoadedIdentity,
        initialRecord: DeviceRecord<F>,
        initialData: T,
        ctx: SyncCallContext,
    ): PushResult {
        var currentRecord = initialRecord
        var pending: T? = initialData
        var resolvedConflicts = false

        val initialCatchUp = catchUpUpdates(identity, currentRecord, pending, ctx)
        if (initialCatchUp.failure != null) {
            throw SyncProcessingException("Failed to apply pending updates before push", initialCatchUp.failure)
        }
        if (initialCatchUp.switchedToInit) {
            throw NotInitializedException("Update gap or decryption failure switched device to initialization")
        }
        currentRecord = initialCatchUp.selfRecord
        pending = initialCatchUp.remainingPending
        if (initialCatchUp.appliedCount > 0) {
            resolvedConflicts = true
        }
        if (pending == null) {
            return PushResult.OBSOLETE
        }

        while (true) {
            val nextVersion = currentRecord.entry.version + 1L

            // Pre-write conflict check (fresh uncached listing).
            val allBefore = listAllUpdates()
            ctx.setUpdates(allBefore)
            val existingForNext = allBefore.filter { it.parsed.version == nextVersion }
            val preWinner = selectOldestUpdate(existingForNext)
            if (preWinner != null) {
                val step = applySingleUpdate(identity, currentRecord, preWinner, pending, ctx)
                when (step) {
                    is ApplyStepResult.Applied -> {
                        resolvedConflicts = true
                        currentRecord = step.updatedRecord
                        pending = step.nextPending
                        if (pending == null) {
                            finishRemainingWithoutPending(identity, currentRecord, ctx)
                            return PushResult.OBSOLETE
                        }
                        continue
                    }
                    is ApplyStepResult.NeedInit -> {
                        switchSelfToInitialization(currentRecord, ctx)
                        throw NotInitializedException("Failed to process conflicting version $nextVersion")
                    }
                    is ApplyStepResult.ProcessorFailed -> {
                        throw SyncProcessingException("Failed to resolve conflict for version $nextVersion", step.cause)
                    }
                }
            }

            // Collect all registered devices (including INITIALIZATION) as recipients.
            val allDevices = ctx.getDevices(forceRefresh = true).values
            val recipients = allDevices.mapNotNull { rec ->
                val pub = decodeKey(rec.entry.encryptionPublicKey) ?: return@mapNotNull null
                RecipientKey(rec.deviceId, pub)
            }
            val finalRecipients = if (recipients.any { it.deviceId == identity.deviceId }) {
                recipients
            } else {
                recipients + RecipientKey(identity.deviceId, identity.encryptionKeys.publicKey)
            }

            val fileName = CloudFileNames.updateFile(nextVersion, identity.deviceId)
            val identityAad = CloudFileNames.updateIdentityAad(nextVersion, identity.deviceId)
            val dataToWrite = pending ?: return PushResult.OBSOLETE

            val createdFile = cloud.create(CloudFolder.UPDATES, fileName) { rawSink ->
                EnvelopeFormat.writeEnvelope(
                    target = rawSink,
                    identityAad = identityAad,
                    recipients = finalRecipients,
                    senderSigningPrivateKey = identity.signingKeys.privateKey,
                    crypto = crypto,
                ) { encSink ->
                    serializer.write(dataToWrite, encSink)
                }
            }

            // Post-write conflict check (fresh uncached listing, includes brand-new files).
            val allAfter = listAllUpdates()
            ctx.setUpdates(allAfter)
            val competing = allAfter.filter { it.parsed.version == nextVersion }
            val winner = selectOldestUpdate(competing)

            if (winner == null || winner.file == createdFile) {
                val updatedEntry = currentRecord.entry.copy(version = nextVersion)
                currentRecord = persistSelfEntry(currentRecord.file, identity.deviceId, updatedEntry, ctx)
                runGarbageCollection(ctx)
                processor.commitChanges(true)
                return if (resolvedConflicts) PushResult.PUSHED_AFTER_CONFLICTS else PushResult.PUSHED
            }

            // Lost the race: delete own file, pull winning update via resolveConflicts, retry.
            runCatching { cloud.delete(createdFile) }
            val step = applySingleUpdate(identity, currentRecord, winner, pending, ctx)
            when (step) {
                is ApplyStepResult.Applied -> {
                    resolvedConflicts = true
                    currentRecord = step.updatedRecord
                    pending = step.nextPending
                    if (pending == null) {
                        finishRemainingWithoutPending(identity, currentRecord, ctx)
                        return PushResult.OBSOLETE
                    }
                }
                is ApplyStepResult.NeedInit -> {
                    switchSelfToInitialization(currentRecord, ctx)
                    throw NotInitializedException("Failed to apply winning update for version $nextVersion")
                }
                is ApplyStepResult.ProcessorFailed -> {
                    throw SyncProcessingException("Failed to resolve conflict for version $nextVersion", step.cause)
                }
            }
        }
    }

    private suspend fun finishRemainingWithoutPending(
        identity: LoadedIdentity,
        currentRecord: DeviceRecord<F>,
        ctx: SyncCallContext,
    ) {
        ctx.getUpdates(forceRefresh = true)
        val tail = catchUpUpdates(identity, currentRecord, initialPending = null, ctx = ctx)
        if (tail.failure != null) {
            throw SyncProcessingException("Failed while applying remaining updates after cancelled push", tail.failure)
        }
        if (tail.switchedToInit) {
            throw NotInitializedException("Switched to initialization while applying remaining updates")
        }
    }

    private suspend fun provideSnapshotsForPendingDevices(
        identity: LoadedIdentity,
        selfRecord: DeviceRecord<F>,
        ctx: SyncCallContext,
    ) {
        val waitingDevices = ctx.getDevices().values.filter {
            it.deviceId != identity.deviceId && it.entry.state == DeviceState.INITIALIZATION
        }
        if (waitingDevices.isEmpty()) return

        val existingSnapshots = ctx.getSnapshots()
        for (target in waitingDevices) {
            if (existingSnapshots.any { it.parsed.targetDeviceId == target.deviceId }) {
                continue
            }
            val targetEncPub = decodeKey(target.entry.encryptionPublicKey) ?: continue
            val snapName = CloudFileNames.snapshotFile(
                version = selfRecord.entry.version,
                targetDeviceId = target.deviceId,
                creatorDeviceId = identity.deviceId,
            )
            val identityAad = CloudFileNames.snapshotIdentityAad(
                version = selfRecord.entry.version,
                targetDeviceId = target.deviceId,
                creatorDeviceId = identity.deviceId,
            )
            val createdFile = cloud.create(CloudFolder.INIT, snapName) { rawSink ->
                EnvelopeFormat.writeEnvelope(
                    target = rawSink,
                    identityAad = identityAad,
                    recipients = listOf(RecipientKey(target.deviceId, targetEncPub)),
                    senderSigningPrivateKey = identity.signingKeys.privateKey,
                    crypto = crypto,
                ) { encSink ->
                    processor.exportSnapshot(encSink)
                }
            }

            // Post-write check (fresh uncached listing): delete ours if an older snapshot exists.
            val allAfter = listAllSnapshots()
            val competing = allAfter.filter { it.parsed.targetDeviceId == target.deviceId }
            val winner = selectOldestSnapshot(competing)
            if (winner != null && winner.file != createdFile) {
                runCatching { cloud.delete(createdFile) }
                ctx.setSnapshots(allAfter.filter { it.file != createdFile })
            } else {
                ctx.setSnapshots(allAfter)
            }
        }
    }

    private suspend fun runGarbageCollection(ctx: SyncCallContext) {
        val inactiveCutoff = ctx.serverNowMillis - config.inactiveThreshold.inWholeMilliseconds
        val allDevices = ctx.getDevices().values
        val activeSynced = allDevices.filter { rec ->
            rec.entry.state == DeviceState.SYNCED && rec.metadata.modifiedAtMillis >= inactiveCutoff
        }
        val activeInitDeviceIds = allDevices
            .filter { rec ->
                rec.entry.state == DeviceState.INITIALIZATION && rec.metadata.modifiedAtMillis >= inactiveCutoff
            }
            .map { it.deviceId }
            .toSet()

        // Also protect versions needed after pending snapshots for active initializing devices.
        val pendingSnapshotMinVersion = ctx.getSnapshots()
            .filter { it.parsed.targetDeviceId in activeInitDeviceIds }
            .minOfOrNull { it.parsed.version }

        val minActiveSynced = activeSynced.minOfOrNull { it.entry.version }
        val minActiveVersion = listOfNotNull(minActiveSynced, pendingSnapshotMinVersion).minOrNull() ?: return

        val deletedFiles = mutableSetOf<F>()
        for (upd in ctx.getUpdates()) {
            if (upd.parsed.version <= minActiveVersion) {
                if (runCatching { cloud.delete(upd.file) }.isSuccess) {
                    deletedFiles.add(upd.file)
                }
            }
        }
        ctx.removeUpdates(deletedFiles)
    }

    private suspend fun switchSelfToInitialization(
        selfRecord: DeviceRecord<F>,
        ctx: SyncCallContext,
    ): DeviceRecord<F> {
        val updatedEntry = selfRecord.entry.copy(state = DeviceState.INITIALIZATION)
        return persistSelfEntry(selfRecord.file, selfRecord.deviceId, updatedEntry, ctx)
    }

    private suspend fun persistSelfEntry(
        file: F,
        deviceId: String,
        entry: DeviceRegistryEntry,
        ctx: SyncCallContext,
    ): DeviceRecord<F> {
        val updatedFile = updateDeviceFile(file, entry)
        val updatedMeta = cloud.getMetaData(updatedFile)
        val record = DeviceRecord(deviceId, updatedFile, entry, updatedMeta)
        ctx.advanceServerNow(updatedMeta)
        ctx.putDevice(record)
        return record
    }

    private suspend fun touchDeviceFile(selfRecord: DeviceRecord<F>): DeviceRecord<F> {
        val updatedFile = updateDeviceFile(selfRecord.file, selfRecord.entry)
        return selfRecord.copy(file = updatedFile, metadata = cloud.getMetaData(updatedFile))
    }

    private suspend fun createDeviceFile(fileName: String, entry: DeviceRegistryEntry): F {
        val payload = CloudSyncJson.encodeToString(DeviceRegistryEntry.serializer(), entry)
        return cloud.create(CloudFolder.DEVICES, fileName) { sink ->
            sink.writeString(payload)
            sink.flush()
        }
    }

    private suspend fun updateDeviceFile(file: F, entry: DeviceRegistryEntry): F {
        val payload = CloudSyncJson.encodeToString(DeviceRegistryEntry.serializer(), entry)
        return cloud.update(file) { sink ->
            sink.writeString(payload)
            sink.flush()
        }
    }

    private suspend fun findOwnDeviceRecord(deviceId: String): DeviceRecord<F>? {
        val fileName = CloudFileNames.deviceFile(deviceId)
        val files = cloud.search(CloudFolder.DEVICES, CloudFileQuery(exactName = fileName))
        val records = files.mapNotNull { file ->
            val meta = cloud.getMetaData(file)
            val entry = readDeviceEntry(file) ?: return@mapNotNull null
            DeviceRecord(deviceId, file, entry, meta)
        }
        return records.minByOrNull { it.metadata.createdAtMillis }
    }

    private suspend fun listAllDevices(): List<DeviceRecord<F>> {
        return cloud.search(CloudFolder.DEVICES, CloudFileQuery(suffix = CloudFileNames.DEVICE_SUFFIX))
            .mapNotNull { file ->
                val deviceId = CloudFileNames.parseDeviceId(file.name) ?: return@mapNotNull null
                val meta = cloud.getMetaData(file)
                val entry = readDeviceEntry(file) ?: return@mapNotNull null
                DeviceRecord(deviceId, file, entry, meta)
            }
    }

    private suspend fun readDeviceEntry(file: F): DeviceRegistryEntry? {
        val content = cloud.read(file).use { it.readString() }
        return try {
            CloudSyncJson.decodeFromString(DeviceRegistryEntry.serializer(), content)
        } catch (_: SerializationException) {
            null
        }
    }

    private suspend fun listAllUpdates(): List<UpdateRecord<F>> {
        return cloud.search(CloudFolder.UPDATES, CloudFileQuery(suffix = CloudFileNames.UPDATE_SUFFIX))
            .mapNotNull { file ->
                val parsed = CloudFileNames.parseUpdate(file.name) ?: return@mapNotNull null
                val meta = cloud.getMetaData(file)
                UpdateRecord(parsed, file, meta)
            }
    }

    private suspend fun listAllSnapshots(): List<SnapshotRecord<F>> {
        return cloud.search(CloudFolder.INIT, CloudFileQuery(suffix = CloudFileNames.SNAPSHOT_SUFFIX))
            .mapNotNull { file ->
                val parsed = CloudFileNames.parseSnapshot(file.name) ?: return@mapNotNull null
                val meta = cloud.getMetaData(file)
                SnapshotRecord(parsed, file, meta)
            }
    }

    private fun isSettled(meta: CloudFileMetadata, serverNowMillis: Long): Boolean {
        val ageMillis = serverNowMillis - meta.createdAtMillis
        return ageMillis >= config.settleWindow.inWholeMilliseconds
    }

    private fun selectOldestUpdate(candidates: List<UpdateRecord<F>>): UpdateRecord<F>? =
        candidates.minWithOrNull { a, b ->
            compareByCreatedThenId(
                a.metadata.createdAtMillis,
                a.parsed.creatorDeviceId,
                b.metadata.createdAtMillis,
                b.parsed.creatorDeviceId,
            )
        }

    private fun selectOldestSnapshot(candidates: List<SnapshotRecord<F>>): SnapshotRecord<F>? =
        candidates.minWithOrNull { a, b ->
            compareByCreatedThenId(
                a.metadata.createdAtMillis,
                a.parsed.creatorDeviceId,
                b.metadata.createdAtMillis,
                b.parsed.creatorDeviceId,
            )
        }

    private fun decodeKey(base64: String): ByteArray? =
        runCatching { Base64.decode(base64) }.getOrNull()

    private fun compareByCreatedThenId(
        createdA: Long,
        idA: String,
        createdB: Long,
        idB: String,
    ): Int {
        val c = createdA.compareTo(createdB)
        return if (c != 0) c else idA.compareTo(idB)
    }
}
