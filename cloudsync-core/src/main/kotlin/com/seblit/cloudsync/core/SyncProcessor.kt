package com.seblit.cloudsync.core

import kotlinx.io.Sink
import kotlinx.io.Source

/**
 * Serializes outgoing application sync data of type [T] into an encrypting [Sink].
 *
 * [T] may be either the full payload or a lightweight handle (for example, local row IDs)
 * whose contents are streamed on demand inside [write].
 */
fun interface SyncDataSerializer<T> {
    /** Writes the serialized representation of [data] to [sink]. */
    fun write(data: T, sink: Sink)
}

/**
 * Application-supplied data processor. Strictly unaware of internal sync version numbers.
 *
 * Downstream payloads are always provided as streaming [Source] instances so applications
 * control buffering and memory usage.
 */
interface SyncProcessor<T> {
    /**
     * Streams and stages an incoming incremental update.
     *
     * May throw an exception if the payload cannot be processed (for example, incompatible format);
     * [SyncService] will call `commitChanges(false)` and leave version and state unchanged.
     */
    fun processUpdate(data: Source)

    /**
     * Streams and stages an initial full snapshot.
     *
     * @return optional offline-accumulated data to merge and push after initialization completes,
     *   or `null` if nothing needs to be pushed.
     */
    fun processSnapshot(data: Source): T?

    /**
     * Streams the application's current full state into [sink] when onboarding a new device.
     */
    fun exportSnapshot(sink: Sink)

    /**
     * Called once per incoming update encountered while attempting to push [pending].
     *
     * Streams and stages [incoming], resolves content conflicts against [pending], and returns
     * the updated data to push—or `null` if the outgoing push is no longer necessary. When `null`
     * is returned, [SyncService] processes any remaining newer versions via [processUpdate]
     * without re-calling it for the current version.
     */
    fun resolveConflicts(incoming: Source, pending: T): T?

    /**
     * Two-phase completion callback invoked once per confirmed or aborted version.
     *
     * - Called with `true` once cloud state (version bump, consumed snapshot deletion, GC) is
     *   established and trailing signature verification succeeded—including when a clean
     *   [SyncService.push] wins without conflict.
     * - Called with `false` if signature verification, processing, or cloud finalization failed
     *   so staged changes can be rolled back.
     * - **Not** called between a lost push attempt and its subsequent [resolveConflicts] call.
     */
    fun commitChanges(success: Boolean)
}
