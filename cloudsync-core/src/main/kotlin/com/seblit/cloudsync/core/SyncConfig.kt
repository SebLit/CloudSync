package com.seblit.cloudsync.core

import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds

/**
 * Configuration parameters controlling [SyncService] behavior.
 */
data class SyncConfig(
    /**
     * Minimum server-measured age before newly created update and snapshot files are consumed,
     * absorbing cloud listing propagation lag.
     */
    val settleWindow: Duration = 5.seconds,
    /**
     * Maximum age of a device's server `modifiedAt` timestamp before it is treated as inactive
     * and excluded from garbage collection's minimum active version calculation.
     */
    val inactiveThreshold: Duration = 30.days,
) {
    init {
        require(!settleWindow.isNegative()) { "settleWindow must not be negative" }
        require(!inactiveThreshold.isNegative()) { "inactiveThreshold must not be negative" }
    }
}
