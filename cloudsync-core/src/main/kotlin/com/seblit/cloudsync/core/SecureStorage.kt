package com.seblit.cloudsync.core

/**
 * Pure read/write storage for device identity and asymmetric key pairs.
 *
 * Implementations must not interpret sync state; missing values simply return `null`.
 * [SyncService] handles fresh installs as well as missing or corrupted key material.
 */
interface SecureStorage {
    /** Returns the persisted device identifier, or `null` if none is stored. */
    fun readDeviceId(): String?

    /** Persists [deviceId]. */
    fun writeDeviceId(deviceId: String)

    /** Returns the persisted encryption key pair, or `null` if none is stored. */
    fun readEncryptionKeyPair(): KeyPairBytes?

    /** Persists [keyPair] as the device's encryption key pair. */
    fun writeEncryptionKeyPair(keyPair: KeyPairBytes)

    /** Returns the persisted signing key pair, or `null` if none is stored. */
    fun readSigningKeyPair(): KeyPairBytes?

    /** Persists [keyPair] as the device's signing key pair. */
    fun writeSigningKeyPair(keyPair: KeyPairBytes)
}
