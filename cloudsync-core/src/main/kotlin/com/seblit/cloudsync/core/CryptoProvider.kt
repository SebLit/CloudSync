package com.seblit.cloudsync.core

import kotlinx.io.RawSource
import kotlinx.io.Sink
import kotlinx.io.Source

/**
 * Raw encoded asymmetric key pair bytes.
 */
data class KeyPairBytes(
    /** Encoded public key bytes. */
    val publicKey: ByteArray,
    /** Encoded private key bytes. */
    val privateKey: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is KeyPairBytes) return false
        return publicKey.contentEquals(other.publicKey) && privateKey.contentEquals(other.privateKey)
    }

    override fun hashCode(): Int {
        var result = publicKey.contentHashCode()
        result = 31 * result + privateKey.contentHashCode()
        return result
    }
}

/**
 * Incremental signer fed bytes as an envelope header and ciphertext stream are written.
 */
interface StreamingSigner {
    /** Incorporates `[offset, offset + length)` of [bytes] into the pending signature. */
    fun update(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size)

    /** Finalizes and returns the signature bytes. */
    fun sign(): ByteArray
}

/**
 * Incremental verifier fed bytes as an envelope header and ciphertext stream are read.
 */
interface StreamingVerifier {
    /** Incorporates `[offset, offset + length)` of [bytes] into the verification state. */
    fun update(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size)

    /**
     * Verifies [signature] against all previously fed bytes.
     *
     * @return `true` if valid, `false` if invalid or malformed.
     * @throws CryptoIntegrityException if verification fails due to corrupted key or signature data.
     */
    fun verify(signature: ByteArray): Boolean
}

/**
 * Pluggable cryptographic primitive provider for [SyncService].
 *
 * **Exception contract:** Implementations must report any cryptographic, framing, or key-integrity
 * failure (corrupted ciphertext chunks, invalid authentication tags, malformed wrapped keys,
 * invalid frame lengths, bad signature formats, etc.) by throwing [CryptoIntegrityException].
 */
interface CryptoProvider {
    /** Generates a new asymmetric key pair used for key wrapping. */
    fun generateEncryptionKeyPair(): KeyPairBytes

    /** Generates a new asymmetric key pair used for signing envelopes. */
    fun generateSigningKeyPair(): KeyPairBytes

    /** Returns `true` if [keyPair] is structurally valid and usable for the specified role. */
    fun isValidKeyPair(keyPair: KeyPairBytes, forSigning: Boolean): Boolean

    /** Generates [length] cryptographically secure random bytes. */
    fun nextSecureBytes(length: Int): ByteArray

    /** Generates a new random symmetric content encryption key. */
    fun generateSymmetricKey(): ByteArray

    /**
     * Encrypts (wraps) [symmetricKey] for [recipientPublicKey], binding [aad].
     *
     * @throws CryptoIntegrityException if key wrapping fails.
     */
    fun wrapKey(symmetricKey: ByteArray, recipientPublicKey: ByteArray, aad: ByteArray): ByteArray

    /**
     * Decrypts (unwraps) [wrappedKey] using the recipient's key pair, verifying [aad].
     *
     * @throws CryptoIntegrityException if the wrapped key is malformed or fails authentication.
     */
    fun unwrapKey(
        wrappedKey: ByteArray,
        recipientPrivateKey: ByteArray,
        recipientPublicKey: ByteArray,
        aad: ByteArray,
    ): ByteArray

    /**
     * Creates a [StreamingSigner] using [signingPrivateKey].
     *
     * @throws CryptoIntegrityException if [signingPrivateKey] is invalid.
     */
    fun createSigner(signingPrivateKey: ByteArray): StreamingSigner

    /**
     * Creates a [StreamingVerifier] using [signingPublicKey].
     *
     * @throws CryptoIntegrityException if [signingPublicKey] is invalid.
     */
    fun createVerifier(signingPublicKey: ByteArray): StreamingVerifier

    /**
     * Returns a wrapper [Sink] that encrypts plaintext written to it in self-delimiting
     * authenticated chunks and writes the ciphertext frames to [target].
     *
     * Closing the returned [Sink] **must** finalize and flush the encrypted stream
     * **without** closing [target], so the caller can append a trailing signature.
     *
     * @throws CryptoIntegrityException if stream initialization or encryption fails.
     */
    fun wrapEncryptingSink(target: Sink, symmetricKey: ByteArray, aad: ByteArray): Sink

    /**
     * Returns a wrapper [Source] that reads self-delimiting authenticated ciphertext frames
     * from [source] and yields decrypted plaintext chunks.
     *
     * Accepts a [RawSource] so implementations pull exact framed byte counts without
     * buffering past the end of ciphertext into the trailing signature. Closing the
     * returned [Source] **must not** close [source].
     *
     * @throws CryptoIntegrityException if initialization or any read/authentication step fails.
     */
    fun wrapDecryptingSource(source: RawSource, symmetricKey: ByteArray, aad: ByteArray): Source
}
