package com.seblit.cloudsync.core

import kotlinx.io.Buffer
import kotlinx.io.RawSink
import kotlinx.io.RawSource
import kotlinx.io.Sink
import kotlinx.io.Source
import kotlinx.io.buffered
import kotlinx.serialization.Serializable
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

@Serializable
internal data class WrappedKeyEntry(
    val deviceId: String,
    val wrappedKey: String,
)

@Serializable
internal data class EnvelopeHeader(
    val formatVersion: Int = CLOUD_SYNC_FORMAT_VERSION,
    val wrappedKeys: List<WrappedKeyEntry>,
)

internal data class RecipientKey(
    val deviceId: String,
    val encryptionPublicKey: ByteArray,
)

@OptIn(ExperimentalEncodingApi::class)
internal object EnvelopeFormat {
    private const val MAX_HEADER_BYTES = 16 * 1024 * 1024
    private const val MAX_SIGNATURE_BYTES = 16 * 1024
    private const val DRAIN_BUFFER_SIZE = 8192L

    fun writeEnvelope(
        target: Sink,
        identityAad: String,
        recipients: List<RecipientKey>,
        senderSigningPrivateKey: ByteArray,
        crypto: CryptoProvider,
        writePayload: (Sink) -> Unit,
    ) {
        require(recipients.isNotEmpty()) { "At least one recipient key is required" }

        val symmetricKey = crypto.generateSymmetricKey()
        val identityBytes = identityAad.encodeToByteArray()

        val wrappedEntries = recipients.map { recipient ->
            val keyWrapAad = combineAad(identityBytes, recipient.deviceId.encodeToByteArray())
            val wrapped = crypto.wrapKey(symmetricKey, recipient.encryptionPublicKey, keyWrapAad)
            WrappedKeyEntry(
                deviceId = recipient.deviceId,
                wrappedKey = Base64.encode(wrapped),
            )
        }

        val header = EnvelopeHeader(
            formatVersion = CLOUD_SYNC_FORMAT_VERSION,
            wrappedKeys = wrappedEntries,
        )
        val headerBytes = CloudSyncJson.encodeToString(EnvelopeHeader.serializer(), header).encodeToByteArray()
        val headerLengthBytes = intToBigEndian(headerBytes.size)
        val payloadAad = combineAad(identityBytes, headerLengthBytes, headerBytes)

        val signer = crypto.createSigner(senderSigningPrivateKey)
        signer.update(identityBytes)

        val signingSink = HashingSink(target, signer).buffered()
        signingSink.write(headerLengthBytes)
        signingSink.write(headerBytes)
        signingSink.flush()

        val encryptingSink = crypto.wrapEncryptingSink(signingSink, symmetricKey, payloadAad)
        try {
            writePayload(encryptingSink)
        } finally {
            encryptingSink.close()
        }
        signingSink.flush()

        val signature = signer.sign()
        target.write(intToBigEndian(signature.size))
        target.write(signature)
        target.flush()
    }

    fun <R> readEnvelope(
        rawSource: Source,
        identityAad: String,
        selfDeviceId: String,
        selfEncryptionKeyPair: KeyPairBytes,
        senderSigningPublicKey: ByteArray,
        crypto: CryptoProvider,
        consumePayload: (Source) -> R,
    ): R {
        val identityBytes = identityAad.encodeToByteArray()
        val verifier = try {
            crypto.createVerifier(senderSigningPublicKey)
        } catch (e: CryptoIntegrityException) {
            throw e
        } catch (e: Exception) {
            throw CryptoIntegrityException("Failed to initialize signature verifier", e)
        }
        verifier.update(identityBytes)

        val verifyingSource = HashingSource(rawSource, verifier)

        val headerLengthBytes = readExact(verifyingSource, 4)
        val headerLength = bigEndianToInt(headerLengthBytes)
        if (headerLength <= 0 || headerLength > MAX_HEADER_BYTES) {
            throw CryptoIntegrityException("Invalid envelope header length: $headerLength")
        }

        val headerBytes = readExact(verifyingSource, headerLength)
        val header = try {
            CloudSyncJson.decodeFromString(EnvelopeHeader.serializer(), headerBytes.decodeToString())
        } catch (e: Exception) {
            throw CryptoIntegrityException("Failed to decode envelope header", e)
        }

        if (header.formatVersion != CLOUD_SYNC_FORMAT_VERSION) {
            throw CryptoIntegrityException("Unsupported envelope format version: ${header.formatVersion}")
        }

        val wrappedEntry = header.wrappedKeys.firstOrNull { it.deviceId == selfDeviceId }
            ?: throw MissingRecipientKeyException(selfDeviceId)

        val wrappedKeyBytes = try {
            Base64.decode(wrappedEntry.wrappedKey)
        } catch (e: Exception) {
            throw CryptoIntegrityException("Invalid base64 wrapped key", e)
        }

        val keyWrapAad = combineAad(identityBytes, selfDeviceId.encodeToByteArray())
        val symmetricKey = try {
            crypto.unwrapKey(
                wrappedKey = wrappedKeyBytes,
                recipientPrivateKey = selfEncryptionKeyPair.privateKey,
                recipientPublicKey = selfEncryptionKeyPair.publicKey,
                aad = keyWrapAad,
            )
        } catch (e: CryptoIntegrityException) {
            throw e
        } catch (e: Exception) {
            throw CryptoIntegrityException("Failed to unwrap symmetric key", e)
        }

        val payloadAad = combineAad(identityBytes, headerLengthBytes, headerBytes)
        val decryptingSource = try {
            crypto.wrapDecryptingSource(verifyingSource, symmetricKey, payloadAad)
        } catch (e: CryptoIntegrityException) {
            throw e
        } catch (e: Exception) {
            throw CryptoIntegrityException("Failed to initialize decrypting stream", e)
        }

        val result: R
        try {
            result = consumePayload(decryptingSource)
            try {
                drainRemaining(decryptingSource)
            } catch (e: CryptoIntegrityException) {
                throw e
            } catch (e: Exception) {
                throw CryptoIntegrityException("Failed to finish decrypting envelope stream", e)
            }
        } finally {
            decryptingSource.close()
        }

        val signatureLengthBytes = readExact(rawSource, 4)
        val signatureLength = bigEndianToInt(signatureLengthBytes)
        if (signatureLength <= 0 || signatureLength > MAX_SIGNATURE_BYTES) {
            throw CryptoIntegrityException("Invalid trailing signature length: $signatureLength")
        }
        val signature = readExact(rawSource, signatureLength)

        val valid = try {
            verifier.verify(signature)
        } catch (e: CryptoIntegrityException) {
            throw e
        } catch (e: Exception) {
            throw CryptoIntegrityException("Error verifying trailing signature", e)
        }
        if (!valid) {
            throw CryptoIntegrityException("Trailing signature verification failed")
        }

        return result
    }

    private fun drainRemaining(source: Source) {
        val discard = Buffer()
        while (source.readAtMostTo(discard, DRAIN_BUFFER_SIZE) != -1L) {
            discard.clear()
        }
    }

    private fun readExact(source: RawSource, length: Int): ByteArray {
        val out = ByteArray(length)
        val buf = Buffer()
        var offset = 0
        while (offset < length) {
            val read = source.readAtMostTo(buf, (length - offset).toLong())
            if (read == -1L) {
                throw CryptoIntegrityException("Unexpected EOF while reading envelope ($offset/$length bytes)")
            }
            val n = read.toInt()
            buf.readAtMostTo(out, offset, offset + n)
            offset += n
        }
        return out
    }

    private fun readExact(source: Source, length: Int): ByteArray {
        val out = ByteArray(length)
        var offset = 0
        while (offset < length) {
            val read = source.readAtMostTo(out, offset, length)
            if (read == -1) {
                throw CryptoIntegrityException("Unexpected EOF while reading envelope ($offset/$length bytes)")
            }
            offset += read
        }
        return out
    }

    private fun combineAad(vararg parts: ByteArray): ByteArray {
        var total = 0
        for (p in parts) total += 4 + p.size
        val out = ByteArray(total)
        var pos = 0
        for (p in parts) {
            val lenBytes = intToBigEndian(p.size)
            lenBytes.copyInto(out, pos)
            pos += 4
            p.copyInto(out, pos)
            pos += p.size
        }
        return out
    }

    fun intToBigEndian(value: Int): ByteArray = byteArrayOf(
        ((value ushr 24) and 0xFF).toByte(),
        ((value ushr 16) and 0xFF).toByte(),
        ((value ushr 8) and 0xFF).toByte(),
        (value and 0xFF).toByte(),
    )

    fun bigEndianToInt(bytes: ByteArray): Int =
        ((bytes[0].toInt() and 0xFF) shl 24) or
            ((bytes[1].toInt() and 0xFF) shl 16) or
            ((bytes[2].toInt() and 0xFF) shl 8) or
            (bytes[3].toInt() and 0xFF)
}

/**
 * Wraps a [Sink] and feeds every written byte into [signer].
 * Closing flushes without closing [delegate].
 */
private class HashingSink(
    private val delegate: Sink,
    private val signer: StreamingSigner,
) : RawSink {
    override fun write(source: Buffer, byteCount: Long) {
        var remaining = byteCount
        val scratch = ByteArray(minOf(remaining, 8192L).toInt())
        while (remaining > 0L) {
            val toRead = minOf(remaining, scratch.size.toLong()).toInt()
            val n = source.readAtMostTo(scratch, 0, toRead)
            if (n <= 0) break
            signer.update(scratch, 0, n)
            delegate.write(scratch, 0, n)
            remaining -= n
        }
    }

    override fun flush() {
        delegate.flush()
    }

    override fun close() {
        delegate.flush()
    }
}

/**
 * Wraps a [Source] and feeds every read byte into [verifier].
 * Does not buffer ahead and closing does not close [delegate].
 */
private class HashingSource(
    private val delegate: Source,
    private val verifier: StreamingVerifier,
) : RawSource {
    override fun readAtMostTo(sink: Buffer, byteCount: Long): Long {
        if (byteCount <= 0L) return 0L
        val scratch = ByteArray(minOf(byteCount, 8192L).toInt())
        val n = delegate.readAtMostTo(scratch, 0, scratch.size)
        if (n <= 0) return -1L
        verifier.update(scratch, 0, n)
        sink.write(scratch, 0, n)
        return n.toLong()
    }

    override fun close() {
        // Intentionally leave delegate open so caller can read the trailing signature.
    }
}
