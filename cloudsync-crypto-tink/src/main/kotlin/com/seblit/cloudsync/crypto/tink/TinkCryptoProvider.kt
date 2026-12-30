package com.seblit.cloudsync.crypto.tink

import com.google.crypto.tink.subtle.AesGcmHkdfStreaming
import com.google.crypto.tink.subtle.AesGcmJce
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import com.google.crypto.tink.subtle.Hkdf
import com.google.crypto.tink.subtle.Random
import com.google.crypto.tink.subtle.X25519
import com.seblit.cloudsync.core.CryptoIntegrityException
import com.seblit.cloudsync.core.CryptoProvider
import com.seblit.cloudsync.core.KeyPairBytes
import com.seblit.cloudsync.core.StreamingSigner
import com.seblit.cloudsync.core.StreamingVerifier
import kotlinx.io.Buffer
import kotlinx.io.RawSink
import kotlinx.io.RawSource
import kotlinx.io.Sink
import kotlinx.io.Source
import kotlinx.io.buffered
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.ReadableByteChannel
import java.nio.channels.WritableByteChannel
import java.security.GeneralSecurityException
import java.security.MessageDigest

/**
 * Default [CryptoProvider] backed by Google Tink subtle primitives using raw, interoperable
 * byte formats (no Tink protobuf wire wrappers):
 *
 * - Key wrapping: ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM
 * - Streaming payload encryption: AES-256-GCM-HKDF (`AesGcmHkdfStreaming`)
 *   inside self-delimiting length-prefixed frames terminated by a zero-length sentinel
 * - Streaming signatures: domain-separated SHA-256 digest signed with Ed25519
 *
 * @param segmentSizeBytes Ciphertext segment size in bytes (must be at least `1024`).
 */
class TinkCryptoProvider(
    private val segmentSizeBytes: Int = DEFAULT_SEGMENT_SIZE_BYTES,
) : CryptoProvider {

    init {
        require(segmentSizeBytes >= 1024) { "segmentSizeBytes must be at least 1024" }
    }

    override fun generateEncryptionKeyPair(): KeyPairBytes {
        val priv = X25519.generatePrivateKey()
        val pub = X25519.publicFromPrivate(priv)
        return KeyPairBytes(publicKey = pub, privateKey = priv)
    }

    override fun generateSigningKeyPair(): KeyPairBytes {
        val kp = Ed25519Sign.KeyPair.newKeyPair()
        return KeyPairBytes(publicKey = kp.publicKey, privateKey = kp.privateKey)
    }

    override fun isValidKeyPair(keyPair: KeyPairBytes, forSigning: Boolean): Boolean {
        return try {
            if (forSigning) {
                if (keyPair.privateKey.size != ED25519_KEY_SIZE || keyPair.publicKey.size != ED25519_KEY_SIZE) {
                    return false
                }
                val probe = "cloudsync-key-check".encodeToByteArray()
                val sig = Ed25519Sign(keyPair.privateKey).sign(probe)
                Ed25519Verify(keyPair.publicKey).verify(sig, probe)
                true
            } else {
                if (keyPair.privateKey.size != X25519_KEY_SIZE || keyPair.publicKey.size != X25519_KEY_SIZE) {
                    return false
                }
                val derivedPub = X25519.publicFromPrivate(keyPair.privateKey)
                derivedPub.contentEquals(keyPair.publicKey)
            }
        } catch (_: Exception) {
            false
        }
    }

    override fun nextSecureBytes(length: Int): ByteArray {
        require(length >= 0) { "length must not be negative" }
        return Random.randBytes(length)
    }

    override fun generateSymmetricKey(): ByteArray = nextSecureBytes(SYMMETRIC_KEY_SIZE)

    override fun wrapKey(symmetricKey: ByteArray, recipientPublicKey: ByteArray, aad: ByteArray): ByteArray {
        return wrapCryptoErrors("Failed to wrap symmetric key") {
            val ephemeralPriv = X25519.generatePrivateKey()
            val ephemeralPub = X25519.publicFromPrivate(ephemeralPriv)
            val sharedSecret = X25519.computeSharedSecret(ephemeralPriv, recipientPublicKey)
            val info = concat(KEY_WRAP_INFO_PREFIX, ephemeralPub, recipientPublicKey, aad)
            val wrappingKey = Hkdf.computeHkdf(HKDF_HMAC_ALGO, sharedSecret, null, info, SYMMETRIC_KEY_SIZE)
            val encryptedKey = AesGcmJce(wrappingKey).encrypt(symmetricKey, aad)
            concat(ephemeralPub, encryptedKey)
        }
    }

    override fun unwrapKey(
        wrappedKey: ByteArray,
        recipientPrivateKey: ByteArray,
        recipientPublicKey: ByteArray,
        aad: ByteArray,
    ): ByteArray {
        return wrapCryptoErrors("Failed to unwrap symmetric key") {
            if (wrappedKey.size <= X25519_KEY_SIZE) {
                throw CryptoIntegrityException("Wrapped key is too short")
            }
            val ephemeralPub = wrappedKey.copyOfRange(0, X25519_KEY_SIZE)
            val encryptedKey = wrappedKey.copyOfRange(X25519_KEY_SIZE, wrappedKey.size)
            val sharedSecret = X25519.computeSharedSecret(recipientPrivateKey, ephemeralPub)
            val info = concat(KEY_WRAP_INFO_PREFIX, ephemeralPub, recipientPublicKey, aad)
            val wrappingKey = Hkdf.computeHkdf(HKDF_HMAC_ALGO, sharedSecret, null, info, SYMMETRIC_KEY_SIZE)
            AesGcmJce(wrappingKey).decrypt(encryptedKey, aad)
        }
    }

    override fun createSigner(signingPrivateKey: ByteArray): StreamingSigner {
        val ed25519 = wrapCryptoErrors("Invalid signing private key") {
            Ed25519Sign(signingPrivateKey)
        }
        val digest = MessageDigest.getInstance("SHA-256")
        return object : StreamingSigner {
            override fun update(bytes: ByteArray, offset: Int, length: Int) {
                digest.update(bytes, offset, length)
            }

            override fun sign(): ByteArray {
                return wrapCryptoErrors("Failed to compute signature") {
                    val hash = digest.digest()
                    ed25519.sign(concat(SIGNATURE_DOMAIN_PREFIX, hash))
                }
            }
        }
    }

    override fun createVerifier(signingPublicKey: ByteArray): StreamingVerifier {
        val ed25519 = wrapCryptoErrors("Invalid signing public key") {
            Ed25519Verify(signingPublicKey)
        }
        val digest = MessageDigest.getInstance("SHA-256")
        return object : StreamingVerifier {
            override fun update(bytes: ByteArray, offset: Int, length: Int) {
                digest.update(bytes, offset, length)
            }

            override fun verify(signature: ByteArray): Boolean {
                val hash = digest.digest()
                return try {
                    ed25519.verify(signature, concat(SIGNATURE_DOMAIN_PREFIX, hash))
                    true
                } catch (_: GeneralSecurityException) {
                    false
                }
            }
        }
    }

    override fun wrapEncryptingSink(target: Sink, symmetricKey: ByteArray, aad: ByteArray): Sink {
        return wrapCryptoErrors("Failed to initialize encrypting stream") {
            val streaming = createStreaming(symmetricKey)
            val framedChannel = FramedSinkChannel(target)
            val encryptingChannel = streaming.newEncryptingChannel(framedChannel, aad)
            ChannelRawSink(encryptingChannel).buffered()
        }
    }

    override fun wrapDecryptingSource(source: RawSource, symmetricKey: ByteArray, aad: ByteArray): Source {
        return wrapCryptoErrors("Failed to initialize decrypting stream") {
            val streaming = createStreaming(symmetricKey)
            val maxFrameBytes = maxOf(streaming.headerLength, streaming.ciphertextSegmentSize)
            val framedChannel = FramedSourceChannel(source, maxFrameBytes)
            val decryptingChannel = streaming.newDecryptingChannel(framedChannel, aad)
            ChannelRawSource(decryptingChannel).buffered()
        }
    }

    private fun createStreaming(symmetricKey: ByteArray): AesGcmHkdfStreaming =
        AesGcmHkdfStreaming(
            symmetricKey,
            STREAMING_HKDF_ALGO,
            SYMMETRIC_KEY_SIZE,
            segmentSizeBytes,
            0,
        )

    private companion object {
        const val X25519_KEY_SIZE = 32
        const val ED25519_KEY_SIZE = 32
        const val SYMMETRIC_KEY_SIZE = 32
        const val DEFAULT_SEGMENT_SIZE_BYTES = 64 * 1024
        const val HKDF_HMAC_ALGO = "HMACSHA256"
        const val STREAMING_HKDF_ALGO = "HmacSha256"

        val KEY_WRAP_INFO_PREFIX = "CloudSync-KeyWrap-v1|".encodeToByteArray()
        val SIGNATURE_DOMAIN_PREFIX = "CloudSync-v1-SHA256|".encodeToByteArray()

        fun concat(vararg arrays: ByteArray): ByteArray {
            val total = arrays.sumOf { it.size }
            val out = ByteArray(total)
            var pos = 0
            for (arr in arrays) {
                arr.copyInto(out, pos)
                pos += arr.size
            }
            return out
        }

        inline fun <R> wrapCryptoErrors(message: String, block: () -> R): R {
            return try {
                block()
            } catch (e: CryptoIntegrityException) {
                throw e
            } catch (e: GeneralSecurityException) {
                throw CryptoIntegrityException(message, e)
            } catch (e: IllegalArgumentException) {
                throw CryptoIntegrityException(message, e)
            } catch (e: IOException) {
                throw CryptoIntegrityException(message, e)
            }
        }
    }
}

/**
 * Writes each ciphertext chunk as `[4-byte big-endian length][bytes]` and emits a
 * `[0x00000000]` end-of-stream sentinel on [close], without closing [target].
 */
private class FramedSinkChannel(
    private val target: Sink,
) : WritableByteChannel {
    private var open = true

    override fun isOpen(): Boolean = open

    override fun write(src: ByteBuffer): Int {
        if (!open) throw IOException("FramedSinkChannel is closed")
        val remaining = src.remaining()
        if (remaining == 0) return 0
        val chunk = ByteArray(remaining)
        src.get(chunk)
        writeIntBigEndian(target, chunk.size)
        target.write(chunk)
        return remaining
    }

    override fun close() {
        if (!open) return
        open = false
        writeIntBigEndian(target, 0)
        target.flush()
    }

    private fun writeIntBigEndian(sink: Sink, value: Int) {
        sink.writeByte(((value ushr 24) and 0xFF).toByte())
        sink.writeByte(((value ushr 16) and 0xFF).toByte())
        sink.writeByte(((value ushr 8) and 0xFF).toByte())
        sink.writeByte((value and 0xFF).toByte())
    }
}

/**
 * Reads self-delimiting `[4-byte big-endian length][bytes]` frames until `[0x00000000]`.
 * Never reads past the sentinel and never closes [source].
 */
private class FramedSourceChannel(
    private val source: RawSource,
    private val maxFrameBytes: Int,
) : ReadableByteChannel {
    private var open = true
    private var eofReached = false
    private var frameRemaining = 0
    private val readBuf = Buffer()

    override fun isOpen(): Boolean = open

    override fun read(dst: ByteBuffer): Int {
        if (!open) throw IOException("FramedSourceChannel is closed")
        if (eofReached) return -1
        if (dst.remaining() == 0) return 0

        if (frameRemaining == 0) {
            val lenBytes = readExact(4) ?: run {
                eofReached = true
                return -1
            }
            val nextLen = ((lenBytes[0].toInt() and 0xFF) shl 24) or
                ((lenBytes[1].toInt() and 0xFF) shl 16) or
                ((lenBytes[2].toInt() and 0xFF) shl 8) or
                (lenBytes[3].toInt() and 0xFF)
            if (nextLen == 0) {
                eofReached = true
                return -1
            }
            if (nextLen < 0 || nextLen > maxFrameBytes) {
                throw CryptoIntegrityException(
                    "Invalid ciphertext frame length: $nextLen (allowed: 1..$maxFrameBytes)",
                )
            }
            frameRemaining = nextLen
        }

        val toRead = minOf(dst.remaining(), frameRemaining)
        val read = source.readAtMostTo(readBuf, toRead.toLong())
        if (read <= 0L) {
            throw CryptoIntegrityException("Unexpected EOF inside ciphertext frame")
        }
        val n = read.toInt()
        val scratch = ByteArray(n)
        readBuf.readAtMostTo(scratch, 0, n)
        dst.put(scratch, 0, n)
        frameRemaining -= n
        return n
    }

    private fun readExact(length: Int): ByteArray? {
        val out = ByteArray(length)
        var offset = 0
        while (offset < length) {
            val read = source.readAtMostTo(readBuf, (length - offset).toLong())
            if (read == -1L) {
                if (offset == 0) return null
                throw CryptoIntegrityException("Unexpected EOF reading ciphertext frame length")
            }
            val n = read.toInt()
            readBuf.readAtMostTo(out, offset, offset + n)
            offset += n
        }
        return out
    }

    override fun close() {
        open = false
    }
}

private class ChannelRawSink(
    private val channel: WritableByteChannel,
) : RawSink {
    override fun write(source: Buffer, byteCount: Long) {
        try {
            var remaining = byteCount
            val scratch = ByteArray(minOf(remaining, 16 * 1024L).toInt())
            while (remaining > 0L) {
                val toRead = minOf(remaining, scratch.size.toLong()).toInt()
                val n = source.readAtMostTo(scratch, 0, toRead)
                if (n <= 0) break
                val bb = ByteBuffer.wrap(scratch, 0, n)
                while (bb.hasRemaining()) {
                    channel.write(bb)
                }
                remaining -= n
            }
        } catch (e: CryptoIntegrityException) {
            throw e
        } catch (e: GeneralSecurityException) {
            throw CryptoIntegrityException("Failed to encrypt stream chunk", e)
        } catch (e: IOException) {
            throw CryptoIntegrityException("Failed to write encrypted stream chunk", e)
        }
    }

    override fun flush() {
        // Tink writes segments as buffered internally; finalized on close().
    }

    override fun close() {
        try {
            channel.close()
        } catch (e: CryptoIntegrityException) {
            throw e
        } catch (e: GeneralSecurityException) {
            throw CryptoIntegrityException("Failed to finalize encrypted stream", e)
        } catch (e: IOException) {
            throw CryptoIntegrityException("Failed to close encrypted stream", e)
        }
    }
}

private class ChannelRawSource(
    private val channel: ReadableByteChannel,
) : RawSource {
    override fun readAtMostTo(sink: Buffer, byteCount: Long): Long {
        if (byteCount <= 0L) return 0L
        return try {
            val toRead = minOf(byteCount, 16 * 1024L).toInt()
            val scratch = ByteArray(toRead)
            val bb = ByteBuffer.wrap(scratch)
            val n = channel.read(bb)
            if (n <= 0) return n.toLong()
            sink.write(scratch, 0, n)
            n.toLong()
        } catch (e: CryptoIntegrityException) {
            throw e
        } catch (e: GeneralSecurityException) {
            throw CryptoIntegrityException("Failed to decrypt or authenticate ciphertext chunk", e)
        } catch (e: IOException) {
            throw CryptoIntegrityException("Failed to read or authenticate ciphertext chunk", e)
        }
    }

    override fun close() {
        channel.close()
    }
}
