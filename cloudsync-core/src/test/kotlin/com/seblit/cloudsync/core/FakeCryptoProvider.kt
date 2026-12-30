package com.seblit.cloudsync.core

import kotlinx.io.Buffer
import kotlinx.io.RawSink
import kotlinx.io.RawSource
import kotlinx.io.Sink
import kotlinx.io.Source
import kotlinx.io.buffered
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicInteger

/**
 * Deterministic lightweight [CryptoProvider] for testing [SyncService] protocol logic.
 * Production encryption is tested separately in `cloudsync-crypto-tink`.
 */
class FakeCryptoProvider : CryptoProvider {
    private val keyGen = AtomicInteger(0)
    var corruptOnRead: Boolean = false

    override fun generateEncryptionKeyPair(): KeyPairBytes {
        val id = keyGen.incrementAndGet()
        val key = "enc-$id".encodeToByteArray()
        return KeyPairBytes(publicKey = key, privateKey = key.copyOf())
    }

    override fun generateSigningKeyPair(): KeyPairBytes {
        val id = keyGen.incrementAndGet()
        val key = "sig-$id".encodeToByteArray()
        return KeyPairBytes(publicKey = key, privateKey = key.copyOf())
    }

    override fun isValidKeyPair(keyPair: KeyPairBytes, forSigning: Boolean): Boolean =
        keyPair.publicKey.isNotEmpty() && keyPair.publicKey.contentEquals(keyPair.privateKey)

    override fun nextSecureBytes(length: Int): ByteArray {
        val id = keyGen.incrementAndGet()
        return ByteArray(length) { i -> (id + i).toByte() }
    }

    override fun generateSymmetricKey(): ByteArray =
        "sym-${keyGen.incrementAndGet()}".encodeToByteArray()

    override fun wrapKey(symmetricKey: ByteArray, recipientPublicKey: ByteArray, aad: ByteArray): ByteArray {
        val mask = sha256(recipientPublicKey + aad)
        return xor(symmetricKey, mask) + mask.copyOfRange(0, 4)
    }

    override fun unwrapKey(
        wrappedKey: ByteArray,
        recipientPrivateKey: ByteArray,
        recipientPublicKey: ByteArray,
        aad: ByteArray,
    ): ByteArray {
        if (wrappedKey.size <= 4) throw CryptoIntegrityException("Invalid wrapped key")
        val mask = sha256(recipientPublicKey + aad)
        val tag = wrappedKey.copyOfRange(wrappedKey.size - 4, wrappedKey.size)
        if (!tag.contentEquals(mask.copyOfRange(0, 4))) throw CryptoIntegrityException("Key unwrap mismatch")
        val ct = wrappedKey.copyOfRange(0, wrappedKey.size - 4)
        return xor(ct, mask)
    }

    override fun createSigner(signingPrivateKey: ByteArray): StreamingSigner {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(signingPrivateKey)
        return object : StreamingSigner {
            override fun update(bytes: ByteArray, offset: Int, length: Int) = md.update(bytes, offset, length)
            override fun sign(): ByteArray = md.digest()
        }
    }

    override fun createVerifier(signingPublicKey: ByteArray): StreamingVerifier {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(signingPublicKey)
        return object : StreamingVerifier {
            override fun update(bytes: ByteArray, offset: Int, length: Int) = md.update(bytes, offset, length)
            override fun verify(signature: ByteArray): Boolean = md.digest().contentEquals(signature)
        }
    }

    override fun wrapEncryptingSink(target: Sink, symmetricKey: ByteArray, aad: ByteArray): Sink {
        val keystream = sha256(symmetricKey + aad)
        return object : RawSink {
            override fun write(source: Buffer, byteCount: Long) {
                if (byteCount <= 0L) return
                val buf = ByteArray(byteCount.toInt())
                val read = source.readAtMostTo(buf, 0, buf.size)
                if (read <= 0) return
                val chunk = xor(buf.copyOfRange(0, read), keystream)
                target.write(EnvelopeFormat.intToBigEndian(chunk.size))
                target.write(chunk)
            }

            override fun flush() = target.flush()

            override fun close() {
                target.write(EnvelopeFormat.intToBigEndian(0))
                target.flush()
            }
        }.buffered()
    }

    override fun wrapDecryptingSource(source: RawSource, symmetricKey: ByteArray, aad: ByteArray): Source {
        val keystream = sha256(symmetricKey + aad)
        return object : RawSource {
            private var done = false
            private var remainingInFrame = 0
            private val readBuf = Buffer()

            override fun readAtMostTo(sink: Buffer, byteCount: Long): Long {
                if (done || byteCount <= 0L) return -1L
                if (remainingInFrame == 0) {
                    val lenBytes = ByteArray(4)
                    var off = 0
                    while (off < 4) {
                        val read = source.readAtMostTo(readBuf, (4 - off).toLong())
                        if (read == -1L) {
                            done = true
                            return -1L
                        }
                        val n = read.toInt()
                        readBuf.readAtMostTo(lenBytes, off, off + n)
                        off += n
                    }
                    val len = EnvelopeFormat.bigEndianToInt(lenBytes)
                    if (len == 0) {
                        done = true
                        return -1L
                    }
                    remainingInFrame = len
                }
                val want = minOf(byteCount, remainingInFrame.toLong())
                if (corruptOnRead) {
                    corruptOnRead = false
                    throw CryptoIntegrityException("Simulated ciphertext chunk corruption")
                }
                val read = source.readAtMostTo(readBuf, want)
                if (read <= 0L) throw CryptoIntegrityException("Unexpected EOF inside frame")
                val n = read.toInt()
                val buf = ByteArray(n)
                readBuf.readAtMostTo(buf, 0, n)
                val plain = xor(buf, keystream)
                sink.write(plain)
                remainingInFrame -= n
                return read
            }

            override fun close() {
                // Do not close underlying source.
            }
        }.buffered()
    }

    private fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    private fun xor(data: ByteArray, key: ByteArray): ByteArray =
        ByteArray(data.size) { i -> (data[i].toInt() xor key[i % key.size].toInt()).toByte() }
}
