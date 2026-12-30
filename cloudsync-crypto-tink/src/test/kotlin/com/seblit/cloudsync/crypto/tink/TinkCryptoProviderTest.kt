package com.seblit.cloudsync.crypto.tink

import com.seblit.cloudsync.core.CryptoIntegrityException
import kotlinx.io.Buffer
import kotlinx.io.readByteArray
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TinkCryptoProviderTest {

    private val crypto = TinkCryptoProvider(segmentSizeBytes = 1024)

    @Test
    fun keyPairValidationDetectsTampering() {
        val enc = crypto.generateEncryptionKeyPair()
        val sig = crypto.generateSigningKeyPair()
        assertTrue(crypto.isValidKeyPair(enc, forSigning = false))
        assertTrue(crypto.isValidKeyPair(sig, forSigning = true))

        val badEnc = enc.copy(publicKey = enc.publicKey.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() })
        val badSig = sig.copy(publicKey = sig.publicKey.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() })
        assertFalse(crypto.isValidKeyPair(badEnc, forSigning = false))
        assertFalse(crypto.isValidKeyPair(badSig, forSigning = true))
    }

    @Test
    fun keyWrapAndUnwrapRoundTrip() {
        val alice = crypto.generateEncryptionKeyPair()
        val key = crypto.generateSymmetricKey()
        val aad = "UPDATE|1|alice".encodeToByteArray()

        val wrapped = crypto.wrapKey(key, alice.publicKey, aad)
        val unwrapped = crypto.unwrapKey(wrapped, alice.privateKey, alice.publicKey, aad)
        assertContentEquals(key, unwrapped)
    }

    @Test
    fun invalidUnwrapThrowsCryptoIntegrityException() {
        val alice = crypto.generateEncryptionKeyPair()
        val bob = crypto.generateEncryptionKeyPair()
        val key = crypto.generateSymmetricKey()
        val aad = "UPDATE|1|alice".encodeToByteArray()
        val wrapped = crypto.wrapKey(key, alice.publicKey, aad)

        assertFailsWith<CryptoIntegrityException> {
            crypto.unwrapKey(wrapped, bob.privateKey, bob.publicKey, aad)
        }
        assertFailsWith<CryptoIntegrityException> {
            crypto.unwrapKey(byteArrayOf(1, 2, 3), alice.privateKey, alice.publicKey, aad)
        }
    }

    @Test
    fun streamingAeadStopsExactlyBeforeTrailingSignature() {
        val payload = Random(42).nextBytes(200 * 1024) // > 190 segments
        val trailer = "SIGNATURE-BYTES".encodeToByteArray()
        val key = crypto.generateSymmetricKey()
        val aad = "UPDATE|7|sender".encodeToByteArray()

        val wire = Buffer()
        val signer = crypto.createSigner(crypto.generateSigningKeyPair().privateKey)
        val encSink = crypto.wrapEncryptingSink(wire, key, aad)
        encSink.write(payload)
        encSink.close() // Must NOT close `wire`
        signer.update(payload)
        wire.write(trailer)

        val decSource = crypto.wrapDecryptingSource(wire, key, aad)
        val readPayload = decSource.readByteArray()
        decSource.close() // Must NOT close `wire`

        val readTrailer = wire.readByteArray()
        assertContentEquals(payload, readPayload)
        assertContentEquals(trailer, readTrailer)
    }

    @Test
    fun corruptedCiphertextChunkThrowsCryptoIntegrityException() {
        val payload = Random(13).nextBytes(8 * 1024)
        val key = crypto.generateSymmetricKey()
        val aad = "UPDATE|1|sender".encodeToByteArray()

        val wire = Buffer()
        val encSink = crypto.wrapEncryptingSink(wire, key, aad)
        encSink.write(payload)
        encSink.close()

        val bytes = wire.readByteArray()
        // Flip a byte inside the encrypted payload segment.
        bytes[bytes.size / 2] = (bytes[bytes.size / 2].toInt() xor 0x01).toByte()

        val decSource = crypto.wrapDecryptingSource(Buffer().apply { write(bytes) }, key, aad)
        assertFailsWith<CryptoIntegrityException> {
            decSource.readByteArray()
        }
    }

    @Test
    fun oversizedFrameLengthThrowsCryptoIntegrityException() {
        val key = crypto.generateSymmetricKey()
        val aad = "UPDATE|1|sender".encodeToByteArray()

        val malicious = Buffer().apply {
            // Frame length of 100 MB (far exceeding exact segment bound).
            writeInt(100 * 1024 * 1024)
            writeByte(0)
        }
        val decSource = crypto.wrapDecryptingSource(malicious, key, aad)
        assertFailsWith<CryptoIntegrityException> {
            decSource.readByteArray()
        }
    }

    @Test
    fun streamingSignAndVerify() {
        val kp = crypto.generateSigningKeyPair()
        val data = Random(7).nextBytes(128 * 1024)

        val signer = crypto.createSigner(kp.privateKey)
        signer.update(data, 0, 50_000)
        signer.update(data, 50_000, data.size - 50_000)
        val signature = signer.sign()

        val verifier = crypto.createVerifier(kp.publicKey)
        verifier.update(data)
        assertTrue(verifier.verify(signature))

        val badVerifier = crypto.createVerifier(kp.publicKey)
        val tampered = data.copyOf().also { it[100] = (it[100].toInt() xor 1).toByte() }
        badVerifier.update(tampered)
        assertFalse(badVerifier.verify(signature))
    }
}
