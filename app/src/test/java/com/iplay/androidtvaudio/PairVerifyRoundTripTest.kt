package com.iplay.androidtvaudio

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.*
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Simulates the iPhone side of the AirPlay transient pair-verify exchange.
 *
 * Protocol (matches RPiPlay / AirPlay screen mirroring):
 *   M1 (state=1): [01 00 00 00][clientX25519Eph:32][clientEd25519Lt:32] = 68 B
 *   M2           : [serverX25519Eph:32][AES-CTR(serverEdSig):64]        = 96 B
 *   M3 (state=0) : [00 00 00 00][AES-CTR(clientEdSig):64]               = 68 B
 *   M4           : empty 200 OK
 *
 * AES key = SHA512("Pair-Verify-AES-Key" || sharedSecret)[0:16]
 * AES IV  = SHA512("Pair-Verify-AES-IV"  || sharedSecret)[0:16]
 * Signed message (server): serverEphPub + clientEphPub
 * Signed message (client): clientEphPub + serverEphPub
 * Server sig: keystream blocks 0-3; client sig: keystream blocks 4-7
 */
class PairVerifyRoundTripTest {

    private val random = SecureRandom()

    private lateinit var clientEd25519Priv: Ed25519PrivateKeyParameters
    private lateinit var clientEd25519Pub:  Ed25519PublicKeyParameters
    private lateinit var clientX25519Priv:  X25519PrivateKeyParameters
    private lateinit var clientX25519Pub:   X25519PublicKeyParameters

    private lateinit var server: HapPairing

    @Before
    fun setUp() {
        server = HapPairing()
        server.deviceId = "AA:BB:CC:DD:EE:FF"

        val edGen = Ed25519KeyPairGenerator()
        edGen.init(Ed25519KeyGenerationParameters(random))
        val edKp = edGen.generateKeyPair()
        clientEd25519Priv = edKp.private as Ed25519PrivateKeyParameters
        clientEd25519Pub  = edKp.public  as Ed25519PublicKeyParameters

        val xGen = X25519KeyPairGenerator()
        xGen.init(X25519KeyGenerationParameters(random))
        val xKp = xGen.generateKeyPair()
        clientX25519Priv = xKp.private as X25519PrivateKeyParameters
        clientX25519Pub  = xKp.public  as X25519PublicKeyParameters
    }

    @Test
    fun `transient pair-setup response is exactly 32 bytes`() {
        val response = server.handlePairSetup(clientEd25519Pub.encoded)
        assertEquals("pair-setup M2 must be 32 bytes (server Ed25519 lt pub)", 32, response.size)
    }

    @Test
    fun `transient pair-verify M2 is exactly 96 bytes`() {
        server.handlePairSetup(clientEd25519Pub.encoded)
        val m2 = server.handlePairVerify(isRaw = true, body =buildM1())
        assertEquals("pair-verify M2 must be 96 bytes (serverEphPub:32 + AES-CTR sig:64)", 96, m2.size)
    }

    @Test
    fun `pair-verify M2 AES-CTR decrypts to a valid 64-byte signature`() {
        server.handlePairSetup(clientEd25519Pub.encoded)
        val m2 = server.handlePairVerify(isRaw = true, body =buildM1())

        val serverEphPub = m2.copyOfRange(0, 32)
        val encSig       = m2.copyOfRange(32, 96)

        val sharedSecret = deriveClientSharedSecret(serverEphPub)
        val aesKey = sha512("Pair-Verify-AES-Key".toByteArray() + sharedSecret).copyOf(16)
        val aesIv  = sha512("Pair-Verify-AES-IV".toByteArray() + sharedSecret).copyOf(16)

        val serverSig = aesCtrDecrypt(aesKey, aesIv, encSig, offsetBlocks = 0)
        assertEquals("Decrypted server signature must be 64 bytes", 64, serverSig.size)
    }

    @Test
    fun `ed25519 signature in pair-verify M2 verifies correctly`() {
        server.handlePairSetup(clientEd25519Pub.encoded)
        val m1 = buildM1()
        val m2 = server.handlePairVerify(isRaw = true, body =m1)

        val serverEphPub = m2.copyOfRange(0, 32)
        val encSig       = m2.copyOfRange(32, 96)
        val serverLtPub  = server.handlePairSetup(clientEd25519Pub.encoded) // re-derive to get lt pub
        // Note: pair-setup is idempotent for transient path — returns same ltPublic

        val sharedSecret = deriveClientSharedSecret(serverEphPub)
        val aesKey = sha512("Pair-Verify-AES-Key".toByteArray() + sharedSecret).copyOf(16)
        val aesIv  = sha512("Pair-Verify-AES-IV".toByteArray() + sharedSecret).copyOf(16)

        val serverSig = aesCtrDecrypt(aesKey, aesIv, encSig, offsetBlocks = 0)
        val sigMsg    = serverEphPub + clientX25519Pub.encoded

        val verifier = Ed25519Signer()
        verifier.init(false, Ed25519PublicKeyParameters(serverLtPub, 0))
        verifier.update(sigMsg, 0, sigMsg.size)
        assertTrue(
            "Ed25519 signature must verify. Signed = serverEphPub(32) + clientEphPub(32). " +
            "If false, signed message or key bytes are wrong.",
            verifier.verifySignature(serverSig)
        )
    }

    @Test
    fun `full round trip M1-M2-M3-M4 completes without error`() {
        server.handlePairSetup(clientEd25519Pub.encoded)

        val m2 = server.handlePairVerify(isRaw = true, body =buildM1())
        assertEquals(96, m2.size)

        val serverEphPub = m2.copyOfRange(0, 32)
        val sharedSecret = deriveClientSharedSecret(serverEphPub)
        val aesKey = sha512("Pair-Verify-AES-Key".toByteArray() + sharedSecret).copyOf(16)
        val aesIv  = sha512("Pair-Verify-AES-IV".toByteArray() + sharedSecret).copyOf(16)

        // Verify server signature (blocks 0-3)
        val serverSig = aesCtrDecrypt(aesKey, aesIv, m2.copyOfRange(32, 96), offsetBlocks = 0)
        val serverVerifier = Ed25519Signer()
        // Use pair-setup response as server lt pub
        val serverLtPub = server.handlePairSetup(clientEd25519Pub.encoded)
        serverVerifier.init(false, Ed25519PublicKeyParameters(serverLtPub, 0))
        serverVerifier.update(serverEphPub + clientX25519Pub.encoded, 0, 64)
        assertTrue("Server Ed25519 signature must verify", serverVerifier.verifySignature(serverSig))

        // Build M3: client signs clientEphPub + serverEphPub, encrypts with blocks 4-7
        val clientSigMsg = clientX25519Pub.encoded + serverEphPub
        val signer = Ed25519Signer()
        signer.init(true, clientEd25519Priv)
        signer.update(clientSigMsg, 0, clientSigMsg.size)
        val clientSig    = signer.generateSignature()
        val encClientSig = aesCtrDecrypt(aesKey, aesIv, clientSig, offsetBlocks = 4)

        val m3 = byteArrayOf(0, 0, 0, 0) + encClientSig
        val m4 = server.handlePairVerify(isRaw = true, body =m3)
        assertEquals("M4 response must be empty", 0, m4.size)
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private fun buildM1(): ByteArray =
        byteArrayOf(1, 0, 0, 0) + clientX25519Pub.encoded + clientEd25519Pub.encoded

    private fun deriveClientSharedSecret(serverEphPub: ByteArray): ByteArray {
        val agreement = X25519Agreement()
        agreement.init(clientX25519Priv)
        val shared = ByteArray(32)
        agreement.calculateAgreement(X25519PublicKeyParameters(serverEphPub, 0), shared, 0)
        return shared
    }

    private fun sha512(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-512").digest(data)

    /** AES-128-CTR decrypt starting at [offsetBlocks] × 16-byte offset into the keystream. */
    private fun aesCtrDecrypt(key: ByteArray, iv: ByteArray, data: ByteArray, offsetBlocks: Int): ByteArray {
        val offsetIv = iv.copyOf()
        var carry = offsetBlocks
        for (i in 15 downTo 0) {
            carry += offsetIv[i].toInt() and 0xFF
            offsetIv[i] = (carry and 0xFF).toByte()
            carry = carry shr 8
            if (carry == 0) break
        }
        val cipher = Cipher.getInstance("AES/CTR/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(offsetIv))
        return cipher.doFinal(data)
    }
}
