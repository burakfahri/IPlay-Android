package com.iplay.androidtvaudio

import org.bouncycastle.crypto.agreement.srp.SRP6Server
import org.bouncycastle.crypto.agreement.srp.SRP6StandardGroups
import org.bouncycastle.crypto.agreement.srp.SRP6VerifierGenerator
import org.bouncycastle.crypto.digests.SHA512Digest
import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * SRP-6a server for HAP Pair-Setup.
 *
 * Protocol (RFC 5054 §2.6, HAP spec §5.6.6.1):
 *   M1 → client sends state=1, method=0
 *   M2 ← server sends state=2, salt, serverPublicKey (B)
 *   M3 → client sends state=3, clientPublicKey (A), proof (M1)
 *   M4 ← server sends state=4, proof (M2)
 *
 * Parameters:
 *   Group : RFC 5054 3072-bit prime (SRP6StandardGroups.rfc5054_3072)
 *   Hash  : SHA-512
 *   I     : "Pair-Setup"
 *   P     : pin (default "3939")
 */
class SrpServer(private val pin: String = "3939") {

    companion object {
        private const val USERNAME = "Pair-Setup"
        private val GROUP = SRP6StandardGroups.rfc5054_3072
        private val N: BigInteger = GROUP.n
    }

    private val random      = SecureRandom()
    private val srpServer   = SRP6Server()

    private var salt: ByteArray? = null
    private var serverB: ByteArray? = null        // B sent to client — must reuse in verifyProof
    private var sessionKeyK: ByteArray? = null   // K = SHA-512(S)

    /**
     * Step 1: generate salt + server credential B.
     * Returns Pair(salt, B_bytes).
     */
    fun generateChallenge(): Pair<ByteArray, ByteArray> {
        // 16-byte random salt
        salt = ByteArray(16).also { random.nextBytes(it) }

        // Compute verifier v = g^x mod N
        val verGen = SRP6VerifierGenerator()
        verGen.init(GROUP, SHA512Digest())
        val verifier: BigInteger = verGen.generateVerifier(
            salt,
            USERNAME.toByteArray(Charsets.UTF_8),
            pin.toByteArray(Charsets.UTF_8)
        )

        // Init SRP6Server with the verifier
        srpServer.init(GROUP, verifier, SHA512Digest(), random)

        // Generate server public credential B — store it for reuse in verifyProof
        val B: BigInteger = srpServer.generateServerCredentials()
        serverB = padBigInt(B)
        return Pair(salt!!, serverB!!)
    }

    /**
     * Step 2: verify the client's A and proof M1.
     * Returns server proof M2 (64 bytes) on success, or null if authentication fails.
     */
    fun verifyProof(aBytes: ByteArray, m1Bytes: ByteArray): ByteArray? {
        return try {
            val A = BigInteger(1, aBytes)

            // Calculate shared secret S
            val S: BigInteger = srpServer.calculateSecret(A)

            // K = SHA-512(pad(S))
            sessionKeyK = sha512(padBigInt(S))

            // Expected M1 = SHA-512(H(N) XOR H(g) | H(I) | salt | pad(A) | pad(B) | K)
            val HN  = sha512(padBigInt(N))
            val Hg  = sha512(padBigInt(GROUP.g))
            val HI  = sha512(USERNAME.toByteArray(Charsets.UTF_8))
            val HNxorHg = ByteArray(HN.size) { i -> (HN[i].toInt() xor Hg[i % Hg.size].toInt()).toByte() }
            val B   = serverB!!  // Reuse the B sent to client — do NOT call generateServerCredentials() again

            val expectedM1 = sha512(
                HNxorHg, HI, salt!!,
                padBigInt(A), B, sessionKeyK!!
            )

            if (!expectedM1.contentEquals(m1Bytes)) return null

            // M2 = SHA-512(pad(A) | M1 | K)
            val m2 = sha512(padBigInt(A), m1Bytes, sessionKeyK!!)
            m2
        } catch (e: Exception) {
            android.util.Log.e("SrpServer", "verifyProof failed: ${e.message}")
            null
        }
    }

    /** Returns the 64-byte session key (available after verifyProof succeeds). */
    fun getSessionKey(): ByteArray? = sessionKeyK

    // ── Helpers ───────────────────────────────────────────────────────────────

    /**
     * Pads a BigInteger to the byte-length of N (384 bytes for 3072-bit group).
     * Strips the leading sign byte if present.
     */
    private fun padBigInt(n: BigInteger): ByteArray {
        val targetLen = (N.bitLength() + 7) / 8   // 384
        val bytes = n.toByteArray()
        return when {
            bytes.size > targetLen -> bytes.copyOfRange(bytes.size - targetLen, bytes.size)
            bytes.size < targetLen -> ByteArray(targetLen - bytes.size) + bytes
            else -> bytes
        }
    }

    private fun sha512(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-512")
        for (p in parts) md.update(p)
        return md.digest()
    }
}
