package com.iplay.androidtvaudio

import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * AES-128 CBC decryption for the AirPlay video stream.
 *
 * AirPlay negotiates a 16-byte key and 16-byte IV in the RTSP ANNOUNCE SDP
 * body (fields "a=aeskey:" and "a=aesiv:", both base64-encoded).
 * Each RTP payload is encrypted with AES-128 in CBC mode with PKCS#5 padding.
 *
 * Pure Java/Kotlin — uses only javax.crypto (available on both JVM and Android).
 * No Android SDK dependency. Fully testable on the JVM.
 */
object AesDecryptor {

    private const val CIPHER_ALGO     = "AES/CBC/PKCS5Padding"
    const val         KEY_SIZE_BYTES  = 16   // AES-128 = 16 bytes
    const val         IV_SIZE_BYTES   = 16

    // ── Core decryption ───────────────────────────────────────────────────────

    /**
     * Decrypts [ciphertext] with the given AES-128 CBC [key] and [iv].
     *
     * @throws IllegalArgumentException if key or IV length is incorrect
     * @throws javax.crypto.BadPaddingException if the data cannot be decrypted
     *         (e.g., wrong key — indicates a protocol negotiation error)
     */
    fun decrypt(ciphertext: ByteArray, key: ByteArray, iv: ByteArray): ByteArray {
        require(key.size == KEY_SIZE_BYTES) {
            "AES key must be $KEY_SIZE_BYTES bytes, got ${key.size}"
        }
        require(iv.size == IV_SIZE_BYTES) {
            "AES IV must be $IV_SIZE_BYTES bytes, got ${iv.size}"
        }
        val secretKey = SecretKeySpec(key, "AES")
        val ivSpec    = IvParameterSpec(iv)
        val cipher    = Cipher.getInstance(CIPHER_ALGO)
        cipher.init(Cipher.DECRYPT_MODE, secretKey, ivSpec)
        return cipher.doFinal(ciphertext)
    }

    /**
     * Encrypts [plaintext] with the given AES-128 CBC [key] and [iv].
     * Used only in tests to produce known ciphertext for round-trip verification.
     */
    fun encrypt(plaintext: ByteArray, key: ByteArray, iv: ByteArray): ByteArray {
        require(key.size == KEY_SIZE_BYTES) {
            "AES key must be $KEY_SIZE_BYTES bytes, got ${key.size}"
        }
        require(iv.size == IV_SIZE_BYTES) {
            "AES IV must be $IV_SIZE_BYTES bytes, got ${iv.size}"
        }
        val secretKey = SecretKeySpec(key, "AES")
        val ivSpec    = IvParameterSpec(iv)
        val cipher    = Cipher.getInstance(CIPHER_ALGO)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, ivSpec)
        return cipher.doFinal(plaintext)
    }

    // ── Null-safe convenience ─────────────────────────────────────────────────

    /**
     * Decrypts [data] if both [key] and [iv] are non-null; otherwise returns
     * [data] unchanged. Used in the RTP receive loop when the session may or
     * may not have AES parameters.
     *
     * Decryption errors are swallowed (the packet is silently skipped) to
     * avoid crashing the stream on occasional corrupted packets.
     */
    fun decryptIfNeeded(data: ByteArray, key: ByteArray?, iv: ByteArray?): ByteArray {
        if (key == null || iv == null) return data
        return try {
            decrypt(data, key, iv)
        } catch (_: Exception) {
            // Malformed packet — return raw bytes rather than crashing
            data
        }
    }

    // ── Validation ────────────────────────────────────────────────────────────

    /**
     * Returns true only if both [key] and [iv] have the correct length for
     * AES-128 (16 bytes each). Fails fast before any decryption attempt.
     */
    fun isValidKeyPair(key: ByteArray?, iv: ByteArray?): Boolean =
        key != null && iv != null &&
        key.size == KEY_SIZE_BYTES &&
        iv.size  == IV_SIZE_BYTES
}
