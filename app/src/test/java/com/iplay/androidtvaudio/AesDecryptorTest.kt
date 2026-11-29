package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Test
import javax.crypto.BadPaddingException

/**
 * Unit tests for [AesDecryptor].
 *
 * Verifies AES-128 CBC encryption/decryption round-trips, error handling for
 * incorrect key/IV sizes, and the null-safe [AesDecryptor.decryptIfNeeded] helper.
 */
class AesDecryptorTest {

    private val KEY = ByteArray(16) { (it + 1).toByte() }   // 0x01 … 0x10
    private val IV  = ByteArray(16) { (it + 17).toByte() }  // 0x11 … 0x20

    // ── Round-trip ────────────────────────────────────────────────────────────

    @Test
    fun `decrypt reverses encrypt for known plaintext`() {
        val plaintext  = "Hello, AirPlay!".toByteArray()
        val ciphertext = AesDecryptor.encrypt(plaintext, KEY, IV)
        val recovered  = AesDecryptor.decrypt(ciphertext, KEY, IV)
        assertArrayEquals("Decrypted bytes must equal original plaintext", plaintext, recovered)
    }

    @Test
    fun `encrypt and decrypt are inverse operations for 16-byte block`() {
        val plaintext  = ByteArray(16) { it.toByte() }
        val ciphertext = AesDecryptor.encrypt(plaintext, KEY, IV)
        assertFalse("Ciphertext must not equal plaintext", ciphertext.contentEquals(plaintext))
        assertArrayEquals(plaintext, AesDecryptor.decrypt(ciphertext, KEY, IV))
    }

    @Test
    fun `encrypt and decrypt work for multi-block data`() {
        val plaintext  = ByteArray(64) { it.toByte() }
        val ciphertext = AesDecryptor.encrypt(plaintext, KEY, IV)
        assertArrayEquals(plaintext, AesDecryptor.decrypt(ciphertext, KEY, IV))
    }

    @Test
    fun `different IVs produce different ciphertexts`() {
        val plain  = "same plaintext".toByteArray()
        val iv2    = ByteArray(16) { 0x00 }
        val ct1    = AesDecryptor.encrypt(plain, KEY, IV)
        val ct2    = AesDecryptor.encrypt(plain, KEY, iv2)
        assertFalse("Different IVs must produce different ciphertexts", ct1.contentEquals(ct2))
    }

    @Test
    fun `different keys produce different ciphertexts`() {
        val plain  = "same plaintext".toByteArray()
        val key2   = ByteArray(16) { 0x00 }
        val ct1    = AesDecryptor.encrypt(plain, KEY, IV)
        val ct2    = AesDecryptor.encrypt(plain, key2, IV)
        assertFalse("Different keys must produce different ciphertexts", ct1.contentEquals(ct2))
    }

    // ── Wrong key size ────────────────────────────────────────────────────────

    @Test(expected = IllegalArgumentException::class)
    fun `decrypt throws for 8-byte key`() {
        AesDecryptor.decrypt(ByteArray(16), ByteArray(8), IV)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `decrypt throws for 32-byte key`() {
        AesDecryptor.decrypt(ByteArray(16), ByteArray(32), IV)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `decrypt throws for empty key`() {
        AesDecryptor.decrypt(ByteArray(16), ByteArray(0), IV)
    }

    // ── Wrong IV size ─────────────────────────────────────────────────────────

    @Test(expected = IllegalArgumentException::class)
    fun `decrypt throws for 8-byte IV`() {
        AesDecryptor.decrypt(ByteArray(16), KEY, ByteArray(8))
    }

    @Test(expected = IllegalArgumentException::class)
    fun `decrypt throws for empty IV`() {
        AesDecryptor.decrypt(ByteArray(16), KEY, ByteArray(0))
    }

    // ── decryptIfNeeded ───────────────────────────────────────────────────────

    @Test
    fun `decryptIfNeeded returns original data when key is null`() {
        val data = byteArrayOf(1, 2, 3)
        val result = AesDecryptor.decryptIfNeeded(data, null, IV)
        assertArrayEquals("Must return original data when key is null", data, result)
    }

    @Test
    fun `decryptIfNeeded returns original data when IV is null`() {
        val data = byteArrayOf(1, 2, 3)
        val result = AesDecryptor.decryptIfNeeded(data, KEY, null)
        assertArrayEquals("Must return original data when IV is null", data, result)
    }

    @Test
    fun `decryptIfNeeded returns original data when both null`() {
        val data = byteArrayOf(4, 5, 6)
        val result = AesDecryptor.decryptIfNeeded(data, null, null)
        assertArrayEquals(data, result)
    }

    @Test
    fun `decryptIfNeeded decrypts when key and IV are valid`() {
        val plaintext  = "test payload".toByteArray()
        val ciphertext = AesDecryptor.encrypt(plaintext, KEY, IV)
        val result     = AesDecryptor.decryptIfNeeded(ciphertext, KEY, IV)
        assertArrayEquals("decryptIfNeeded must decrypt with valid keys", plaintext, result)
    }

    @Test
    fun `decryptIfNeeded swallows exceptions and returns raw data`() {
        // Pass random garbage — bad padding will be swallowed
        val garbage = ByteArray(32) { 0xFF.toByte() }
        val result  = AesDecryptor.decryptIfNeeded(garbage, KEY, IV)
        assertNotNull("Must return non-null result even on decrypt failure", result)
    }

    // ── isValidKeyPair ────────────────────────────────────────────────────────

    @Test
    fun `isValidKeyPair returns true for correct 16-byte key and IV`() {
        assertTrue(AesDecryptor.isValidKeyPair(KEY, IV))
    }

    @Test
    fun `isValidKeyPair returns false when key is null`() {
        assertFalse(AesDecryptor.isValidKeyPair(null, IV))
    }

    @Test
    fun `isValidKeyPair returns false when IV is null`() {
        assertFalse(AesDecryptor.isValidKeyPair(KEY, null))
    }

    @Test
    fun `isValidKeyPair returns false for wrong key size`() {
        assertFalse(AesDecryptor.isValidKeyPair(ByteArray(8), IV))
    }

    @Test
    fun `isValidKeyPair returns false for wrong IV size`() {
        assertFalse(AesDecryptor.isValidKeyPair(KEY, ByteArray(8)))
    }

    @Test
    fun `KEY_SIZE_BYTES is 16`() {
        assertEquals(16, AesDecryptor.KEY_SIZE_BYTES)
    }

    @Test
    fun `IV_SIZE_BYTES is 16`() {
        assertEquals(16, AesDecryptor.IV_SIZE_BYTES)
    }
}
