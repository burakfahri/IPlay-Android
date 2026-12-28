package com.iplay.androidtvaudio

import org.junit.Assert.assertArrayEquals
import org.junit.Test
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random

class AesCtrCipherTest {
    @Test
    fun `packets of any size decrypt as one continuous AES-CTR stream`() {
        val random = Random(1)
        val key = random.nextBytes(16)
        // Ends in ff bytes so the counter carries over several bytes.
        val iv = random.nextBytes(12) + byteArrayOf(-1, -1, -1, -2)
        val sizes = listOf(1, 15, 16, 17, 4095, 4096, 4097, 3, 70_000, 0, 12_345)
        val plain = random.nextBytes(sizes.sum())
        val encrypted = Cipher.getInstance("AES/CTR/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
            doFinal(plain)
        }

        val cipher = MirroringVideoReceiver.AesCtrCipher(key, iv)
        var offset = 0
        for (size in sizes) {
            val packet = encrypted.copyOfRange(offset, offset + size)
            cipher.decryptInPlace(packet)
            assertArrayEquals(plain.copyOfRange(offset, offset + size), packet)
            offset += size
        }
    }
}
