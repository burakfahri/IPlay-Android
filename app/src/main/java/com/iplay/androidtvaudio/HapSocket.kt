package com.iplay.androidtvaudio

import android.util.Log
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * HAP encrypted session socket — wraps a plain TCP socket pair with
 * ChaCha20-Poly1305 encryption after a successful pair-verify handshake.
 *
 * Wire frame format (HAP spec §6.5.2):
 *   [length: 2 bytes LE] [ciphertext + 16-byte Poly1305 tag]
 *
 * The 2-byte length is used as AAD (authenticated but not encrypted).
 * Max plaintext block size per frame: 1024 bytes.
 *
 * Nonce: 12 bytes — 4 zero bytes followed by the 8-byte little-endian
 * message counter (starts at 0 for both send and receive directions).
 *
 * @param outKey  HKDF("Control-Salt", "Control-Read-Encryption-Key")  — accessory → controller
 * @param inKey   HKDF("Control-Salt", "Control-Write-Encryption-Key") — controller → accessory
 * @param rawIn   The raw socket InputStream
 * @param rawOut  The raw socket OutputStream
 */
class HapSocket(
    private val outKey: ByteArray,
    private val inKey:  ByteArray,
    private val rawIn:  InputStream,
    private val rawOut: OutputStream
) {
    private val TAG = "HapSocket"

    private var sendCount = 0L
    private var recvCount = 0L

    // ── Public send / receive ─────────────────────────────────────────────────

    /**
     * Encrypts [data] into one or more HAP frames and writes them to the socket.
     * Blocks larger than 1024 bytes are split into multiple frames.
     */
    fun write(data: ByteArray) {
        var offset = 0
        while (offset < data.size) {
            val end   = minOf(offset + MAX_BLOCK, data.size)
            val block = data.copyOfRange(offset, end)
            writeFrame(block)
            offset = end
        }
        rawOut.flush()
    }

    /**
     * Reads and decrypts one HAP frame from the socket, returning the plaintext.
     * Throws [EOFException] if the connection is closed cleanly, or
     * [javax.crypto.AEADBadTagException] if the Poly1305 tag fails.
     */
    fun readFrame(): ByteArray {
        val lenBytes = readExactly(2)
        val length   = (lenBytes[0].toInt() and 0xFF) or ((lenBytes[1].toInt() and 0xFF) shl 8)
        val enc      = readExactly(length + 16)   // ciphertext + 16-byte tag

        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(inKey, "ChaCha20"),
            IvParameterSpec(makeNonce(recvCount++))
        )
        cipher.updateAAD(lenBytes)
        return cipher.doFinal(enc)
    }

    /**
     * Provides a plain [InputStream] view that transparently decrypts HAP frames.
     * Suitable as a drop-in replacement for the socket InputStream in
     * [AirPlayControlServer.readRequest].
     */
    val inputStream: InputStream = object : InputStream() {
        private var buf: ByteArray = ByteArray(0)
        private var pos = 0

        override fun read(): Int {
            if (pos >= buf.size) refill()
            if (buf.isEmpty()) return -1
            return buf[pos++].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            if (pos >= buf.size) refill()
            if (buf.isEmpty()) return -1
            val n = minOf(len, buf.size - pos)
            buf.copyInto(b, off, pos, pos + n)
            pos += n
            return n
        }

        private fun refill() {
            buf = try { readFrame() } catch (e: EOFException) { ByteArray(0) }
            pos = 0
        }
    }

    /**
     * Provides a plain [OutputStream] view that transparently encrypts into HAP frames.
     * Suitable as a drop-in replacement for the socket OutputStream.
     */
    val outputStream: OutputStream = object : OutputStream() {
        override fun write(b: Int)                             = write(byteArrayOf(b.toByte()))
        override fun write(b: ByteArray)                       = write(b, 0, b.size)
        override fun write(b: ByteArray, off: Int, len: Int)   = this@HapSocket.write(b.copyOfRange(off, off + len))
        override fun flush()                                    = rawOut.flush()
    }

    // ── Internals ─────────────────────────────────────────────────────────────

    private fun writeFrame(block: ByteArray) {
        val length    = block.size
        val lenBytes  = byteArrayOf(
            (length       and 0xFF).toByte(),
            ((length shr 8) and 0xFF).toByte()
        )
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(outKey, "ChaCha20"),
            IvParameterSpec(makeNonce(sendCount++))
        )
        cipher.updateAAD(lenBytes)
        val encWithTag = cipher.doFinal(block)   // ciphertext + 16-byte tag
        rawOut.write(lenBytes)
        rawOut.write(encWithTag)
    }

    /** 12-byte nonce: 4 zero bytes + 8-byte little-endian counter. */
    private fun makeNonce(count: Long): ByteArray {
        val nonce = ByteArray(12)
        for (i in 0..7) nonce[4 + i] = ((count ushr (8 * i)) and 0xFF).toByte()
        return nonce
    }

    private fun readExactly(n: Int): ByteArray {
        val buf  = ByteArray(n)
        var read = 0
        while (read < n) {
            val b = rawIn.read(buf, read, n - read)
            if (b == -1) throw EOFException("HAP socket: expected $n bytes, got $read")
            read += b
        }
        return buf
    }

    companion object {
        private const val MAX_BLOCK = 1024
    }
}
