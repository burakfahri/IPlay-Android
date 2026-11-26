package com.example.firetvaudio

import android.media.MediaCodec
import android.util.Log
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.thread

/**
 * Receives AirPlay Screen Mirroring (Stream Type 110) H.264 video over TCP
 * (default port 7100), decrypts AES-128-CTR payloads if configured, parses
 * avcC / AVCC NAL units, and feeds them to [VideoDecoder].
 */
class MirroringVideoReceiver {

    private val TAG = "MirroringVideoReceiver"

    @Volatile
    var isRunning: Boolean = false
        private set

    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var activeClientSocket: Socket? = null
    @Volatile private var currentSession: RtspSessionState? = null

    fun updateSession(session: RtspSessionState) {
        currentSession = session
    }

    fun start(session: RtspSessionState, decoder: VideoDecoder) {
        currentSession = session
        if (isRunning && serverSocket != null && serverSocket?.isClosed == false) {
            Log.i(TAG, "Mirroring video receiver already listening on TCP port ${session.serverVideoPort}; session updated")
            return
        }
        stop()
        currentSession = session
        isRunning = true

        thread(name = "MirroringVideoReceiver", isDaemon = true) {
            acceptLoop(session, decoder)
        }
        Log.i(TAG, "Mirroring video receiver started on TCP port ${session.serverVideoPort}")
    }

    fun stop() {
        isRunning = false
        try { activeClientSocket?.close() } catch (_: Exception) {}
        activeClientSocket = null
        try { serverSocket?.close() } catch (_: Exception) {}
        serverSocket = null
        Log.d(TAG, "Mirroring video receiver stopped")
    }

    // ── Accept & Stream Loop ──────────────────────────────────────────────────

    private fun acceptLoop(session: RtspSessionState, decoder: VideoDecoder) {
        try {
            val server = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(session.serverVideoPort))
            }
            serverSocket = server

            while (isRunning) {
                try {
                    val client = server.accept()
                    activeClientSocket = client
                    val msg = "Mirroring client connected from ${client.inetAddress?.hostAddress}"
                    Log.i(TAG, msg)
                    AirPlayDebugLog.log(TAG, msg)
                    handleClient(client, session, decoder)
                } catch (e: SocketException) {
                    if (isRunning) Log.e(TAG, "Accept socket error: ${e.message}")
                    break
                }
            }
        } catch (e: Exception) {
            if (isRunning) Log.e(TAG, "Mirroring accept loop error: ${e.message}")
        } finally {
            isRunning = false
        }
    }

    private fun handleClient(
        client: Socket,
        session: RtspSessionState,
        decoder: VideoDecoder
    ) {
        var streamCipher: AesCtrCipher? = null
        var cipherInitialized = false
        var basePtsUs = -1L
        var lastPtsUs = 0L
        var cachedSpsPps: ByteArray? = null
        var videoPktCount = 0

        try {
            val input = client.getInputStream()

            // First 8 bytes may be streamConnectionID (LE or BE) or the start of the 128-byte header
            val first8 = readExactly(input, 8) ?: return
            val first8Hex = first8.joinToString("") { "%02x".format(it) }
            val initialSession = currentSession ?: session
            val matchedScid = matchesStreamConnectionId(first8, initialSession.streamConnectionID)
            AirPlayDebugLog.log(TAG, "TCP 7100 first8=$first8Hex scid=${initialSession.streamConnectionID} matched=$matchedScid")
            var header: ByteArray? = if (matchedScid) {
                Log.i(TAG, "Consumed 8-byte streamConnectionID preamble")
                readExactly(input, HEADER_SIZE)
            } else {
                val rest120 = readExactly(input, HEADER_SIZE - 8) ?: return
                first8 + rest120
            }

            while (isRunning && header != null) {
                val activeSession = currentSession ?: session
                val payloadSize = readIntLE(header, 0)
                val payloadType = header[4].toInt() and 0xFF
                val rawTimestamp = readLongLE(header, 8)

                if (payloadSize < 0 || payloadSize > MAX_PAYLOAD_BYTES) {
                    Log.w(TAG, "Invalid mirroring payloadSize=$payloadSize; closing stream")
                    AirPlayDebugLog.log(TAG, "Invalid payloadSize=$payloadSize type=$payloadType; closing")
                    break
                }

                val payload = if (payloadSize > 0) {
                    readExactly(input, payloadSize) ?: break
                } else {
                    ByteArray(0)
                }

                when (payloadType) {
                    PAYLOAD_TYPE_CONFIG -> {
                        if (payload.isNotEmpty()) {
                            Log.i(TAG, "Received avcC config (${payload.size}B)")
                            AirPlayDebugLog.log(TAG, "Received avcC config (${payload.size}B)")
                            cachedSpsPps = parseAndFeedAvcC(payload, decoder)
                        }
                    }

                    PAYLOAD_TYPE_VIDEO -> {
                        if (payload.isNotEmpty()) {
                            val decrypted = if (activeSession.decryptedAesKey != null) {
                                if (!cipherInitialized) {
                                    cipherInitialized = true
                                    val selected = selectCipherAndDecryptFirstPacket(payload, activeSession)
                                    streamCipher = selected.first
                                    selected.second
                                } else {
                                    streamCipher?.decrypt(payload) ?: payload
                                }
                            } else {
                                payload
                            }

                            val nowUs = System.nanoTime() / 1000L
                            if (basePtsUs < 0L) basePtsUs = nowUs
                            val relUs = nowUs - basePtsUs
                            val ptsUs = if (relUs > lastPtsUs) relUs else lastPtsUs + 1L
                            lastPtsUs = ptsUs
                            if (rawTimestamp == Long.MIN_VALUE) Log.v(TAG, "ts=$rawTimestamp")

                            videoPktCount++
                            feedAvccNals(decrypted, ptsUs, decoder, cachedSpsPps, videoPktCount)
                        }
                    }

                    else -> {
                        // Ignore heartbeats / other non-video mirroring packets
                    }
                }

                header = readExactly(input, HEADER_SIZE)
            }
        } catch (e: EOFException) {
            Log.d(TAG, "Mirroring stream EOF")
        } catch (e: SocketException) {
            if (isRunning) Log.d(TAG, "Mirroring stream socket closed: ${e.message}")
        } catch (e: Exception) {
            if (isRunning) Log.e(TAG, "Mirroring stream error: ${e.message}", e)
        } finally {
            try { client.close() } catch (_: Exception) {}
            if (activeClientSocket === client) {
                activeClientSocket = null
            }
        }
    }

    // ── Smart Key Auto-Selector ───────────────────────────────────────────────

    private fun selectCipherAndDecryptFirstPacket(
        firstPayload: ByteArray,
        session: RtspSessionState
    ): Pair<AesCtrCipher?, ByteArray> {
        val eaesBase = session.decryptedAesKey ?: return null to firstPayload
        val scidStr = java.lang.Long.toUnsignedString(session.streamConnectionID)

        val candidates = mutableListOf<Pair<ByteArray, ByteArray>>()

        // Candidate 1 (UxPlay AirPlay 2 standard): eaes = SHA512(decryptedAesKey + sharedSecret)[0..15]
        session.sharedSecret?.let { secret ->
            val derivedEaes = sha512(eaesBase + secret).copyOfRange(0, 16)
            candidates.add(deriveStreamKeyIv(scidStr, derivedEaes))
        }

        // Candidate 2 (AirPlay 1 / no-pairing): eaes = decryptedAesKey
        candidates.add(deriveStreamKeyIv(scidStr, eaesBase))

        // Candidate 3: direct (decryptedAesKey, eiv)
        session.eiv?.let { eiv ->
            val key = if (eaesBase.size >= 16) eaesBase.copyOfRange(0, 16) else eaesBase
            val iv = if (eiv.size >= 16) eiv.copyOfRange(0, 16) else eiv
            candidates.add(key to iv)
        }

        for ((idx, keyIv) in candidates.withIndex()) {
            try {
                val cipher = AesCtrCipher(keyIv.first, keyIv.second)
                val dec = cipher.decrypt(firstPayload)
                if (looksLikeAvccPacket(dec)) {
                    val firstNalType = if (dec.size > 4) dec[4].toInt() and 0x1F else -1
                    val msg = "Smart key selector locked onto candidate ${idx + 1} (nalType=$firstNalType, size=${dec.size})"
                    Log.i(TAG, msg)
                    AirPlayDebugLog.log(TAG, msg)
                    return cipher to dec
                }
            } catch (e: Exception) {
                Log.w(TAG, "Candidate ${idx + 1} failed: ${e.message}")
            }
        }

        // Fallback to Candidate 1 if none matched the heuristic
        val warnMsg = "No AES candidate matched AVCC heuristic (size=${firstPayload.size}); falling back to candidate 1"
        Log.w(TAG, warnMsg)
        AirPlayDebugLog.log(TAG, warnMsg)
        val fallbackKeyIv = candidates.first()
        val fallbackCipher = AesCtrCipher(fallbackKeyIv.first, fallbackKeyIv.second)
        val dec = fallbackCipher.decrypt(firstPayload)
        return fallbackCipher to dec
    }

    /**
     * Byte-exact continuous AES-128-CTR cipher backed by AES/ECB/NoPadding.
     * Avoids BouncyCastle JCE Cipher.update() holding back partial 16-byte blocks.
     */
    private class AesCtrCipher(key: ByteArray, iv: ByteArray) {
        private val ecb = Cipher.getInstance("AES/ECB/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key.copyOf(16), "AES"))
        }
        private val counter = iv.copyOf(16)
        private var keystream = ByteArray(16)
        private var ksPos = 16

        fun decrypt(input: ByteArray): ByteArray {
            val out = ByteArray(input.size)
            for (i in input.indices) {
                if (ksPos >= 16) {
                    keystream = ecb.doFinal(counter)
                    incrementCounter()
                    ksPos = 0
                }
                out[i] = (input[i].toInt() xor keystream[ksPos++].toInt()).toByte()
            }
            return out
        }

        private fun incrementCounter() {
            for (i in 15 downTo 0) {
                val next = (counter[i].toInt() and 0xFF) + 1
                counter[i] = (next and 0xFF).toByte()
                if (next < 256) break
            }
        }
    }

    private fun deriveStreamKeyIv(scidStr: String, eaes: ByteArray): Pair<ByteArray, ByteArray> {
        val key = sha512("AirPlayStreamKey$scidStr".toByteArray(Charsets.UTF_8) + eaes).copyOfRange(0, 16)
        val iv = sha512("AirPlayStreamIV$scidStr".toByteArray(Charsets.UTF_8) + eaes).copyOfRange(0, 16)
        return key to iv
    }

    private fun looksLikeAvccPacket(dec: ByteArray): Boolean {
        if (dec.size < 5) return false
        val nalLen = ((dec[0].toInt() and 0xFF) shl 24) or
            ((dec[1].toInt() and 0xFF) shl 16) or
            ((dec[2].toInt() and 0xFF) shl 8) or
            (dec[3].toInt() and 0xFF)
        if (nalLen !in 1..(dec.size - 4)) return false
        val nalHeader = dec[4].toInt()
        return (nalHeader and 0x80) == 0 && (nalHeader and 0x1F) in 1..23
    }

    private fun sha512(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-512").digest(data)

    // ── H.264 avcC / AVCC Parsing ─────────────────────────────────────────────

    private fun parseAndFeedAvcC(avcc: ByteArray, decoder: VideoDecoder): ByteArray? {
        if (avcc.size < 7) return null
        val spsPpsOut = ByteArrayOutputStream()
        var offset = 5
        val numSps = avcc[offset].toInt() and 0x1F
        offset += 1

        for (i in 0 until numSps) {
            if (offset + 2 > avcc.size) return null
            val spsLen = ((avcc[offset].toInt() and 0xFF) shl 8) or (avcc[offset + 1].toInt() and 0xFF)
            offset += 2
            if (spsLen <= 0 || offset + spsLen > avcc.size) return null
            spsPpsOut.write(ANNEX_B_START_CODE)
            spsPpsOut.write(avcc, offset, spsLen)
            offset += spsLen
        }

        if (offset < avcc.size) {
            val numPps = avcc[offset].toInt() and 0xFF
            offset += 1

            for (i in 0 until numPps) {
                if (offset + 2 > avcc.size) break
                val ppsLen = ((avcc[offset].toInt() and 0xFF) shl 8) or (avcc[offset + 1].toInt() and 0xFF)
                offset += 2
                if (ppsLen <= 0 || offset + ppsLen > avcc.size) break
                spsPpsOut.write(ANNEX_B_START_CODE)
                spsPpsOut.write(avcc, offset, ppsLen)
                offset += ppsLen
            }
        }

        val csd = spsPpsOut.toByteArray()
        if (csd.isNotEmpty()) {
            decoder.decode(csd, 0L, MediaCodec.BUFFER_FLAG_CODEC_CONFIG)
            return csd
        }
        return null
    }

    private fun feedAvccNals(
        data: ByteArray,
        ptsUs: Long,
        decoder: VideoDecoder,
        cachedSpsPps: ByteArray?,
        pktNum: Int
    ) {
        val frameOut = ByteArrayOutputStream(data.size + (cachedSpsPps?.size ?: 0))
        val nalTypes = mutableListOf<Int>()
        var hasIdr = false
        var offset = 0

        while (offset + 4 <= data.size) {
            val nalLen = ((data[offset].toInt() and 0xFF) shl 24) or
                ((data[offset + 1].toInt() and 0xFF) shl 16) or
                ((data[offset + 2].toInt() and 0xFF) shl 8) or
                (data[offset + 3].toInt() and 0xFF)
            offset += 4
            if (nalLen <= 0 || offset + nalLen > data.size) {
                if (pktNum <= 5) {
                    AirPlayDebugLog.log(TAG, "pkt #$pktNum AVCC stop at off=$offset nalLen=$nalLen total=${data.size}")
                }
                break
            }

            val nalType = data[offset].toInt() and 0x1F
            nalTypes.add(nalType)
            if (nalType == 5) hasIdr = true

            frameOut.write(ANNEX_B_START_CODE)
            frameOut.write(data, offset, nalLen)
            offset += nalLen
        }

        if (pktNum <= 5) {
            AirPlayDebugLog.log(TAG, "pkt #$pktNum size=${data.size} nals=$nalTypes")
        }

        val nalsBytes = frameOut.toByteArray()
        if (nalsBytes.isEmpty()) return

        val accessUnit = if (hasIdr && cachedSpsPps != null) {
            cachedSpsPps + nalsBytes
        } else {
            nalsBytes
        }
        decoder.decode(accessUnit, ptsUs, 0)
    }

    // ── Binary Helpers ────────────────────────────────────────────────────────

    private fun matchesStreamConnectionId(bytes: ByteArray, scid: Long): Boolean {
        if (scid == 0L || bytes.size != 8) return false
        return readLongLE(bytes, 0) == scid || readLongBE(bytes, 0) == scid
    }

    private fun readExactly(input: InputStream, count: Int): ByteArray? {
        val buf = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val n = input.read(buf, offset, count - offset)
            if (n < 0) {
                return if (offset == 0) null else throw EOFException("Unexpected EOF after $offset/$count bytes")
            }
            offset += n
        }
        return buf
    }

    private fun readUShortLE(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8)

    private fun readIntLE(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)

    private fun readLongLE(b: ByteArray, off: Int): Long =
        (b[off].toLong() and 0xFF) or
            ((b[off + 1].toLong() and 0xFF) shl 8) or
            ((b[off + 2].toLong() and 0xFF) shl 16) or
            ((b[off + 3].toLong() and 0xFF) shl 24) or
            ((b[off + 4].toLong() and 0xFF) shl 32) or
            ((b[off + 5].toLong() and 0xFF) shl 40) or
            ((b[off + 6].toLong() and 0xFF) shl 48) or
            ((b[off + 7].toLong() and 0xFF) shl 56)

    private fun readLongBE(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xFF) shl 56) or
            ((b[off + 1].toLong() and 0xFF) shl 48) or
            ((b[off + 2].toLong() and 0xFF) shl 40) or
            ((b[off + 3].toLong() and 0xFF) shl 32) or
            ((b[off + 4].toLong() and 0xFF) shl 24) or
            ((b[off + 5].toLong() and 0xFF) shl 16) or
            ((b[off + 6].toLong() and 0xFF) shl 8) or
            (b[off + 7].toLong() and 0xFF)

    companion object {
        private const val HEADER_SIZE = 128
        private const val MAX_PAYLOAD_BYTES = 16 * 1024 * 1024
        private const val PAYLOAD_TYPE_VIDEO = 0
        private const val PAYLOAD_TYPE_CONFIG = 1
        private val ANNEX_B_START_CODE = byteArrayOf(0x00, 0x00, 0x00, 0x01)
    }
}
