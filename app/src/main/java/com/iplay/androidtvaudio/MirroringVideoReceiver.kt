package com.iplay.androidtvaudio

import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Process
import android.util.Log
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.GeneralSecurityException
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
            Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_DISPLAY)
        } catch (_: Throwable) {}
        try {
            val server = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(session.serverVideoPort))
            }
            serverSocket = server

            while (isRunning) {
                try {
                    val client = server.accept()
                    val prev = activeClientSocket
                    if (prev != null && prev !== client) {
                        try { prev.close() } catch (_: Exception) {}
                    }
                    activeClientSocket = client
                    val msg = "Mirroring client connected from ${client.inetAddress?.hostAddress}"
                    Log.i(TAG, msg)
                    AirPlayDebugLog.log(TAG, msg)
                    thread(name = "MirroringVideoClient", isDaemon = true) {
                        try {
                            Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_DISPLAY)
                        } catch (_: Throwable) {}
                        handleClient(client, currentSession ?: session, decoder)
                    }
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
        var isHevc = false
        var configWidth = 1920
        var configHeight = 1080

        try {
            try {
                client.tcpNoDelay = true
                client.receiveBufferSize = 512 * 1024
            } catch (_: Exception) {}

            val input = BufferedInputStream(client.getInputStream(), 65536)
            val headerBuf = ByteArray(HEADER_SIZE)

            // First 8 bytes may be streamConnectionID (LE or BE) or the start of the 128-byte header
            if (!readInto(input, headerBuf, 0, 8)) return
            val initialSession = currentSession ?: session
            val first8 = headerBuf.copyOfRange(0, 8)
            val first8Hex = first8.joinToString("") { "%02x".format(it) }
            val matchedScid = matchesStreamConnectionId(first8, initialSession.streamConnectionID)
            AirPlayDebugLog.log(TAG, "TCP 7100 first8=$first8Hex scid=${initialSession.streamConnectionID} matched=$matchedScid")
            var hasHeader = if (matchedScid) {
                Log.i(TAG, "Consumed 8-byte streamConnectionID preamble")
                readInto(input, headerBuf, 0, HEADER_SIZE)
            } else {
                readInto(input, headerBuf, 8, HEADER_SIZE - 8)
            }

            while (isRunning && hasHeader) {
                val activeSession = currentSession ?: session
                val payloadSize = readIntLE(headerBuf, 0)
                val payloadType = headerBuf[4].toInt() and 0xFF
                val rawTimestamp = readLongLE(headerBuf, 8)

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
                            val w = readFloatLE(headerBuf, 56).toInt().takeIf { it > 0 }
                                ?: readFloatLE(headerBuf, 16).toInt().takeIf { it > 0 }
                                ?: 1920
                            val h = readFloatLE(headerBuf, 60).toInt().takeIf { it > 0 }
                                ?: readFloatLE(headerBuf, 20).toInt().takeIf { it > 0 }
                                ?: 1080
                            configWidth = w
                            configHeight = h

                            val detectedHevc = payload.size >= 8 &&
                                payload[4] == 0x68.toByte() &&
                                payload[5] == 0x76.toByte() &&
                                payload[6] == 0x63.toByte() &&
                                payload[7] == 0x31.toByte()
                            isHevc = detectedHevc
                            val mime = if (isHevc) MediaFormat.MIMETYPE_VIDEO_HEVC else MediaFormat.MIMETYPE_VIDEO_AVC
                            val codecName = if (isHevc) "HEVC" else "AVC"
                            Log.i(TAG, "Received codec config (${payload.size}B, codec=$codecName, ${w}x$h)")
                            AirPlayDebugLog.log(TAG, "Received codec config (${payload.size}B, codec=$codecName, ${w}x$h)")

                            AirPlayService.onVideoSizeChanged?.invoke(w, h)
                            ensureDecoderReady(decoder, w, h, mime)
                            cachedSpsPps = if (isHevc) {
                                parseAndFeedHvcC(payload, decoder)
                            } else {
                                parseAndFeedAvcC(payload, decoder)
                            }
                        }
                    }

                    PAYLOAD_TYPE_VIDEO -> {
                        if (payload.isNotEmpty()) {
                            if (!decoder.isRunning) {
                                val mime = if (isHevc) MediaFormat.MIMETYPE_VIDEO_HEVC else MediaFormat.MIMETYPE_VIDEO_AVC
                                ensureDecoderReady(decoder, configWidth, configHeight, mime)
                            }
                            val decrypted = if (activeSession.decryptedAesKey != null) {
                                if (!cipherInitialized) {
                                    cipherInitialized = true
                                    val selected = selectCipherAndDecryptFirstPacket(payload, activeSession, isHevc)
                                    streamCipher = selected.first
                                    selected.second
                                } else {
                                    streamCipher?.decryptInPlace(payload)
                                    payload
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
                            feedAvccNals(decrypted, ptsUs, decoder, cachedSpsPps, videoPktCount, isHevc)
                        }
                    }

                    else -> {
                        // Ignore heartbeats / other non-video mirroring packets
                    }
                }

                hasHeader = readInto(input, headerBuf, 0, HEADER_SIZE)
            }
        } catch (e: EOFException) {
            Log.i(TAG, "Mirroring stream EOF after $videoPktCount video packets")
            AirPlayDebugLog.log(TAG, "Mirroring stream EOF after $videoPktCount video packets")
        } catch (e: SocketException) {
            Log.i(TAG, "Mirroring stream socket closed after $videoPktCount packets: ${e.message}")
            AirPlayDebugLog.log(TAG, "Mirroring stream socket closed after $videoPktCount packets: ${e.message}")
        } catch (e: Exception) {
            Log.e(TAG, "Mirroring stream error after $videoPktCount packets: ${e.message}", e)
            AirPlayDebugLog.log(TAG, "Mirroring stream error after $videoPktCount packets: $e")
        } finally {
            try { client.close() } catch (_: Exception) {}
            if (activeClientSocket === client) {
                activeClientSocket = null
            }
        }
    }

    private fun ensureDecoderReady(
        decoder: VideoDecoder,
        width: Int,
        height: Int,
        mimeType: String
    ): Boolean {
        var surface = AirPlayService.videoSurface
        var waited = 0
        while (surface == null && isRunning && waited < 50) {
            try {
                Thread.sleep(50)
            } catch (_: InterruptedException) {
                break
            }
            surface = AirPlayService.videoSurface
            waited++
        }
        val validSurface = surface ?: return false
        if (!decoder.isRunning || decoder.currentMimeType != mimeType || decoder.configuredSurface !== validSurface) {
            decoder.configure(validSurface, width.coerceAtLeast(64), height.coerceAtLeast(64), mimeType)
            decoder.start()
        }
        return decoder.isRunning
    }

    // ── Smart Key Auto-Selector ───────────────────────────────────────────────

    private fun selectCipherAndDecryptFirstPacket(
        firstPayload: ByteArray,
        session: RtspSessionState,
        isHevc: Boolean = false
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
                if (looksLikeAvccPacket(dec, isHevc)) {
                    val firstNalType = if (dec.size > 4) {
                        if (isHevc) (dec[4].toInt() ushr 1) and 0x3F else dec[4].toInt() and 0x1F
                    } else -1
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
     * Byte-exact continuous AES-128-CTR cipher backed by batched AES/ECB/NoPadding.
     * Encrypts 256 counter blocks (4 KB) per JCE call and XORs in-place.
     */
    internal class AesCtrCipher(key: ByteArray, iv: ByteArray) {
        private val ecb = newAesEcb().apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key.copyOf(16), "AES"))
        }
        private val counter = iv.copyOf(16)
        private val counterBatch = ByteArray(BATCH_BYTES)
        private val keystreamBatch = ByteArray(BATCH_BYTES)
        private var ksPos = BATCH_BYTES

        fun decrypt(input: ByteArray): ByteArray {
            val out = input.copyOf()
            decryptInPlace(out, out.size)
            return out
        }

        fun decryptInPlace(buf: ByteArray, length: Int = buf.size) {
            val keystream = keystreamBatch
            var done = 0
            while (done < length) {
                if (ksPos >= BATCH_BYTES) {
                    refillKeystream()
                }
                val from = ksPos
                val count = minOf(BATCH_BYTES - from, length - done)
                for (i in 0 until count) {
                    buf[done + i] = (buf[done + i].toInt() xor keystream[from + i].toInt()).toByte()
                }
                done += count
                ksPos += count
            }
        }

        private fun refillKeystream() {
            var pos = 0
            for (b in 0 until BATCH_BLOCKS) {
                System.arraycopy(counter, 0, counterBatch, pos, 16)
                pos += 16
                incrementCounter()
            }
            ecb.doFinal(counterBatch, 0, BATCH_BYTES, keystreamBatch, 0)
            ksPos = 0
        }

        private fun incrementCounter() {
            for (i in 15 downTo 0) {
                val next = (counter[i].toInt() and 0xFF) + 1
                counter[i] = (next and 0xFF).toByte()
                if (next < 256) break
            }
        }

        companion object {
            private const val BATCH_BLOCKS = 256
            private const val BATCH_BYTES = BATCH_BLOCKS * 16

            /**
             * AirPlayService puts BouncyCastle first for the pairing ciphers, but its AES is plain
             * Java. Android's own provider uses the CPU's AES instructions (9x faster on a Fire TV).
             */
            private fun newAesEcb(): Cipher = try {
                Cipher.getInstance("AES/ECB/NoPadding", "AndroidOpenSSL")
            } catch (_: GeneralSecurityException) {
                Cipher.getInstance("AES/ECB/NoPadding")
            }
        }
    }

    private fun deriveStreamKeyIv(scidStr: String, eaes: ByteArray): Pair<ByteArray, ByteArray> {
        val key = sha512("AirPlayStreamKey$scidStr".toByteArray(Charsets.UTF_8) + eaes).copyOfRange(0, 16)
        val iv = sha512("AirPlayStreamIV$scidStr".toByteArray(Charsets.UTF_8) + eaes).copyOfRange(0, 16)
        return key to iv
    }

    private fun looksLikeAvccPacket(dec: ByteArray, isHevc: Boolean = false): Boolean {
        if (dec.size < 5) return false
        val nalLen = ((dec[0].toInt() and 0xFF) shl 24) or
            ((dec[1].toInt() and 0xFF) shl 16) or
            ((dec[2].toInt() and 0xFF) shl 8) or
            (dec[3].toInt() and 0xFF)
        if (nalLen !in 1..(dec.size - 4)) return false
        val nalHeader = dec[4].toInt()
        if ((nalHeader and 0x80) != 0) return false
        return if (isHevc) {
            val nalType = (nalHeader ushr 1) and 0x3F
            nalType in 0..40
        } else {
            (nalHeader and 0x1F) in 1..23
        }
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

    private fun parseAndFeedHvcC(hvcc: ByteArray, decoder: VideoDecoder): ByteArray? {
        // Locate VPS marker 0xa0 0x00 0x01 0x00 inside AirPlay hvc1 config payload
        var ptr = -1
        for (i in 0..(hvcc.size - 6)) {
            if (hvcc[i] == 0xa0.toByte() &&
                hvcc[i + 1] == 0x00.toByte() &&
                hvcc[i + 2] == 0x01.toByte() &&
                hvcc[i + 3] == 0x00.toByte()
            ) {
                ptr = i
                break
            }
        }
        if (ptr < 0) {
            AirPlayDebugLog.log(TAG, "HEVC hvc1 config missing VPS marker (len=${hvcc.size})")
            return null
        }

        val out = ByteArrayOutputStream()
        val expectedTypes = byteArrayOf(0xa0.toByte(), 0xa1.toByte(), 0xa2.toByte())
        for (marker in expectedTypes) {
            if (ptr + 5 > hvcc.size ||
                hvcc[ptr] != marker ||
                hvcc[ptr + 1] != 0x00.toByte() ||
                hvcc[ptr + 2] != 0x01.toByte()
            ) {
                AirPlayDebugLog.log(TAG, "HEVC hvc1 config unexpected marker at $ptr")
                return null
            }
            val nalLen = ((hvcc[ptr + 3].toInt() and 0xFF) shl 8) or (hvcc[ptr + 4].toInt() and 0xFF)
            ptr += 5
            if (nalLen <= 0 || ptr + nalLen > hvcc.size) {
                AirPlayDebugLog.log(TAG, "HEVC hvc1 config invalid NAL len=$nalLen at $ptr")
                return null
            }
            out.write(ANNEX_B_START_CODE)
            out.write(hvcc, ptr, nalLen)
            ptr += nalLen
        }

        val csd = out.toByteArray()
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
        pktNum: Int,
        isHevc: Boolean = false
    ) {
        // Pass 1: validate full packet NAL framing & forbidden_zero_bit before mutating or decoding
        var checkOff = 0
        while (checkOff + 4 <= data.size) {
            val nalLen = ((data[checkOff].toInt() and 0xFF) shl 24) or
                ((data[checkOff + 1].toInt() and 0xFF) shl 16) or
                ((data[checkOff + 2].toInt() and 0xFF) shl 8) or
                (data[checkOff + 3].toInt() and 0xFF)
            if (nalLen <= 0 || checkOff + 4 + nalLen > data.size || (data[checkOff + 4].toInt() and 0x80) != 0) {
                if (pktNum <= 10) {
                    AirPlayDebugLog.log(TAG, "WARN pkt #$pktNum invalid NAL framing at off=$checkOff nalLen=$nalLen total=${data.size}; dropping")
                }
                return
            }
            checkOff += 4 + nalLen
        }
        if (checkOff != data.size || checkOff == 0) {
            if (pktNum <= 10) {
                AirPlayDebugLog.log(TAG, "WARN pkt #$pktNum trailing bytes ($checkOff != ${data.size}); dropping")
            }
            return
        }

        // Pass 2: convert 4-byte AVCC/HVCC length prefixes to Annex-B start codes in-place
        val nalTypes = if (pktNum <= 5) mutableListOf<Int>() else null
        var hasIdr = false
        var offset = 0
        while (offset + 4 <= data.size) {
            val nalLen = ((data[offset].toInt() and 0xFF) shl 24) or
                ((data[offset + 1].toInt() and 0xFF) shl 16) or
                ((data[offset + 2].toInt() and 0xFF) shl 8) or
                (data[offset + 3].toInt() and 0xFF)

            val nalType = if (isHevc) {
                (data[offset + 4].toInt() ushr 1) and 0x3F
            } else {
                data[offset + 4].toInt() and 0x1F
            }
            nalTypes?.add(nalType)
            if (if (isHevc) nalType in 16..21 else nalType == 5) {
                hasIdr = true
            }

            data[offset] = 0x00
            data[offset + 1] = 0x00
            data[offset + 2] = 0x00
            data[offset + 3] = 0x01
            offset += 4 + nalLen
        }

        if (pktNum <= 5) {
            AirPlayDebugLog.log(TAG, "pkt #$pktNum size=${data.size} nals=$nalTypes")
        }

        decoder.decode(data, 0, offset, ptsUs, 0, if (hasIdr) cachedSpsPps else null)
    }

    private fun readFloatLE(b: ByteArray, off: Int): Float =
        ByteBuffer.wrap(b, off, 4).order(ByteOrder.LITTLE_ENDIAN).float

    // ── Binary Helpers ────────────────────────────────────────────────────────

    private fun matchesStreamConnectionId(bytes: ByteArray, scid: Long): Boolean {
        if (scid == 0L || bytes.size != 8) return false
        return readLongLE(bytes, 0) == scid || readLongBE(bytes, 0) == scid
    }

    private fun readInto(input: InputStream, buf: ByteArray, startOffset: Int, count: Int): Boolean {
        var offset = startOffset
        val end = startOffset + count
        while (offset < end) {
            val n = input.read(buf, offset, end - offset)
            if (n < 0) {
                return if (offset == startOffset) false else throw EOFException("Unexpected EOF after ${offset - startOffset}/$count bytes")
            }
            offset += n
        }
        return true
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
