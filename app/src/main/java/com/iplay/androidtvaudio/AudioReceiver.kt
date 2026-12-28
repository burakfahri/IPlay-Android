package com.iplay.androidtvaudio

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Process
import android.util.Log
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.thread
import kotlin.math.pow

/**
 * Receives AirPlay 2 RTP audio packets (type 96) on UDP port [Constants.AUDIO_PORT] (5002),
 * deduplicates and reorders redundant packets via a 256-slot seqnum ring buffer,
 * decrypts them with AES-128-CBC using the SHA-512-derived `eaesKey` and `eiv`,
 * decodes AAC-ELD (ct=8) or AAC-LC (ct=4) via [MediaCodec], and plays PCM via [AudioTrack]
 * on a dedicated playback thread.
 */
class AudioReceiver {

    companion object {
        private const val TAG = "AudioReceiver"
        private const val SAMPLE_RATE = 44100
        private const val CHANNELS = 2
        private const val BUFFER_LENGTH = 256
    }

    private class Slot(
        var filled: Boolean = false,
        var seqnum: Int = 0,
        var isSilentMarker: Boolean = false,
        var payload: ByteArray? = null
    )

    @Volatile var isRunning: Boolean = false
        private set

    @Volatile private var socket: DatagramSocket? = null
    // Bumped on every start(); worker threads exit when their generation is stale.
    // isRunning alone is not enough: stop()+start() flips it false→true before the
    // old receive thread notices, leaving it spinning on its closed socket.
    @Volatile private var generation = 0
    @Volatile private var session: RtspSessionState? = null
    @Volatile private var currentVolumeGain = 1.0f
    @Volatile private var eaesKey: ByteArray? = null
    @Volatile private var eiv: ByteArray? = null
    @Volatile private var secretKeySpec: SecretKeySpec? = null
    @Volatile private var ivSpec: IvParameterSpec? = null

    private var lastAesKey: ByteArray? = null
    private var lastShared: ByteArray? = null
    private var lastIv: ByteArray? = null
    private var lastCt: Int = -1

    private val audioQueue = ArrayBlockingQueue<ByteArray>(128)
    private val decoderLock = Any()
    private val outputBufferInfo = MediaCodec.BufferInfo()

    private var codec: MediaCodec? = null
    private var audioTrack: AudioTrack? = null
    private var currentCompressionType: Int = -1
    private var playbackThread: Thread? = null

    // Ring buffer state (owned by receive thread)
    private val slots = Array(BUFFER_LENGTH) { Slot() }
    private var hasSeq = false
    private var nextReadSeq = 0
    private var highestSeq = 0
    private var prebuffered = false
    private var loggedFirstRealFrame = false
    private var dupesSkipped = 0L
    private var lostCount = 0L
    private var dequeuedCount = 0L

    fun start(initialSession: RtspSessionState) {
        stop()
        session = initialSession
        updateKeys(initialSession)
        resetBufferState()
        audioQueue.clear()
        val gen = ++generation
        isRunning = true

        playbackThread = thread(name = "AirPlayAudioPlayback", isDaemon = true) {
            runPlaybackLoop(gen)
        }
        thread(name = "AirPlayAudioReceiver", isDaemon = true) {
            runReceiveLoop(gen)
        }
        AirPlayDebugLog.log(TAG, "AudioReceiver started on UDP port ${Constants.AUDIO_PORT}")
    }

    fun updateSession(updated: RtspSessionState) {
        session = updated
        updateKeys(updated)
    }

    fun setVolumeDb(db: Float) {
        val gain = if (db <= -144f) 0f else 10.0.pow((db / 20.0).toDouble()).toFloat().coerceIn(0f, 1f)
        currentVolumeGain = gain
        synchronized(decoderLock) {
            try {
                audioTrack?.setVolume(gain)
            } catch (_: Exception) {}
        }
        AirPlayDebugLog.log(TAG, "Audio volume set: ${db}dB -> gain=$gain")
    }

    fun stop() {
        isRunning = false
        try { socket?.close() } catch (_: Exception) {}
        socket = null
        audioQueue.clear()
        val pt = playbackThread
        playbackThread = null
        if (pt != null && pt !== Thread.currentThread()) {
            pt.interrupt()
            try { pt.join(500) } catch (_: InterruptedException) {}
        }
        synchronized(decoderLock) {
            releaseDecoderLocked()
        }
        eaesKey = null
        eiv = null
        secretKeySpec = null
        ivSpec = null
        lastAesKey = null
        lastShared = null
        lastIv = null
        lastCt = -1
        resetBufferState()
        AirPlayDebugLog.log(TAG, "AudioReceiver stopped")
    }

    private fun resetBufferState() {
        for (slot in slots) {
            slot.filled = false
            slot.seqnum = 0
            slot.isSilentMarker = false
            slot.payload = null
        }
        hasSeq = false
        nextReadSeq = 0
        highestSeq = 0
        prebuffered = false
        loggedFirstRealFrame = false
        dupesSkipped = 0L
        lostCount = 0L
        dequeuedCount = 0L
    }

    private fun updateKeys(s: RtspSessionState) {
        val aesKey = s.decryptedAesKey
        val shared = s.sharedSecret
        val iv = s.eiv
        if (aesKey != null && shared != null && iv != null && iv.size == 16) {
            if (lastAesKey != null && lastShared != null && lastIv != null &&
                lastAesKey.contentEquals(aesKey) &&
                lastShared.contentEquals(shared) &&
                lastIv.contentEquals(iv) &&
                lastCt == s.audioCompressionType
            ) {
                return
            }
            val digest = MessageDigest.getInstance("SHA-512")
            digest.update(aesKey)
            digest.update(shared)
            val derived = digest.digest().copyOfRange(0, 16)
            val ivCopy = iv.copyOf()
            eaesKey = derived
            eiv = ivCopy
            secretKeySpec = SecretKeySpec(derived, "AES")
            ivSpec = IvParameterSpec(ivCopy)
            lastAesKey = aesKey.copyOf()
            lastShared = shared.copyOf()
            lastIv = ivCopy
            lastCt = s.audioCompressionType
            AirPlayDebugLog.log(TAG, "Audio AES-CBC key derived (ct=${s.audioCompressionType})")
        }
    }

    private fun seqCmp(a: Int, b: Int): Int = (a - b).toShort().toInt()

    private fun runReceiveLoop(gen: Int) {
        try {
            Process.setThreadPriority(Process.THREAD_PRIORITY_AUDIO)
        } catch (_: Throwable) {}
        val buf = ByteArray(8192)
        val cipher = try {
            Cipher.getInstance("AES/CBC/NoPadding")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to get AES/CBC cipher: ${e.message}", e)
            null
        }
        try {
            val sock = DatagramSocket(null).apply {
                reuseAddress = true
                soTimeout = 2000
                receiveBufferSize = 256 * 1024
                bind(InetSocketAddress(Constants.AUDIO_PORT))
            }
            socket = sock

            val pkt = DatagramPacket(buf, buf.size)
            while (isRunning && gen == generation && !sock.isClosed) {
                try {
                    sock.receive(pkt)
                    if (pkt.length <= 12) continue
                    handleRtpPacket(pkt.data, pkt.length, cipher)
                } catch (_: java.net.SocketTimeoutException) {
                    // Normal timeout to check isRunning
                } catch (e: Exception) {
                    if (sock.isClosed || gen != generation) break
                    if (isRunning) {
                        Log.w(TAG, "Audio receive error: ${e.message}")
                    }
                }
            }
            if (!sock.isClosed && gen != generation) sock.close()
        } catch (e: Exception) {
            if (isRunning) {
                Log.e(TAG, "Audio socket failed: ${e.message}", e)
                AirPlayDebugLog.log(TAG, "Audio socket failed: ${e.message}")
            }
        }
    }

    private fun handleRtpPacket(data: ByteArray, length: Int, cipher: Cipher?) {
        val payloadType = data[1].toInt() and 0x7F
        if (payloadType != 96) return

        val seqnum = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)

        val csrcCount = data[0].toInt() and 0x0F
        var headerLen = 12 + csrcCount * 4
        val hasExtension = (data[0].toInt() and 0x10) != 0
        if (hasExtension && length >= headerLen + 4) {
            val extWords = ((data[headerLen + 2].toInt() and 0xFF) shl 8) or (data[headerLen + 3].toInt() and 0xFF)
            headerLen += 4 + extWords * 4
        }
        if (length <= headerLen) return

        if (hasSeq && seqCmp(seqnum, nextReadSeq) < 0) {
            dupesSkipped++
            return
        }

        if (hasSeq && seqCmp(seqnum, nextReadSeq + BUFFER_LENGTH) >= 0) {
            for (s in slots) {
                s.filled = false
                s.payload = null
            }
            nextReadSeq = seqnum
            highestSeq = seqnum
            prebuffered = false
        }

        val slot = slots[seqnum and 0xFF]
        if (slot.filled && slot.seqnum == seqnum) {
            dupesSkipped++
            return
        }

        val encLen = length - headerLen
        val payload = data.copyOfRange(headerLen, length)

        val isSilentMarker = encLen == 4 &&
            payload[0] == 0x00.toByte() &&
            payload[1] == 0x68.toByte() &&
            payload[2] == 0x34.toByte() &&
            payload[3] == 0x00.toByte()

        if (isSilentMarker) {
            slot.filled = true
            slot.seqnum = seqnum
            slot.isSilentMarker = true
            slot.payload = null
        } else {
            val kSpec = secretKeySpec
            val iSpec = ivSpec
            if (kSpec != null && iSpec != null && cipher != null) {
                val blockLen = (encLen / 16) * 16
                if (blockLen > 0) {
                    try {
                        cipher.init(Cipher.DECRYPT_MODE, kSpec, iSpec)
                        cipher.doFinal(payload, 0, blockLen, payload, 0)
                    } catch (e: Exception) {
                        if (!loggedFirstRealFrame) {
                            AirPlayDebugLog.log(TAG, "Audio decrypt failed: ${e.message}")
                        }
                        return
                    }
                }
            }
            if (!loggedFirstRealFrame) {
                loggedFirstRealFrame = true
                val headHex = payload.take(4).joinToString("") { "%02x".format(it) }
                AirPlayDebugLog.log(TAG, "First real audio frame seq=$seqnum len=$encLen head=$headHex")
            }
            slot.filled = true
            slot.seqnum = seqnum
            slot.isSilentMarker = false
            slot.payload = payload
        }

        if (!hasSeq) {
            hasSeq = true
            nextReadSeq = seqnum
            highestSeq = seqnum
        } else if (seqCmp(seqnum, highestSeq) > 0) {
            highestSeq = seqnum
        }

        if (!prebuffered && seqCmp(highestSeq, nextReadSeq) >= 4) {
            prebuffered = true
        }

        while (prebuffered && seqCmp(highestSeq, nextReadSeq) >= 0) {
            val s = slots[nextReadSeq and 0xFF]
            if (s.filled && s.seqnum == nextReadSeq) {
                val au = s.payload
                val marker = s.isSilentMarker
                s.filled = false
                s.payload = null
                nextReadSeq = (nextReadSeq + 1) and 0xFFFF

                if (!marker && au != null) {
                    if (!audioQueue.offer(au)) {
                        audioQueue.poll()
                        audioQueue.offer(au)
                    }
                }
                dequeuedCount++
                if (dequeuedCount == 100L) {
                    AirPlayDebugLog.log(TAG, "Audio stats: dequeued=100 dupesSkipped=$dupesSkipped lost=$lostCount")
                }
            } else if (seqCmp(highestSeq, nextReadSeq) >= 6) {
                nextReadSeq = (nextReadSeq + 1) and 0xFFFF
                lostCount++
            } else {
                break
            }
        }
    }

    private fun runPlaybackLoop(gen: Int) {
        try {
            Process.setThreadPriority(Process.THREAD_PRIORITY_AUDIO)
        } catch (_: Throwable) {}
        var frameIndex = 0L
        val backlog = AudioBacklog()
        try {
            // Opening the decoder can take over a second the first time, so do it before audio arrives.
            synchronized(decoderLock) {
                if (isRunning && gen == generation) ensureDecoderLocked(session?.audioCompressionType ?: 8)
            }
            // Whatever queued up meanwhile is already late.
            dropOldest(audioQueue.size - AudioBacklog.KEEP)

            while (isRunning && gen == generation) {
                val au = try {
                    audioQueue.poll(100, TimeUnit.MILLISECONDS)
                } catch (_: InterruptedException) {
                    break
                } ?: continue
                dropOldest(backlog.excess(audioQueue.size))

                val ct = session?.audioCompressionType ?: 8
                val spf = if (ct == 4) 1024L else 480L
                val ptsUs = (frameIndex * spf * 1_000_000L) / SAMPLE_RATE
                frameIndex++

                synchronized(decoderLock) {
                    if (!isRunning) return@synchronized
                    ensureDecoderLocked(ct)
                    feedDecoderLocked(au, ptsUs)
                    drainDecoderLocked()
                }
            }
        } finally {
            synchronized(decoderLock) {
                releaseDecoderLocked()
            }
        }
    }

    private fun dropOldest(count: Int) {
        if (count <= 0) return
        repeat(count) { audioQueue.poll() }
        AirPlayDebugLog.log(TAG, "Skipped $count late audio packets to catch up")
    }

    private fun ensureDecoderLocked(compressionType: Int) {
        if (codec != null && currentCompressionType == compressionType) return
        releaseDecoderLocked()

        try {
            val format = MediaFormat.createAudioFormat("audio/mp4a-latm", SAMPLE_RATE, CHANNELS)
            val csd = if (compressionType == 4) {
                // AAC-LC: 44100 Hz, stereo, 1024 samples/frame
                byteArrayOf(0x12, 0x10)
            } else {
                // AAC-ELD (ct=8): 44100 Hz, stereo, 480 samples/frame
                byteArrayOf(0xF8.toByte(), 0xE8.toByte(), 0x50, 0x00)
            }
            format.setByteBuffer("csd-0", ByteBuffer.wrap(csd))

            val mc = MediaCodec.createDecoderByType("audio/mp4a-latm")
            mc.configure(format, null, null, 0)
            mc.start()
            codec = mc
            currentCompressionType = compressionType

            createAudioTrackLocked(SAMPLE_RATE, CHANNELS)
            AirPlayDebugLog.log(TAG, "Audio decoder started (ct=$compressionType, csd=${csd.joinToString("") { "%02x".format(it) }})")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to init AudioDecoder: ${e.message}", e)
            AirPlayDebugLog.log(TAG, "Failed to init AudioDecoder: ${e.message}")
        }
    }

    private fun createAudioTrackLocked(sampleRate: Int, channels: Int) {
        try {
            audioTrack?.stop()
            audioTrack?.release()
        } catch (_: Exception) {}

        val channelMask = if (channels == 1) AudioFormat.CHANNEL_OUT_MONO else AudioFormat.CHANNEL_OUT_STEREO
        val minBuf = AudioTrack.getMinBufferSize(sampleRate, channelMask, AudioFormat.ENCODING_PCM_16BIT)
            .coerceAtLeast(4096)

        val track = AudioTrack(
            AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_MEDIA)
                .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                .build(),
            AudioFormat.Builder()
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .setSampleRate(sampleRate)
                .setChannelMask(channelMask)
                .build(),
            minBuf * 2,
            AudioTrack.MODE_STREAM,
            AudioManager.AUDIO_SESSION_ID_GENERATE
        )
        track.setVolume(currentVolumeGain)
        track.play()
        audioTrack = track
    }

    private fun feedDecoderLocked(au: ByteArray, ptsUs: Long) {
        val mc = codec ?: return
        try {
            val inIdx = mc.dequeueInputBuffer(10_000)
            if (inIdx >= 0) {
                val buf = mc.getInputBuffer(inIdx)
                buf?.clear()
                buf?.put(au)
                mc.queueInputBuffer(inIdx, 0, au.size, ptsUs, 0)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Audio feed error: ${e.message}")
        }
    }

    private fun drainDecoderLocked() {
        val mc = codec ?: return
        val info = outputBufferInfo
        try {
            while (true) {
                val outIdx = mc.dequeueOutputBuffer(info, 0)
                when {
                    outIdx >= 0 -> {
                        val outBuf = mc.getOutputBuffer(outIdx)
                        if (outBuf != null && info.size > 0) {
                            outBuf.position(info.offset)
                            outBuf.limit(info.offset + info.size)
                            audioTrack?.write(outBuf, info.size, AudioTrack.WRITE_BLOCKING)
                        }
                        mc.releaseOutputBuffer(outIdx, false)
                    }
                    outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                        val outFmt = mc.outputFormat
                        val sr = if (outFmt.containsKey(MediaFormat.KEY_SAMPLE_RATE)) outFmt.getInteger(MediaFormat.KEY_SAMPLE_RATE) else SAMPLE_RATE
                        val ch = if (outFmt.containsKey(MediaFormat.KEY_CHANNEL_COUNT)) outFmt.getInteger(MediaFormat.KEY_CHANNEL_COUNT) else CHANNELS
                        AirPlayDebugLog.log(TAG, "Audio output format changed: ${sr}Hz, ${ch}ch")
                        if (sr != SAMPLE_RATE || ch != CHANNELS) {
                            createAudioTrackLocked(sr, ch)
                        }
                    }
                    else -> break
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Audio drain error: ${e.message}")
        }
    }

    private fun releaseDecoderLocked() {
        try {
            codec?.stop()
            codec?.release()
        } catch (_: Exception) {}
        codec = null
        currentCompressionType = -1

        try {
            audioTrack?.stop()
            audioTrack?.release()
        } catch (_: Exception) {}
        audioTrack = null
    }
}

/**
 * Finds queued audio that playback will never work off by itself. Audio is played at the speed
 * it arrives, so a queue that builds up during a stall would delay the sound for good.
 *
 * Packets also arrive in bursts, so only the lowest depth seen over [WINDOW] packets counts.
 */
internal class AudioBacklog {
    private var lowest = Int.MAX_VALUE
    private var seen = 0

    /** Call once per packet with the packets still queued; returns how many to skip. */
    fun excess(queued: Int): Int {
        lowest = minOf(lowest, queued)
        if (++seen < WINDOW) return 0
        val stuck = lowest
        lowest = Int.MAX_VALUE
        seen = 0
        return if (stuck > ALLOWED) stuck - KEEP else 0
    }

    companion object {
        /** About half a second of AAC-ELD, whose packets last 11 ms. */
        const val WINDOW = 46
        const val ALLOWED = 8
        const val KEEP = 3
    }
}
