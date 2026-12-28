package com.iplay.androidtvaudio

import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Build
import android.os.Process
import android.util.Log
import android.view.Surface
import java.nio.ByteBuffer
import kotlin.concurrent.thread

/**
 * Hardware H.264 / H.265 (HEVC) decoder backed by Android's [MediaCodec] API.
 *
 * Input queueing and output draining are decoupled onto separate locks and a
 * dedicated [VideoDecoderDrain] thread so decoded frames render immediately
 * without waiting for the next incoming network packet.
 */
class VideoDecoder {

    private val TAG = "VideoDecoder"
    private val inputLock = Any()
    private val outputLock = Any()
    private val outputBufferInfo = MediaCodec.BufferInfo()

    @Volatile private var codec: MediaCodec? = null
    @Volatile private var drainThread: Thread? = null

    @Volatile
    var isRunning: Boolean = false
        private set

    @Volatile
    var currentMimeType: String = MediaFormat.MIMETYPE_VIDEO_AVC
        private set

    @Volatile
    var configuredSurface: Surface? = null
        private set

    private var loggedFirstFrame = false

    /** How long to wait before showing a frame the decoder has returned. */
    private var finishDelayMs = 0L

    // ── Lifecycle ──────────────────────────────────────────────────────────────

    /**
     * Configures the codec for adaptive H.264 or H.265 decoding into [surface].
     * Safe to call multiple times — releases the previous codec first.
     */
    fun configure(
        surface: Surface,
        width: Int,
        height: Int,
        mimeType: String = MediaFormat.MIMETYPE_VIDEO_AVC
    ) {
        synchronized(inputLock) {
            releaseLocked()
            synchronized(outputLock) {
                currentMimeType = mimeType
                configuredSurface = surface
                isStuck = false
                val format = MediaFormat.createVideoFormat(mimeType, width, height)
                format.setInteger(MediaFormat.KEY_MAX_WIDTH, 3840)
                format.setInteger(MediaFormat.KEY_MAX_HEIGHT, 2160)
                format.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, MAX_INPUT_BYTES)
                if (Build.VERSION.SDK_INT >= 23) {
                    format.setInteger(MediaFormat.KEY_PRIORITY, 0)
                }
                // Some decoders hold each frame until the next one arrives, which adds a frame of delay
                // and makes network jitter visible. MediaTek (Fire TV) has its own key for this.
                // Decoders ignore keys they don't know.
                format.setInteger("low-latency", 1)
                format.setInteger("vdec-lowlatency", 1)
                val mc = MediaCodec.createDecoderByType(mimeType)
                mc.configure(format, surface, null /* crypto */, 0 /* flags */)
                codec = mc
                Log.d(TAG, "Decoder configured ($mimeType): ${width}×$height")
            }
        }
    }

    /** Starts the codec and its dedicated output drain thread. */
    fun start() {
        synchronized(inputLock) {
            synchronized(outputLock) {
                loggedFirstFrame = false
                codec?.let {
                    it.start()
                    isRunning = true
                    finishDelayMs = if (".MTK." in it.name) MTK_FINISH_DELAY_MS else 0L
                    drainThread = thread(name = "VideoDecoderDrain", isDaemon = true) {
                        runOutputDrainLoop()
                    }
                    Log.d(TAG, "Decoder started ($currentMimeType)")
                }
            }
        }
    }

    /** The codec stopped taking input. It doesn't recover; [configure] a new one. */
    @Volatile
    var isStuck: Boolean = false
        private set

    /** Stops the codec without releasing its resources (can be restarted). */
    fun stop() {
        synchronized(inputLock) {
            stopLocked()
        }
    }

    /** Stops and releases the codec. Must be called to free GPU resources. */
    fun release() {
        synchronized(inputLock) {
            releaseLocked()
        }
    }

    private fun stopLocked() {
        isRunning = false
        val dt = drainThread
        drainThread = null
        if (dt != null && dt !== Thread.currentThread()) {
            dt.interrupt()
            try {
                dt.join(300)
            } catch (_: InterruptedException) {}
        }
        synchronized(outputLock) {
            try {
                codec?.stop()
            } catch (e: Exception) {
                Log.w(TAG, "stop: ${e.message}")
            }
        }
    }

    private fun releaseLocked() {
        stopLocked()
        synchronized(outputLock) {
            try {
                codec?.release()
            } catch (e: Exception) {
                Log.w(TAG, "release: ${e.message}")
            }
            codec = null
            configuredSurface = null
        }
    }

    // ── Decoding ───────────────────────────────────────────────────────────────

    /** Submits one H.264/H.265 Annex-B access unit to the decoder input queue. */
    fun decode(nalUnit: ByteArray, presentationTimeUs: Long = 0L, flags: Int = 0) {
        decode(nalUnit, 0, nalUnit.size, presentationTimeUs, flags, null)
    }

    /**
     * Submits an Annex-B slice/access unit from [nalUnit] (`[offset, offset+length)`),
     * optionally preceded by [prefix] (e.g. cached VPS/SPS/PPS), directly into the MediaCodec
     * input ByteBuffer without intermediate array concatenation.
     */
    fun decode(
        nalUnit: ByteArray,
        offset: Int,
        length: Int,
        presentationTimeUs: Long = 0L,
        flags: Int = 0,
        prefix: ByteArray? = null
    ) {
        synchronized(inputLock) {
            val c = codec ?: return
            if (!isRunning) return
            val totalLen = length + (prefix?.size ?: 0)
            if (totalLen < MIN_NAL_SIZE) return

            try {
                var inputIndex = -1
                for (attempt in 0 until 30) {
                    inputIndex = c.dequeueInputBuffer(10_000L)
                    if (inputIndex >= 0 || !isRunning) break
                }
                if (inputIndex < 0) {
                    isStuck = isRunning
                    AirPlayDebugLog.log(TAG, "WARN: Dropped video frame (${totalLen}B) — no input buffer after 300ms")
                    return
                }

                val buf: ByteBuffer = c.getInputBuffer(inputIndex) ?: return
                buf.clear()
                if (prefix != null) {
                    buf.put(prefix)
                }
                buf.put(nalUnit, offset, length)

                c.queueInputBuffer(inputIndex, 0, totalLen, presentationTimeUs, flags)
            } catch (e: Exception) {
                if (isRunning) {
                    Log.e(TAG, "decode error: ${e.message}")
                    AirPlayDebugLog.log(TAG, "decode error: ${e.message}")
                }
            }
        }
    }

    // ── Output drain ──────────────────────────────────────────────────────────

    private fun runOutputDrainLoop() {
        try {
            Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_DISPLAY)
        } catch (_: Throwable) {}

        while (isRunning) {
            try {
                synchronized(outputLock) {
                    val c = codec ?: return
                    if (!isRunning) return
                    drainOutputBuffersLocked(c, timeoutUs = 8_000L)
                }
            } catch (e: Exception) {
                if (isRunning) {
                    Log.w(TAG, "drain error: ${e.message}")
                }
            }
        }
    }

    private fun drainOutputBuffersLocked(c: MediaCodec, timeoutUs: Long = 0L) {
        val info = outputBufferInfo
        var firstTimeout = timeoutUs
        while (isRunning) {
            val idx = c.dequeueOutputBuffer(info, firstTimeout)
            firstTimeout = 0L
            if (idx >= 0 && finishDelayMs > 0) Thread.sleep(finishDelayMs)
            when {
                idx >= 0 -> {
                    c.releaseOutputBuffer(idx, true /* render */)
                    if (!loggedFirstFrame) {
                        loggedFirstFrame = true
                        Log.i(TAG, "First decoded video frame rendered to Surface!")
                        AirPlayDebugLog.log(TAG, "First decoded video frame rendered to Surface!")
                    }
                }
                idx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                    val outFmt = c.outputFormat
                    val fmtMsg = "Output format: $outFmt"
                    Log.i(TAG, fmtMsg)
                    AirPlayDebugLog.log(TAG, fmtMsg)
                    val w = if (outFmt.containsKey("crop-right") && outFmt.containsKey("crop-left")) {
                        outFmt.getInteger("crop-right") - outFmt.getInteger("crop-left") + 1
                    } else if (outFmt.containsKey(MediaFormat.KEY_WIDTH)) {
                        outFmt.getInteger(MediaFormat.KEY_WIDTH)
                    } else 0
                    val h = if (outFmt.containsKey("crop-bottom") && outFmt.containsKey("crop-top")) {
                        outFmt.getInteger("crop-bottom") - outFmt.getInteger("crop-top") + 1
                    } else if (outFmt.containsKey(MediaFormat.KEY_HEIGHT)) {
                        outFmt.getInteger(MediaFormat.KEY_HEIGHT)
                    } else 0
                    if (w > 0 && h > 0) {
                        AirPlayService.onVideoSizeChanged?.invoke(w, h)
                    }
                }
                else -> break
            }
        }
    }

    companion object {
        private const val MAX_INPUT_BYTES  = 3840 * 2160 * 3 / 2
        private const val MIN_NAL_SIZE     = 5
        /**
         * In low-latency mode MediaTek decoders return a frame shortly before its last rows are written.
         * Shown at once, blocks of the previous scene and white specks flash up at scene cuts.
         */
        private const val MTK_FINISH_DELAY_MS = 8L
    }
}
