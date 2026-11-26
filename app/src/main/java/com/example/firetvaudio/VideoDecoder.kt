package com.example.firetvaudio

import android.media.MediaCodec
import android.media.MediaFormat
import android.util.Log
import android.view.Surface
import java.nio.ByteBuffer

/**
 * H.264 hardware decoder backed by Android's [MediaCodec] API.
 *
 * Frames decoded by the codec are rendered directly to the [Surface] passed
 * in [configure], so no memory copy is needed — the decoded YUV data stays
 * in the GPU and is composited by SurfaceFlinger.
 *
 * Usage:
 *   decoder.configure(surface, width, height)
 *   decoder.start()
 *   // for each NAL unit (with 4-byte Annex B start code) from NaluAssembler:
 *   decoder.decode(nalUnit, presentationTimeUs)
 *   // on session end:
 *   decoder.stop()
 *   decoder.release()
 *
 * Thread-safety: [decode] may be called from the RTP receiver thread.
 * [configure]/[start]/[stop]/[release] should be called from the service thread.
 */
class VideoDecoder {

    private val TAG = "VideoDecoder"

    @Volatile private var codec: MediaCodec? = null

    @Volatile
    var isRunning: Boolean = false
        private set

    // ── Lifecycle ──────────────────────────────────────────────────────────────

    /**
     * Configures the codec for H.264 decoding into [surface].
     * Safe to call multiple times — releases the previous codec first.
     */
    fun configure(surface: Surface, width: Int, height: Int) {
        release()   // clean up any previous instance
        val format = MediaFormat.createVideoFormat(
            MediaFormat.MIMETYPE_VIDEO_AVC, width, height
        )
        format.setInteger(
            MediaFormat.KEY_MAX_INPUT_SIZE,
            MAX_INPUT_BYTES
        )
        codec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
        codec!!.configure(format, surface, null /* crypto */, 0 /* flags */)
        Log.d(TAG, "Decoder configured: ${width}×$height")
    }

    private var loggedFirstFrame = false

    /** Starts the codec. Call after [configure]. */
    fun start() {
        loggedFirstFrame = false
        codec?.let {
            it.start()
            isRunning = true
            Log.d(TAG, "Decoder started")
        }
    }

    /** Stops the codec without releasing its resources (can be restarted). */
    fun stop() {
        isRunning = false
        try {
            codec?.stop()
        } catch (e: Exception) {
            Log.w(TAG, "stop: ${e.message}")
        }
    }

    /** Stops and releases the codec. Must be called to free GPU resources. */
    fun release() {
        stop()
        try {
            codec?.release()
        } catch (e: Exception) {
            Log.w(TAG, "release: ${e.message}")
        }
        codec = null
    }

    // ── Decoding ───────────────────────────────────────────────────────────────

    /**
     * Submits one H.264 NAL unit (with 4-byte Annex B start code) to the
     * decoder input queue.
     *
     * Decoded frames are automatically released to the Surface by
     * [drainOutputBuffers], which is called after each input submission.
     *
     * SPS (type 7) and PPS (type 8) NAL units must be fed to the codec so
     * it can initialise its parameter sets; they do not produce output frames.
     */
    fun decode(nalUnit: ByteArray, presentationTimeUs: Long = 0L, flags: Int = 0) {
        val c = codec ?: return
        if (!isRunning) return
        if (nalUnit.size < MIN_NAL_SIZE) return   // start code (4) + type byte (1)

        try {
            drainOutputBuffers(c)
            val inputIndex = c.dequeueInputBuffer(INPUT_TIMEOUT_US)
            if (inputIndex < 0) return   // no buffer available right now — drop frame

            val buf: ByteBuffer = c.getInputBuffer(inputIndex) ?: return
            buf.clear()
            buf.put(nalUnit)

            c.queueInputBuffer(inputIndex, 0, nalUnit.size, presentationTimeUs, flags)

            drainOutputBuffers(c)
        } catch (e: Exception) {
            Log.e(TAG, "decode error: ${e.message}")
            AirPlayDebugLog.log(TAG, "decode error: ${e.message}")
        }
    }

    // ── Output drain ──────────────────────────────────────────────────────────

    /**
     * Releases available output buffers back to the Surface without blocking.
     * Passing render=true tells MediaCodec to composite the frame onto the Surface.
     */
    private fun drainOutputBuffers(c: MediaCodec) {
        val info = MediaCodec.BufferInfo()
        while (true) {
            val idx = c.dequeueOutputBuffer(info, 0L)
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
                else -> break   // INFO_TRY_AGAIN_LATER or unknown — nothing ready
            }
        }
    }

    companion object {
        private const val INPUT_TIMEOUT_US = 50_000L   // 50 ms
        private const val MAX_INPUT_BYTES  = 1920 * 1080 * 3 / 2
        private const val MIN_NAL_SIZE     = 5         // 4-byte start code + type byte
    }
}
