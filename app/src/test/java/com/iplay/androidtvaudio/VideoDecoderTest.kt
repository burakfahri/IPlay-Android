package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Test

/**
 * Unit tests for [VideoDecoder].
 *
 * MediaCodec requires a real Android device or emulator, so these tests focus
 * on the state-machine logic (lifecycle flags, null-safety, guard clauses)
 * that runs on the JVM with Android stubs returning default values.
 *
 * Full codec integration is covered by the instrumented tests on a real device.
 */
class VideoDecoderTest {

    // ── Initial state ─────────────────────────────────────────────────────────

    @Test
    fun `isRunning is false before start`() {
        assertFalse("Decoder must not report running before start()",
            VideoDecoder().isRunning)
    }

    // ── stop / release without start ──────────────────────────────────────────

    @Test
    fun `stop when not running does not throw`() {
        VideoDecoder().stop()   // must not throw
    }

    @Test
    fun `release when not configured does not throw`() {
        VideoDecoder().release()   // must not throw
    }

    @Test
    fun `isRunning is false after stop`() {
        val d = VideoDecoder()
        d.stop()
        assertFalse(d.isRunning)
    }

    @Test
    fun `isRunning is false after release`() {
        val d = VideoDecoder()
        d.release()
        assertFalse(d.isRunning)
    }

    // ── decode without start ──────────────────────────────────────────────────

    @Test
    fun `decode before start does not throw`() {
        val d = VideoDecoder()
        // Should be a no-op (isRunning=false guard)
        d.decode(byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x67))  // SPS NAL
    }

    @Test
    fun `decode empty payload does not throw`() {
        VideoDecoder().decode(ByteArray(0))
    }

    @Test
    fun `decode 4-byte payload below MIN_NAL_SIZE does not throw`() {
        // 4 bytes = start code only, no NAL type byte → below MIN_NAL_SIZE=5
        VideoDecoder().decode(byteArrayOf(0x00, 0x00, 0x00, 0x01))
    }

    // ── Multiple stop / release idempotency ───────────────────────────────────

    @Test
    fun `calling stop twice does not throw`() {
        val d = VideoDecoder()
        d.stop()
        d.stop()
    }

    @Test
    fun `calling release twice does not throw`() {
        val d = VideoDecoder()
        d.release()
        d.release()
    }
}
