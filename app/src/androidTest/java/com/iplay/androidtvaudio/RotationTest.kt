package com.iplay.androidtvaudio

import android.graphics.ImageFormat
import android.media.ImageReader
import android.media.MediaCodec
import android.os.Handler
import android.os.HandlerThread
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.DataInputStream
import java.io.EOFException
import java.net.InetAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicInteger

/**
 * Replays what an iPhone sends when it is rotated, through the real receiver and decoder, and
 * checks that pictures keep coming out. Needs a device: the freeze it guards against is in the
 * hardware decoder. The clips are generated test patterns; nothing is shown on screen.
 */
@RunWith(AndroidJUnit4::class)
class RotationTest {
    private class Packet(val type: Int, val payload: ByteArray)
    private class Clip(val width: Int, val height: Int, val setup: Packet, val frames: List<Packet>)

    private val landscape = load("landscape.packets", 3840, 1766)
    private val portrait = load("portrait.packets", 994, 2160)

    private val shown = AtomicInteger()
    private val thread = HandlerThread("RotationTest").apply { start() }
    private lateinit var screen: ImageReader
    private lateinit var receiver: MirroringVideoReceiver
    private lateinit var decoder: VideoDecoder
    private lateinit var phone: Socket

    @Before fun setUp() {
        screen = ImageReader.newInstance(1920, 1080, ImageFormat.PRIVATE, 4)
        screen.setOnImageAvailableListener({ r ->
            r.acquireNextImage()?.close()
            shown.incrementAndGet()
        }, Handler(thread.looper))
        AirPlayService.videoSurface = screen.surface
        connect()
    }

    @After fun tearDown() {
        disconnect()
        AirPlayService.videoSurface = null
        screen.close()
        thread.quitSafely()
    }

    @Test fun rotate() = check("rotate") {
        send(it)
    }

    @Test fun rotateAfterPause() = check("pause, rotate") {
        Thread.sleep(1500)
        send(it)
    }

    /** iOS sometimes repeats the stream setup and then sends nothing until the picture changes. */
    @Test fun rotateAfterSetupWithoutFrames() = check("setup without frames, rotate") {
        send(other(it).setup, other(it))
        Thread.sleep(300)
        send(it)
    }

    @Test fun rotateAfterTwoSetupsWithoutFrames() = check("two setups without frames, rotate") {
        repeat(2) { _ -> send(other(it).setup, other(it)); Thread.sleep(300) }
        send(it)
    }

    @Test fun sameSizeAfterSetupWithoutFrames() = check("setup without frames, same size") {
        send(landscape.setup, landscape)
        Thread.sleep(300)
        send(landscape)
    }

    /** Whatever jams the hardware, the picture must be back with the next stream setup. */
    @Test fun recoversWhenDecoderIsStuck() {
        send(landscape)
        assertEquals("first picture", true, waitForPicture(0, 5000))
        // Setups in buffers of their own jam MediaTek decoders; elsewhere this test proves nothing.
        val setup = byteArrayOf(0, 0, 0, 1) + landscape.setup.payload.drop(33)
        for (i in 1..20) decoder.decode(setup, 0L, MediaCodec.BUFFER_FLAG_CODEC_CONFIG)
        Log.i(TAG, "RESULT recovery: decoder stuck = ${decoder.isStuck}")
        assumeTrue("decoder can't be jammed on this device", decoder.isStuck)
        val before = shown.get()
        send(portrait)
        assertEquals("picture back", true, waitForPicture(before))
        Log.i(TAG, "RESULT recovery: picture is back")
    }

    private fun other(c: Clip) = if (c === landscape) portrait else landscape

    /** Runs [step] with the next orientation [ROUNDS] times and counts how often the picture froze. */
    private fun check(name: String, step: (Clip) -> Unit) {
        send(landscape)
        assertEquals("first picture", true, waitForPicture(0, 5000))
        var frozen = 0
        for (round in 1..ROUNDS) {
            val clip = if (round % 2 == 1) portrait else landscape
            Thread.sleep(250) // let the last pictures out, so they don't count for this round
            val before = shown.get()
            step(clip)
            if (!waitForPicture(before)) {
                frozen++
                Log.w(TAG, "$name: round $round frozen, ${shown.get() - before} pictures")
                disconnect(); connect(); send(clip); waitForPicture(shown.get())
            }
        }
        Log.i(TAG, "RESULT $name: $frozen of $ROUNDS frozen")
        assertEquals("$name: frozen", 0, frozen)
    }

    private fun waitForPicture(before: Int, timeoutMs: Long = 2000): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            if (shown.get() > before) return true
            Thread.sleep(10)
        }
        return false
    }

    private fun connect() {
        receiver = MirroringVideoReceiver()
        decoder = VideoDecoder()
        receiver.start(RtspSessionState(serverVideoPort = PORT), decoder)
        for (attempt in 1..50) {
            try { phone = Socket(InetAddress.getLoopbackAddress(), PORT); return } catch (_: Exception) { Thread.sleep(20) }
        }
        throw AssertionError("receiver not listening")
    }

    private fun disconnect() {
        phone.close()
        receiver.stop()
        decoder.release()
    }

    private fun send(clip: Clip) {
        send(clip.setup, clip)
        for (f in clip.frames) {
            send(f, clip)
            Thread.sleep(1000L / 24)
        }
    }

    private fun send(p: Packet, clip: Clip) {
        val header = ByteBuffer.allocate(128).order(ByteOrder.LITTLE_ENDIAN)
        header.putInt(0, p.payload.size).put(4, p.type.toByte())
        header.putFloat(16, clip.width.toFloat()).putFloat(20, clip.height.toFloat())
        header.putFloat(56, clip.width.toFloat()).putFloat(60, clip.height.toFloat())
        phone.getOutputStream().apply { write(header.array()); write(p.payload); flush() }
    }

    /** Asset layout: type (1 = setup, 0 = frame), 32-bit length, payload as it follows the 128-byte header. */
    private fun load(name: String, width: Int, height: Int): Clip {
        val packets = mutableListOf<Packet>()
        DataInputStream(InstrumentationRegistry.getInstrumentation().context.assets.open(name).buffered()).use { d ->
            try {
                while (true) {
                    val type = d.readByte().toInt()
                    packets += Packet(type, ByteArray(d.readInt()).also { d.readFully(it) })
                }
            } catch (_: EOFException) {}
        }
        return Clip(width, height, packets.first(), packets.drop(1))
    }

    private companion object {
        const val TAG = "RotationTest"
        const val PORT = 7199
        const val ROUNDS = 12
    }
}
