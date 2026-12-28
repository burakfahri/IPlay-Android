package com.iplay.androidtvaudio

import android.content.SharedPreferences
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.mockito.kotlin.any
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.mock
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import java.util.Locale

class SenderVolumeTest {
    private val heard = mutableListOf<Float>()
    private val handler = RtspHandler(HapPairing(), { _, _ -> }, onVolumeChange = { heard += SenderVolume.db })
    private val locale = Locale.getDefault()

    private var gain = -1f
    private val player = mock<VideoPlayer> { on { setVolume(any()) } doAnswer { gain = it.getArgument(0) } }

    @Before fun setUp() { SenderVolume.db = 0f; AirPlayVideo.player = player }

    @After fun tearDown() { SenderVolume.db = 0f; AirPlayVideo.player = null; Locale.setDefault(locale) }

    private fun send(method: String, uri: String = "rtsp://tv/1", body: String = "") = handler.handle(
        RtspRequest(method, uri, "RTSP/1.0", mapOf("cseq" to "1"), body)
    )

    @Test fun `sender volume reaches mirrored sound and the video player`() {
        send("SET_PARAMETER", body = "volume: -20.000000\r\n")
        assertEquals(listOf(-20f), heard)
        assertEquals(0.1f, gain, 1e-4f)
    }

    @Test fun `a sender that asks gets the last volume back, not full`() {
        send("SET_PARAMETER", body = "volume: -12.5\r\n")
        Locale.setDefault(Locale("tr", "TR"))
        assertTrue(send("GET_PARAMETER", body = "volume\r\n").body.contains("volume: -12.500000"))
    }

    @Test fun `every change is kept for the next start, without a mirroring session`() {
        val stored = mutableMapOf<String, Float>()
        val editor = mock<SharedPreferences.Editor>()
        whenever(editor.putFloat(any(), any())).thenAnswer { stored[it.getArgument(0)] = it.getArgument(1); editor }
        val prefs = mock<SharedPreferences>()
        whenever(prefs.edit()).thenReturn(editor)
        whenever(prefs.getFloat(any(), any())).thenAnswer { stored[it.getArgument(0)] ?: it.getArgument<Float>(1) }

        SenderVolume.keepIn(prefs)
        assertEquals("full until a sender says otherwise", 0f, SenderVolume.db, 0f)
        send("SET_PARAMETER", body = "volume: -15.0\r\n")
        verify(editor).apply()

        SenderVolume.db = 0f; stored["sender_volume_db"] = -15f // a restart
        SenderVolume.keepIn(prefs)
        assertEquals(-15f, SenderVolume.db, 0f)
    }

    @Test fun `mute is silent and full is unchanged`() {
        assertEquals(0f, SenderVolume.gainOf(-144f), 0f)
        assertEquals(1f, SenderVolume.gainOf(0f), 0f)
    }
}
