package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

/**
 * Unit tests for [RtspSessionState].
 *
 * Verifies phase transitions, derived properties, and default values.
 */
class RtspSessionStateTest {

    // ── Defaults ──────────────────────────────────────────────────────────────

    @Test
    fun `initial phase is IDLE`() {
        val s = RtspSessionState()
        assertEquals("New session must start in IDLE", RtspSessionState.Phase.IDLE, s.phase)
    }

    @Test
    fun `sessionId is non-blank by default`() {
        val s = RtspSessionState()
        assertTrue("sessionId must be non-blank", s.sessionId.isNotBlank())
    }

    @Test
    fun `two sessions have different sessionIds`() {
        val a = RtspSessionState()
        val b = RtspSessionState()
        assertNotEquals("Each session must have a unique ID", a.sessionId, b.sessionId)
    }

    @Test
    fun `sdpInfo is null by default`() {
        assertNull(RtspSessionState().sdpInfo)
    }

    @Test
    fun `serverVideoPort defaults to Constants VIDEO_PORT`() {
        assertEquals(Constants.VIDEO_PORT, RtspSessionState().serverVideoPort)
    }

    @Test
    fun `serverAudioPort defaults to Constants AUDIO_PORT`() {
        assertEquals(Constants.AUDIO_PORT, RtspSessionState().serverAudioPort)
    }

    // ── hasValidSdp ───────────────────────────────────────────────────────────

    @Test
    fun `hasValidSdp is false when sdpInfo is null`() {
        assertFalse(RtspSessionState(sdpInfo = null).hasValidSdp)
    }

    @Test
    fun `hasValidSdp is true when sdpInfo is set`() {
        val sdp = SdpParser.parse("a=frameSize:96 1280 720")
        assertTrue(RtspSessionState(sdpInfo = sdp).hasValidSdp)
    }

    // ── isStreaming ───────────────────────────────────────────────────────────

    @Test
    fun `isStreaming is false in IDLE`() {
        assertFalse(RtspSessionState(phase = RtspSessionState.Phase.IDLE).isStreaming)
    }

    @Test
    fun `isStreaming is false in ANNOUNCED`() {
        assertFalse(RtspSessionState(phase = RtspSessionState.Phase.ANNOUNCED).isStreaming)
    }

    @Test
    fun `isStreaming is false in SETUP_DONE`() {
        assertFalse(RtspSessionState(phase = RtspSessionState.Phase.SETUP_DONE).isStreaming)
    }

    @Test
    fun `isStreaming is true only in RECORDING`() {
        assertTrue(RtspSessionState(phase = RtspSessionState.Phase.RECORDING).isStreaming)
    }

    @Test
    fun `isStreaming is false in TORN_DOWN`() {
        assertFalse(RtspSessionState(phase = RtspSessionState.Phase.TORN_DOWN).isStreaming)
    }

    // ── isEncrypted ───────────────────────────────────────────────────────────

    @Test
    fun `isEncrypted is false when sdpInfo is null`() {
        assertFalse(RtspSessionState(sdpInfo = null).isEncrypted)
    }

    @Test
    fun `isEncrypted is false when sdp has no AES keys`() {
        val sdp = SdpParser.parse("m=video 0 RTP/AVP 96")
        assertFalse(RtspSessionState(sdpInfo = sdp).isEncrypted)
    }

    @Test
    fun `isEncrypted is true when sdp has AES keys`() {
        val key = Base64.getEncoder().encodeToString(ByteArray(16) { 1 })
        val iv  = Base64.getEncoder().encodeToString(ByteArray(16) { 2 })
        val sdp = SdpParser.parse("a=aeskey:$key\na=aesiv:$iv\n")
        assertTrue(RtspSessionState(sdpInfo = sdp).isEncrypted)
    }

    // ── Phase transitions (via copy) ──────────────────────────────────────────

    @Test
    fun `copy preserves sessionId across phase transitions`() {
        val s1 = RtspSessionState()
        val s2 = s1.copy(phase = RtspSessionState.Phase.ANNOUNCED)
        val s3 = s2.copy(phase = RtspSessionState.Phase.RECORDING)
        assertEquals("sessionId must survive phase transitions", s1.sessionId, s3.sessionId)
    }

    @Test
    fun `full RTSP lifecycle phases`() {
        var s = RtspSessionState()
        assertEquals(RtspSessionState.Phase.IDLE, s.phase)

        s = s.copy(phase = RtspSessionState.Phase.ANNOUNCED)
        assertEquals(RtspSessionState.Phase.ANNOUNCED, s.phase)

        s = s.copy(phase = RtspSessionState.Phase.SETUP_DONE)
        assertEquals(RtspSessionState.Phase.SETUP_DONE, s.phase)

        s = s.copy(phase = RtspSessionState.Phase.RECORDING)
        assertTrue("Must be streaming in RECORDING", s.isStreaming)

        s = s.copy(phase = RtspSessionState.Phase.TORN_DOWN)
        assertFalse("Not streaming after TEARDOWN", s.isStreaming)
    }

    // ── phaseName ─────────────────────────────────────────────────────────────

    @Test
    fun `phaseName for IDLE is human-readable`() {
        assertEquals("Idle", RtspSessionState(phase = RtspSessionState.Phase.IDLE).phaseName)
    }

    @Test
    fun `phaseName for SETUP_DONE is human-readable`() {
        assertEquals("Setup done", RtspSessionState(phase = RtspSessionState.Phase.SETUP_DONE).phaseName)
    }
}
