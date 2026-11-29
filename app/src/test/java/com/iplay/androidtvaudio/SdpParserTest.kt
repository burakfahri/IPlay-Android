package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

/**
 * Unit tests for [SdpParser].
 *
 * Verifies that every relevant SDP field is extracted correctly and that the
 * parser is robust to missing, malformed, or empty input.
 */
class SdpParserTest {

    // ── Helpers ───────────────────────────────────────────────────────────────

    private val KEY_16 = ByteArray(16) { it.toByte() }
    private val IV_16  = ByteArray(16) { (it + 16).toByte() }

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private fun sdpWith(
        aesKey: String? = null,
        aesIv:  String? = null,
        width:  Int?    = null,
        height: Int?    = null,
        videoPt: Int?   = null,
        audioPt: Int?   = null
    ): String = buildString {
        appendLine("v=0")
        appendLine("o=airplay 0 0 IN IP4 127.0.0.1")
        appendLine("s=AirTunes")
        appendLine("t=0 0")
        if (videoPt != null) appendLine("m=video 0 RTP/AVP $videoPt")
        if (width != null && height != null && videoPt != null) {
            appendLine("a=frameSize:$videoPt $width $height")
        }
        if (aesKey != null) appendLine("a=aeskey:$aesKey")
        if (aesIv  != null) appendLine("a=aesiv:$aesIv")
        if (audioPt != null) appendLine("m=audio 0 RTP/AVP $audioPt")
    }

    // ── AES encryption ────────────────────────────────────────────────────────

    @Test
    fun `parses valid AES key and IV`() {
        val sdp  = sdpWith(aesKey = b64(KEY_16), aesIv = b64(IV_16))
        val info = SdpParser.parse(sdp)

        assertTrue("hasEncryption must be true", info.hasEncryption)
        assertArrayEquals("AES key mismatch", KEY_16, info.aesKey)
        assertArrayEquals("AES IV mismatch",  IV_16,  info.aesIv)
    }

    @Test
    fun `hasEncryption is false when both fields are absent`() {
        val info = SdpParser.parse(sdpWith())
        assertFalse("hasEncryption must be false without AES fields", info.hasEncryption)
        assertNull("aesKey must be null", info.aesKey)
        assertNull("aesIv  must be null", info.aesIv)
    }

    @Test
    fun `hasEncryption is false when only key is present`() {
        val info = SdpParser.parse(sdpWith(aesKey = b64(KEY_16)))
        assertFalse("Both key and IV are needed for hasEncryption", info.hasEncryption)
        assertNotNull("aesKey should be non-null", info.aesKey)
        assertNull("aesIv must be null", info.aesIv)
    }

    @Test
    fun `hasEncryption is false when only IV is present`() {
        val info = SdpParser.parse(sdpWith(aesIv = b64(IV_16)))
        assertFalse("Both key and IV are needed for hasEncryption", info.hasEncryption)
        assertNull("aesKey must be null", info.aesKey)
        assertNotNull("aesIv should be non-null", info.aesIv)
    }

    @Test
    fun `malformed base64 AES key treated as null`() {
        val info = SdpParser.parse(sdpWith(aesKey = "!!!not-base64!!!"))
        assertNull("Malformed base64 must result in null key", info.aesKey)
        assertFalse("hasEncryption must be false with invalid key", info.hasEncryption)
    }

    @Test
    fun `malformed base64 AES IV treated as null`() {
        val info = SdpParser.parse(sdpWith(aesKey = b64(KEY_16), aesIv = "not-valid=="))
        assertNull("Malformed base64 must result in null IV", info.aesIv)
        assertFalse("hasEncryption requires valid IV", info.hasEncryption)
    }

    // ── Video dimensions ──────────────────────────────────────────────────────

    @Test
    fun `parses frameSize width and height`() {
        val info = SdpParser.parse(sdpWith(width = 1280, height = 720, videoPt = 96))
        assertEquals("Width mismatch",  1280, info.videoWidth)
        assertEquals("Height mismatch", 720,  info.videoHeight)
    }

    @Test
    fun `defaults to 1920x1080 when frameSize absent`() {
        val info = SdpParser.parse(sdpWith())
        assertEquals("Default width",  SdpParser.DEFAULT_WIDTH,  info.videoWidth)
        assertEquals("Default height", SdpParser.DEFAULT_HEIGHT, info.videoHeight)
    }

    @Test
    fun `parses 4K resolution`() {
        val info = SdpParser.parse(sdpWith(width = 3840, height = 2160, videoPt = 96))
        assertEquals("4K width",  3840, info.videoWidth)
        assertEquals("4K height", 2160, info.videoHeight)
    }

    // ── Payload types ─────────────────────────────────────────────────────────

    @Test
    fun `parses video payload type from m=video line`() {
        val info = SdpParser.parse(sdpWith(videoPt = 97))
        assertEquals("Video payload type", 97, info.videoPayloadType)
    }

    @Test
    fun `parses audio payload type from m=audio line`() {
        val info = SdpParser.parse(sdpWith(audioPt = 98))
        assertEquals("Audio payload type", 98, info.audioPayloadType)
    }

    @Test
    fun `defaults to payload type 96 when m= lines absent`() {
        val info = SdpParser.parse("v=0\ns=test\n")
        assertEquals("Default video PT", SdpParser.DEFAULT_PAYLOAD_TYPE, info.videoPayloadType)
        assertEquals("Default audio PT", SdpParser.DEFAULT_PAYLOAD_TYPE, info.audioPayloadType)
    }

    // ── Edge cases ────────────────────────────────────────────────────────────

    @Test
    fun `empty SDP body returns all defaults`() {
        val info = SdpParser.parse("")
        assertFalse("No encryption in empty SDP",  info.hasEncryption)
        assertEquals("Default width",  SdpParser.DEFAULT_WIDTH,  info.videoWidth)
        assertEquals("Default height", SdpParser.DEFAULT_HEIGHT, info.videoHeight)
    }

    @Test
    fun `extra whitespace around field values is trimmed`() {
        val sdp = "a=aeskey:  ${b64(KEY_16)}  \na=aesiv:  ${b64(IV_16)}  \n"
        val info = SdpParser.parse(sdp)
        assertTrue("Should parse key with surrounding spaces", info.hasEncryption)
        assertArrayEquals(KEY_16, info.aesKey)
    }

    @Test
    fun `full realistic AirPlay SDP parses correctly`() {
        val sdp = """
            v=0
            o=airplay 3871736682 0 IN IP4 192.168.1.100
            s=AirTunes
            t=0 0
            m=video 0 RTP/AVP 96
            a=rtpmap:96 H264/90000
            a=fmtp:96 packetization-mode=1;profile-level-id=4D4015
            a=frameSize:96 1920 1080
            a=max-prate:60.000000
            a=aeskey:${b64(KEY_16)}
            a=aesiv:${b64(IV_16)}
            m=audio 0 RTP/AVP 96
            a=rtpmap:96 AppleLossless/44100/2
        """.trimIndent()

        val info = SdpParser.parse(sdp)
        assertTrue("hasEncryption", info.hasEncryption)
        assertEquals("videoWidth",  1920, info.videoWidth)
        assertEquals("videoHeight", 1080, info.videoHeight)
        assertEquals("videoPayloadType", 96, info.videoPayloadType)
        assertEquals("audioPayloadType", 96, info.audioPayloadType)
        assertArrayEquals(KEY_16, info.aesKey)
        assertArrayEquals(IV_16,  info.aesIv)
    }
}
