package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Test

/**
 * Unit tests for [RtpPacket].
 *
 * Verifies that every field of the 12-byte fixed header is parsed correctly,
 * extension and CSRC list skipping works, and edge cases are rejected cleanly.
 */
class RtpPacketTest {

    // ── Builder helper ────────────────────────────────────────────────────────

    /**
     * Builds a minimal valid RTP packet byte array.
     *
     * Default: version=2, no padding/extension/csrc, marker=false, PT=96,
     * seq=1, timestamp=90000, SSRC=0, payload=[0xAB, 0xCD].
     */
    private fun buildRtp(
        version:     Int     = 2,
        padding:     Boolean = false,
        extension:   Boolean = false,
        csrcCount:   Int     = 0,
        marker:      Boolean = false,
        payloadType: Int     = 96,
        seqNum:      Int     = 1,
        timestamp:   Long    = 90000L,
        ssrc:        Long    = 0L,
        payload:     ByteArray = byteArrayOf(0xAB.toByte(), 0xCD.toByte()),
        csrcs:       List<Long> = emptyList(),
        extHeader:   ByteArray? = null     // 4+ bytes: 2B profile + 2B length + N*4 words
    ): ByteArray {
        val buf = mutableListOf<Byte>()

        // Byte 0: V(2) P(1) X(1) CC(4)
        var b0 = (version and 0x3) shl 6
        if (padding)   b0 = b0 or 0x20
        if (extension) b0 = b0 or 0x10
        b0 = b0 or (csrcCount and 0x0F)
        buf += b0.toByte()

        // Byte 1: M(1) PT(7)
        var b1 = (payloadType and 0x7F)
        if (marker) b1 = b1 or 0x80
        buf += b1.toByte()

        // Bytes 2-3: sequence number (big-endian)
        buf += ((seqNum shr 8) and 0xFF).toByte()
        buf += (seqNum and 0xFF).toByte()

        // Bytes 4-7: timestamp (big-endian)
        buf += ((timestamp shr 24) and 0xFF).toByte()
        buf += ((timestamp shr 16) and 0xFF).toByte()
        buf += ((timestamp shr 8)  and 0xFF).toByte()
        buf += (timestamp and 0xFF).toByte()

        // Bytes 8-11: SSRC (big-endian)
        buf += ((ssrc shr 24) and 0xFF).toByte()
        buf += ((ssrc shr 16) and 0xFF).toByte()
        buf += ((ssrc shr 8)  and 0xFF).toByte()
        buf += (ssrc and 0xFF).toByte()

        // CSRC list
        csrcs.forEach { c ->
            buf += ((c shr 24) and 0xFF).toByte()
            buf += ((c shr 16) and 0xFF).toByte()
            buf += ((c shr  8) and 0xFF).toByte()
            buf += (c and 0xFF).toByte()
        }

        // Extension header
        extHeader?.forEach { buf += it }

        // Payload
        payload.forEach { buf += it }

        return buf.toByteArray()
    }

    // ── Basic parsing ─────────────────────────────────────────────────────────

    @Test
    fun `parses version 2`() {
        val pkt = RtpPacket.parse(buildRtp())!!
        assertEquals("Version must be 2", 2, pkt.version)
    }

    @Test
    fun `parses payload type`() {
        val pkt = RtpPacket.parse(buildRtp(payloadType = 96))!!
        assertEquals(96, pkt.payloadType)
    }

    @Test
    fun `parses sequence number`() {
        val pkt = RtpPacket.parse(buildRtp(seqNum = 12345))!!
        assertEquals(12345, pkt.sequenceNumber)
    }

    @Test
    fun `parses timestamp`() {
        val pkt = RtpPacket.parse(buildRtp(timestamp = 270000L))!!
        assertEquals(270000L, pkt.timestamp)
    }

    @Test
    fun `parses SSRC`() {
        val pkt = RtpPacket.parse(buildRtp(ssrc = 0xDEADBEEFL))!!
        assertEquals(0xDEADBEEFL, pkt.ssrc)
    }

    @Test
    fun `parses marker bit set`() {
        val pkt = RtpPacket.parse(buildRtp(marker = true))!!
        assertTrue("Marker bit must be true", pkt.marker)
    }

    @Test
    fun `parses marker bit clear`() {
        val pkt = RtpPacket.parse(buildRtp(marker = false))!!
        assertFalse("Marker bit must be false", pkt.marker)
    }

    @Test
    fun `parses padding flag`() {
        val pkt = RtpPacket.parse(buildRtp(padding = true))!!
        assertTrue(pkt.padding)
    }

    @Test
    fun `payload is correctly extracted`() {
        val payload = byteArrayOf(0x28, 0x01, 0x02, 0x03)
        val pkt     = RtpPacket.parse(buildRtp(payload = payload))!!
        assertArrayEquals("Payload must match", payload, pkt.payload)
    }

    @Test
    fun `isValid true for well-formed packet`() {
        assertTrue(RtpPacket.parse(buildRtp())!!.isValid)
    }

    // ── CSRC list ─────────────────────────────────────────────────────────────

    @Test
    fun `parses packet with 2 CSRC entries`() {
        val csrcs   = listOf(0x11223344L, 0x55667788L)
        val payload = byteArrayOf(0x28)
        val data    = buildRtp(csrcCount = 2, csrcs = csrcs, payload = payload)
        val pkt     = RtpPacket.parse(data)
        assertNotNull("Must parse with CSRC list", pkt)
        assertEquals(2, pkt!!.csrcCount)
        assertArrayEquals("Payload after CSRC list", payload, pkt.payload)
    }

    // ── Extension header ──────────────────────────────────────────────────────

    @Test
    fun `parses packet with extension header`() {
        // Extension: 2B profile=0x0000, 2B length=1 (one 4-byte word), 4B ext data
        val ext     = byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
        val payload = byteArrayOf(0x41)
        val data    = buildRtp(extension = true, extHeader = ext, payload = payload)
        val pkt     = RtpPacket.parse(data)
        assertNotNull("Must parse packet with extension", pkt)
        assertArrayEquals("Payload after extension", payload, pkt!!.payload)
    }

    // ── Rejection cases ───────────────────────────────────────────────────────

    @Test
    fun `returns null for empty byte array`() {
        assertNull(RtpPacket.parse(ByteArray(0)))
    }

    @Test
    fun `returns null for 11-byte array (too short)`() {
        assertNull(RtpPacket.parse(ByteArray(11)))
    }

    @Test
    fun `returns null for version not 2`() {
        val data = buildRtp(version = 1)
        assertNull("Version != 2 must be rejected", RtpPacket.parse(data))
    }

    @Test
    fun `returns null when header end equals data size (no payload)`() {
        // 12-byte fixed header with no payload bytes
        val data = buildRtp(payload = ByteArray(0))
        assertNull("Packet with no payload must be rejected", RtpPacket.parse(data))
    }

    // ── Sequence wrapping ─────────────────────────────────────────────────────

    @Test
    fun `sequence number max value 65535`() {
        val pkt = RtpPacket.parse(buildRtp(seqNum = 65535))!!
        assertEquals(65535, pkt.sequenceNumber)
    }

    @Test
    fun `sequence number 0 is valid`() {
        val pkt = RtpPacket.parse(buildRtp(seqNum = 0))!!
        assertEquals(0, pkt.sequenceNumber)
    }

    // ── Equality ──────────────────────────────────────────────────────────────

    @Test
    fun `two packets with same bytes are equal`() {
        val a = RtpPacket.parse(buildRtp(seqNum = 42))!!
        val b = RtpPacket.parse(buildRtp(seqNum = 42))!!
        assertEquals("Same-content packets must be equal", a, b)
    }

    @Test
    fun `packets with different sequence numbers are not equal`() {
        val a = RtpPacket.parse(buildRtp(seqNum = 1))!!
        val b = RtpPacket.parse(buildRtp(seqNum = 2))!!
        assertNotEquals("Different seq must not be equal", a, b)
    }

    // ── Constants ─────────────────────────────────────────────────────────────

    @Test
    fun `FIXED_HEADER_SIZE is 12`() {
        assertEquals(12, RtpPacket.FIXED_HEADER_SIZE)
    }

    @Test
    fun `EXPECTED_VERSION is 2`() {
        assertEquals(2, RtpPacket.EXPECTED_VERSION)
    }
}
