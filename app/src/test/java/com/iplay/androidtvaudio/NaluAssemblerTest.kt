package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [NaluAssembler].
 *
 * Verifies Single NAL, STAP-A, and FU-A reassembly, start-code prepending,
 * and robustness against empty/unknown payloads.
 */
class NaluAssemblerTest {

    private lateinit var asm: NaluAssembler

    @Before
    fun setUp() {
        asm = NaluAssembler()
    }

    // ── Single NAL unit (types 1–23) ──────────────────────────────────────────

    @Test
    fun `single NAL unit is returned with start code`() {
        val nal  = byteArrayOf(0x61, 0x00, 0x01, 0x02)   // type = 0x61 & 0x1F = 1
        val list = asm.extract(nal)

        assertEquals("Must return exactly one NAL", 1, list.size)
        // First 4 bytes must be the Annex B start code
        assertArrayEquals("Start code must be 00 00 00 01",
            byteArrayOf(0x00, 0x00, 0x00, 0x01), list[0].take(4).toByteArray())
        // Remaining bytes must equal the original NAL
        assertArrayEquals("NAL bytes must follow start code",
            nal, list[0].drop(4).toByteArray())
    }

    @Test
    fun `NAL type 5 (IDR slice) is returned with start code`() {
        val nal = byteArrayOf(0x65, 0xAA.toByte(), 0xBB.toByte())  // type = 5
        val list = asm.extract(nal)
        assertEquals(1, list.size)
        assertEquals(0x00.toByte(), list[0][0])
        assertEquals(0x01.toByte(), list[0][3])
    }

    @Test
    fun `NAL type 7 (SPS) is returned with start code`() {
        val nal = byteArrayOf(0x67, 0x4D, 0x00, 0x1E)   // type = 7
        val list = asm.extract(nal)
        assertEquals(1, list.size)
        assertTrue("Payload must contain SPS header",
            list[0].drop(4).toByteArray().contentEquals(nal))
    }

    @Test
    fun `NAL type 8 (PPS) is returned with start code`() {
        val nal = byteArrayOf(0x68, 0xCE.toByte(), 0x38)   // type = 8
        assertEquals(1, asm.extract(nal).size)
    }

    // ── Empty / unknown ───────────────────────────────────────────────────────

    @Test
    fun `empty payload returns empty list`() {
        assertTrue(asm.extract(ByteArray(0)).isEmpty())
    }

    @Test
    fun `unknown NAL type (type 30) returns empty list`() {
        val nal = byteArrayOf(0x1E, 0x00)  // type = 30
        assertTrue("NAL type 30 is unsupported", asm.extract(nal).isEmpty())
    }

    // ── STAP-A (type 24) ──────────────────────────────────────────────────────

    @Test
    fun `STAP-A with two NAL units returns two elements`() {
        val nal1 = byteArrayOf(0x41, 0xAA.toByte())          // 2 bytes
        val nal2 = byteArrayOf(0x68, 0xBB.toByte(), 0xCC.toByte())  // 3 bytes
        val payload = stapA(nal1, nal2)
        val result  = asm.extract(payload)

        assertEquals("STAP-A with 2 NALs must return 2 elements", 2, result.size)
        assertArrayEquals("NAL-1 must match", nal1, result[0].drop(4).toByteArray())
        assertArrayEquals("NAL-2 must match", nal2, result[1].drop(4).toByteArray())
    }

    @Test
    fun `STAP-A each NAL has start code prefix`() {
        val payload = stapA(byteArrayOf(0x41, 0x01), byteArrayOf(0x61, 0x02))
        val result  = asm.extract(payload)
        for ((i, nal) in result.withIndex()) {
            assertArrayEquals("NAL $i must start with Annex B start code",
                byteArrayOf(0x00, 0x00, 0x00, 0x01), nal.take(4).toByteArray())
        }
    }

    @Test
    fun `STAP-A with one NAL returns one element`() {
        val payload = stapA(byteArrayOf(0x67, 0x4D, 0x00, 0x1F))
        assertEquals(1, asm.extract(payload).size)
    }

    // ── FU-A (type 28) ────────────────────────────────────────────────────────

    @Test
    fun `FU-A single-packet unit start-and-end returns one NAL`() {
        val fuIndicator = 0x7C.toByte()  // type=28, nal_ref_idc=3
        val fuHeader    = 0xE5.toByte()  // S=1, E=1, type=5
        val fragment    = byteArrayOf(0xDE.toByte(), 0xAD.toByte())

        val payload = byteArrayOf(fuIndicator, fuHeader) + fragment
        val result  = asm.extract(payload)

        assertEquals("Single FU-A with S+E must return one NAL", 1, result.size)
        // Start code
        assertArrayEquals(byteArrayOf(0x00, 0x00, 0x00, 0x01), result[0].take(4).toByteArray())
    }

    @Test
    fun `FU-A start returns empty list`() {
        val payload = fuaPacket(isStart = true, isEnd = false, nalType = 5, fragment = byteArrayOf(0x01))
        val result  = asm.extract(payload)
        assertTrue("FU-A start only must not return NAL yet", result.isEmpty())
    }

    @Test
    fun `FU-A middle returns empty list`() {
        asm.extract(fuaPacket(isStart = true,  isEnd = false, nalType = 5, fragment = byteArrayOf(0x01)))
        val result = asm.extract(fuaPacket(isStart = false, isEnd = false, nalType = 5, fragment = byteArrayOf(0x02)))
        assertTrue("FU-A middle fragment must return empty list", result.isEmpty())
    }

    @Test
    fun `FU-A end returns reassembled NAL`() {
        val frag1 = byteArrayOf(0xAA.toByte(), 0xBB.toByte())
        val frag2 = byteArrayOf(0xCC.toByte(), 0xDD.toByte())
        val frag3 = byteArrayOf(0xEE.toByte(), 0xFF.toByte())

        asm.extract(fuaPacket(isStart = true,  isEnd = false, nalType = 1, fragment = frag1))
        asm.extract(fuaPacket(isStart = false, isEnd = false, nalType = 1, fragment = frag2))
        val result = asm.extract(fuaPacket(isStart = false, isEnd = true,  nalType = 1, fragment = frag3))

        assertEquals("FU-A end must return exactly one complete NAL", 1, result.size)
        // The reassembled NAL must start with start code
        assertArrayEquals(byteArrayOf(0x00, 0x00, 0x00, 0x01), result[0].take(4).toByteArray())
        // Total length: 4 (start code) + 1 (nal header) + 2+2+2 (fragments)
        assertEquals("Reassembled NAL length mismatch", 4 + 1 + 6, result[0].size)
    }

    @Test
    fun `FU-A reset clears in-progress buffer`() {
        asm.extract(fuaPacket(isStart = true,  isEnd = false, nalType = 1, fragment = byteArrayOf(0x01)))
        asm.reset()
        // After reset, a new start-end packet should work
        val result = asm.extract(fuaPacket(isStart = true, isEnd = true, nalType = 5, fragment = byteArrayOf(0x11)))
        assertEquals(1, result.size)
    }

    @Test
    fun `FU-A too short payload returns empty list`() {
        assertTrue("1-byte FU-A payload too short", asm.extract(byteArrayOf(0x7C)).isEmpty())
    }

    // ── STAP-A truncation ─────────────────────────────────────────────────────

    @Test
    fun `STAP-A with truncated size field returns empty list`() {
        // Only STAP-A header + 1 byte (size field incomplete)
        val payload = byteArrayOf(0x78, 0x00)
        val result  = asm.extract(payload)
        assertTrue("Truncated STAP-A must return empty list", result.isEmpty())
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private operator fun ByteArray.plus(other: ByteArray): ByteArray {
        val result = ByteArray(this.size + other.size)
        this.copyInto(result, 0)
        other.copyInto(result, this.size)
        return result
    }

    private fun ByteArray.take(n: Int): List<Byte> = toList().take(n)
    private fun ByteArray.drop(n: Int): List<Byte> = toList().drop(n)
    private fun List<Byte>.toByteArray(): ByteArray = ByteArray(size) { this[it] }

    /** Builds a STAP-A payload from one or more NAL units. */
    private fun stapA(vararg nals: ByteArray): ByteArray {
        val buf = mutableListOf<Byte>()
        buf += 0x78.toByte()   // STAP-A header (type=24, nal_ref_idc=3)
        for (nal in nals) {
            buf += ((nal.size shr 8) and 0xFF).toByte()
            buf += (nal.size and 0xFF).toByte()
            nal.forEach { buf += it }
        }
        return buf.toByteArray()
    }

    /** Builds a FU-A payload. */
    private fun fuaPacket(
        isStart:  Boolean,
        isEnd:    Boolean,
        nalType:  Int,
        fragment: ByteArray
    ): ByteArray {
        val fuIndicator = 0x7C.toByte()  // type=28, nal_ref_idc=3
        var fuHeader    = nalType and 0x1F
        if (isStart) fuHeader = fuHeader or 0x80
        if (isEnd)   fuHeader = fuHeader or 0x40
        return byteArrayOf(fuIndicator, fuHeader.toByte()) + fragment
    }
}
