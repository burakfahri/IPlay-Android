package com.iplay.androidtvaudio

import org.junit.Assert.assertEquals
import org.junit.Test

class YuvToRgbTest {

    /** 8-bit code values in, 8-bit RGB out, clamped as the shader does. */
    private fun convert(c: YuvToRgb, y: Int, cb: Int, cr: Int): List<Int> {
        val v = floatArrayOf(y / 255f, cb / 255f, cr / 255f)
        for (i in 0..2) v[i] -= c.offset[i]
        return (0..2).map { row ->
            val x = c.matrix[row] * v[0] + c.matrix[3 + row] * v[1] + c.matrix[6 + row] * v[2]
            Math.round(x.coerceIn(0f, 1f) * 255f)
        }
    }

    private fun gray(v: Int) = listOf(v, v, v)

    @Test
    fun `full range keeps shadows below 16`() {
        val c = YuvToRgb.of(YuvToRgb.RANGE_FULL, YuvToRgb.STANDARD_BT709)
        for (y in listOf(0, 1, 8, 15, 16, 128, 235, 255)) assertEquals(gray(y), convert(c, y, 128, 128))
    }

    @Test
    fun `limited range expands 16-235 to 0-255`() {
        val c = YuvToRgb.of(YuvToRgb.RANGE_LIMITED, YuvToRgb.STANDARD_BT709)
        assertEquals(gray(0), convert(c, 16, 128, 128))
        assertEquals(gray(255), convert(c, 235, 128, 128))
        assertEquals(gray(0), convert(c, 8, 128, 128))
    }

    @Test
    fun `unknown colour info is treated as limited BT709`() {
        val unknown = YuvToRgb.of(0, 0)
        val expected = YuvToRgb.of(YuvToRgb.RANGE_LIMITED, YuvToRgb.STANDARD_BT709)
        assertEquals(expected.matrix.toList(), unknown.matrix.toList())
        assertEquals(expected.offset.toList(), unknown.offset.toList())
    }

    @Test
    fun `primaries survive the round trip`() {
        // Y'CbCr of pure red, full range.
        assertEquals(listOf(255, 0, 0), convert(YuvToRgb.of(1, YuvToRgb.STANDARD_BT709), 54, 99, 255).map { if (it < 3) 0 else if (it > 252) 255 else it })
        assertEquals(listOf(255, 0, 0), convert(YuvToRgb.of(1, YuvToRgb.STANDARD_BT601_NTSC), 76, 85, 255).map { if (it < 3) 0 else if (it > 252) 255 else it })
    }
}
