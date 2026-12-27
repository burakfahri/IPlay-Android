package com.iplay.androidtvaudio

/**
 * YCbCr → RGB conversion for 8-bit code values normalised to 0..1:
 * `rgb = matrix * (yuv - offset)`. No Android dependencies, so this is unit-testable.
 *
 * [matrix] is column-major, as glUniformMatrix3fv expects.
 */
class YuvToRgb private constructor(val matrix: FloatArray, val offset: FloatArray) {

    companion object {
        // MediaFormat.COLOR_RANGE_* / COLOR_STANDARD_* (those constants need API 24).
        const val RANGE_FULL = 1
        const val RANGE_LIMITED = 2
        const val STANDARD_BT709 = 1
        const val STANDARD_BT601_PAL = 2
        const val STANDARD_BT601_NTSC = 4
        const val STANDARD_BT2020 = 6

        /** Unknown values mean limited range / BT.709, the defaults for HD video. */
        fun of(colorRange: Int, colorStandard: Int): YuvToRgb {
            val (kr, kb) = when (colorStandard) {
                STANDARD_BT601_PAL, STANDARD_BT601_NTSC -> 0.299f to 0.114f
                STANDARD_BT2020 -> 0.2627f to 0.0593f
                else -> 0.2126f to 0.0722f
            }
            val kg = 1f - kr - kb
            val full = colorRange == RANGE_FULL
            val y = if (full) 1f else 255f / 219f
            val c = if (full) 1f else 255f / 224f
            return YuvToRgb(
                matrix = floatArrayOf(
                    y, y, y,
                    0f, -2f * (1f - kb) * kb / kg * c, 2f * (1f - kb) * c,
                    2f * (1f - kr) * c, -2f * (1f - kr) * kr / kg * c, 0f
                ),
                offset = floatArrayOf(if (full) 0f else 16f / 255f, 128f / 255f, 128f / 255f)
            )
        }
    }
}
