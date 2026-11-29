package com.iplay.androidtvaudio

/**
 * Reassembles H.264 NAL units from RTP payloads — RFC 6184.
 *
 * H.264 over RTP supports three packetization modes:
 *
 *   NAL type 1–23  → Single NAL unit packet
 *       The entire payload is one NAL unit.
 *
 *   NAL type 24  → STAP-A (Single-Time Aggregation Packet type A)
 *       Multiple small NAL units packed into one RTP packet.
 *       Layout: [1B STAP-A header] [2B size1][NAL1] [2B size2][NAL2] …
 *
 *   NAL type 28  → FU-A (Fragmentation Unit type A)
 *       A single NAL unit too large for one packet, split across multiple:
 *       Layout: [1B FU indicator] [1B FU header (S|E|R|type)] [fragment]
 *       S=start, E=end flags. Only the final (E=1) packet returns a NAL unit.
 *
 * AirPlay primarily uses Single NAL and FU-A.
 * All returned NAL units are prefixed with the 4-byte Annex B start code
 * [0x00 0x00 0x00 0x01] expected by MediaCodec.
 *
 * Pure Kotlin — no Android SDK. Fully testable on the JVM.
 */
class NaluAssembler {

    // ── FU-A state ────────────────────────────────────────────────────────────

    /** Accumulated fragments for the current FU-A NAL unit. */
    private val fuaBuffer = mutableListOf<ByteArray>()

    /** NAL type from the most recent FU-A start fragment. */
    private var fuaNalType = 0

    // ── Main entry point ──────────────────────────────────────────────────────

    /**
     * Extracts zero or more complete H.264 NAL units from [payload].
     *
     * Each returned element starts with the 4-byte Annex B start code
     * 0x00 0x00 0x00 0x01, followed by the raw NAL unit bytes.
     *
     * Returns an empty list for:
     *   - Empty payloads
     *   - FU-A middle fragments (waiting for FU-A end)
     *   - Unknown / unsupported NAL types
     */
    fun extract(payload: ByteArray): List<ByteArray> {
        if (payload.isEmpty()) return emptyList()
        val nalType = payload[0].toInt() and 0x1F
        return when {
            nalType in 1..23 -> listOf(withStartCode(payload))     // Single NAL
            nalType == 24    -> extractStapA(payload)              // STAP-A
            nalType == 28    -> extractFuA(payload)                // FU-A
            else             -> emptyList()
        }
    }

    /**
     * Resets any in-progress FU-A reassembly state.
     * Call this when starting a new session or on discontinuity detection.
     */
    fun reset() {
        fuaBuffer.clear()
        fuaNalType = 0
    }

    // ── STAP-A (type 24) ──────────────────────────────────────────────────────

    private fun extractStapA(payload: ByteArray): List<ByteArray> {
        val result = mutableListOf<ByteArray>()
        var offset = 1  // skip the STAP-A header byte

        while (offset + 2 <= payload.size) {
            val size = ((payload[offset].toInt() and 0xFF) shl 8) or
                        (payload[offset + 1].toInt() and 0xFF)
            offset += 2
            if (size <= 0 || offset + size > payload.size) break
            result += withStartCode(payload.copyOfRange(offset, offset + size))
            offset += size
        }
        return result
    }

    // ── FU-A (type 28) ────────────────────────────────────────────────────────

    private fun extractFuA(payload: ByteArray): List<ByteArray> {
        if (payload.size < 2) return emptyList()

        val fuIndicator = payload[0].toInt() and 0xFF   // contains nal_ref_idc
        val fuHeader    = payload[1].toInt() and 0xFF
        val isStart     = (fuHeader and 0x80) != 0
        val isEnd       = (fuHeader and 0x40) != 0
        val nalType     = fuHeader and 0x1F

        val fragment = payload.copyOfRange(2, payload.size)

        if (isStart) {
            fuaBuffer.clear()
            fuaNalType = nalType
            // Reconstruct the original NAL unit header byte:
            // Keep nal_ref_idc from FU indicator (bits 5-6), set type from FU header
            val nalHeader = (fuIndicator and 0xE0) or (nalType and 0x1F)
            fuaBuffer += byteArrayOf(nalHeader.toByte())
        }

        fuaBuffer += fragment

        return if (isEnd) {
            val complete = fuaBuffer.reduce { acc, bytes -> acc + bytes }
            fuaBuffer.clear()
            listOf(withStartCode(complete))
        } else {
            emptyList()
        }
    }

    // ── Helper ────────────────────────────────────────────────────────────────

    private val START_CODE = byteArrayOf(0x00, 0x00, 0x00, 0x01)

    /** Prepends the Annex B start code to [nal]. */
    private fun withStartCode(nal: ByteArray): ByteArray = START_CODE + nal
}
