package com.iplay.androidtvaudio

/**
 * RTP (Real-time Transport Protocol) packet parser — RFC 3550.
 *
 * Fixed header layout (12 bytes minimum):
 *
 *  0                   1                   2                   3
 *  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |V=2|P|X|  CC   |M|     PT      |       sequence number         |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |                           timestamp                           |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |           synchronization source (SSRC) identifier           |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *
 * AirPlay H.264 uses payload type 96 (dynamic) with 90 kHz clock.
 *
 * Pure Kotlin — no Android SDK. Fully testable on the JVM.
 */
data class RtpPacket(
    val version: Int,          // Must be 2
    val padding: Boolean,
    val extension: Boolean,
    val csrcCount: Int,
    val marker: Boolean,       // Set on the last packet of a frame
    val payloadType: Int,      // 96 for AirPlay H.264
    val sequenceNumber: Int,   // 16-bit counter, wraps at 65535
    val timestamp: Long,       // 32-bit, 90 kHz clock for video
    val ssrc: Long,            // Synchronisation source identifier
    val payload: ByteArray     // H.264 NAL unit or fragment (already stripped of RTP header)
) {
    /** A valid RTP packet has version 2 and a non-empty payload. */
    val isValid: Boolean get() = version == EXPECTED_VERSION && payload.isNotEmpty()

    // ── Parsing ───────────────────────────────────────────────────────────────

    companion object {
        const val FIXED_HEADER_SIZE = 12
        const val EXPECTED_VERSION  = 2

        /**
         * Parses [data] as one RTP packet.
         *
         * Returns null if the data is too short (< 12 bytes), the version
         * is not 2, or there is no payload after the header.
         */
        fun parse(data: ByteArray): RtpPacket? {
            if (data.size < FIXED_HEADER_SIZE) return null

            val b0 = data[0].toInt() and 0xFF
            val b1 = data[1].toInt() and 0xFF

            val version   = (b0 shr 6) and 0x03
            if (version != EXPECTED_VERSION) return null

            val padding   = (b0 and 0x20) != 0
            val extension = (b0 and 0x10) != 0
            val csrcCount = b0 and 0x0F

            val marker      = (b1 and 0x80) != 0
            val payloadType = b1 and 0x7F

            val seqNum = ((data[2].toInt() and 0xFF) shl 8) or
                          (data[3].toInt() and 0xFF)

            val timestamp = ((data[4].toLong() and 0xFF) shl 24) or
                            ((data[5].toLong() and 0xFF) shl 16) or
                            ((data[6].toLong() and 0xFF) shl  8) or
                             (data[7].toLong() and 0xFF)

            val ssrc = ((data[ 8].toLong() and 0xFF) shl 24) or
                       ((data[ 9].toLong() and 0xFF) shl 16) or
                       ((data[10].toLong() and 0xFF) shl  8) or
                        (data[11].toLong() and 0xFF)

            // Skip CSRC list (each 4 bytes)
            var headerEnd = FIXED_HEADER_SIZE + csrcCount * 4

            // Skip RTP extension block if present
            if (extension && data.size >= headerEnd + 4) {
                val extLen = ((data[headerEnd + 2].toInt() and 0xFF) shl 8) or
                              (data[headerEnd + 3].toInt() and 0xFF)
                headerEnd += 4 + extLen * 4
            }

            if (headerEnd >= data.size) return null   // No payload bytes

            val payload = data.copyOfRange(headerEnd, data.size)

            return RtpPacket(
                version, padding, extension, csrcCount,
                marker, payloadType, seqNum, timestamp, ssrc, payload
            )
        }
    }

    // ── Equality — based on payload content, not array identity ──────────────

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RtpPacket) return false
        return version        == other.version        &&
               padding        == other.padding        &&
               marker         == other.marker         &&
               payloadType    == other.payloadType    &&
               sequenceNumber == other.sequenceNumber &&
               timestamp      == other.timestamp      &&
               ssrc           == other.ssrc           &&
               payload.contentEquals(other.payload)
    }

    override fun hashCode(): Int {
        var r = version
        r = 31 * r + sequenceNumber
        r = 31 * r + timestamp.hashCode()
        r = 31 * r + payload.contentHashCode()
        return r
    }
}
